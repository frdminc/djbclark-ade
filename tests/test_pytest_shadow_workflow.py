"""Local regression fixtures for a default-off CI shadow hook."""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / ".github/scripts/pytest-shadow-workflow.py"
SPEC = importlib.util.spec_from_file_location("shadow_workflow", SCRIPT)
workflow = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(workflow)
WITH_PYTEST = importlib.util.find_spec("pytest") is not None
WITH_YAML = importlib.util.find_spec("yaml") is not None


class WorkflowRunTests(unittest.TestCase):
    def test_off_path_calls_original_pytest_args(self):
        seen = []
        def pytest_main(args, **options):
            seen.append((args, options))
            return 1
        self.assertEqual(workflow.run({}, pytest_main), 1)
        self.assertEqual(seen, [(["tests/", "-q"], {})])

    def test_optional_setup_exception_falls_back(self):
        with patch.object(workflow, "load", side_effect=RuntimeError("synthetic setup error")):
            seen = []
            def pytest_main(args, **options):
                seen.append((args, options))
                return 1
            self.assertEqual(workflow.run({"ADE_SHADOW_ENABLED": "true"}, pytest_main), 1)
            self.assertEqual(seen, [(["tests/", "-q"], {})])

    @unittest.skipUnless(WITH_YAML, "workflow fixture requires PyYAML")
    def test_default_off_and_reporting_never_masks_failure(self):
        import yaml

        cfg = yaml.safe_load((REPO / ".github/workflows/test.yml").read_text(encoding="utf-8"))
        self.assertEqual(cfg["name"], "Tests")
        self.assertEqual(cfg["permissions"], {"contents": "read"})
        jobs = cfg["jobs"]
        linux = jobs["pytest-linux"]["steps"]
        test = next(step for step in linux if step.get("id") == "full_suite")
        report_step = next(step for step in linux if step.get("name", "").startswith("Record optional"))
        self.assertEqual(test["if"], "steps.suite.outputs.needed == 'true'")
        self.assertNotIn("continue-on-error", test)
        self.assertIn("uv run --with pytest --with pyyaml python -m pytest tests/ -q", test["run"])
        self.assertIn('if [ "$ADE_SHADOW_ENABLED" = true ]; then', test["run"])
        self.assertEqual(test["env"]["ADE_SHADOW_ENABLED"], "${{ vars.ADE_CI_SHADOW_ENABLED }}")
        self.assertTrue(report_step["continue-on-error"])
        self.assertIn("!cancelled()", report_step["if"])
        self.assertIn("steps.full_suite.outcome == 'failure'", report_step["if"])
        self.assertIn("steps.suite.outputs.needed == 'true'", report_step["if"])
        self.assertNotIn("upload-artifact", report_step["run"])
        self.assertEqual([step["run"] for step in jobs["pytest"]["steps"]
                          if step.get("name") == "Run the test suite"],
                         ["uv run --with pytest --with pyyaml python -m pytest tests/ -q"])


@unittest.skipUnless(WITH_PYTEST, "workflow subprocess fixture requires pytest")
class WorkflowEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        (self.path / "tests").mkdir()
        subprocess.run(["git", "init", "-q", self.path], check=True)
        subprocess.run(["git", "-C", self.path, "-c", "user.name=Fixture", "-c",
                        "user.email=fixture@example.invalid", "commit", "--quiet", "--allow-empty",
                        "-m", "fixture"], check=True)
        self.step_output = self.path / "outputs"
        self.summary = self.path / "summary"
        self.env = os.environ.copy()
        for key in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONPATH"):
            self.env.pop(key, None)
        self.env.update(
            ADE_SHADOW_ENABLED="true", ADE_SHADOW_SELECTOR_VERSION="sha256-" + "a" * 64,
            ADE_SHADOW_PR_HEAD="2" * 40, ADE_SHADOW_PR_BASE="3" * 40, ADE_SHADOW_PR_NUMBER="1",
            GITHUB_EVENT_NAME="pull_request", GITHUB_RUN_ID="11", GITHUB_RUN_ATTEMPT="2",
            GITHUB_OUTPUT=str(self.step_output), GITHUB_STEP_SUMMARY=str(self.summary),
            RUNNER_TEMP=str(self.path), PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
            PYTHONDONTWRITEBYTECODE="1",
        )

    def process(self, mode="run"):
        # run_path keeps the regular cwd-based Python path, as python -m would.
        command = ["import runpy; runpy.run_path(" + repr(str(SCRIPT)) + ", run_name='__main__')"]
        if mode == "summarize":
            command.append(mode)
        return subprocess.run(
            [sys.executable, "-c", *command], cwd=self.path, env=self.env,
            capture_output=True, text=True, timeout=15,
        )

    def fixture(self, text):
        (self.path / "tests/test_fixture.py").write_text(text, encoding="utf-8")

    def observe(self, code, outcome):
        proc = self.process()
        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
        self.env["ADE_SHADOW_STAGE"] = self.step_output.read_text().partition("=")[2].strip()
        self.env["ADE_SHADOW_TEST_STEP_OUTCOME"] = outcome
        proc = self.process("summarize")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return self.summary.read_text()

    def test_failure_stays_failure_with_only_sanitized_summary(self):
        self.fixture("def test_pass(): pass\ndef test_fail(): assert False, 'synthetic-secret'\n")
        block = self.observe(1, "failure")
        observation = json.loads(block.split("```json\n")[1].split("\n```")[0])
        self.assertEqual(observation["status"], "collected-not-compared")
        self.assertEqual(observation["outcomes"], {"passed": 1, "failed": 1, "error": 0, "skipped": 0})
        self.assertNotIn("synthetic-secret", block)
        self.assertNotIn("test_fail", block)
        self.assertNotEqual(observation["identity"]["tested_sha"], self.env["ADE_SHADOW_PR_HEAD"])

    def test_cancelled_or_same_job_exit_disagreement_is_not_published(self):
        self.fixture("def test_pass(): pass\n")
        proc = self.process()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.env["ADE_SHADOW_STAGE"] = self.step_output.read_text().partition("=")[2].strip()
        for status in ("cancelled", "failure", "skipped"):
            self.env["ADE_SHADOW_TEST_STEP_OUTCOME"] = status
            self.assertEqual(self.process("summarize").returncode, 0)
            self.assertFalse(self.summary.exists())

    def test_no_report_after_interruption_or_missing_provenance(self):
        self.fixture("def test_interrupt(): raise KeyboardInterrupt()\n")
        self.assertEqual(self.process().returncode, 2)
        if self.step_output.exists():
            self.env["ADE_SHADOW_STAGE"] = self.step_output.read_text().partition("=")[2].strip()
        self.env["ADE_SHADOW_TEST_STEP_OUTCOME"] = "failure"
        self.assertEqual(self.process("summarize").returncode, 0)
        self.assertFalse(self.summary.exists())
        self.fixture("def test_pass(): pass\n")
        self.env["ADE_SHADOW_PR_BASE"] = "0" * 40
        if self.step_output.exists():
            self.step_output.unlink()
        self.assertEqual(self.process().returncode, 0)
        self.assertFalse(self.step_output.exists())

    def prepare_real_merge(self, omitted_code, *, spacing=True):
        predictor = workflow.load("fixture_predictor", "pytest-shadow-predict.py")
        skill = self.path / predictor.load_policy()["skill_paths"][0]
        skill.parent.mkdir(parents=True)
        old = "---\nname: example\ndescription: Synthetic fixture only\n---\n\nSmall synthetic sample.\n"
        skill.write_text(old, encoding="utf-8")
        for module in predictor.load_policy()["test_files"]:
            (self.path / module).write_text("def test_private_selected(): pass\n", encoding="utf-8")
        (self.path / "tests/test_omitted.py").write_text(omitted_code, encoding="utf-8")

        def git(*args):
            return subprocess.check_output(
                ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args],
                cwd=self.path, stderr=subprocess.PIPE, text=True,
            ).strip()

        git("add", ".")
        git("commit", "-qm", "fixture baseline")
        base = git("rev-parse", "HEAD")
        new = old.replace("Small synthetic", "Small  synthetic" if spacing else "Other synthetic")
        skill.write_text(new, encoding="utf-8")
        git("add", ".")
        tree = git("write-tree")
        submitted = git("commit-tree", tree, "-p", base, "-m", "fixture submitted")
        observed = git("commit-tree", tree, "-p", base, "-p", submitted, "-m", "fixture merge")
        git("checkout", "--detach", observed)
        self.env.update(
            ADE_SHADOW_SELECTOR_VERSION=predictor.source_version(),
            ADE_SHADOW_PR_HEAD=submitted, ADE_SHADOW_PR_BASE=base,
        )

    def load_summary(self, block):
        fence = chr(96) * 3
        return json.loads(block.split(f"{fence}json\n")[1].split(f"\n{fence}")[0])

    def test_real_merge_shadow_miss_uses_all_tests_and_public_counts_only(self):
        self.prepare_real_merge("def test_private_omitted(): assert False, 'private-marker'\n")
        block = self.observe(1, "failure")
        summary = self.load_summary(block)
        self.assertEqual(summary["status"], "miss")
        self.assertEqual(summary["comparison"], {
            "collected": 7, "selected": 6, "failed": 1, "failed_selected": 0, "missed": 1,
        })
        stage = self.path / self.env["ADE_SHADOW_STAGE"]
        private = (stage / "prediction.json").read_text(encoding="utf-8")
        self.assertEqual(json.loads(private)["node_encoding"], "sha256")
        self.assertNotIn("test_private_selected", private)
        self.assertNotIn("test_private_omitted", block)
        self.assertNotIn("private-marker", block)
        self.assertNotIn(hashlib.sha256(b"tests/test_omitted.py::test_private_omitted").hexdigest(), block)
        self.assertNotIn(json.loads(private)["selected"][0], block)
        self.assertNotEqual(summary["identity"]["tested_sha"], summary["identity"]["pr_head_sha"])

    def test_real_merge_shadow_match_does_not_count_as_failure(self):
        self.prepare_real_merge("def test_private_omitted(): pass\n")
        summary = self.load_summary(self.observe(0, "success"))
        self.assertEqual(summary["status"], "match")
        self.assertEqual(summary["comparison"]["selected"], 6)
        self.assertEqual(summary["comparison"]["missed"], 0)

    def test_real_merge_non_spacing_stays_observed_not_compared(self):
        self.prepare_real_merge("def test_private_omitted(): pass\n", spacing=False)
        summary = self.load_summary(self.observe(0, "success"))
        self.assertEqual(summary["status"], "collected-not-compared")
        self.assertNotIn("comparison", summary)

    def test_real_merge_prediction_cannot_join_a_different_run_attempt(self):
        self.prepare_real_merge("def test_private_omitted(): pass\n")
        summary = self.load_summary(self.observe(0, "success"))
        self.assertEqual(summary["status"], "match")
        self.summary.unlink()
        path = self.path / self.env["ADE_SHADOW_STAGE"] / "prediction.json"
        prediction = json.loads(path.read_text(encoding="utf-8"))
        prediction["identity"]["run_attempt"] += 1
        path.write_text(json.dumps(prediction), encoding="utf-8")
        self.assertEqual(self.process("summarize").returncode, 0)
        summary = self.load_summary(self.summary.read_text(encoding="utf-8"))
        self.assertEqual(summary["status"], "comparison-unknown")
        self.assertEqual(summary["reason"], "provenance-mismatch")
        self.assertNotIn("comparison", summary)

    def test_stale_attempt_does_not_publish(self):
        self.fixture("def test_pass(): pass\n")
        self.assertEqual(self.process().returncode, 0)
        self.env["ADE_SHADOW_STAGE"] = self.step_output.read_text().partition("=")[2].strip()
        self.env["ADE_SHADOW_TEST_STEP_OUTCOME"] = "success"
        self.env["GITHUB_RUN_ATTEMPT"] = "3"
        self.assertEqual(self.process("summarize").returncode, 0)
        self.assertFalse(self.summary.exists())


def _join(*parts: str) -> str:
    return "".join(parts)


class HardeningIoJsonSubprocessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_atomic_write_json_mode_and_rejects_links_and_hardlinks(self):
        target = self.root / "exit.json"
        workflow.atomic_write_json(target, {"pytest_exit": 0})
        self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"pytest_exit": 0})
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)

        os.chmod(target, 0o640)
        workflow.atomic_write_json(target, {"pytest_exit": 1}, preserve_mode=True)
        self.assertEqual(target.stat().st_mode & 0o777, 0o640)
        workflow.atomic_write_json(target, {"pytest_exit": 0})
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)

        hardlink = self.root / "hardlink.json"
        os.link(target, hardlink)
        try:
            with self.assertRaisesRegex(ValueError, "invalid-output-path"):
                workflow.atomic_write_json(target, {"pytest_exit": 1})
            with self.assertRaisesRegex(ValueError, "unreadable-input"):
                workflow.read_json(target)
            with self.assertRaisesRegex(ValueError, "invalid-output-path"):
                workflow.append_bounded_text(target, "line\n")
        finally:
            hardlink.unlink()

        sym = self.root / "sym.json"
        sym.symlink_to(target)
        with self.assertRaises(OSError):
            workflow.read_json(sym)
        with self.assertRaisesRegex(ValueError, "invalid-output-path"):
            workflow.atomic_write_json(sym, {"pytest_exit": 0})
        with self.assertRaises(OSError):
            workflow.append_bounded_text(sym, "line\n")

        fifo = self.root / "pipe.json"
        if hasattr(os, "mkfifo"):
            os.mkfifo(fifo)
            with self.assertRaisesRegex(ValueError, "unreadable-input"):
                workflow.read_json(fifo)
            with self.assertRaisesRegex(ValueError, "invalid-output-path"):
                workflow.atomic_write_json(fifo, {"pytest_exit": 0})
            with self.assertRaisesRegex(ValueError, "invalid-output-path"):
                workflow.append_bounded_text(fifo, "line\n")

        with self.assertRaisesRegex(ValueError, "oversized-output"):
            workflow.atomic_write_json(self.root / "big.json", {"x": "a" * 64}, max_bytes=16)

        leftovers = [p.name for p in self.root.iterdir() if p.name.startswith(".ade-shadow-wf-")]
        self.assertEqual(leftovers, [])

    def test_append_bounded_text_and_read_bounded_bytes(self):
        out = self.root / "out.txt"
        workflow.append_bounded_text(out, "a=1\n")
        workflow.append_bounded_text(out, "b=2\n")
        self.assertEqual(workflow.read_bounded_bytes(out, max_bytes=32), b"a=1\nb=2\n")
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(ValueError, "oversized-input"):
            workflow.read_bounded_bytes(out, max_bytes=4)
        with self.assertRaisesRegex(ValueError, "oversized-output"):
            workflow.append_bounded_text(out, "x" * 20, max_bytes=10)

    def test_strict_json_guards(self):
        self.assertEqual(workflow.parse_json_bytes(b'{"a":1,"b":[2,true,null]}'), {"a": 1, "b": [2, True, None]})
        cases = (
            ("oversized", b'{"a":1}', {"max_bytes": 4}, "oversized-input"),
            ("dup_key", b'{"a":1,"a":2}', {}, "duplicate-json-key"),
            ("deep", b"[" * 40 + b"]" * 40, {}, "json-too-deep"),
            ("big_int", b'{"n":' + b"9" * 65 + b"}", {}, "invalid-json-number"),
            ("neg_big_int", b'{"n":-' + b"9" * 65 + b"}", {}, "invalid-json-number"),
            ("big_float", b'{"f":' + b"1." + b"0" * 65 + b"}", {}, "invalid-json-number"),
            ("nan_const", b'{"f":NaN}', {}, "invalid-json-number"),
            ("inf_const", b'{"f":Infinity}', {}, "invalid-json-number"),
            ("inf_float", b'{"f":1e309}', {}, "invalid-json-number"),
            ("bom", b'\xef\xbb\xbf{"a":1}', {}, "invalid-json-encoding"),
            ("bad_utf8", b"\xff", {}, "invalid-json-encoding"),
            ("surrogate_val", b'{"a":"\\ud800"}', {}, "invalid-json-encoding"),
            ("surrogate_key", b'{"\\ud800":1}', {}, "invalid-json-encoding"),
            ("unbalanced", b'{"a":[1}', {}, "invalid-json"),
        )
        for name, data, kwargs, reason in cases:
            with self.subTest(case=name):
                with self.assertRaisesRegex(ValueError, reason):
                    workflow.parse_json_bytes(data, **kwargs)
        self.assertFalse(workflow.is_strict_int(True, 0, 1))
        self.assertFalse(workflow.is_strict_int(False, 0, 1))
        self.assertTrue(workflow.is_strict_int(1, 0, 1))

    def test_run_command_guards_timeout_killpg_and_errors_replace(self):
        res = workflow._run_command(
            [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok\\xff'); sys.stdin.read()"],
            timeout=5.0,
            max_output=128,
        )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout, "ok\ufffd")

        with self.assertRaisesRegex(ValueError, "oversized-command-output"):
            workflow._run_command(
                [sys.executable, "-c", "import sys; sys.stdout.write('x' * 512)"],
                timeout=5.0,
                max_output=64,
            )

        pid_file = self.root / "child.pid"
        spawner = (
            "import pathlib, subprocess, sys, time; "
            f"p = subprocess.Popen([{sys.executable!r}, '-c', 'import time; time.sleep(30)']); "
            f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid), encoding='utf-8'); "
            "time.sleep(30)"
        )
        with self.assertRaises(subprocess.TimeoutExpired):
            workflow._run_command([sys.executable, "-c", spawner], timeout=0.6, max_output=256)
        if pid_file.exists() and os.name == "posix":
            child_pid = int(pid_file.read_text(encoding="utf-8"))
            deadline = __import__("time").monotonic() + 2.0
            alive = True
            while __import__("time").monotonic() < deadline:
                try:
                    os.kill(child_pid, 0)
                except ProcessLookupError:
                    alive = False
                    break
                __import__("time").sleep(0.05)
            self.assertFalse(alive, "grandchild process survived killpg timeout")

        with self.assertRaisesRegex(ValueError, "invalid-command"):
            workflow._run_command([])
        with self.assertRaisesRegex(ValueError, "invalid-timeout"):
            workflow._run_command([sys.executable, "-c", "pass"], timeout=float("nan"))

    def test_report_rejects_bool_exit_code_and_symlink_stage(self):
        stage_name = "ade-shadow-abcd1234"
        real_stage = self.root / "real_stage"
        real_stage.mkdir()
        link_stage = self.root / stage_name
        link_stage.symlink_to(real_stage)
        env = {
            "ADE_SHADOW_ENABLED": "true",
            "ADE_SHADOW_STAGE": stage_name,
            "ADE_SHADOW_TEST_STEP_OUTCOME": "success",
            "RUNNER_TEMP": str(self.root),
        }
        self.assertIsNone(workflow.report(env))

        link_stage.unlink()
        stage = self.root / stage_name
        stage.mkdir()
        workflow.atomic_write_json(stage / "exit.json", {"pytest_exit": True})
        workflow.atomic_write_json(stage / "outcome.json", {"schema": 1})
        self.assertIsNone(workflow.report(env))

        self.assertEqual(
            workflow.report(env | {"ADE_SHADOW_STAGE": "ade-shadow-abcd1234\x00"}),
            None,
        )


class ValidationAndKeyboardInterruptTests(unittest.TestCase):
    def test_validate_home_and_path_and_env_bounds(self):
        self.assertEqual(workflow.validate_home("/valid/home"), Path("/valid/home"))
        for bad in (
            "",
            "relative/home",
            "-flag",
            "/a/../b",
            "/a\x00b",
            "/a\nb",
            "/a\u202eb",
            "/a\ud800b",
            "/" + ("a" * workflow.MAX_HOME_LEN),
            "/" + ("\u00e9" * (workflow.MAX_HOME_LEN // 2 + 1)),
        ):
            with self.subTest(bad=repr(bad[:32])):
                with self.assertRaises(ValueError):
                    workflow.validate_home(bad)

        for bad_int in ("", "1_0", " 1", "-1", "1" * 65, "\u0661"):
            with self.subTest(bad_int=repr(bad_int[:16])):
                with self.assertRaisesRegex(ValueError, "invalid-env-int"):
                    workflow.parse_env_int({"X": bad_int}, "X")
        self.assertEqual(workflow.parse_env_int({"X": "42"}, "X"), 42)

        with self.assertRaisesRegex(ValueError, "invalid-module"):
            workflow.load("evil", "../escape.py")

    def test_keyboard_interrupt_exits_130(self):
        with patch.object(workflow, "summarize", side_effect=KeyboardInterrupt):
            with patch.object(sys, "argv", ["pytest-shadow-workflow.py", "summarize"]):
                with self.assertRaises(SystemExit) as ctx:
                    workflow.main()
        self.assertEqual(ctx.exception.code, 130)

    def test_run_writes_exit_json_and_handles_invalid_github_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = {
                "ADE_SHADOW_ENABLED": "true",
                "ADE_SHADOW_SELECTOR_VERSION": "sha256-" + "a" * 64,
                "ADE_SHADOW_PR_HEAD": "2" * 40,
                "ADE_SHADOW_PR_BASE": "3" * 40,
                "ADE_SHADOW_PR_NUMBER": "1",
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_RUN_ID": "11",
                "GITHUB_RUN_ATTEMPT": "2",
                "GITHUB_OUTPUT": str(root / "bad\x00out"),
                "RUNNER_TEMP": str(root),
            }
            fake_stage = root / "ade-shadow-12345678"
            fake_stage.mkdir()
            (fake_stage / "outcome.json").write_text("{}", encoding="utf-8")
            with patch.object(workflow, "configure", return_value=(fake_stage, object())):
                self.assertEqual(workflow.run(env, lambda _args, **_kw: 0), 0)
            self.assertEqual(json.loads((fake_stage / "exit.json").read_text(encoding="utf-8")), {"pytest_exit": 0})
            self.assertEqual((fake_stage / "exit.json").stat().st_mode & 0o777, 0o600)

    def test_live_head_disables_hooks_and_fsmonitor(self):
        fake_sha = "a" * 40
        captured = []

        def fake_run(argv, **kwargs):
            captured.append(list(argv))
            return subprocess.CompletedProcess(args=list(argv), returncode=0, stdout=fake_sha + "\n", stderr="")

        with patch.object(workflow, "_run_command", side_effect=fake_run):
            self.assertEqual(workflow.live_head(), fake_sha)
        self.assertEqual(
            captured,
            [[
                "git",
                "--no-replace-objects",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.fsmonitorHook=",
                "-c",
                "core.hooksPath=/dev/null",
                "rev-parse",
                "--verify",
                "HEAD",
            ]],
        )


class DiagnosticSanitizerTests(unittest.TestCase):
    def test_redacts_all_secret_classes_and_is_idempotent(self):
        import base64

        sec = _join("S3c", "r3t", "Val", "987", "xyz")
        sec2 = _join("Q9w", "E8r", "T7y", "U6i", "543")
        red = _join("[", "RED", "ACTED", "]")
        der_real = base64.b64encode(
            bytes.fromhex("308204be020100300d06092a864886f70d0101010500") + b"\x22" * 80
        ).decode("ascii")
        pem_multi = _join(
            "-----", "BE", "GIN ", "OPEN", "SSH ", "PRI", "VATE ", "KEY", "-----\n",
            sec, "\n", sec2, "\n-----", "E", "ND ", "OPEN", "SSH ", "PRI", "VATE ", "KEY", "-----",
        )
        ppk_cr = _join(
            "PuT", "TY-", "User-", "Key-", "File-3: ssh-ed25519\rEncryption: none\rComment: ",
            sec, "\rPublic-Lines: 1\rAAAAC3Nza\rPrivate-Lines: 1\r", sec2, "\rPrivate-MAC: deadbeef0123",
        )
        ppk_esc_cr = _join(
            '{"ppk":"', "PuT", "TY-", "User-", "Key-", "File-2: ssh-rsa\\rEncryption: none\\rComment: ",
            sec, "\\rPrivate-Lines: 1\\r", sec2, "\\rPrivate-MAC: cafe0123", '"}',
        )
        cases = [
            ("pem_multi", pem_multi, [sec, sec2]),
            ("ppk_cr", ppk_cr, [sec, sec2, "deadbeef0123"]),
            ("ppk_esc_cr", ppk_esc_cr, [sec, sec2, "cafe0123"]),
            ("der_b64_pkcs8_80", _join("key=", "MIIE", "vQIB", "A" * 72), [_join("MIIE", "vQIB", "A" * 20)]),
            ("der_b64_pkcs8_80_pad", _join("key=", "MIIE", "vQIB", "A" * 70, "=="), [_join("MIIE", "vQIB", "A" * 20)]),
            ("der_real_key", _join("key=", der_real), [der_real[:24]]),
            ("slack_wh_short", _join("https://hooks.sla", "ck.com/ser", "vices/T12/B34/AbCd12"), ["AbCd12", "T12"]),
            ("slack_gov", _join("https://hooks.sla", "ck-gov.com/ser", "vices/T12345678/B12345678/", sec), [sec, "T12345678"]),
            ("slack_gov_pct", _join("https://hooks.sla", "ck-gov.com%2Fser", "vices%2FT123456%2FB123456%2F", sec), [sec, "T123456"]),
            ("discord_v10", _join("https://dis", "cord.com/api/v10/web", "hooks/123456/", sec), [sec, "123456"]),
            ("discord_unver", _join("https://dis", "cordapp.com/api/web", "hooks/123456/", sec), [sec, "123456"]),
            ("gh_pat", _join("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2"), ["a1B2c3D4e5F6g7H8i9J0k1L2"]),
            ("aws_akia", _join("AK", "IA", "IOSFODNN7EXAMPLE"), ["IOSFODNN7EXAMPLE"]),
            ("env_tok", _join("GITHUB", "_TOKEN=", sec), [sec]),
            ("env_export_tok", _join("export ", "API_", "TOK", "EN=", sec), [sec]),
            ("yaml_pw", _join("pass", "word: ", sec, " morepw"), [sec, "morepw"]),
            ("json_tok", _join('{"to', 'ken": "', sec, '"}'), [sec]),
            ("json_pw", _join('{"pass', 'word": "', sec, '"}'), [sec]),
            ("json_esc_kv", _join('{\\"pass', 'word\\":\\"', sec, '\\"}'), [sec]),
            ("json_esc_inner_q", _join('{\\"to', 'ken\\": \\"ab\\\\\\"', sec, '\\"}'), [sec]),
            ("cli_u", _join("cu", "rl -", "u alice:", sec, " https://example.com"), [sec, "alice"]),
            ("cli_u_spaced", _join("cu", "rl -", "u alice : ", sec, " https://example.com"), [sec, "alice"]),
            ("cli_u_quoted", _join("cu", "rl -", 'u "alice:', sec, '" https://example.com'), [sec, "alice"]),
            ("crlf_hdr_real", _join("X-Auth-", "Tok", "en: ", sec, "\r\nCoo", "kie: ", sec2), [sec, sec2]),
            ("crlf_hdr_esc", _join("X-Auth-", "Tok", "en: ", sec, "\\r\\nCoo", "kie: ", sec2), [sec, sec2]),
            ("hdr_x_auth_token_nocolon", _join("X-Auth-", "Tok", "en ", sec), [sec]),
            ("ovh_app_hdr", _join("X-Ovh-", "Application: ", sec), [sec]),
            ("ovh_app_nocolon", _join("X-Ovh-", "Application ", sec), [sec]),
            ("ovh_consumer", _join("X-Ovh-", "Consumer: ", sec), [sec]),
            ("ovh_sig", _join("X-Ovh-", "Sig", "nature: $1$", sec), [sec]),
            ("ovh_env", _join("OVH_APPLICATION_", "KEY=", sec), [sec]),
            ("trail_q_dot_space_kv", _join("to", "ken=", sec, "?. "), [sec]),
            ("trail_q_dot_space_hdr", _join("Bea", "rer ", sec, "?. "), [sec]),
            ("trail_q_dot_space_wh", _join("https://hooks.sla", "ck.com/ser", "vices/T1/B2/", sec, "?. "), [sec]),
            ("dbl_slash_eq_red_sp_red", _join("to", "ken=//", red, " ", red), []),
            ("dbl_slash_eq_red_sp_sec", _join("to", "ken=//", red, " ", sec, " ", red), [sec]),
            ("dbl_slash_eq_sec_only", _join("to", "ken=// ", sec), [sec]),
            ("red_at_bare_tok_sp", _join(red, " @", sec), [sec]),
            ("red_at_bare_tok_both_sp", _join(red, " @ ", sec), [sec]),
            ("red_at_bare_tok_eof", _join(red, " ", sec, "@"), [sec]),
            ("red_at_bare_tok_kv", _join("to", "ken=", red, "@", sec), [sec]),
            ("https_sp_at_after", _join("https", ":// ", sec, "@example.com"), [sec]),
            ("https_sp_at_before", _join("https", "://", sec, " @example.com"), [sec]),
            ("https_sp_at_user", _join("https", "://alice:", sec, " @example.com"), ["alice", sec]),
            ("enc2_userinfo_pw", _join("https", "%253a%252f%252falice%253a", sec, "%2540example.com%252fp"), [sec, "alice"]),
            ("enc2_userinfo_pw_upper", _join("https", "%253A%252F%252Falice%253A", sec, "%2540example.com%252FP"), [sec, "alice"]),
            ("slash_only_pw_bare_eof", _join("alice", ":/@"), ["alice"]),
            ("slash_only_pw_bare_pct", _join("alice", ":/%40"), ["alice"]),
            ("slash_only_pw_bare_sp", _join("alice", ": /@db"), ["alice"]),
            ("slash_only_pw_bare_dbl", _join("alice", "://@example.com"), ["alice"]),
            ("at_slash_bare_uri", _join("https", "://@/", sec), [sec]),
            ("at_slash_bare_uri_multi", _join("https", "://///", sec, "@/"), [sec]),
            ("at_slash_bare_pct_uri", _join("https", "%3a%2f%2f%40%2f", sec), [sec]),
            ("at_slash_bare_pct2_uri", _join("https", "%253a%252f%252f%2540%252f", sec), [sec]),
            ("at_slash_bare_raw_lead", _join("@/", sec), [sec]),
            ("at_slash_bare_raw_trail", _join(sec, "@/"), [sec]),
            ("at_slash_bare_raw_pct", _join(sec, "%40%2f"), [sec]),
            ("dbl_bracket_digest", _join("Di", "gest [", red, "] ", sec), [sec]),
            ("dbl_bracket_digest_only", _join("Di", "gest [", red, "]"), []),
            ("age_41_total", _join("AGE-", "SEC", "RET-", "KEY-", "1", "Q" * 25), ["Q" * 16]),
            ("age_41_body", _join("AGE-", "SEC", "RET-", "KEY-", "1", "Q" * 41), ["Q" * 16]),
            ("age_59_body", _join("AGE-", "SEC", "RET-", "KEY-", "1", "Q" * 59), ["Q" * 16]),
            ("age_lower", _join("age-", "sec", "ret-", "key-", "1", "q" * 41), ["q" * 16]),
            ("discord_rel", _join("/api/web", "hooks/1234567890/", sec), [sec, "1234567890"]),
            ("discord_rel_v9", _join("/api/v9/web", "hooks/1234567890/", sec), [sec, "1234567890"]),
            ("discord_rel_short", _join("/api/web", "hooks/12/", "AbCd12"), ["AbCd12", "12"]),
            ("discord_rel_pct", _join("%2Fapi%2Fv9%2Fweb", "hooks%2F123456%2F", sec), [sec, "123456"]),
            ("ppk_esc_partial_hdrless", _join("Public-", "Lines: 1\\rAAAAC3Nza\\rPrivate-", "Lines: 1\\r", sec), [sec]),
            ("ppk_esc_partial_before", _join('{"k":"Encryption: none\\rComment: ', sec, "\\rPublic-", "Lines: 1\\rAAAAC3Nza\\rPrivate-", "Lines: 1\\r", sec2, '"}'), [sec, sec2]),
            ("ppk_esc_v2_n_bad_tail", _join("Public-", "Lines: 1\\nAAAAC3Nza\\nPrivate-", "Lines: 1\\n", sec, "\\nnot-a-mac"), [sec, "not-a-mac"]),
            ("ppk_esc_v2_n_bad_mac", _join("Public-", "Lines: 1\\nAAAAC3Nza\\nPrivate-", "Lines: 1\\n", sec, "\\nPrivate-", "MAC: zzz!bad"), [sec, "zzz"]),
            ("ppk_esc_v3_r_only", _join("Private-", "Lines: 1\\r", sec), [sec]),
            ("ppk_esc_v3_r_only_mac", _join("AAAA", sec, "\\rPrivate-", "MAC: deadbeef0123"), [sec, "deadbeef0123"]),
            ("ppk_esc_v3_r_only_hash", _join('{"ppk":"AAAA', sec, "\\rPrivate-", 'Hash: cafe0123"}'), [sec, "cafe0123"]),
            ("red_smug_at_sp_sl", _join("https", "://", red, "@ /", sec), [sec]),
            ("red_smug_sp_sl_at", _join("https", "://", red, " /@", sec), [sec]),
            ("red_smug_pct_sl_at", _join("https", "://", red, "%2f@", sec), [sec]),
            ("red_smug_sl_at_sl", _join("https", "://", red, "/@/", sec), [sec]),
            ("red_smug_kv_at_sl", _join("to", "ken=", red, "@/", sec), [sec]),
            ("red_smug_kv_sl_at_sl", _join("to", "ken=", red, "/@/", sec), [sec]),
            ("slash_only_pw_dbl_sp", _join("alice", ":// @example.com"), ["alice"]),
            ("slash_only_pw_sp_sl_sp", _join("alice", ": / @example.com"), ["alice"]),
            ("slash_only_pw_col_sp_col", _join(sec, ": :/@"), [sec]),
            ("slash_only_pw_sl_sp_col", _join(sec, ":/ :@"), [sec]),
            ("slash_only_pw_sl_sec", _join("alice", ":/ ", sec, "@host"), ["alice", sec]),
            ("slash_only_pw_dbl_sec", _join("alice", ":// ", sec, "@host"), ["alice", sec]),
            ("at_slash_uri_sp", _join("https", "://@ /", sec), [sec]),
            ("at_slash_uri_empty_u", _join("https", "://@", sec, "/"), [sec]),
            ("at_slash_uri_mid_sl", _join("https", "://", sec, "/@/"), [sec]),
            ("at_slash_uri_path", _join("https", "://example.com/a/", sec, "@/"), [sec]),
            ("at_slash_pct_sp", _join("https", "%3a%2f%2f%40%20%2f", sec), [sec]),
            ("at_slash_pct_mid_sl", _join("https", "%3a%2f%2f", sec, "%2f%40%2f"), [sec]),
            ("at_slash_raw_sp_before", _join(sec, " @/"), [sec]),
            ("at_slash_raw_sp_between", _join(sec, "@ /"), [sec]),
            ("at_slash_raw_lead_sp", _join("@ /", sec), [sec]),
            ("at_slash_raw_lead_sl", _join("/", sec, "@/"), [sec]),
            ("at_slash_raw_lead_pct", _join("%2f", sec, "%40%2f"), [sec]),
            ("at_slash_raw_sp_pct", _join(sec, " %40%2f"), [sec]),
            ("red_at_sp_after", _join(red, "@ ", sec), [sec]),
            ("red_at_sp_pct", _join(red, " %40", sec), [sec]),
            ("red_at_pct_sp", _join(red, "%40 ", sec), [sec]),
            ("red_at_eof_sp", _join(red, " ", sec, " @"), [sec]),
            ("red_pre_at", _join(sec, "@", red), [sec]),
            ("red_pre_at_kv", _join("to", "ken=", sec, "@", red), [sec]),
            ("red_pre_at_uri", _join("https", "://alice@", red), ["alice"]),
            ("https_sp_at_col_sp", _join("https", "://alice: ", sec, "@example.com"), ["alice", sec]),
            ("https_sp_at_sp_col_sp", _join("https", "://alice : ", sec, "@example.com"), ["alice", sec]),
            ("https_sp_at_user_sp", _join("https", "://alice ", sec, "@example.com"), ["alice", sec]),
            ("https_sp_at_empty_col", _join("https", "://: ", sec, "@example.com"), [sec]),
        ]
        for name, inp, forbidden in cases:
            with self.subTest(case=name):
                once = workflow.sanitize_diagnostic(inp, max_len=None)
                twice = workflow.sanitize_diagnostic(once, max_len=None)
                for bad in forbidden:
                    self.assertNotIn(bad, once)
                self.assertEqual(once, twice)
                self.assertNotIn("]]", once)
        for name, inp, expected in (
            ("trail_brack_red", _join("[cu", "rl -u ", red, "]"), _join("[cu", "rl -u ", red, "]")),
            ("trail_brack_u_red", _join("[cu", "rl -u u:", red, "]"), _join("[cu", "rl -u ", red, "]")),
            ("trail_brack_u_sec", _join("[cu", "rl -u alice:", sec, "]"), _join("[cu", "rl -u ", red, "]")),
            ("trail_brack_flag", _join("[--to", "ken ", red, "]"), _join("[--to", "ken ", red, "]")),
            ("trail_brack_bearer", _join("[Bea", "rer ", red, "]"), _join("[Bea", "rer ", red, "]")),
            ("trail_brack_digest", _join("[Di", "gest ", red, "]"), _join("[Di", "gest ", red, "]")),
        ):
            with self.subTest(case=name):
                once = workflow.sanitize_diagnostic(inp, max_len=None)
                twice = workflow.sanitize_diagnostic(once, max_len=None)
                self.assertEqual(once, expected)
                self.assertEqual(once, twice)
        self.assertIn("MIIE", workflow.sanitize_diagnostic(_join("key=", "MIIE", "AAAA", "A" * 71), max_len=None))
        self.assertNotIn("MIIE", workflow.sanitize_diagnostic(_join("key=", "MIIE", "AAAA", "A" * 72), max_len=None))
        self.assertEqual(
            workflow.sanitize_diagnostic(_join("header is Private-", "MAC: deadbeef0123"), max_len=None),
            "header is " + red,
        )
        self.assertEqual(
            workflow.sanitize_diagnostic(_join("status: ok\nAAAA", sec, "\nPrivate-", "MAC: deadbeef0123"), max_len=None),
            "status: ok\n" + red,
        )

    def test_strips_ansi_osc_csi_bidi_controls_surrogates_and_preserves_prose(self):
        red = _join("[", "RED", "ACTED", "]")
        sec = _join("S3c", "r3t", "Val", "123")
        samples = (
            ("\x1b[31mhi\x1b[0m", "hi"),
            ("\x9b31mhi\x9b0m", "hi"),
            ("\x1b]0;title\x07hi", "hi"),
            ("\x1b]0;title\x1b\\hi", "hi"),
            ("\x1b(Bhi", "hi"),
            ("\u202ehi\u202c", "hi"),
            ("\x00\x07\x08\x0b\x0c\x0e\x0f\x7f\x85\u200b\ufeff\ud800\udfffhi", "hi"),
            (_join("Be\x1b[31marer ", sec), _join("Bea", "rer ", red)),
        )
        for raw, expected in samples:
            with self.subTest(raw=repr(raw)):
                self.assertEqual(workflow.sanitize_diagnostic(raw), expected)

        preserved = (
            _join("Bea", "rer authentication is required for this endpoint"),
            _join("tok", "en expired, please re-authenticate"),
            _join("the tok", "en count is 42 items"),
            _join("Di", "gest authentication failed with exit_code=1"),
            "https://example.com/docs/@alice/guide?page=2",
            "https://example.com:8443/@alice/post",
            "contact alice@example.com for details",
            "error: alice@example.com",
            "email:alice@example.com",
            "python -u app.py && sort -u items.txt",
            "git push -u origin main",
            "git@github.com:org/repo.git",
            '{"a":["' + red + '"]}',
            _join("X-Auth-", "Tok", "en is missing"),
            _join("X-Ovh-", "Timestamp: 1700000000"),
            _join("the tok", "en / key is missing"),
            _join("tok", "en=", red, " --verbose"),
            _join("my-tok", "en=keep"),
            _join("https", "://", red, "@example.com/p"),
            _join("https", "://", red, "@db/p"),
            _join(red, "@db"),
        )
        for text in preserved:
            with self.subTest(text=text):
                self.assertEqual(workflow.sanitize_diagnostic(text), text)

        truncated = workflow.sanitize_diagnostic("abcd " + red + " tail", max_len=12)
        self.assertLessEqual(len(truncated), 12)
        self.assertNotIn("[REDA", truncated)
        self.assertEqual(workflow.sanitize_diagnostic(b"ok\xff " + _join("Bea", "rer ").encode() + sec.encode()), "ok\ufffd " + _join("Bea", "rer ") + red)

    def test_sanitizer_50k_timings_under_50ms(self):
        import time

        red = _join("[", "RED", "ACTED", "]")
        payloads = (
            ("ansi_csi", "\x1b[" * 25_000),
            ("brackets", "[" * 50_000),
            ("tok_brackets", _join("tok", "en=") + "[" * 50_000),
            ("digest_brackets", _join("Di", "gest ") + "[" * 50_000),
            ("colon_dbl_open", _join("tok", "en:") + "[[" * 25_000),
            ("eq_dbl_open", _join("tok", "en=") + "[[" * 25_000),
            ("https_ats_sp", _join("https", "://") + "@ " * 25_000 + "example.com"),
            ("https_pct_at", _join("https", "://") + "%252f%2540" * 5_000 + "example.com"),
            ("at_slash", "@/" * 25_000),
            ("tok_pct_slash", _join("tok", "en=") + "%2f" * 16_666),
            ("tok_red_chain", _join("tok", "en=a ") + (red + " b ") * 3_800),
            ("json_esc", _join('{\\"tok', 'en\\":\\"abc\\"} ') * 2_777),
            ("userinfo_rep", _join("https", "://", "u:p@h ") * 7_000),
            ("pem_rep", _join("-----", "BE", "GIN ", "PRI", "VATE ", "KEY", "-----\n") * 3_500),
            ("digest_unclosed", _join("Di", 'gest response="a') * 5_000),
            ("der_a_run", "A" * 50_000),
            ("der_m_run", "M" * 50_000),
            ("der_eq_chunks", ("M" * 60 + "=") * 800),
            ("sl_red_space", "/ " + (red + " ") * 4_500),
            ("ppk_mac_rep", _join("Private-", "MAC: ") * 3_500),
            ("ppk_b64_mac", "A" * 50_000 + _join("\nPrivate-", "MAC: a")),
            ("at_ws_50k", "@" * 20_000 + " " * 20_000),
            ("wh_rel_50k", _join("/api/v9/web", "hooks/") * 2_900),
            ("age_rep_50k", "age-1 " * 8_333),
        )
        for name, data in payloads:
            with self.subTest(payload=name):
                start = time.perf_counter()
                workflow.sanitize_diagnostic(data, max_len=None)
                elapsed = time.perf_counter() - start
                self.assertLess(elapsed, 0.05, f"{name} took {elapsed:.4f}s")


if __name__ == "__main__":
    unittest.main()
