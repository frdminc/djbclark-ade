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
        with self.assertRaisesRegex(ValueError, "invalid-timeout"):
            workflow._run_command([sys.executable, "-c", "pass"], timeout=True)

    def test_kill_process_group_guards_against_own_pgrp(self):
        if not (hasattr(os, "killpg") and hasattr(os, "getpgid") and hasattr(os, "getpgrp")):
            self.skipTest("POSIX process groups required")
        events: list[tuple[object, ...]] = []

        class DummyProc:
            pid = 9999

            def kill(self) -> None:
                events.append(("kill",))

        with (
            patch.object(os, "getpgrp", return_value=9999),
            patch.object(os, "getpgid", return_value=9999),
            patch.object(os, "killpg", side_effect=lambda pgid, sig: events.append(("killpg", pgid, sig))),
        ):
            workflow._kill_process_group(DummyProc())
        self.assertEqual(events, [("kill",)])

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
            "/a\x85b",
            "/a\u200bb",
            "/a\u2028b",
            "/a\u2029b",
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
    def test_sanitize_diagnostic_delegates_to_shared_redactor(self):
        lib_dir = str(REPO / "lib")
        if lib_dir not in sys.path:
            sys.path.insert(0, lib_dir)
        import ade_diag_redact

        self.assertEqual(workflow.MAX_DIAGNOSTIC_LEN, ade_diag_redact.DEFAULT_MAX_LEN)
        calls: list[tuple[object, int | None, bool]] = []

        def fake_shared(value, *, max_len=None, single_line=True):
            calls.append((value, max_len, single_line))
            return "" if value is None else f"delegated:{value}"

        with patch.object(workflow, "_shared_sanitize_diagnostic", side_effect=fake_shared):
            self.assertEqual(workflow.sanitize_diagnostic("probe"), "delegated:probe")
            self.assertEqual(workflow.sanitize_diagnostic("probe", max_len=64), "delegated:probe")
            self.assertEqual(workflow.sanitize_diagnostic("probe", max_len=None), "delegated:probe")
            self.assertEqual(workflow.sanitize_diagnostic(None), "")

        self.assertEqual(
            calls,
            [
                ("probe", workflow.MAX_DIAGNOSTIC_LEN, True),
                ("probe", 64, True),
                ("probe", None, True),
                (None, workflow.MAX_DIAGNOSTIC_LEN, True),
            ],
        )

    def test_report_sanitizes_unknown_compare_reason_via_shared_redactor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage_name = "ade-shadow-abcd1234"
            stage = root / stage_name
            stage.mkdir()
            meta = {
                "event": "pull_request",
                "tested_sha": "1" * 40,
                "pr_head_sha": "2" * 40,
                "pr_base_sha": "3" * 40,
                "push_before_sha": None,
                "pr_number": 1,
                "run_id": 11,
                "run_attempt": 2,
                "selector_version": "sha256-" + "a" * 64,
            }
            outcome = {
                "schema": 1,
                "identity": meta,
                "node_encoding": "sha256",
                "session_complete": True,
                "pytest_exit": 0,
                "collected": 1,
                "results": [["b" * 64, "passed"]],
            }
            workflow.atomic_write_json(stage / "exit.json", {"pytest_exit": 0})
            workflow.atomic_write_json(stage / "outcome.json", outcome)
            workflow.atomic_write_json(stage / "prediction.json", {"schema": 1})
            env = {
                "ADE_SHADOW_ENABLED": "true",
                "ADE_SHADOW_STAGE": stage_name,
                "ADE_SHADOW_TEST_STEP_OUTCOME": "success",
                "RUNNER_TEMP": str(root),
            }
            sec = _join("S3c", "r3t", "Val", "987", "xyz")
            raw_reason = _join("bad\x1b[31m\nBea", "rer ", sec)

            class FakeEvidence:
                MAX_COLLECTED = 100
                STATUSES = {"passed", "failed", "error", "skipped"}

                @staticmethod
                def shape(record, keys):
                    assert set(record) == keys

                @staticmethod
                def validate_top(record, keys):
                    assert keys <= set(record)

                @staticmethod
                def integer(value, low, high):
                    return type(value) is int and low <= value <= high

                @staticmethod
                def compare(_prediction, _value):
                    return {"status": "unknown", "reason": raw_reason}

            with (
                patch.object(workflow, "load", return_value=FakeEvidence),
                patch.object(workflow, "identity", return_value=meta),
            ):
                reported = workflow.report(env)
            self.assertIsNotNone(reported)
            self.assertEqual(reported["status"], "comparison-unknown")
            self.assertEqual(reported["reason"], _join("bad Bea", "rer [", "RED", "ACTED]"))
            self.assertNotIn(sec, reported["reason"])
            self.assertNotIn("\x1b", reported["reason"])
            self.assertNotIn("\n", reported["reason"])

    def test_sanitize_diagnostic_integration_redaction_preservation_and_bounds(self):
        lib_dir = str(REPO / "lib")
        if lib_dir not in sys.path:
            sys.path.insert(0, lib_dir)
        import ade_diag_redact

        sec = _join("S3c", "r3t", "Val", "987", "xyz")
        sec2 = _join("Q9w", "E8r", "T7y", "U6i", "543")
        red = _join("[", "RED", "ACTED", "]")
        gh_pat = _join("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2")
        auth_hdr = _join("Author", "ization: Be", "arer ", sec)
        pem_multi = _join(
            "-----", "BE", "GIN ", "OPEN", "SSH ", "PRI", "VATE ", "KEY", "-----\n",
            sec, "\n", sec2, "\n-----", "E", "ND ", "OPEN", "SSH ", "PRI", "VATE ", "KEY", "-----",
        )
        ppk_cr = _join(
            "PuT", "TY-", "User-", "Key-", "File-3: ssh-ed25519\rEncryption: none\rComment: ",
            sec, "\rPublic-Lines: 1\rAAAAC3Nza\rPrivate-Lines: 1\r", sec2, "\rPrivate-MAC: deadbeef0123",
        )

        samples = [
            ("ansi_ctrl_gh", _join("err \x1b[31m", gh_pat, "\x1b[0m\u200b\u202e\r\nline2"), [gh_pat]),
            ("pem_multi", pem_multi, [sec, sec2]),
            ("ppk_cr", ppk_cr, [sec2, "deadbeef0123"]),
            ("auth_hdr", auth_hdr, [sec]),
            ("slack_wh", _join("https://hooks.sla", "ck.com/ser", "vices/T12345678/B12345678/", sec), [sec]),
            ("discord_wh", _join("https://dis", "cord.com/api/v10/web", "hooks/123456/", sec), [sec]),
            ("env_kv", _join("GITHUB", "_TOKEN=", sec), [sec]),
            ("json_kv", _join('{"pass', 'word": "', sec, '"}'), [sec]),
            ("cli_u", _join("cu", "rl -", "u alice:", sec, " https://example.invalid"), [sec]),
            ("cli_user", _join("cu", "rl --", "user=alice:", sec, " https://example.invalid"), [sec]),
            ("url_userinfo", _join("https", "://alice:", sec, "@example.invalid/repo"), [sec]),
        ]
        for name, raw, forbidden in samples:
            with self.subTest(case=name):
                once = workflow.sanitize_diagnostic(raw, max_len=None)
                twice = workflow.sanitize_diagnostic(once, max_len=None)
                for bad in forbidden:
                    self.assertNotIn(bad, once)
                self.assertNotIn("\x1b", once)
                self.assertNotIn("\u200b", once)
                self.assertNotIn("\u202e", once)
                self.assertNotIn("\n", once)
                self.assertNotIn("\r", once)
                self.assertEqual(once, twice)
                self.assertEqual(once, ade_diag_redact.sanitize_diagnostic(raw, max_len=None, single_line=True))

        for benign in (
            _join("Bea", "rer token expired"),
            "https://example.invalid/docs/@alice/guide?page=2",
            "contact alice@example.invalid for details",
            "git push -u origin main",
            "token_ttl=3600",
        ):
            with self.subTest(benign=benign):
                self.assertEqual(workflow.sanitize_diagnostic(benign), benign)

        self.assertEqual(workflow.sanitize_diagnostic(None), "")
        self.assertEqual(workflow.sanitize_diagnostic(""), "")
        self.assertEqual(
            workflow.sanitize_diagnostic(b"ok\xff " + _join("Bea", "rer ").encode() + sec.encode()),
            "ok\ufffd " + _join("Bea", "rer ") + red,
        )
        truncated = workflow.sanitize_diagnostic("abcd " + red + " tail", max_len=12)
        self.assertLessEqual(len(truncated), 12)
        self.assertNotIn("[REDA", truncated)
        self.assertEqual(workflow.sanitize_diagnostic("abcdef", max_len=0), "")
        with self.assertRaises(TypeError):
            workflow.sanitize_diagnostic("abcdef", max_len=True)


if __name__ == "__main__":
    unittest.main()
