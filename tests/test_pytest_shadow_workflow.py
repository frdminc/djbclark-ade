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


if __name__ == "__main__":
    unittest.main()
