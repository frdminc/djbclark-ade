"""Exercise the report-only collector through real isolated pytest processes."""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

TEST_WITH_PYTEST = importlib.util.find_spec("pytest") is not None
WITH_RERUN = importlib.util.find_spec("pytest_rerunfailures") is not None
SCRIPTS = Path(__file__).resolve().parents[1] / ".github/scripts"


def digest(node):
    return hashlib.sha256(node.encode("utf-8")).hexdigest()


@unittest.skipUnless(TEST_WITH_PYTEST, "pytest subprocess fixtures require pytest")
class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "tests").mkdir()
        subprocess.run(["git", "init", "-q", self.root], check=True)
        subprocess.run(["git", "-C", self.root, "-c", "user.name=Fixture", "-c",
                        "user.email=fixture@example.invalid", "commit", "--quiet", "--allow-empty",
                        "-m", "synthetic evidence fixture"], check=True)
        self.identity = {
            "event": "pull_request",
            "tested_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.root,
                                                  text=True).strip(),
            "pr_head_sha": "2" * 40, "pr_base_sha": "3" * 40, "pr_number": 123,
            "push_before_sha": None, "run_id": 321, "run_attempt": 1,
            "selector_version": "sha256-" + "a" * 64,
        }
        self.identity_path = self.root / "identity.json"
        self.result = self.root / "outcome.json"

    def fixture(self, name, content):
        (self.root / name).write_text(textwrap.dedent(content), encoding="utf-8")

    def run_pytest(self, *extra, existing=None, executable=None):
        self.identity_path.write_text(json.dumps(self.identity), encoding="utf-8")
        if existing is not None:
            self.result.write_text(existing, encoding="utf-8")
        env = os.environ.copy()
        env.pop("PYTEST_ADDOPTS", None)
        env.pop("PYTEST_PLUGINS", None)
        env.update(PYTHONPATH=str(SCRIPTS), PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
                   PYTHONDONTWRITEBYTECODE="1", ADE_SHADOW_IDENTITY=str(self.identity_path),
                   ADE_SHADOW_OUTCOME=str(self.result))
        proc = subprocess.run(
            [executable or sys.executable, "-m", "pytest", "tests/", "-q",
             "-p", "ade_pytest_shadow_collect", *extra],
            cwd=self.root, env=env, capture_output=True, text=True, timeout=15,
        )
        return proc

    def observe(self, code):
        proc = self.run_pytest()
        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
        self.assertTrue(self.result.is_file(), proc.stdout + proc.stderr)
        return json.loads(self.result.read_text(encoding="utf-8"))

    def test_exact_ids_and_all_terminal_outcomes(self):
        self.fixture("tests/test_mixed.py", """
            import pytest

            @pytest.fixture
            def broken_setup():
                raise RuntimeError("synthetic-setup-secret")

            @pytest.fixture
            def broken_teardown():
                yield
                raise RuntimeError("synthetic-teardown-secret")

            @pytest.mark.parametrize("value", ["private-param"])
            def test_pass(value):
                assert value

            def test_fail():
                assert False, "synthetic-failure-secret"

            @pytest.mark.skip(reason="synthetic-skip-secret")
            def test_skip():
                pass

            def test_setup_error(broken_setup):
                pass

            def test_teardown_error(broken_teardown):
                pass
        """)
        outcome = self.observe(1)
        self.assertTrue(outcome["session_complete"])
        self.assertEqual(outcome["collected"], 5)
        self.assertEqual(outcome["node_encoding"], "sha256")
        self.assertEqual(dict(outcome["results"]), {
            digest("tests/test_mixed.py::test_pass[private-param]"): "passed",
            digest("tests/test_mixed.py::test_fail"): "failed",
            digest("tests/test_mixed.py::test_skip"): "skipped",
            digest("tests/test_mixed.py::test_setup_error"): "error",
            digest("tests/test_mixed.py::test_teardown_error"): "error",
        })
        contents = self.result.read_text(encoding="utf-8")
        for raw in ("private-param", "test_mixed.py", "synthetic-", str(self.root)):
            self.assertNotIn(raw, contents)
        prediction = self.root / "prediction.json"
        prediction.write_text(json.dumps({
            "schema": 1, "identity": self.identity, "plan": "select",
            "selected": ["tests/test_mixed.py::test_pass[private-param]"],
            "exclusions": {"outside-family": 4},
        }), encoding="utf-8")
        report = json.loads(subprocess.check_output(
            [sys.executable, SCRIPTS / "pytest-shadow-evidence.py", prediction, self.result]))
        self.assertEqual(report["status"], "miss")
        self.assertIn(digest("tests/test_mixed.py::test_fail"), report["missed_sha256_sample"])

    def test_successful_session_is_complete(self):
        self.fixture("tests/test_a.py", "def test_a(): pass\n")
        outcome = self.observe(0)
        self.assertTrue(outcome["session_complete"])
        self.assertEqual(outcome["results"], [[digest("tests/test_a.py::test_a"), "passed"]])

    @unittest.skipUnless(os.name == "posix", "POSIX abrupt-process fixture")
    def test_abrupt_exit_leaves_no_evidence(self):
        self.fixture("tests/test_killed.py", """
            import os
            import signal
            def test_a(): pass
            def test_b(): os.kill(os.getpid(), signal.SIGKILL)
        """)
        proc = self.run_pytest()
        self.assertLess(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(self.result.exists())

    def test_failed_collection_is_not_complete(self):
        self.fixture("tests/test_broken.py", "raise RuntimeError('synthetic collection failure')")
        outcome = self.observe(2)
        self.assertFalse(outcome["session_complete"])
        self.assertEqual(outcome["results"], [])

    def test_interrupt_after_one_item_is_not_complete(self):
        self.fixture("tests/test_partial.py", """
            def test_a_finished():
                pass
            def test_b_interrupted():
                raise KeyboardInterrupt()
            def test_c_never_ran():
                pass
        """)
        outcome = self.observe(2)
        self.assertFalse(outcome["session_complete"])
        self.assertEqual(outcome["collected"], 3)
        self.assertEqual(outcome["results"], [])

    def test_deselection_or_duplicate_node_is_not_complete(self):
        self.fixture("tests/test_two.py", "def test_a(): pass\ndef test_b(): pass\n")
        self.fixture("tests/conftest.py", """
            def pytest_collection_modifyitems(items):
                items.pop()
        """)
        outcome = self.observe(0)
        self.assertFalse(outcome["session_complete"])
        self.result.unlink()
        self.fixture("tests/conftest.py", """
            def pytest_collection_modifyitems(items):
                items.append(items[0])
        """)
        outcome = self.observe(0)
        self.assertFalse(outcome["session_complete"])

    @unittest.skipUnless(WITH_RERUN, "optional pytest-rerunfailures is not installed")
    def test_retry_reports_are_not_counted_as_complete(self):
        self.fixture("tests/conftest.py", 'pytest_plugins = ("pytest_rerunfailures",)')
        self.fixture("tests/test_retry.py", """
            import pytest
            tried = False

            @pytest.mark.flaky(reruns=1)
            def test_retry():
                global tried
                previous = tried
                tried = True
                assert previous
        """)
        outcome = self.observe(0)
        self.assertFalse(outcome["session_complete"])
        self.assertEqual(outcome["results"], [])

    def test_test_filter_or_wrong_checkout_is_not_evidence(self):
        self.fixture("tests/test_a.py", "def test_a(): pass\n")
        proc = self.run_pytest("--collect-only")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(self.result.exists())
        self.identity["tested_sha"] = "1" * 40
        proc = self.run_pytest()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(self.result.exists())

    def test_existing_destination_is_not_replaced(self):
        self.fixture("tests/test_a.py", "def test_a(): pass\n")
        proc = self.run_pytest(existing="already from another attempt")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.result.read_text(encoding="utf-8"), "already from another attempt")

    def test_pytest_missing_does_not_publish_outcome(self):
        # -S suppresses site-packages without changing the caller's venv.
        proc = subprocess.run([sys.executable, "-S", "-m", "pytest", "tests/", "-q",
                               "-p", "ade_pytest_shadow_collect"], cwd=self.root,
                              capture_output=True, text=True, timeout=5)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(self.result.exists())


if __name__ == "__main__":
    unittest.main()
