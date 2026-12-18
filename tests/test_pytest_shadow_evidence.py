"""Report-only CI shadow evidence contract and its CLI boundary."""
import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / ".github/scripts/pytest-shadow-evidence.py"
SPEC = importlib.util.spec_from_file_location("shadow_evidence", SCRIPT)
evidence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)


def records():
    identity = {
        "event": "pull_request", "tested_sha": "1" * 40, "pr_head_sha": "2" * 40,
        "pr_base_sha": "3" * 40, "push_before_sha": None, "pr_number": 1268,
        "run_id": 123, "run_attempt": 1, "selector_version": "sha256-" + "a" * 64,
    }
    selected = "tests/test_skills.py::test_vm[private-parameter]"
    excluded = "tests/test_elsewhere.py::test_elsewhere"
    return (
        {"schema": 1, "identity": identity.copy(), "plan": "select", "selected": [selected],
         "exclusions": {"outside-family": 1}},
        {"schema": 1, "identity": identity.copy(), "session_complete": True, "pytest_exit": 0,
         "collected": 2, "results": [[selected, "passed"], [excluded, "passed"]]},
    )


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.prediction, self.outcome = records()

    def expect_unknown(self, reason):
        self.assertEqual(evidence.compare(self.prediction, self.outcome),
                         {"schema": 1, "status": "unknown", "reason": reason})

    def test_distinct_merge_and_submitted_head(self):
        result = evidence.compare(self.prediction, self.outcome)
        self.assertEqual(result["status"], "match")
        self.assertNotEqual(result["identity"]["tested_sha"], result["identity"]["pr_head_sha"])
        self.assertNotIn("private-parameter", json.dumps(result))
        self.assertEqual(result["selected_sha256"], [evidence.digest(self.prediction["selected"][0])])

    def test_missed_failure(self):
        self.outcome["pytest_exit"] = 1
        self.outcome["results"][1][1] = "error"
        result = evidence.compare(self.prediction, self.outcome)
        self.assertEqual(result["status"], "miss")
        self.assertEqual(result["counts"]["missed"], 1)
        self.assertEqual(result["missed_sha256_sample"], [evidence.digest(self.outcome["results"][1][0])])

    def test_same_head_changed_base_or_tested_tree(self):
        for key in ("pr_base_sha", "tested_sha"):
            with self.subTest(key=key):
                self.outcome["identity"] = self.prediction["identity"].copy()
                self.outcome["identity"][key] = "4" * 40
                self.expect_unknown("provenance-mismatch")

    def test_stale_attempt_run_or_selector(self):
        for key, value in [("run_attempt", 2), ("run_id", 124), ("selector_version", "sha256-" + "b" * 64)]:
            with self.subTest(key=key):
                self.outcome["identity"] = self.prediction["identity"].copy()
                self.outcome["identity"][key] = value
                self.expect_unknown("provenance-mismatch")

    def test_partial_even_with_matching_provenance(self):
        self.outcome["session_complete"] = False
        self.expect_unknown("incomplete-session")
        self.outcome["session_complete"] = True
        self.outcome["results"].pop()
        self.expect_unknown("incomplete-results")

    def test_cancelled_or_inconsistent_exit(self):
        self.outcome["pytest_exit"] = 2
        self.expect_unknown("ineligible-pytest-exit")
        self.outcome["pytest_exit"] = 1
        self.expect_unknown("inconsistent-pytest-exit")

    def test_bad_exclusions_and_invalid_selection(self):
        self.prediction["exclusions"]["outside-family"] = 2
        self.expect_unknown("inconsistent-exclusions")
        self.prediction["selected"] = ["a" * (evidence.MAX_NODE_ID + 1)]
        self.expect_unknown("invalid-node-id")
        self.prediction["selected"] = ["some-other-test"]
        self.prediction["exclusions"]["outside-family"] = 1
        self.expect_unknown("selection-not-collected")

    def test_full_or_unexecuted_selection_does_not_count(self):
        self.outcome["results"][0][1] = "skipped"
        self.expect_unknown("selection-all-skipped")
        self.prediction["selected"].append(self.outcome["results"][1][0])
        self.prediction["exclusions"] = {}
        self.expect_unknown("no-omitted-tests")

    def test_duplicates_do_not_supply_coverage(self):
        self.outcome["results"][1] = self.outcome["results"][0].copy()
        self.expect_unknown("duplicate-outcome")

    def test_unknown_full_plan(self):
        self.prediction["plan"] = "full"
        self.expect_unknown("full-plan")

    def test_push_has_own_base_and_cannot_increment_pr_gate(self):
        for item in (self.prediction, self.outcome):
            item["identity"].update(event="push", pr_number=None, pr_head_sha=None, pr_base_sha=None,
                                    push_before_sha="4" * 40)
        result = evidence.compare(self.prediction, self.outcome)
        self.assertEqual(result["status"], "match")
        self.assertEqual(evidence.summarize([result])["eligible_heads"], 0)
        for bad in ("0" * 40, None, ""):
            self.prediction["identity"]["push_before_sha"] = bad
            self.expect_unknown("missing-comparison-base")

    def test_reruns_and_changed_base_do_not_inflate_gate_and_miss_is_sticky(self):
        first = evidence.compare(self.prediction, self.outcome)
        for item in (self.prediction, self.outcome):
            item["identity"].update(pr_base_sha="4" * 40, tested_sha="5" * 40, run_attempt=2)
        self.outcome["results"][1][1] = "failed"
        self.outcome["pytest_exit"] = 1
        second = evidence.compare(self.prediction, self.outcome)
        self.outcome["session_complete"] = False
        unknown = evidence.compare(self.prediction, self.outcome)
        self.assertEqual(evidence.summarize([first, first, second, unknown]), {
            "eligible_heads": 1, "distinct_prs": 1, "matched_heads": 0, "heads_with_misses": 1})

    def test_conflicting_attempt_requires_investigation(self):
        first = evidence.compare(self.prediction, self.outcome)
        second = copy.deepcopy(first)
        second["identity"]["tested_sha"] = "8" * 40
        with self.assertRaisesRegex(evidence.EvidenceError, "conflicting-attempt"):
            evidence.summarize([first, second])

    def test_cli_missing_and_duplicate_json_stay_sanitized(self):
        with tempfile.TemporaryDirectory() as temp:
            prediction, outcome = Path(temp, "private-prediction"), Path(temp, "private-outcome")
            prediction.write_text(json.dumps(self.prediction), encoding="utf-8")
            args = [sys.executable, str(SCRIPT), str(prediction), str(outcome)]
            self.assertEqual(json.loads(subprocess.check_output(args))["reason"], "unreadable-input")
            outcome.write_text('{"sensitive-field": 1, "sensitive-field": 2}', encoding="utf-8")
            result = subprocess.check_output(args, text=True)
            self.assertNotIn("sensitive", result)
            self.assertEqual(json.loads(result)["reason"], "duplicate-json-key")


if __name__ == "__main__":
    unittest.main()
