"""Targeted real-Git and malformed-input fixtures for the shadow predictor."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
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


if __name__ == "__main__":
    unittest.main()
