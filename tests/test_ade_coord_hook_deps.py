"""Run the dependency-free ade-coord plugin missing-deps JS unit tests under unittest/pytest."""
from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JS_TEST = ROOT / "lib/ade-coord/test/unit-hook-deps.test.js"


class TestAdeCoordHookDeps(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "node is unavailable")
    def test_ade_coord_hook_missing_deps_js_suite(self):
        proc = subprocess.run(
            ["node", "--test", str(JS_TEST)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"node --test failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
