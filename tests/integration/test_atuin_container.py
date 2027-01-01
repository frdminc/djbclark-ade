"""Opt-in real command capture test with a CI-built binary and local image."""

import os
from pathlib import Path
import subprocess
import unittest


@unittest.skipUnless(os.environ.get("ADE_TEST_ATUIN_BIN"), "needs CI-built Atuin")
class Capture(unittest.TestCase):
    def test_isolated_capture(self):
        root = Path(__file__).resolve().parents[2]
        binary = Path(os.environ["ADE_TEST_ATUIN_BIN"]).resolve(strict=True)
        image = os.environ["ADE_TEST_ATUIN_IMAGE"]
        subprocess.run(
            [
                "podman",
                "--cgroup-manager=cgroupfs",
                "run",
                "--pull=never",
                "--rm",
                "--cgroups=disabled",
                "--network",
                "none",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,mode=1777",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--timeout",
                "120",
                "-v",
                f"{binary}:/usr/local/bin/atuin:ro",
                "-v",
                f"{root}/tests/integration/atuin_recall.py:/test.py:ro",
                "-v",
                f"{root}/skills/session-finder/recall.py:/recall.py:ro",
                image,
                "python3",
                "/test.py",
                "/usr/local/bin/atuin",
                "/recall.py",
            ],
            check=True,
            timeout=140,
        )
