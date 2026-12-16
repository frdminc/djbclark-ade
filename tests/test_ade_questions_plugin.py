"""Unit tests for plugins/ade-questions Phase 1a (no live Paseo daemon, no install, no enrollment)."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugins" / "ade-questions"
TESTS = (
    PLUGIN / "shared" / "jcs.test.mjs",
    PLUGIN / "server" / "ledger.test.mjs",
    PLUGIN / "server" / "tools.test.mjs",
    PLUGIN / "server" / "adapters.test.mjs",
    PLUGIN / "client" / "source-guards.test.mjs",
    PLUGIN / "client" / "view-model.test.mjs",
)


def _node() -> str:
    node = shutil.which("node")
    assert node, "Node is required to validate the ade-questions Paseo plugin"
    probe = subprocess.run([node, "-e", "require('node:sqlite')"], capture_output=True, text=True, check=False)
    if probe.returncode != 0:
        pytest.skip("node:sqlite is unavailable on this Node (needs >= 22.5)")
    return node


@pytest.mark.parametrize("test_file", TESTS, ids=lambda p: p.name)
def test_ade_questions_node_suite(test_file: Path) -> None:
    result = subprocess.run(
        [_node(), "--test", str(test_file)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
