"""Run the ade-yolo plugin's offline node tests under pytest (no daemon, no install)."""
import shutil
import subprocess
from pathlib import Path

import pytest

PLUGIN = Path(__file__).resolve().parent.parent / "plugins" / "ade-yolo"
NODE = shutil.which("node")


@pytest.mark.skipif(NODE is None, reason="Node is not installed")
def test_ade_yolo_node_suite():
    result = subprocess.run(
        [NODE, "--test", "server/yolo-lib.test.mjs"], cwd=PLUGIN,
        capture_output=True, text=True, timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(NODE is None, reason="Node is not installed")
def test_claude_mcp_chrome_devtools_stays_refused_by_ade_yolo():
    script = """
import assert from "node:assert/strict";
import {
  YOLO_BY_PROVIDER,
  applyYoloToCreateRequest,
  assertResumeConfig,
  planYoloPatch,
} from "./server/yolo-lib.mjs";

const base = "claude-mcp-chrome-devtools";
const catalog = {
  provider: base,
  enabled: true,
  status: "ready",
  modes: [{ id: "auto" }, { id: "bypassPermissions" }],
};
const controls = { controls: [{ type: "toggle", key: "auto_accept" }] };

assert.equal(Object.hasOwn(YOLO_BY_PROVIDER, base), false);
for (const provider of [base, `${base}/sonnet`]) {
  assert.throws(() => planYoloPatch({ provider }, {}, catalog, controls), /no source-backed/);
  assert.throws(() => applyYoloToCreateRequest({ config: { provider } }, catalog, controls), /no source-backed/);
  assert.throws(
    () => assertResumeConfig(
      { id: "a", provider: base, currentModeId: "bypassPermissions", metadata: { "ade-yolo.applied": "1" } },
      { agentId: "a", provider, metadata: {} },
      catalog,
      controls,
    ),
    /no source-backed/,
  );
}
"""
    result = subprocess.run(
        [NODE, "--input-type=module", "-e", script], cwd=PLUGIN,
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
