"""ade-fleet-roster plugin: offline node tests, no-controls guard and (when a sibling Paseo checkout exists) typecheck.

No daemon, no install: the plugin is code plus tests only.
"""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PLUGIN = Path(__file__).resolve().parent.parent / "plugins" / "ade-fleet-roster"
NODE = shutil.which("node")
TSC = shutil.which("tsc")
PASEO_SIBLING = (PLUGIN / ".." / ".." / ".." / "paseo" / "packages" / "plugin" / "src" / "client" / "index.ts").resolve()

SOURCES = [
    path
    for path in list(PLUGIN.glob("index.client.tsx")) + list((PLUGIN / "client").glob("*")) + list((PLUGIN / "shared").glob("*.mjs"))
    if ".test." not in path.name
]

# Anything that could act on an agent or the daemon. The roster only reads and navigates.
CONTROL_PATTERNS = [
    r"\.send\s*\(",
    r"\.run\s*\(",
    r"respondToPermission",
    r"\.archive\s*\(",
    r"\.setOptions\s*\(",
    r"\.setMetadata\s*\(",
    r"\.setTitle\s*\(",
    r"\.create\s*\(",
    r"\brpc\s*\(",
    r"\bfetch\s*\(",
    r"addSlashCommand|addHeaderButton|addComposerPill|addCommandCenterItem",
    r"pendingPermissions",
    r"from\s+[\"']node:",
    r"dangerouslySetInnerHTML|ExternalLink|openExternalUrl|Linking",
]


@pytest.mark.skipif(NODE is None, reason="Node is not installed")
def test_ade_fleet_roster_node_suite():
    result = subprocess.run(
        [NODE, "--test", "shared/roster-model.test.mjs", "shared/sanitize.test.mjs", "client/feed-core.test.mjs"],
        cwd=PLUGIN,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_ade_fleet_roster_has_no_controls_and_reads_no_permission_cards():
    assert SOURCES, "plugin sources not found"
    for path in SOURCES:
        text = path.read_text(encoding="utf-8")
        for pattern in CONTROL_PATTERNS:
            match = re.search(pattern, text)
            assert match is None, f"{path.name}: forbidden pattern {pattern!r}: {match and match.group(0)!r}"


def test_ade_fleet_roster_has_no_server_half_and_no_questions_plugin_overlap():
    assert not (PLUGIN / "index.server.ts").exists()
    assert not (PLUGIN / "server").exists()
    manifest = (PLUGIN / "paseo-plugin.json").read_text(encoding="utf-8")
    assert '"id": "ade-fleet-roster"' in manifest


@pytest.mark.skipif(TSC is None or not PASEO_SIBLING.exists(), reason="tsc or the sibling Paseo checkout is missing")
def test_ade_fleet_roster_typechecks_against_the_paseo_sdk():
    result = subprocess.run(
        [TSC, "-p", "tsconfig.json"],
        cwd=PLUGIN,
        capture_output=True,
        text=True,
        timeout=300,
    )
    # Diagnostics inside the Paseo checkout itself (missing @types in its tree) are environment noise;
    # anything reported against this plugin's files fails the test.
    own = [line for line in result.stdout.splitlines() if not line.startswith(("../", " "))]
    assert own == [], "\n".join(own)
