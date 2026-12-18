"""Every skills/*/SKILL.md frontmatter must be valid YAML with a name and a description.

An unquoted description holding ": " is a YAML scanner error (PR 848, 2026-11-21: tell-coding-bot), and a strict
skill loader then skips the skill or drops its description.
"""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

# The operator explicitly commissioned this name for the cross-host transfer runbook.
TRANSFER_SKILL = "paseo-fleet-transfer"

SKILLS = sorted((Path(__file__).resolve().parents[1] / "skills").glob("*/SKILL.md"))


def _frontmatter(path: Path) -> str:
    text = path.read_text()
    assert text.startswith("---\n"), f"{path}: no frontmatter"
    return text.split("---\n", 2)[1]


def test_skills_were_found():
    assert SKILLS


@pytest.mark.parametrize("path", SKILLS, ids=lambda p: p.parent.name)
def test_skill_frontmatter_is_valid_yaml(path):
    data = yaml.safe_load(_frontmatter(path))
    assert isinstance(data, dict)
    assert isinstance(data.get("name"), str) and data["name"]
    assert isinstance(data.get("description"), str) and data["description"]
    if path.parent.name == TRANSFER_SKILL:
        assert data["name"] == TRANSFER_SKILL
        return
    assert not data["name"].startswith("paseo"), (
        f"{path}: ADE skill name {data['name']!r} collides with Paseo's paseo* prefix (tendcf Ruling D4)"
    )


def test_no_paseo_prefixed_skill_dirs():
    """Operator Ruling D4 (frdminc/tendcf#156): ADE skills must stay disjoint from Paseo's paseo* prefix."""
    collisions = [p.parent.name for p in SKILLS if p.parent.name.startswith("paseo") and p.parent.name != TRANSFER_SKILL]
    assert not collisions, f"ADE skill dirs must not start with 'paseo': {collisions}"
