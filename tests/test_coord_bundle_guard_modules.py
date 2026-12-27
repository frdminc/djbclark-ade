"""The coord runtime bundle must carry every module the bundled PATH shims import (2026-11-29).

bin/ade-paseo-guard imports claude/hooks/archived_send_gate.py; the bundle tarred `bin` but not `claude/hooks`, so the
guard's broad except silently ran paseo unguarded for every enrolled agent. This test reads the tar line of
.github/workflows/nats-runtime.yml and fails when a module a bundled shim imports is not covered by it.
"""
from __future__ import annotations

import ast
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "nats-runtime.yml"
GUARDS = ("bin/ade-paseo-guard", "bin/ade-gh-guard", "bin/ade-git-guard", "bin/ade_send_guard.py", "bin/ade_claims.py")
# Places the guards (and their imported bin/ modules) put on sys.path: bin/, claude/hooks/, and lib/.
SEARCH_DIRS = ("bin", "claude/hooks", "lib")


def tar_members() -> list[str]:
    for line in WORKFLOW.read_text().splitlines():
        if line.strip().startswith("tar ") and "ade-coord-runtime.tar.gz" in line:
            words = line.split()
            return [w for w in words[words.index("-czf") + 2:] if not w.startswith("-")]
    raise AssertionError("no tar line found in nats-runtime.yml")


def covered(path: str, members: list[str]) -> bool:
    return any(path == m or path.startswith(m.rstrip("/") + "/") for m in members)


def local_imports(path: str) -> set[str]:
    try:
        tree = ast.parse((ROOT / path).read_text())
    except SyntaxError:  # a shell shim (bin/ade-git-guard): nothing to import
        return set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0])
    return names


def closure() -> set[str]:
    seen: set[str] = set()
    unresolved: set[str] = set()
    todo = list(GUARDS)
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        for name in local_imports(current):
            for d in SEARCH_DIRS:
                candidate = f"{d}/{name}.py"
                if (ROOT / candidate).is_file():
                    todo.append(candidate)
                    break
            else:
                if name not in sys.stdlib_module_names and name != "__future__":
                    unresolved.add(f"{current}:{name}")
    assert not unresolved, f"imports in neither the stdlib, bin/, claude/hooks/ nor lib/ (a new sys.path dir?): {sorted(unresolved)}"
    return seen


class BundleGuardModules(unittest.TestCase):
    def test_import_closure_includes_hook_modules(self):
        files = closure()
        self.assertIn("claude/hooks/archived_send_gate.py", files)  # guards against the audit silently finding nothing

    def test_tar_line_covers_every_imported_module(self):
        members = tar_members()
        missing = sorted(f for f in closure() if not covered(f, members))
        self.assertEqual(missing, [], f"nats-runtime.yml tar line omits modules the bundled shims import: {missing}")

    def test_shims_and_git_hooks_are_tarred(self):
        members = tar_members()
        for needed in ("libexec/agent-bin/paseo", "libexec/agent-bin/gh", "libexec/agent-bin/git", "libexec/git-hooks/pre-push"):
            self.assertTrue(covered(needed, members), needed)

    def test_required_file_check_names_the_guard_module(self):
        text = WORKFLOW.read_text()
        self.assertTrue(re.search(r"required in \[[^\]]*claude/hooks/archived_send_gate\.py", text))
        self.assertIn("claude/hooks/archived_send_gate.py", (ROOT / "bin" / "ade-coord-install").read_text())
        self.assertTrue(re.search(r"required in \[[^\]]*lib/ade_diag_redact\.py", text))
        self.assertIn("lib/ade_diag_redact.py", (ROOT / "bin" / "ade-coord-install").read_text())


if __name__ == "__main__":
    unittest.main()
