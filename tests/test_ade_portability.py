"""Integration coverage for Git views, checkout discovery, and the opt-in gate."""

import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCANNER = ROOT / "bin" / "ade-portability"


class TestPortability(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory(prefix=".portability-test-", dir=ROOT)
        self.addCleanup(scratch.cleanup)
        self.repo = Path(scratch.name) / "repo"
        self.repo.mkdir()
        self.git("init", "--template=")
        self.git("config", "user.name", "Portability Fixture")
        self.git("config", "user.email", "portability@example.invalid")

    def git(self, *args, root=None, check=True):
        return subprocess.run(["git", "-C", root or self.repo, *args], check=check,
                              capture_output=True, env=self.clean_env())

    @staticmethod
    def clean_env():
        return {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}

    def write(self, name, data, executable=False, root=None):
        path = (root or self.repo) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        if executable:
            path.chmod(0o755)
        return path

    def scan(self, *args, status=0):
        proc = subprocess.run([SCANNER, *args], capture_output=True, env=self.clean_env())
        rows = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(proc.returncode, status, (rows, proc.stderr))
        return rows

    def test_index_bytes_weird_names_and_worktree_bytes(self):
        name = "-odd\trow\nscript"
        path = self.write(name, b"#!/usr/bin/env bash\r\n", executable=True)
        self.git("add", "--", name)
        path.write_bytes(b"#!/usr/bin/env bash\n")
        rows = self.scan("--staged", str(self.repo), status=1)
        self.assertEqual([(row["path"], row["rule"]) for row in rows[:-1]],
                         [(name, "shebang-crlf")])
        self.assertEqual(self.scan(str(self.repo))[-1]["errors"], 0)

    def test_crlf_first_line_without_shebang_still_flags_script_crlf(self):
        self.write("env.sh", b"export ANSWER=42\r\necho ok\r\n")
        self.git("add", "--", "env.sh")
        rows = self.scan(str(self.repo))
        self.assertIn(("env.sh", "script-crlf"), [(row.get("path"), row.get("rule")) for row in rows[:-1]])

    def test_linked_worktree_and_aliases_preserve_distinct_state(self):
        self.write("hook", b"#!/usr/bin/env bash\n", executable=True)
        self.git("add", "--", "hook")
        self.git("commit", "-m", "initial")
        other = self.repo.parent / "other\n"
        self.git("worktree", "add", "--detach", str(other))
        self.write("hook", b"#!/bin/bash\n", root=other)
        self.git("add", "--", "hook", root=other)
        self.write("hook", b"#!/bin/sh\n", root=other)
        alias = self.repo.parent / "alias"
        alias.symlink_to(other, target_is_directory=True)
        roots = self.repo.parent / "roots"
        roots.write_bytes(os.fsencode(self.repo) + b"\0" + os.fsencode(alias) + b"\0")
        rows = self.scan("--worktrees", "--staged", "--roots-from", str(roots))
        self.assertEqual(rows[-1]["worktrees"], 2)
        self.assertEqual([(row["root"], row["rule"]) for row in rows[:-1]],
                         [(str(other), "nixos-fhs-interpreter")])
        self.assertEqual(self.scan("--worktrees", str(alias), str(self.repo))[-1]["advisories"], 0)

    def test_staged_case_collision_with_existing_directory(self):
        self.write("Docs/one", b"one")
        self.git("add", "--", "Docs/one")
        self.git("commit", "-m", "initial")
        # Populate the index directly so this fixture also works on case-insensitive volumes.
        oid = self.git("rev-parse", "HEAD:Docs/one").stdout.strip().decode()
        self.git("update-index", "--add", "--cacheinfo", f"100644,{oid},docs/two")
        rows = self.scan("--staged", str(self.repo), status=1)
        self.assertEqual(rows[0]["paths"], ["Docs", "docs"])
        self.assertEqual(self.scan("--staged", "--targets", "debian", "--", str(self.repo))[-1]["errors"], 0)

    def test_host_targets_generated_stub_and_strict(self):
        self.write("generated-hook", b"#!/bin/bash\n", executable=True)
        policy = self.repo.parent / "targets.json"
        policy.write_text('{"paths": {"generated-hook": ["macos"]}}')
        rows = self.scan("--extra", "generated-hook", str(self.repo))
        self.assertEqual(rows[0]["rule"], "nixos-fhs-interpreter")
        self.scan("--strict", "--extra", "generated-hook", str(self.repo), status=1)
        self.scan("--strict", "--extra", "generated-hook", "--policy", str(policy), str(self.repo))

    def test_symlink_and_fifo_are_never_read(self):
        self.write("dir/child", b"#!bad\n")
        self.git("add", "--", "dir/child")
        (self.repo / "dir/child").unlink()
        (self.repo / "dir").rmdir()
        outside = self.repo.parent / "outside"
        outside.mkdir()
        os.mkfifo(outside / "child")
        (self.repo / "dir").symlink_to(outside, target_is_directory=True)
        (self.repo / "link").symlink_to(outside / "child")
        rows = self.scan("--extra", "link", str(self.repo))
        self.assertEqual(rows[0]["rule"], "external-symlink")
        self.assertEqual(rows[-1]["skipped"], 1)

    def test_pre_commit_gate_and_path_limited_alternate_index(self):
        hooks = self.repo / "fixture-hooks"
        self.git("config", "core.hooksPath", str(hooks))
        self.write("fixture-hooks/pre-commit",
                   b'#!/bin/sh\nexec "$PORTABILITY_SCANNER" --staged --hook-index .\n',
                   executable=True)
        self.write("good", b"#!/bin/sh\n")
        self.write("bad", b"#!/bin/sh\n")
        self.git("add", "--", "good", "bad")
        self.git("config", "core.hooksPath", str(hooks / "absent"))
        self.git("commit", "-m", "initial")
        self.git("config", "core.hooksPath", str(hooks))
        self.write("bad", b"#!/bin/sh\r\n")
        self.git("add", "--", "bad")
        env = self.clean_env() | {"PORTABILITY_SCANNER": str(SCANNER)}

        def commit(*args):
            return subprocess.run(["git", "-C", self.repo, "commit", "-m", "fixture", *args],
                                  env=env, capture_output=True)

        rejected = commit()
        self.assertEqual(rejected.returncode, 1, rejected.stderr)
        self.assertIn(b"shebang-crlf", rejected.stdout + rejected.stderr)
        self.write("good", b"#!/bin/sh\nexit 0\n")
        accepted = commit("--", "good")
        self.assertEqual(accepted.returncode, 0, (accepted.stdout, accepted.stderr))
        self.assertEqual(self.git("diff", "--cached", "--name-only").stdout, b"bad\n")

    def test_file_budget_and_large_blob(self):
        self.write("large.sh", b"#!/bin/sh\n" + b"x" * 65536)
        self.write("small", b"x")
        self.git("add", "--", "large.sh", "small")
        rows = self.scan("--index", str(self.repo))
        self.assertEqual(rows[0]["rule"], "large-blob")
        self.assertEqual(rows[-1]["skipped"], 1)
        self.assertEqual(self.scan("--max-files", "1", str(self.repo), status=2)[-1]["kind"], "failure")


if __name__ == "__main__":
    unittest.main()
