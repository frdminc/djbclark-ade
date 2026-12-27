"""Installer retention and refusal tests using a disposable runtime root."""

import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

INSTALLER = Path(__file__).resolve().parents[1] / "bin/ade-coord-install"
LOADER = importlib.machinery.SourceFileLoader("coord_install", str(INSTALLER))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
coord_install = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(coord_install)


def release(root, sha, digest):
    path = root / "releases" / f"{sha * 12}-{digest * 12}"
    path.mkdir(parents=True)
    (path / ".archive-sha256").write_text(digest * 64)
    return path


def point(root, name, path):
    (root / name).symlink_to(path.relative_to(root))


class TestAdeCoordInstall(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.tmp_path = Path(self._tmpdir.name).resolve()

    def test_install_retains_actual_previous_activation(self):
        tmp_path = self.tmp_path
        root = tmp_path / "coord"
        current = release(root, "a", "1")
        stale = release(root, "b", "2")
        legacy_rollback = release(root, "c", "3")
        point(root, "current", current)
        with mock.patch.object(coord_install, "in_use_releases", set):
            self.assertEqual(coord_install.prune(root)["skipped"], "rollback release is unknown")
            self.assertTrue(stale.is_dir())
            self.assertTrue(legacy_rollback.is_dir())

            # Build a minimal archive through the same activation code as CI.
            bundle = tmp_path / "bundle"
            for path in (
                "bin/ade-coord",
                "bin/ade_coord_flock_exec.py",
                "bin/ade_coord_wake_once.py",
                "lib/ade-coord/cli.js",
                "lib/ade-coord/daemon.js",
                "lib/ade-coord/registry.js",
                "lib/ade-coord/node_modules",
                "lib/ade_diag_redact.py",
                "plugins/ade-coord",
                "claude/hooks/archived_send_gate.py",
                "claude/hooks/adversary_marker_gate.py",
                "libexec/agent-bin/paseo",
                "libexec/agent-bin/gh",
                "libexec/git-hooks/pre-push",
            ):
                target = bundle / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.touch()
            (bundle / "ade-runtime-build.json").write_text(
                json.dumps({"schema": 1, "source_head": "d" * 40})
            )
            archive = tmp_path / "runtime.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                for item in bundle.iterdir():
                    tar.add(item, arcname=item.name)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()

            previous_pointer = root / "previous"
            previous_pointer.write_text("unmanaged file")
            with self.assertRaisesRegex(ValueError, "release pointer is not a symlink"):
                coord_install.install(archive, digest, root)
            self.assertEqual(previous_pointer.read_text(), "unmanaged file")
            self.assertEqual((root / "current").readlink(), current.relative_to(root))
            previous_pointer.unlink()

            result = coord_install.install(archive, digest, root)
            target = Path("releases") / f"{'d' * 12}-{digest[:12]}"
            self.assertEqual((root / "current").readlink(), target)
            self.assertEqual((root / "previous").readlink(), current.relative_to(root))
            self.assertEqual(result["prune"]["removed"], [stale.name, legacy_rollback.name])
            self.assertTrue(current.is_dir())
            self.assertTrue((root / target).is_dir())
            self.assertEqual(coord_install.install(archive, digest, root)["prune"], {"removed": []})
            self.assertEqual((root / "previous").readlink(), current.relative_to(root))

    def test_prune_checks_pointers_and_never_follows_release_symlinks(self):
        tmp_path = self.tmp_path
        root = tmp_path / "coord"
        current = release(root, "a", "1")
        previous = release(root, "b", "2")
        old = release(root, "c", "3")
        outside = tmp_path / "outside"
        outside.mkdir()
        payload = outside / "keep"
        payload.touch()
        (old / "link").symlink_to(outside)
        fake = root / "releases" / ("d" * 12 + "-" + "4" * 12)
        fake.symlink_to(outside)
        unverified = root / "releases" / ("e" * 12 + "-" + "5" * 12)
        unverified.mkdir()
        (unverified / ".archive-sha256").symlink_to(payload)
        point(root, "current", current)
        point(root, "previous", fake)
        with mock.patch.object(coord_install, "in_use_releases", set):
            self.assertTrue(coord_install.prune(root)["skipped"])
            self.assertTrue(old.is_dir())
            (root / "previous").unlink()
            point(root, "previous", previous)
            self.assertEqual(coord_install.prune(root)["removed"], [old.name])
            self.assertTrue(payload.is_file())
            self.assertTrue(fake.is_symlink())
            self.assertTrue(unverified.is_dir())

    def test_prune_refuses_symlinks_in_install_root_or_releases(self):
        tmp_path = self.tmp_path
        root = tmp_path.resolve() / "real" / "coord"
        point(root, "current", release(root, "a", "1"))
        point(root, "previous", release(root, "b", "2"))
        old = release(root, "c", "3")
        alias = tmp_path / "alias"
        alias.symlink_to(root.parent)
        with mock.patch.object(coord_install, "in_use_releases", set):
            with self.assertRaises(OSError):
                coord_install.prune(alias / "coord")
            releases = root / "releases"
            elsewhere = tmp_path / "elsewhere"
            releases.rename(elsewhere)
            releases.symlink_to(elsewhere)
            with self.assertRaises(OSError):
                coord_install.prune(root)
            self.assertTrue((elsewhere / old.name).is_dir())

    def test_prune_retains_releases_when_process_census_fails(self):
        tmp_path = self.tmp_path
        root = tmp_path / "coord"
        point(root, "current", release(root, "a", "1"))
        point(root, "previous", release(root, "b", "2"))
        old = release(root, "c", "3")
        with mock.patch.object(coord_install, "in_use_releases", return_value=None):
            self.assertEqual(
                coord_install.prune(root),
                {"removed": [], "skipped": "live release census unavailable"},
            )
            self.assertTrue(old.is_dir())

    @unittest.skipUnless(shutil.which("lsof"), "lsof is unavailable")
    def test_explicit_prune_preserves_process_cwd_script_and_environment(self):
        tmp_path = self.tmp_path
        root = tmp_path.resolve() / "coord"
        point(root, "current", release(root, "a", "1"))
        point(root, "previous", release(root, "b", "2"))
        cwd = release(root, "c", "3")
        scripted = release(root, "d", "4")
        inherited = release(root, "e", "5")
        old = release(root, "f", "6")
        script = scripted / "child.py"
        script.write_text("print('ready', flush=True)\ninput()\n")
        with subprocess.Popen(
            [sys.executable, str(script)],
            cwd=cwd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            env={**os.environ, "ADE_COORD_INSTRUCTIONS": str(inherited / "docs/nats-coordination.md")},
        ) as child:
            try:
                self.assertEqual(child.stdout.readline(), "ready\n")
                run = subprocess.run(
                    [sys.executable, str(INSTALLER), "--prune", "--root", str(root)],
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=25,
                )
                result = json.loads(run.stdout)["result"]
                self.assertEqual(result, {"removed": [old.name]})
                self.assertTrue(cwd.is_dir())
                self.assertTrue(scripted.is_dir())
                self.assertTrue(inherited.is_dir())
                self.assertFalse(old.exists())
            finally:
                child.terminate()
                child.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
