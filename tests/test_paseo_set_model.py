#!/usr/bin/env python3
"""Tests for bin/paseo-set-model (the Python launcher) and bin/paseo-set-model.mjs (its node half).

The launcher is run against a fake helper that records its argv and environment. The node half runs under
the real `node` against a fake bundled-CLI dist (PASEO_SET_MODEL_CLI_DIST), so the real Paseo daemon,
app bundle and agents are never touched; those tests skip when no node is on PATH.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BIN = Path(__file__).resolve().parent.parent / "bin"
LAUNCHER = BIN / "paseo-set-model"
NODE = shutil.which("node")

FAKE_CLIENT = """
import fs from "node:fs";
const D = process.env.FAKE_DAEMON;
const load = () => JSON.parse(fs.readFileSync(D + "/agents.json", "utf8"));
export async function connectToDaemon(opts = {}) {
  fs.appendFileSync(D + "/connect.log", JSON.stringify(opts) + "\\n");
  if (fs.existsSync(D + "/down")) throw new Error("daemon unreachable");
  let fetches = 0;
  return {
    async fetchAgent({ agentId }) {
      fetches += 1;
      if (fetches === 2 && fs.existsSync(D + "/fail-second-fetch")) {
        throw new Error("readback socket reset");
      }
      const hit = load().filter((a) => a.id.startsWith(agentId));
      return hit.length ? { agent: hit[0] } : null;
    },
    async fetchAgents(opts) {
      fs.appendFileSync(D + "/calls.log", JSON.stringify({ fetchAgents: opts }) + "\\n");
      return { entries: load().map((agent) => ({ agent })), pageInfo: {} };
    },
    async setAgentModel(id, model) {
      fs.appendFileSync(D + "/calls.log", JSON.stringify({ setAgentModel: [id, model] }) + "\\n");
      if (fs.existsSync(D + "/ignore")) return;
      const all = load();
      all.find((a) => a.id === id).model = model;
      fs.writeFileSync(D + "/agents.json", JSON.stringify(all));
    },
    async close() {},
  };
}
"""
FAKE_TARGET = """
import fs from "node:fs";
export const selectDaemonTarget = (opts = {}) => {
  const D = process.env.FAKE_DAEMON;
  if (D) fs.appendFileSync(D + "/target.log", JSON.stringify(opts) + "\\n");
  if (opts.host) return { kind: "endpoint", host: opts.host };
  return { kind: "fake" };
};
"""
FAKE_DIRECTORY = """
export async function fetchAllAgents(client, options = {}) {
  const payload = await client.fetchAgents(options);
  return payload.entries.map((e) => e.agent);
}
"""

FAKE_BUNDLED_CLIENT = """
import fs from "node:fs";
const D = process.env.FAKE_DAEMON;
const load = () => JSON.parse(fs.readFileSync(D + "/agents.json", "utf8"));
export function createHostClient(connection, config = {}) {
  fs.appendFileSync(D + "/connect.log", JSON.stringify({ connection, clientId: config.clientId, hasPassword: Boolean(config.password), legacyLocalCredential: config.legacyLocalCredential ?? null, localCredential: typeof config.localCredential === "function" ? (config.localCredential() ?? null) : null }) + "\\n");
  let seq = 0;
  return {
    async connect() {
      if (fs.existsSync(D + "/down")) throw new Error("daemon unreachable");
    },
    async fetchAgent({ agentId }) {
      const hit = load().filter((a) => a.id.startsWith(agentId));
      return hit.length ? { agent: hit[0] } : null;
    },
    async fetchAgents(opts) {
      if (fs.existsSync(D + "/infinite-pages")) {
        seq += 1;
        return { entries: [{ agent: load()[0] }], pageInfo: { nextCursor: "page-" + seq } };
      }
      fs.appendFileSync(D + "/calls.log", JSON.stringify({ fetchAgents: opts }) + "\\n");
      if (fs.existsSync(D + "/pages.json")) {
        const pages = JSON.parse(fs.readFileSync(D + "/pages.json", "utf8"));
        const key = opts?.cursor ?? "";
        const resp = pages[key];
        if (!resp) throw new Error("unexpected cursor: " + JSON.stringify(opts?.cursor));
        return resp;
      }
      return { entries: load().map((agent) => ({ agent })), pageInfo: {} };
    },
    async setAgentModel(id, model) {
      fs.appendFileSync(D + "/calls.log", JSON.stringify({ setAgentModel: [id, model] }) + "\\n");
      if (fs.existsSync(D + "/ignore")) return;
      const all = load();
      all.find((a) => a.id === id).model = model;
      fs.writeFileSync(D + "/agents.json", JSON.stringify(all));
    },
    async close() {},
  };
}
"""

FAKE_BUNDLED_DAEMON_FILES = """
export function resolvePaseoHome(env = process.env) {
  return env.PASEO_HOME || "/fake/home/.paseo";
}
export async function waitForDaemonReady(home) {
  return { listen: "127.0.0.1:7263", ownerEndpoint: "unix://" + home + "/owner.sock" };
}
"""

AGENTS = [
    {"id": "aaaaaaa0-0000-0000-0000-000000000001", "title": "lead", "provider": "claude",
     "model": "claude-opus-5-5", "status": "running", "archivedAt": None},
    {"id": "bbbbbbb0-0000-0000-0000-000000000002", "title": None, "provider": "omp",
     "model": "anthropic/claude-fable-5-2", "status": "idle", "archivedAt": "2026-10-20T00:00:00Z"},
    {"id": "ccccccc0-0000-0000-0000-000000000003", "title": "child", "provider": "claude",
     "model": "claude-sonnet-5-5", "status": "running", "archivedAt": None, "parentAgentId": "aaaaaaa0"},
]


def _make_classic_dist(dist: Path) -> Path:
    (dist / "utils").mkdir(parents=True, exist_ok=True)
    (dist / "package.json").write_text('{"type": "module"}')
    (dist / "utils" / "client.js").write_text(FAKE_CLIENT)
    (dist / "utils" / "daemon-target.js").write_text(FAKE_TARGET)
    (dist / "utils" / "agent-directory.js").write_text(FAKE_DIRECTORY)
    return dist


def _make_bundled_layout(scope_dir: Path) -> Path:
    cli_dist = scope_dir / "cli" / "dist"
    cli_dist.mkdir(parents=True, exist_ok=True)
    (cli_dist / "index.js").write_text("// bundled cli entry\n")
    client_node = scope_dir / "client" / "dist" / "node"
    client_node.mkdir(parents=True, exist_ok=True)
    (scope_dir / "client" / "package.json").write_text('{"type": "module"}')
    (client_node / "index.js").write_text(FAKE_BUNDLED_CLIENT)
    server_dir = scope_dir / "server" / "dist" / "server" / "server"
    server_dir.mkdir(parents=True, exist_ok=True)
    (scope_dir / "server" / "package.json").write_text('{"type": "module"}')
    (server_dir / "daemon-files.js").write_text(FAKE_BUNDLED_DAEMON_FILES)
    return cli_dist


class TestLauncher(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.log = self.root / "helper.log"
        self.helper = self.root / "fake-helper"
        self.helper.write_text(
            f"#!{sys.executable}\nimport json, os, sys\n"
            f"open({str(self.log)!r}, 'a').write(json.dumps({{'argv': sys.argv[1:], 'env': "
            "{k: os.environ.get(k) for k in ('ELECTRON_RUN_AS_NODE', 'PASEO_NODE_ENV', 'PASEO_SET_MODEL_CLI_DIST')}})"
            " + '\\n')\nsys.exit(int(os.environ.get('FAKE_RC', '0')))\n")
        self.helper.chmod(0o755)
        self.fake_dist = _make_classic_dist(self.root / "fake-dist")

    def run_launcher(self, *args: str, rc: int = 0, extra: dict | None = None,
                     include_dist: bool = True, cwd: str | None = None) -> subprocess.CompletedProcess:
        env = {"PATH": os.environ.get("PATH", ""), "PASEO_SET_MODEL_HELPER": str(self.helper),
               "FAKE_RC": str(rc)}
        if include_dist:
            env["PASEO_SET_MODEL_CLI_DIST"] = str(self.fake_dist)
        if extra:
            for k, v in extra.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = v
        return subprocess.run([sys.executable, "-I", str(LAUNCHER), *args], env=env, capture_output=True, text=True,
                              cwd=cwd, timeout=30)

    def calls(self) -> list[dict]:
        return [json.loads(x) for x in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_set_runs_the_helper_with_an_argv_list_and_the_node_environment(self):
        r = self.run_launcher("set", "6ebd939", "claude/claude-sonnet-5-5")
        self.assertEqual(r.returncode, 0, r.stderr)
        (call,) = self.calls()
        self.assertEqual(call["argv"][:2], ["--disable-warning=DEP0040", str(BIN / "paseo-set-model.mjs")])
        self.assertEqual(call["argv"][2:], ["set", "6ebd939", "claude/claude-sonnet-5-5"])
        self.assertEqual(call["env"], {"ELECTRON_RUN_AS_NODE": "1", "PASEO_NODE_ENV": "production",
                                       "PASEO_SET_MODEL_CLI_DIST": str(self.fake_dist)})

    def test_dry_run_and_list(self):
        self.run_launcher("set", "--dry-run", "6ebd939", "claude-opus-5-5")
        self.run_launcher("list", "--json")
        calls = self.calls()
        self.assertEqual(calls[0]["argv"][2:], ["set", "6ebd939", "claude-opus-5-5", "--dry-run"])
        self.assertEqual(calls[1]["argv"][2:], ["list"])

    def test_get_subcommand_passes_args_and_flags(self):
        r1 = self.run_launcher("get", "6ebd939")
        r2 = self.run_launcher("get", "6ebd939", "--json")
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        calls = self.calls()
        self.assertEqual(calls[0]["argv"][2:], ["get", "6ebd939"])
        self.assertEqual(calls[1]["argv"][2:], ["get", "6ebd939", "--json"])

    def test_host_option_accepted_before_or_after_subcommand(self):
        cases = [
            (["--host", "wss://remote.example:7263", "set", "6ebd939", "claude-sonnet-5-5"],
             ["set", "6ebd939", "claude-sonnet-5-5", "--host", "wss://remote.example:7263"]),
            (["set", "6ebd939", "claude-sonnet-5-5", "--host", "remote.example:7263", "--dry-run"],
             ["set", "6ebd939", "claude-sonnet-5-5", "--dry-run", "--host", "remote.example:7263"]),
            (["set", "--host=ssh://ops@host.example", "6ebd939", "claude-sonnet-5-5"],
             ["set", "6ebd939", "claude-sonnet-5-5", "--host", "ssh://ops@host.example"]),
            (["--host", "wss://remote.example:7263", "list", "--json"],
             ["list", "--host", "wss://remote.example:7263"]),
            (["list", "--json", "--host=remote.example:7263"],
             ["list", "--host", "remote.example:7263"]),
            (["--host", "remote.example:7263", "get", "6ebd939", "--json"],
             ["get", "6ebd939", "--json", "--host", "remote.example:7263"]),
        ]
        for argv, _expected in cases:
            with self.subTest(argv=argv):
                r = self.run_launcher(*argv)
                self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([c["argv"][2:] for c in self.calls()], [exp for _, exp in cases])

    def test_help_documents_host_and_cli_dist(self):
        r = self.run_launcher("--help")
        self.assertEqual(r.returncode, 0)
        self.assertIn("--host", r.stdout)
        self.assertIn("--cli-dist", r.stdout)
        self.assertIn("PASEO_SET_MODEL_CLI_DIST", r.stdout)
        self.assertIn("PASEO_PASSWORD", r.stdout)
        self.assertIn("PASEO_HOST", r.stdout)
        self.assertIn("8 set was attempted", r.stdout)
        self.assertIn("unresolved", r.stdout)

    def test_the_helpers_exit_status_is_the_launchers(self):
        for rc in (3, 4, 1):
            self.assertEqual(self.run_launcher("set", "x", "m", rc=rc).returncode, rc)

    def test_stale_cli_dist_env_fails_closed_without_invoking_helper(self):
        stale = self.root / "stale-nonexistent-dist"
        r = self.run_launcher("list", "--json", extra={"PASEO_SET_MODEL_CLI_DIST": str(stale)})
        self.assertEqual(r.returncode, 69)
        self.assertIn(str(stale), r.stderr)
        self.assertIn("PASEO_SET_MODEL_CLI_DIST", r.stderr)
        self.assertEqual(self.calls(), [])

    def test_empty_dir_cli_dist_fails_closed(self):
        empty = self.root / "empty-dist"
        empty.mkdir()
        r = self.run_launcher("list", "--json", extra={"PASEO_SET_MODEL_CLI_DIST": str(empty)})
        self.assertEqual(r.returncode, 69)
        self.assertIn(str(empty), r.stderr)
        self.assertEqual(self.calls(), [])

    def test_cli_dist_flag_overrides_env(self):
        other = _make_classic_dist(self.root / "flag-dist")
        r = self.run_launcher("--cli-dist", str(other), "list", "--json",
                              extra={"PASEO_SET_MODEL_CLI_DIST": str(self.root / "stale")})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls()[0]["env"]["PASEO_SET_MODEL_CLI_DIST"], str(other))

    def test_cli_dist_discovery_from_paseo_bin_symlink_npm_layout(self):
        pkg = self.root / "npm" / "lib" / "node_modules" / "@getpaseo" / "cli"
        dist = _make_classic_dist(pkg / "dist")
        paseo_real = pkg / "bin" / "paseo"
        paseo_real.parent.mkdir(parents=True)
        paseo_real.write_text("#!/usr/bin/env node\nimport '../dist/index.js'\n")
        paseo_real.chmod(0o755)
        paseo_link = self.root / "bin" / "paseo"
        paseo_link.parent.mkdir(parents=True)
        paseo_link.symlink_to(paseo_real)

        r = self.run_launcher(
            "--paseo-bin", str(paseo_link), "list", "--json",
            include_dist=False,
            extra={"HOME": str(self.root / "empty-home")},
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls()[0]["env"]["PASEO_SET_MODEL_CLI_DIST"], str(dist.resolve()))

    def test_cli_dist_discovery_from_paseo_bin_prefix_and_bundled_layout(self):
        prefix = self.root / "nix-paseo"
        scope = prefix / "lib" / "node_modules" / "@getpaseo"
        dist = _make_bundled_layout(scope)
        paseo_bin = prefix / "bin" / "paseo"
        paseo_bin.parent.mkdir(parents=True)
        paseo_bin.write_text("#!/bin/sh\nexec node \"$0\"\n")
        paseo_bin.chmod(0o755)

        r = self.run_launcher(
            "list", "--json",
            include_dist=False,
            extra={"PASEO_SET_MODEL_PASEO_BIN": str(paseo_bin), "HOME": str(self.root / "empty-home")},
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls()[0]["env"]["PASEO_SET_MODEL_CLI_DIST"], str(dist.resolve()))

    def test_cli_dist_discovery_from_desktop_app_bundle_paseo_bin(self):
        resources = self.root / "Paseo.app" / "Contents" / "Resources"
        (resources / "bin").mkdir(parents=True)
        (resources / "app.asar").write_bytes(b"fake-asar")
        paseo_bin = resources / "bin" / "paseo"
        paseo_bin.write_text("#!/bin/sh\n")
        paseo_bin.chmod(0o755)

        r = self.run_launcher(
            "--paseo-bin", str(paseo_bin), "list", "--json",
            include_dist=False,
            extra={"HOME": str(self.root / "empty-home")},
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        expected = str(resources.resolve() / "app.asar" / "node_modules" / "@getpaseo" / "cli" / "dist")
        self.assertEqual(self.calls()[0]["env"]["PASEO_SET_MODEL_CLI_DIST"], expected)

    def test_cli_dist_discovery_from_wrapper_script(self):
        store_dist = _make_classic_dist(self.root / "store" / "node_modules" / "@getpaseo" / "cli" / "dist")
        wrapper = self.root / "wrappers" / "paseo"
        wrapper.parent.mkdir(parents=True)
        wrapper.write_text(f"#!/bin/sh\nexec node \"{store_dist}/index.js\" \"$@\"\n")
        wrapper.chmod(0o755)

        r = self.run_launcher(
            "--paseo-bin", str(wrapper), "list", "--json",
            include_dist=False,
            extra={"HOME": str(self.root / "empty-home")},
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls()[0]["env"]["PASEO_SET_MODEL_CLI_DIST"], str(store_dist))

    def test_stale_cli_dist_flag_and_missing_paseo_bin_fail_closed(self):
        stale = self.root / "no-such-dist"
        r1 = self.run_launcher("--cli-dist", str(stale), "list", "--json")
        self.assertEqual(r1.returncode, 69)
        self.assertIn("--cli-dist", r1.stderr)
        self.assertIn(str(stale), r1.stderr)

        missing_bin = self.root / "no-such-paseo"
        r2 = self.run_launcher("--paseo-bin", str(missing_bin), "list", "--json", include_dist=False)
        self.assertEqual(r2.returncode, 69)
        self.assertIn(str(missing_bin), r2.stderr)
        self.assertEqual(self.calls(), [])

    def test_asar_bundle_prefers_plugin_helper_and_refuses_plain_node(self):
        contents = self.root / "Paseo.app" / "Contents"
        resources = contents / "Resources"
        (resources / "bin").mkdir(parents=True)
        (resources / "app.asar").write_bytes(b"fake-asar")
        paseo_bin = resources / "bin" / "paseo"
        paseo_bin.write_text("#!/bin/sh\n")
        paseo_bin.chmod(0o755)

        # Without Electron helper inside the bundle, plain node must NOT be used for .asar paths.
        r_missing = self.run_launcher(
            "--paseo-bin", str(paseo_bin), "list", "--json",
            include_dist=False,
            extra={"PASEO_SET_MODEL_HELPER": None, "PASEO_SET_MODEL_NODE": str(self.helper),
                   "HOME": str(self.root / "empty-home")},
        )
        self.assertEqual(r_missing.returncode, 69)
        self.assertIn("PASEO_SET_MODEL_HELPER", r_missing.stderr)

        # Adding the bundle's Paseo Helper (Plugin) succeeds automatically.
        plugin_helper = (
            contents / "Frameworks" / "Paseo Helper (Plugin).app" / "Contents" / "MacOS" / "Paseo Helper (Plugin)"
        )
        plugin_helper.parent.mkdir(parents=True)
        plugin_helper.write_text(self.helper.read_text())
        plugin_helper.chmod(0o755)
        r_ok = self.run_launcher(
            "--paseo-bin", str(paseo_bin), "list", "--json",
            include_dist=False,
            extra={"PASEO_SET_MODEL_HELPER": None, "HOME": str(self.root / "empty-home")},
        )
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        self.assertEqual(len(self.calls()), 1)

    def test_missing_paseo_installation_fails_closed_instead_of_stale_hardcoded_path(self):
        r = self.run_launcher(
            "list", "--json",
            include_dist=False,
            extra={
                "PATH": "",
                "HOME": str(self.root / "empty-home"),
                "PASEO_SET_MODEL_SEARCH_DEFAULTS": "0",
            },
        )
        self.assertEqual(r.returncode, 69)
        self.assertIn("PASEO_SET_MODEL_CLI_DIST", r.stderr)
        self.assertEqual(self.calls(), [])

    def test_usage_errors_exit_2_and_never_reach_the_helper(self):
        for args in (
            (),
            ("set",),
            ("set", "only-agent"),
            ("set", "a", "m", "--force"),
            ("set", "-x", "a", "m"),
            ("get",),
            ("get", "-x"),
            ("get", "a", "b"),
            ("get", "a", "--dry-run"),
            ("list",),
            ("list", "--yaml"),
            ("frobnicate",),
            ("set", "a", "b", "c"),
            ("--host",),
            ("--host", "", "list", "--json"),
            ("--host", "   ", "list", "--json"),
            ("--host", "--dry-run", "set", "a", "m"),
            ("--host=bad\nhost", "list", "--json"),
            ("--host", "a", "set", "x", "m", "--host", "b"),
            ("set", "a", "m", "--host"),
            ("autoaccept", "a", "--host", "wss://remote.example:7263"),
            ("--host", "wss://remote.example:7263", "autoaccept", "a"),
            ("--cli-dist",),
            ("--cli-dist=", "list", "--json"),
            ("--paseo-bin",),
        ):
            with self.subTest(args=args):
                self.assertEqual(self.run_launcher(*args).returncode, 2)
        self.assertEqual(self.calls(), [])

    def test_a_missing_helper_exits_69_naming_path_and_override(self):
        missing = self.root / "nope"
        r = self.run_launcher("list", "--json", extra={"PASEO_SET_MODEL_HELPER": str(missing)})
        self.assertEqual(r.returncode, 69)
        self.assertIn(str(missing), r.stderr)
        self.assertIn("PASEO_SET_MODEL_HELPER", r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_a_bare_helper_name_on_path_is_resolved(self):
        # A bare PASEO_SET_MODEL_HELPER must search PATH (like subprocess.run), not cwd.
        bindir = self.root / "bin"
        bindir.mkdir()
        named = bindir / "fake-helper-on-path"
        named.write_text(self.helper.read_text())
        named.chmod(0o755)
        r = self.run_launcher(
            "list", "--json",
            extra={"PASEO_SET_MODEL_HELPER": "fake-helper-on-path",
                   "PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}"},
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls()[0]["argv"][2:], ["list"])

    def test_unpacked_dist_defaults_to_node_helper_without_paseo_app(self):
        # On Linux/npm installs without Paseo.app, an unpacked CLI dist uses the configured node binary.
        r = self.run_launcher(
            "list", "--json",
            extra={"PASEO_SET_MODEL_HELPER": None, "PASEO_SET_MODEL_NODE": str(self.helper)},
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls()[0]["argv"][2:], ["list"])

    def test_path_discovery_skips_ade_paseo_shim_marker_and_finds_real_wrapper(self):
        # Finding 1 (MEDIUM): ADE agent sessions put the ade-paseo-shim first on PATH.
        shim_dir = self.root / "shim-bin"
        shim_dir.mkdir()
        shim = shim_dir / "paseo"
        shim.write_text("#!/bin/sh\n# ade-paseo-shim: v1\nexit 127\n")
        shim.chmod(0o755)

        store_pkg = self.root / "nix-store" / "node_modules" / "@getpaseo" / "cli"
        store_dist = _make_classic_dist(store_pkg / "dist")
        real_dir = self.root / "real-bin"
        real_dir.mkdir()
        real_wrapper = real_dir / "paseo"
        real_wrapper.write_text(f'#!/bin/sh\nexec node "{store_pkg}/bin/paseo" "$@"\n')
        real_wrapper.chmod(0o755)

        r = self.run_launcher(
            "list", "--json",
            include_dist=False,
            extra={
                "PATH": f"{shim_dir}{os.pathsep}{real_dir}",
                "HOME": str(self.root / "empty-home"),
                "PASEO_SET_MODEL_SEARCH_DEFAULTS": "0",
            },
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls()[0]["env"]["PASEO_SET_MODEL_CLI_DIST"], str(store_dist))

        # With only the shim on PATH (and defaults disabled), fail closed with exit 69.
        r_only_shim = self.run_launcher(
            "list", "--json",
            include_dist=False,
            extra={
                "PATH": str(shim_dir),
                "HOME": str(self.root / "empty-home"),
                "PASEO_SET_MODEL_SEARCH_DEFAULTS": "0",
            },
        )
        self.assertEqual(r_only_shim.returncode, 69)
        self.assertEqual(len(self.calls()), 1)

    def test_path_discovery_skips_libexec_agent_bin_shim_and_finds_real_paseo(self):
        # Finding 1 (MEDIUM): also skip libexec/agent-bin/paseo by directory path (even via symlink).
        agent_bin = self.root / "checkout" / "libexec" / "agent-bin"
        agent_bin.mkdir(parents=True)
        shim = agent_bin / "paseo"
        shim.write_text("#!/bin/sh\nexit 127\n")
        shim.chmod(0o755)

        link_dir = self.root / "shim-link-bin"
        link_dir.mkdir()
        (link_dir / "paseo").symlink_to(shim)

        prefix = self.root / "real-prefix"
        dist = _make_bundled_layout(prefix / "lib" / "node_modules" / "@getpaseo")
        real_bin = prefix / "bin"
        real_bin.mkdir(parents=True)
        real_paseo = real_bin / "paseo"
        real_paseo.write_text("#!/bin/sh\n")
        real_paseo.chmod(0o755)

        r = self.run_launcher(
            "list", "--json",
            include_dist=False,
            extra={
                "PATH": f"{agent_bin}{os.pathsep}{link_dir}{os.pathsep}{real_bin}",
                "HOME": str(self.root / "empty-home"),
                "PASEO_SET_MODEL_SEARCH_DEFAULTS": "0",
            },
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls()[0]["env"]["PASEO_SET_MODEL_CLI_DIST"], str(dist.resolve()))

    def test_path_discovery_ignores_relative_and_empty_path_entries(self):
        # Finding 2 (LOW): relative ("bin", ".") and empty (":") PATH entries must never resolve cwd-based dist.
        untrusted = self.root / "untrusted-cwd"
        _make_classic_dist(untrusted / "dist")
        (untrusted / "bin").mkdir(parents=True)
        rel_paseo = untrusted / "bin" / "paseo"
        rel_paseo.write_text("#!/bin/sh\n")
        rel_paseo.chmod(0o755)

        r_rel_only = self.run_launcher(
            "list", "--json",
            include_dist=False,
            cwd=str(untrusted),
            extra={
                "PATH": f"bin{os.pathsep}.{os.pathsep}",
                "HOME": str(self.root / "empty-home"),
                "PASEO_SET_MODEL_SEARCH_DEFAULTS": "0",
            },
        )
        self.assertEqual(r_rel_only.returncode, 69)
        self.assertEqual(self.calls(), [])

        # An absolute PATH entry after relative/empty entries is still discovered cleanly.
        real_prefix = self.root / "trusted-prefix"
        real_dist = _make_classic_dist(real_prefix / "dist")
        (real_prefix / "bin").mkdir(parents=True)
        real_paseo = real_prefix / "bin" / "paseo"
        real_paseo.write_text("#!/bin/sh\n")
        real_paseo.chmod(0o755)

        r_abs_after = self.run_launcher(
            "list", "--json",
            include_dist=False,
            cwd=str(untrusted),
            extra={
                "PATH": f"bin{os.pathsep}.{os.pathsep}{os.pathsep}{real_prefix / 'bin'}",
                "HOME": str(self.root / "empty-home"),
                "PASEO_SET_MODEL_SEARCH_DEFAULTS": "0",
            },
        )
        self.assertEqual(r_abs_after.returncode, 0, r_abs_after.stderr)
        self.assertEqual(self.calls()[0]["env"]["PASEO_SET_MODEL_CLI_DIST"], str(real_dist.resolve()))

    def test_autoaccept_rejects_paseo_host_env(self):
        # Finding 3 (LOW): autoaccept reads local ~/.paseo state files and must refuse PASEO_HOST too.
        r = self.run_launcher(
            "autoaccept", "aaaaaaa",
            extra={"PASEO_HOST": "wss://remote.example:7263"},
        )
        self.assertEqual(r.returncode, 2)
        self.assertIn("PASEO_HOST", r.stderr)
        self.assertEqual(self.calls(), [])

    def test_auto_helper_rejects_world_writable_and_foreign_owned_helpers(self):
        # Finding 4 (LOW): auto-derived .asar helpers must be owned by user or root and not world-writable.
        contents = self.root / "Paseo.app" / "Contents"
        resources = contents / "Resources"
        (resources / "bin").mkdir(parents=True)
        (resources / "app.asar").write_bytes(b"fake-asar")
        paseo_bin = resources / "bin" / "paseo"
        paseo_bin.write_text("#!/bin/sh\n")
        paseo_bin.chmod(0o755)

        plugin_helper = (
            contents / "Frameworks" / "Paseo Helper (Plugin).app" / "Contents" / "MacOS" / "Paseo Helper (Plugin)"
        )
        plugin_helper.parent.mkdir(parents=True)
        plugin_helper.write_text(self.helper.read_text())
        plugin_helper.chmod(0o777)

        r_ww = self.run_launcher(
            "--paseo-bin", str(paseo_bin), "list", "--json",
            include_dist=False,
            extra={"PASEO_SET_MODEL_HELPER": None, "HOME": str(self.root / "empty-home")},
        )
        self.assertEqual(r_ww.returncode, 69)
        self.assertEqual(self.calls(), [])

        # Direct ownership check via module loader: foreign uid is rejected, root and current user accepted.
        loader = importlib.machinery.SourceFileLoader("paseo_set_model_mod", str(LAUNCHER))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)

        plugin_helper.chmod(0o755)
        self.assertTrue(mod._is_trusted_auto_helper(str(plugin_helper)))

        real_stat = os.stat(plugin_helper)
        foreign_stat = os.stat_result((
            stat.S_IFREG | 0o755, real_stat.st_ino, real_stat.st_dev, real_stat.st_nlink,
            65534, real_stat.st_gid, real_stat.st_size,
            real_stat.st_atime, real_stat.st_mtime, real_stat.st_ctime,
        ))
        root_stat = os.stat_result((
            stat.S_IFREG | 0o755, real_stat.st_ino, real_stat.st_dev, real_stat.st_nlink,
            0, real_stat.st_gid, real_stat.st_size,
            real_stat.st_atime, real_stat.st_mtime, real_stat.st_ctime,
        ))
        with mock.patch("os.stat", return_value=foreign_stat):
            self.assertFalse(mod._is_trusted_auto_helper(str(plugin_helper)))
        with mock.patch("os.stat", return_value=root_stat):
            self.assertTrue(mod._is_trusted_auto_helper(str(plugin_helper)))



@unittest.skipUnless(NODE, "node not on PATH")
class TestNodeHalf(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dist = _make_classic_dist(self.root / "dist")
        self.daemon = self.root / "daemon"
        self.daemon.mkdir()
        (self.daemon / "agents.json").write_text(json.dumps(AGENTS))

    def run_cli(self, *args: str, dist: Path | None = None, extra: dict | None = None) -> subprocess.CompletedProcess:
        env = {"PATH": os.environ.get("PATH", ""), "PASEO_SET_MODEL_HELPER": NODE,
               "PASEO_SET_MODEL_CLI_DIST": str(dist or self.dist), "FAKE_DAEMON": str(self.daemon),
               **(extra or {})}
        return subprocess.run([sys.executable, "-I", str(LAUNCHER), *args], env=env, capture_output=True, text=True,
                              timeout=60)

    def model_of(self, prefix: str) -> str:
        return next(a for a in json.loads((self.daemon / "agents.json").read_text())
                    if a["id"].startswith(prefix))["model"]

    def test_set_switches_the_model_and_verifies_it(self):
        r = self.run_cli("set", "aaaaaaa", "claude-sonnet-5-5")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("set: claude-opus-5-5 -> claude-sonnet-5-5", r.stdout)
        self.assertEqual(self.model_of("aaaaaaa"), "claude-sonnet-5-5")

    def test_quota_switch_flags_refuse_a_running_agent(self):
        for flag in ("--require-idle", "--require-quiescent"):
            r = self.run_cli("set", "aaaaaaa", "claude-sonnet-5-5", flag)
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertEqual(self.model_of("aaaaaaa"), "claude-opus-5-5")

    def test_require_quiescent_switches_closed_and_error_agents(self):
        for status in ("closed", "error"):
            target = dict(AGENTS[0], status=status, pendingPermissions=[])
            (self.daemon / "agents.json").write_text(json.dumps([target]))
            refused = self.run_cli("set", "aaaaaaa", "claude-sonnet-5-5", "--require-idle")
            self.assertEqual(refused.returncode, 1, refused.stderr)
            switched = self.run_cli("set", "aaaaaaa", "claude-sonnet-5-5", "--require-quiescent")
            self.assertEqual(switched.returncode, 0, switched.stderr)
            self.assertEqual(self.model_of("aaaaaaa"), "claude-sonnet-5-5")

    def test_model_switch_requires_an_explicit_empty_pending_card_list(self):
        target = dict(AGENTS[0], status="idle")
        for value in (None, [{"id": "elicitation:test"}], []):
            if value is None:
                target.pop("pendingPermissions", None)
            else:
                target["pendingPermissions"] = value
            (self.daemon / "agents.json").write_text(json.dumps([target]))
            result = self.run_cli("set", "aaaaaaa", "claude-sonnet-5-5", "--require-idle")
            self.assertEqual(result.returncode, 0 if value == [] else 1, result.stderr)

    def test_get_reports_agent_model_and_json(self):
        r = self.run_cli("get", "aaaaaaa")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("provider=claude status=running model=claude-opus-5-5", r.stdout)

        rj = self.run_cli("get", "bbbbbbb", "--json")
        self.assertEqual(rj.returncode, 0, rj.stderr)
        self.assertEqual(json.loads(rj.stdout), {
            "id": AGENTS[1]["id"], "name": None, "provider": "omp",
            "model": "anthropic/claude-fable-5-2", "status": "idle", "archived": True,
        })

        rm = self.run_cli("get", "zzzzzzz")
        self.assertEqual(rm.returncode, 3)
        self.assertIn("no agent zzzzzzz", rm.stderr)

    def test_host_propagates_to_select_daemon_target_and_connect(self):
        r = self.run_cli("set", "aaaaaaa", "claude-sonnet-5-5", "--host", "wss://vps.example:7263")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.model_of("aaaaaaa"), "claude-sonnet-5-5")
        targets = [json.loads(x) for x in (self.daemon / "target.log").read_text().splitlines()]
        connects = [json.loads(x) for x in (self.daemon / "connect.log").read_text().splitlines()]
        self.assertEqual(targets, [{"host": "wss://vps.example:7263"}])
        self.assertEqual(connects, [{"target": {"kind": "endpoint", "host": "wss://vps.example:7263"}}])

    def test_host_propagates_for_get_and_list(self):
        r1 = self.run_cli("--host", "remote.example:7263", "get", "aaaaaaa", "--json")
        r2 = self.run_cli("list", "--json", "--host", "remote.example:7263")
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        targets = [json.loads(x) for x in (self.daemon / "target.log").read_text().splitlines()]
        self.assertEqual(targets, [{"host": "remote.example:7263"}, {"host": "remote.example:7263"}])

    def test_bundled_cli_layout_falls_back_to_sibling_client_package(self):
        bundled_dist = _make_bundled_layout(self.root / "bundled" / "@getpaseo")
        r1 = self.run_cli("get", "aaaaaaa", "--json", dist=bundled_dist)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(json.loads(r1.stdout)["model"], "claude-opus-5-5")

        r2 = self.run_cli("set", "aaaaaaa", "claude-sonnet-5-5", "--host", "wss://remote.example:7263",
                          dist=bundled_dist)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(self.model_of("aaaaaaa"), "claude-sonnet-5-5")

        r3 = self.run_cli("list", "--json", "--host", "wss://remote.example:7263", dist=bundled_dist)
        self.assertEqual(r3.returncode, 0, r3.stderr)
        self.assertEqual(len(json.loads(r3.stdout)), 3)

        connects = [json.loads(x) for x in (self.daemon / "connect.log").read_text().splitlines()]
        self.assertTrue(connects[0]["connection"].startswith("unix://"))
        self.assertTrue(connects[0]["clientId"].startswith("paseo-set-model-"))
        self.assertEqual(connects[1]["connection"], "wss://remote.example:7263")
        self.assertEqual(connects[2]["connection"], "wss://remote.example:7263")

    def test_bundled_layout_accepts_sync_or_async_local_credential_reader(self):
        # Paseo 0.21.1 made readLocalCredentialForTarget synchronous; `.catch` on its result threw.
        # The credential must reach both client keys: `localCredential` (0.20/0.21) and `legacyLocalCredential` (0.22).
        token = "A" * 43
        variants = {
            "sync": f'export function readLocalCredentialForTarget() {{ return "{token}"; }}',
            "async": f'export async function readLocalCredentialForTarget() {{ return "{token}"; }}',
            "sync-throw": 'export function readLocalCredentialForTarget() { throw new Error("no credential"); }',
            "async-reject": 'export async function readLocalCredentialForTarget() { throw new Error("no credential"); }',
        }
        for name, reader in variants.items():
            with self.subTest(reader=name):
                scope = self.root / f"bundled-cred-{name}" / "@getpaseo"
                bundled_dist = _make_bundled_layout(scope)
                (scope / "server" / "dist" / "server" / "server" / "daemon-files.js").write_text(
                    'export function resolvePaseoHome(env = process.env) { return env.PASEO_HOME || "/fake/home/.paseo"; }\n'
                    'export async function waitForDaemonReady() { return { listen: "127.0.0.1:7263" }; }\n'
                    + reader + "\n"
                )
                log = self.daemon / "connect.log"
                if log.exists():
                    log.unlink()
                r = self.run_cli("get", "aaaaaaa", "--json", dist=bundled_dist)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn("is not a function", r.stderr)
                connect = json.loads(log.read_text().splitlines()[0])
                self.assertEqual(connect["connection"], "127.0.0.1:7263")
                expected = token if name in ("sync", "async") else None
                self.assertEqual(connect["legacyLocalCredential"], expected)
                self.assertEqual(connect["localCredential"], expected)

    def test_bundled_cli_list_paginates_next_cursor_without_has_more(self):
        bundled_dist = _make_bundled_layout(self.root / "bundled-paged" / "@getpaseo")
        (self.daemon / "pages.json").write_text(json.dumps({
            "": {
                "entries": [{"agent": AGENTS[0]}, {"agent": AGENTS[1]}],
                "pageInfo": {"nextCursor": "cursor-2"},
            },
            "cursor-2": {
                "entries": [{"agent": AGENTS[2]}],
                "pageInfo": {},
            },
        }))
        r = self.run_cli("list", "--json", "--host", "wss://remote.example:7263", dist=bundled_dist)
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = json.loads(r.stdout)
        self.assertEqual([row["id"] for row in rows], [a["id"] for a in AGENTS])
        calls = [json.loads(x)["fetchAgents"] for x in (self.daemon / "calls.log").read_text().splitlines()]
        expected_filter = {"includeArchived": True, "includeBackground": True}
        self.assertEqual(calls, [
            {"filter": expected_filter},
            {"filter": expected_filter, "cursor": "cursor-2"},
        ])

    def test_bundled_cli_list_stops_on_repeated_cursor_loop(self):
        bundled_dist = _make_bundled_layout(self.root / "bundled-loop" / "@getpaseo")
        (self.daemon / "pages.json").write_text(json.dumps({
            "": {
                "entries": [{"agent": AGENTS[0]}],
                "pageInfo": {"nextCursor": "cursor-loop"},
            },
            "cursor-loop": {
                "entries": [{"agent": AGENTS[1]}],
                "pageInfo": {"nextCursor": "cursor-loop"},
            },
        }))
        r = self.run_cli("list", "--json", "--host", "wss://remote.example:7263", dist=bundled_dist)
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = json.loads(r.stdout)
        self.assertEqual([row["id"] for row in rows], [AGENTS[0]["id"], AGENTS[1]["id"]])
        calls = [json.loads(x)["fetchAgents"] for x in (self.daemon / "calls.log").read_text().splitlines()]
        expected_filter = {"includeArchived": True, "includeBackground": True}
        self.assertEqual(calls, [
            {"filter": expected_filter},
            {"filter": expected_filter, "cursor": "cursor-loop"},
        ])

    def test_bundled_cli_rejects_ambiguous_home_and_host_env_without_flag(self):
        bundled_dist = _make_bundled_layout(self.root / "bundled-ambig" / "@getpaseo")
        r_bad = self.run_cli(
            "get", "aaaaaaa",
            dist=bundled_dist,
            extra={"PASEO_HOME": str(self.root / "home"), "PASEO_HOST": "wss://env.example:7263"},
        )
        self.assertEqual(r_bad.returncode, 1)
        self.assertIn("PASEO_HOME and PASEO_HOST", r_bad.stderr)

        r_ok = self.run_cli(
            "--host", "wss://flag.example:7263", "get", "aaaaaaa",
            dist=bundled_dist,
            extra={"PASEO_HOME": str(self.root / "home"), "PASEO_HOST": "wss://env.example:7263"},
        )
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

    def test_bundled_cli_list_fails_when_pagination_exceeds_page_cap(self):
        # Finding 5 (LOW): exceeding the 1000-page safety cap must fail instead of returning a truncated list.
        bundled_dist = _make_bundled_layout(self.root / "bundled-cap" / "@getpaseo")
        (self.daemon / "infinite-pages").write_text("")
        r = self.run_cli("list", "--json", "--host", "wss://remote.example:7263", dist=bundled_dist)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(r.stdout.strip(), "")
        self.assertIn("1000 pages", r.stderr)

    def test_node_script_directly_rejects_autoaccept_with_host(self):
        env = {"PATH": os.environ.get("PATH", ""), "PASEO_SET_MODEL_CLI_DIST": str(self.dist),
               "FAKE_DAEMON": str(self.daemon)}
        r = subprocess.run(
            [NODE, str(BIN / "paseo-set-model.mjs"), "autoaccept", "aaaaaaa", "--host", "wss://remote.example:7263"],
            env=env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(r.returncode, 2)
        self.assertIn("usage:", r.stderr)

    def test_node_script_directly_rejects_autoaccept_with_paseo_host_env(self):
        env = {"PATH": os.environ.get("PATH", ""), "PASEO_SET_MODEL_CLI_DIST": str(self.dist),
               "FAKE_DAEMON": str(self.daemon), "PASEO_HOST": "wss://remote.example:7263"}
        r = subprocess.run(
            [NODE, str(BIN / "paseo-set-model.mjs"), "autoaccept", "aaaaaaa"],
            env=env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(r.returncode, 2)
        self.assertIn("PASEO_HOST", r.stderr)
        self.assertFalse((self.daemon / "connect.log").exists())

    def test_dry_run_changes_nothing(self):
        r = self.run_cli("set", "aaaaaaa", "claude-sonnet-5-5", "--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("provider=claude status=running model=claude-opus-5-5", r.stdout)
        self.assertEqual(self.model_of("aaaaaaa"), "claude-opus-5-5")
        self.assertFalse((self.daemon / "calls.log").exists())

    def test_provider_prefix_matching_the_agent_is_stripped(self):
        self.assertEqual(self.run_cli("set", "aaaaaaa", "claude/claude-sonnet-5-5").returncode, 0)
        self.assertEqual(self.model_of("aaaaaaa"), "claude-sonnet-5-5")

    def test_a_different_provider_is_refused_before_any_call(self):
        r = self.run_cli("set", "aaaaaaa", "codex/gpt-6-astra")
        self.assertEqual(r.returncode, 1)
        self.assertIn("provider claude", r.stderr)
        self.assertEqual(self.model_of("aaaaaaa"), "claude-opus-5-5")
        self.assertFalse((self.daemon / "calls.log").exists())

    def test_pi_prefix_on_non_pi_agent_is_refused(self):
        r = self.run_cli("set", "aaaaaaa", "pi/openai/gpt-5")
        self.assertEqual(r.returncode, 1)
        self.assertIn("provider claude", r.stderr)
        self.assertFalse((self.daemon / "calls.log").exists())

    def test_an_omp_model_id_keeps_its_own_slash(self):
        r = self.run_cli("set", "bbbbbbb", "anthropic/claude-opus-5-5")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.model_of("bbbbbbb"), "anthropic/claude-opus-5-5")

    def test_no_such_agent_exits_3(self):
        r = self.run_cli("set", "zzzzzzz", "claude-opus-5-5")
        self.assertEqual(r.returncode, 3)
        self.assertIn("no agent zzzzzzz", r.stderr)

    def test_a_model_the_daemon_did_not_apply_exits_4(self):
        (self.daemon / "ignore").write_text("")
        r = self.run_cli("set", "aaaaaaa", "claude-sonnet-5-5")
        self.assertEqual(r.returncode, 4)
        self.assertIn("claude-opus-5-5 -> claude-opus-5-5", r.stdout)

    def test_an_unreachable_daemon_exits_1(self):
        (self.daemon / "down").write_text("")
        r = self.run_cli("set", "aaaaaaa", "claude-sonnet-5-5")
        self.assertEqual(r.returncode, 1)
        self.assertIn("daemon unreachable", r.stderr)

    def test_post_mutation_readback_failure_exits_8(self):
        (self.daemon / "fail-second-fetch").write_text("")
        r = self.run_cli("set", "aaaaaaa", "claude-sonnet-5-5")
        self.assertEqual(r.returncode, 8, r.stderr)
        self.assertIn("post-mutation readback unavailable", r.stderr)
        self.assertEqual(self.model_of("aaaaaaa"), "claude-sonnet-5-5")

    def test_list_prints_every_agent_archived_ones_included(self):
        r = self.run_cli("list", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = json.loads(r.stdout)
        self.assertEqual(rows, [
            {"id": AGENTS[0]["id"], "name": "lead", "provider": "claude", "model": "claude-opus-5-5",
             "status": "running", "archived": False},
            {"id": AGENTS[1]["id"], "name": None, "provider": "omp", "model": "anthropic/claude-fable-5-2",
             "status": "idle", "archived": True},
            {"id": AGENTS[2]["id"], "name": "child", "provider": "claude", "model": "claude-sonnet-5-5",
             "status": "running", "archived": False, "parentAgentId": "aaaaaaa0"},
        ])
        asked = json.loads((self.daemon / "calls.log").read_text().splitlines()[0])["fetchAgents"]
        self.assertEqual(asked, {"filter": {"includeArchived": True, "includeBackground": True}})

    def test_a_large_list_reaches_a_slow_reader_whole(self):
        """Codex pass 1 on PR 31, P1: `process.exit(0)` right after `console.log` cut a `list` JSON bigger than the pipe
        buffer short, so the governor's parse failed and every run exited 11. The reader here starts late."""
        import time
        many = [{"id": f"{i:07x}0-0000-0000-0000-000000000000", "title": "agent " + "x" * 80, "provider": "claude",
                 "model": "claude-sonnet-5-5", "status": "idle", "archivedAt": None} for i in range(3000)]
        (self.daemon / "agents.json").write_text(json.dumps(many))
        env = {"PATH": os.environ.get("PATH", ""), "PASEO_SET_MODEL_HELPER": NODE,
               "PASEO_SET_MODEL_CLI_DIST": str(self.dist), "FAKE_DAEMON": str(self.daemon)}
        proc = subprocess.Popen([sys.executable, "-I", str(LAUNCHER), "list", "--json"], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(1.5)  # the pipe is full and nobody reads: an early `process.exit` would drop the rest
        out, err = proc.communicate(timeout=60)
        self.assertEqual(proc.returncode, 0, err)
        self.assertGreater(len(out), 300_000)
        self.assertEqual(len(json.loads(out)), 3000)


if __name__ == "__main__":
    unittest.main()
