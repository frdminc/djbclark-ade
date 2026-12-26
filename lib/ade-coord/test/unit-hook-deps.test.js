import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { chmod, copyFile, mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  COORD_REQUIRED_PACKAGES,
  contribute,
  formatMissingDepsLog,
  missingCoordDeps,
  resolveNodeInterpreter,
} from "../../../plugins/ade-coord/server/hook.mjs";

const REPO_ROOT = fileURLToPath(new URL("../../../", import.meta.url));

test("COORD_REQUIRED_PACKAGES matches lib/ade-coord/package.json dependencies", async () => {
  const pkg = JSON.parse(await readFile(join(REPO_ROOT, "lib/ade-coord/package.json"), "utf8"));
  assert.deepEqual([...COORD_REQUIRED_PACKAGES].sort(), Object.keys(pkg.dependencies).sort());
});

test("missingCoordDeps extracts bare package from Node ERR_MODULE_NOT_FOUND stderr and ignores unrelated errors", () => {
  const nodeErr = [
    "node:internal/modules/package_json_reader:314",
    "Error [ERR_MODULE_NOT_FOUND]: Cannot find package '@nats-io/transport-node' imported from /tmp/repo/lib/ade-coord/daemon.js",
    "  code: 'ERR_MODULE_NOT_FOUND'",
  ].join("\n");
  assert.deepEqual(missingCoordDeps(nodeErr, "/tmp/repo", { checkFilesystem: false }), ["@nats-io/transport-node"]);

  const localModuleErr = "Error [ERR_MODULE_NOT_FOUND]: Cannot find module '/tmp/repo/lib/ade-coord/missing.js'";
  assert.deepEqual(missingCoordDeps(localModuleErr, "/tmp/repo", { checkFilesystem: false }), []);

  const unsafePkgErr = "Error [ERR_MODULE_NOT_FOUND]: Cannot find package '../secret\ntoken' imported from /x";
  assert.deepEqual(missingCoordDeps(unsafePkgErr, "/tmp/repo", { checkFilesystem: false }), []);
});

test("missingCoordDeps checks required packages on filesystem when enabled", () => {
  const present = new Set([
    "/runtime/lib/ade-coord/node_modules/@nats-io/jetstream/package.json",
    "/runtime/lib/ade-coord/node_modules/@nats-io/nats-core/package.json",
    "/runtime/lib/ade-coord/node_modules/@nats-io/obj/package.json",
  ]);
  assert.deepEqual(
    missingCoordDeps("", "/runtime", { checkFilesystem: true, hasFile: p => present.has(p) }),
    ["@nats-io/transport-node"],
  );
  present.add("/runtime/lib/ade-coord/node_modules/@nats-io/transport-node/package.json");
  assert.deepEqual(
    missingCoordDeps("", "/runtime", { checkFilesystem: true, hasFile: p => present.has(p) }),
    [],
  );
});

test("formatMissingDepsLog emits one clear remediation line naming the runtime install path", () => {
  const line = formatMissingDepsLog(["@nats-io/transport-node"], "/Users/test/src/djbclark-ade");
  assert.equal(line.includes("\n"), false);
  assert.match(line, /^ade-coord: CoordDaemon cannot start because runtime dependencies are missing/);
  assert.match(line, /@nats-io\/transport-node/);
  assert.match(line, /bin\/ade-coord-install/);
  assert.match(line, /~\/\.local\/share\/djbclark-ade\/coord\/current\/plugins\/ade-coord/);
  assert.match(line, /bin\/ade-paseo-plugins reconcile/);
  assert.match(line, /do not run npm install in a shared checkout/);
});

test("contribute() logs one deduplicated remediation line when CoordDaemon crashes with ERR_MODULE_NOT_FOUND", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ade-hook-missing-deps-"));
  const prevPy = process.env.ADE_COORD_PYTHON;
  const prevSynth = process.env.ADE_COORD_SYNTHETIC_EXECUTOR;
  const prevForce = process.env.ADE_COORD_FORCE_DAEMON;
  delete process.env.ADE_COORD_PYTHON;
  delete process.env.ADE_COORD_SYNTHETIC_EXECUTOR;
  delete process.env.ADE_COORD_FORCE_DAEMON;
  try {
    const stateDir = join(dir, "state");
    await mkdir(stateDir, { recursive: true });
    const fakeNode = join(dir, "node-stub");
    await writeFile(fakeNode, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    await chmod(fakeNode, 0o755);
    const logs = [];
    const errors = [];
    const children = [];
    const dispose = contribute(
      { addHook: () => () => {} },
      {
        configuration: () => ({
          generation: "g1",
          state_dir: stateDir,
          node_binary: fakeNode,
          identity: { host: "h1", server: "s1" },
          roles: {},
          aliases: {},
        }),
        daemonPath: join(dir, "stub-daemon.js"),
        log: line => logs.push(line),
        onSupervisorError: stage => errors.push(stage),
        spawn() {
          const stderr = new EventEmitter();
          stderr.resume = () => {};
          const ch = Object.assign(new EventEmitter(), {
            stdin: { end() {} },
            stdout: { resume() {} },
            stderr,
            kill() {},
          });
          children.push(ch);
          return ch;
        },
      },
    );
    try {
      assert.equal(children.length, 1);
      children[0].stderr.emit(
        "data",
        Buffer.from(
          "Error [ERR_MODULE_NOT_FOUND]: Cannot find package '@nats-io/transport-node' imported from /secret/token-leak/daemon.js\n",
        ),
      );
      children[0].emit("close", 1);

      assert.equal(logs.length, 1);
      assert.equal(logs[0].includes("\n"), false);
      assert.match(logs[0], /@nats-io\/transport-node/);
      assert.match(logs[0], /bin\/ade-coord-install/);
      assert.doesNotMatch(logs[0], /token-leak/);
      assert.deepEqual(errors, ["deps"]);

      // Wait for first backoff respawn (1000ms) and emit the same missing-deps crash; log must stay deduplicated.
      const deadline = Date.now() + 2500;
      while (children.length < 2 && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 30));
      }
      assert.equal(children.length, 2);
      children[1].stderr.emit(
        "data",
        Buffer.from("Error [ERR_MODULE_NOT_FOUND]: Cannot find package '@nats-io/transport-node'\n"),
      );
      children[1].emit("close", 1);
      assert.equal(logs.length, 1);
      assert.deepEqual(errors, ["deps", "deps"]);
    } finally {
      await dispose();
    }
  } finally {
    if (prevPy !== undefined) process.env.ADE_COORD_PYTHON = prevPy;
    if (prevSynth !== undefined) process.env.ADE_COORD_SYNTHETIC_EXECUTOR = prevSynth;
    if (prevForce !== undefined) process.env.ADE_COORD_FORCE_DAEMON = prevForce;
    await rm(dir, { recursive: true, force: true });
  }
});

test("contribute() real Node spawn logs remediation line when runtime lacks @nats-io/transport-node", async t => {
  const dir = await mkdtemp(join(tmpdir(), "ade-hook-real-missing-"));
  const prevPy = process.env.ADE_COORD_PYTHON;
  const prevSynth = process.env.ADE_COORD_SYNTHETIC_EXECUTOR;
  const prevForce = process.env.ADE_COORD_FORCE_DAEMON;
  delete process.env.ADE_COORD_PYTHON;
  delete process.env.ADE_COORD_SYNTHETIC_EXECUTOR;
  delete process.env.ADE_COORD_FORCE_DAEMON;
  try {
    const stateDir = join(dir, "state");
    await mkdir(stateDir, { recursive: true });
    const trustedNode = join(dir, "node");
    await copyFile(process.execPath, trustedNode);
    await chmod(trustedNode, 0o755);
    try {
      resolveNodeInterpreter({ node_binary: trustedNode });
    } catch (err) {
      t.skip(`copied node binary failed trust check: ${err?.message ?? err}`);
      return;
    }
    const fakeDaemon = join(dir, "daemon.mjs");
    await writeFile(fakeDaemon, 'import { connect } from "@nats-io/transport-node";\nconsole.log(connect);\n');
    const logs = [];
    const errors = [];
    const dispose = contribute(
      { addHook: () => () => {} },
      {
        configuration: () => ({
          generation: "g1",
          state_dir: stateDir,
          node_binary: trustedNode,
          identity: { host: "h1", server: "s1" },
          roles: {},
          aliases: {},
        }),
        daemonPath: fakeDaemon,
        log: line => logs.push(line),
        onSupervisorError: stage => errors.push(stage),
      },
    );
    try {
      const deadline = Date.now() + 5000;
      while (logs.length === 0 && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 30));
      }
      assert.equal(logs.length, 1);
      assert.match(logs[0], /@nats-io\/transport-node/);
      assert.match(logs[0], /bin\/ade-coord-install/);
      assert.equal(errors[0], "deps");
    } finally {
      await dispose();
    }
  } finally {
    if (prevPy !== undefined) process.env.ADE_COORD_PYTHON = prevPy;
    if (prevSynth !== undefined) process.env.ADE_COORD_SYNTHETIC_EXECUTOR = prevSynth;
    if (prevForce !== undefined) process.env.ADE_COORD_FORCE_DAEMON = prevForce;
    await rm(dir, { recursive: true, force: true });
  }
});
