import { test } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import { realpathSync } from "node:fs";
import { mkdtemp, mkdir, readFile, writeFile, rm, chmod } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Coordination, SharedOperations, CoordError, LocalState, Delivery, decodeBase64Bytes, rolePolicyFromRecord, subject } from "../index.js";
import {
  assignmentMatches,
  executeOnlineCommand,
  mergeConfigWithRegistry,
  patchEnrolledRegistry,
  readEnrolledRegistry,
  syncEnrolledRegistry,
  syncRegistryAfterCommand,
  writeEnrolledRegistry,
} from "../registry.js";
import { contribute, resolveNodeInterpreter, resolvePythonInterpreter, socketRequest } from "../../../plugins/ade-coord/server/hook.mjs";
import {
  CoordDaemon,
  DaemonCursorStore,
  fetchMachineSecret,
  readValidatedConfiguration,
  resolvePinnedBinary,
  validateBrokerUrl,
  validateKeyName,
} from "../daemon.js";

function makeFakeBoundaryScript(path, body) {
  return writeFile(path, `#!/bin/sh\n${body}\n`, { mode: 0o700 });
}

test("fetchMachineSecret enforces exact M/V framing, untrimmed bytes, env scrub, and zero leakage", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ade-sec-"));
  try {
    const boundary = join(dir, "sudo-secretspec");
    await makeFakeBoundaryScript(
      boundary,
      `
      if [ "$#" -lt 4 ]; then exit 2; fi
      if [ "$1" = "get" ] && [ "$2" = "PRESENT_RAW" ]; then printf 'V  lead-and-trail  \\n'; exit 0; fi
      if [ "$1" = "get" ] && [ "$2" = "MISSING_KEY" ]; then printf 'M'; exit 0; fi
      if [ "$1" = "get" ] && [ "$2" = "EMPTY_KEY" ]; then printf 'V'; exit 0; fi
      if [ "$1" = "get" ] && [ "$2" = "FAIL_WITH_M" ]; then printf 'M'; exit 1; fi
      if [ "$1" = "get" ] && [ "$2" = "ENV_CHECK" ]; then
        if [ "$(pwd)" != "/" ]; then exit 3; fi
        if [ -n "$NODE_OPTIONS" ] || [ -n "$ADE_COORD_CONFIG" ]; then exit 4; fi
        printf 'Vok-clean'
        exit 0
      fi
      if [ "$1" = "--pool" ] && [ "$2" = "prod" ] && [ "$3" = "get" ]; then printf 'Vpooled-secret'; exit 0; fi
      exit 2
      `,
    );
    await chmod(boundary, 0o700);
    const cfg = { credential_boundary: boundary };
    const telemetry = { secretspec_calls: 0, subprocesses_spawned: 0 };

    const raw = await fetchMachineSecret("PRESENT_RAW", cfg, { telemetry });
    assert.equal(raw, "  lead-and-trail  \n");

    await assert.rejects(fetchMachineSecret("MISSING_KEY", cfg, { telemetry }), { code: "CREDENTIAL_MISSING" });
    await assert.rejects(fetchMachineSecret("EMPTY_KEY", cfg, { telemetry }), { code: "CREDENTIAL_EMPTY" });
    await assert.rejects(fetchMachineSecret("FAIL_WITH_M", cfg, { telemetry }), { code: "MANAGED_BOUNDARY_UNAVAILABLE" });
    await assert.rejects(fetchMachineSecret("--help", cfg), { code: "INVALID" });
    assert.throws(() => validateKeyName("bad-key"), { code: "INVALID" });

    const prevNodeOpts = process.env.NODE_OPTIONS;
    process.env.NODE_OPTIONS = "--inspect";
    try {
      const envOk = await fetchMachineSecret("ENV_CHECK", cfg, { telemetry });
      assert.equal(envOk, "ok-clean");
    } finally {
      if (prevNodeOpts === undefined) delete process.env.NODE_OPTIONS;
      else process.env.NODE_OPTIONS = prevNodeOpts;
    }

    const pooled = await fetchMachineSecret("ADE_NATS_TOKEN", { ...cfg, secretspec_pool: "prod" }, { telemetry });
    assert.equal(pooled, "pooled-secret");
    assert.equal(telemetry.secretspec_calls, 6);
    assert.equal(telemetry.subprocesses_spawned, 6);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("validateBrokerUrl pins tailnet/loopback nats: and rejects auth/query/foreign hosts", () => {
  assert.equal(validateBrokerUrl("nats://127.0.0.1:4222"), "nats://127.0.0.1:4222");
  assert.equal(validateBrokerUrl("nats://100.82.208.87:4222"), "nats://100.82.208.87:4222");
  assert.equal(validateBrokerUrl("nats://vps-hub.example.ts.net:4222"), "nats://vps-hub.example.ts.net:4222");
  assert.equal(validateBrokerUrl("tls://broker.example.com:4222"), "tls://broker.example.com:4222");
  for (const bad of [
    "nats://user:secret@127.0.0.1:4222",
    "nats://127.0.0.1:4222/path",
    "nats://127.0.0.1:4222?token=x",
    "nats://192.168.1.50:4222",
    "nats://example.com:4222",
    "http://127.0.0.1:4222",
  ]) {
    assert.throws(() => validateBrokerUrl(bad), { code: "INVALID" }, `should reject ${bad}`);
  }
});

test("Coordination.subjectMap, listInbox, SharedOperations.list use O(K) fresh filters and sort ascending", async () => {
  const calls = [];
  const messages = new Map([
    ["ade.v1.report.r1.m2", { seq: 15, subject: "ade.v1.report.r1.m2", data: new TextEncoder().encode(JSON.stringify({ report: { role_id: "r1", message_id: "m2" }, digest: "d2" })) }],
    ["ade.v1.report.r1.m1", { seq: 11, subject: "ade.v1.report.r1.m1", data: new TextEncoder().encode(JSON.stringify({ report: { role_id: "r1", message_id: "m1" }, digest: "d1" })) }],
    ["ade.v1.report.r1.m0", { seq: 7, subject: "ade.v1.report.r1.m0", data: new TextEncoder().encode(JSON.stringify({ report: { role_id: "r1", message_id: "m0" }, digest: "d0" })) }],
    ["ade.v1.receipt.r1.m0.processed", { seq: 8, subject: "ade.v1.receipt.r1.m0.processed", data: new TextEncoder().encode(JSON.stringify({ stage: "processed" })) }],
    ["ade.v1.operation.r1.op2", { seq: 20, subject: "ade.v1.operation.r1.op2", data: new TextEncoder().encode(JSON.stringify({ generation: "g1", state: "UNKNOWN" })) }],
  ]);

  const manager = {
    streams: {
      async info(_stream, opts) {
        calls.push({ opts, hadOffset: opts && "offset" in opts });
        // Simulate @nats-io/jetstream mutating the caller's options object and returning undefined on 0 matches!
        if (opts) opts.offset = 999;
        const filter = opts?.subjects_filter;
        if (!filter) {
          return {
            created: "2026-11-30T00:00:00Z",
            config: { retention: "limits", discard: "new", storage: "file", max_age: 0, allow_atomic: true, max_msgs_per_subject: -1, deny_delete: true, deny_purge: true, max_msgs: 1000, max_bytes: 100000 },
            state: { messages: 800, max_msgs: 1000, bytes: 10000, num_subjects: 5, last_seq: 20, first_seq: 1 },
          };
        }
        if (filter === "ade.v1.report.empty.>") return { state: { subjects: undefined } };
        const matched = {};
        const prefix = filter.replace(/>$/, "");
        for (const [k] of messages.entries()) {
          if (filter.includes(".*.") ? /^ade\.v1\.receipt\.r1\.[^.]+\.processed$/.test(k) : k.startsWith(prefix)) {
            matched[k] = 1;
          }
        }
        return { state: { subjects: Object.keys(matched).length ? matched : undefined } };
      },
      async getMessage(_stream, q) {
        return messages.get(q.last_by_subj) ?? null;
      },
    },
  };
  const core = new Coordination({ info: { version: "2.14.4" }, options: {} }, manager, "g1");

  // Empty role uses exactly 1 RPC (undefined subjects -> []).
  assert.deepEqual(await core.listInbox("empty"), []);
  assert.equal(calls.length, 1);

  const inbox = await core.listInbox("r1");
  assert.deepEqual(inbox.map(x => [x.revision, x.record.report.message_id]), [[11, "m1"], [15, "m2"]]);
  // Report query ran before processed receipt query.
  assert.equal(calls[1].opts.subjects_filter, "ade.v1.report.r1.>");
  assert.equal(calls[2].opts.subjects_filter, "ade.v1.receipt.r1.*.processed");

  const ops = await new SharedOperations(core).list("r1");
  assert.equal(ops.length, 1);
  assert.equal(ops[0].revision, 20);

  const doc = await core.doctor();
  assert.equal(doc.capacity.usage_pct, 80);
  assert.equal(doc.capacity.warning, true);
});

test("CoordDaemon enforces manifest generation, refuses broker provision on socket, and tracks cursor integrity", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ade-daemon-unit-"));
  try {
    const manifest = join(dir, "gen.json");
    const cfgPath = join(dir, "cfg.json");
    const stateDir = join(dir, "state");
    await writeFile(manifest, JSON.stringify({ generation: "g1", reconciled: true }));
    await writeFile(cfgPath, JSON.stringify({
      generation: "g1",
      generation_manifest: manifest,
      state_dir: stateDir,
      identity: { host: "h", server: "s" },
      roles: { r1: { controller: true, wake: true } },
      claims: {},
      aliases: { owner1: "r1" },
      assignments: {},
      broker_url: "nats://127.0.0.1:4222",
    }));

    const daemon = new CoordDaemon({ configPath: cfgPath, releaseId: "abc123" });
    try {
      const stats = await daemon.handleCommand("daemon stats", {});
      assert.equal(stats.running, true);
      assert.equal(stats.release_id, "abc123");
      assert.equal(stats.secretspec_calls, 0);

      await assert.rejects(daemon.handleCommand("broker provision", { generation: "g1", confirm: "ADE_COORD_V1" }), { code: "INVALID" });
      await assert.rejects(daemon.handleCommand("role get", { generation: "wrong-gen", role_id: "r1" }), { code: "GENERATION" });

      daemon.cursorStore.setCursor({ generation: "g1", stream_created: "t0", seq: 5, subject: "ade.v1.role.r1", sha256: "abc" });
      assert.equal(daemon.cursorStore.getCursor().seq, 5);
      daemon.cursorStore.quarantine("r1", "bad-msg", "REPORT_ASSIGNMENT_MISMATCH");
      assert.equal(daemon.cursorStore.isQuarantined("r1", "bad-msg"), true);
    } finally {
      await daemon.shutdown();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("resolvePinnedBinary refuses relative or world-writable credential_boundary", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ade-pin-"));
  try {
    const bad = join(dir, "writable-bin");
    await makeFakeBoundaryScript(bad, "printf M");
    await chmod(bad, 0o777);
    assert.throws(() => resolvePinnedBinary({ credential_boundary: bad }), { code: "MANAGED_BOUNDARY_UNAVAILABLE" });
    assert.throws(() => resolveNodeInterpreter({}, { execPath: bad, env: {} }), /Pinned Node interpreter untrusted/);
    await chmod(bad, 0o775);
    assert.throws(() => resolvePinnedBinary({ credential_boundary: bad }), { code: "MANAGED_BOUNDARY_UNAVAILABLE" });
    assert.throws(() => resolveNodeInterpreter({ node_binary: bad }), /Pinned Node interpreter untrusted/);
    assert.throws(() => resolveNodeInterpreter({}, { execPath: bad, env: { ADE_COORD_NODE: bad } }), /Pinned Node interpreter untrusted/);
    assert.throws(() => resolveNodeInterpreter({}, { execPath: bad, env: {} }), /Pinned Node interpreter untrusted/);
    assert.throws(() => resolvePythonInterpreter({ python_binary: bad }), /Pinned Python interpreter untrusted/);
    assert.throws(() => resolveNodeInterpreter({ node_binary: "/opt/node" }, { realpathFn: p => p, statFn: () => ({ isFile: () => true, mode: 0o100755, uid: 12345 }) }), /Pinned Node interpreter untrusted/);
    assert.throws(() => resolveNodeInterpreter({}, { execPath: "/opt/hostedtoolcache/node", env: {}, realpathFn: p => p, statFn: () => ({ isFile: () => true, mode: 0o100755, uid: 12345 }) }), /Pinned Node interpreter untrusted/);
    await chmod(bad, 0o755);
    assert.equal(resolveNodeInterpreter({}, { execPath: bad, env: {} }), realpathSync(bad));
    assert.equal(resolvePythonInterpreter({ python_binary: bad }), realpathSync(bad));
    await chmod(dir, 0o777);
    assert.throws(() => resolvePythonInterpreter({ python_binary: bad }), /Pinned Python interpreter untrusted/);
    await chmod(dir, 0o1777);
    assert.equal(resolvePythonInterpreter({ python_binary: bad }), realpathSync(bad));
    assert.throws(() => resolvePinnedBinary({ credential_boundary: "relative/path" }), { code: "MANAGED_BOUNDARY_UNAVAILABLE" });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("plugins/ade-coord contribute() supervises daemon and routes hooks over socketCall", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ade-hook-daemon-"));
  const prevPy = process.env.ADE_COORD_PYTHON;
  const prevSynth = process.env.ADE_COORD_SYNTHETIC_EXECUTOR;
  const prevForce = process.env.ADE_COORD_FORCE_DAEMON;
  delete process.env.ADE_COORD_PYTHON;
  delete process.env.ADE_COORD_SYNTHETIC_EXECUTOR;
  delete process.env.ADE_COORD_FORCE_DAEMON;
  try {
    const stateDir = join(dir, "state");
    await mkdir(stateDir, { recursive: true });
    const cfgPath = join(dir, "cfg.json");
    const cfg = {
      generation: "g1",
      state_dir: stateDir,
      identity: { host: "h1", server: "s1" },
      roles: { role1: { controller: true, wake: true } },
      aliases: { agent1: "role1" },
      _adeConfigPath: cfgPath,
    };
    const spawns = [];
    const sockCalls = [];
    const hooks = new Map();
    const removed = [];
    const server = {
      addHook(name, fn) {
        hooks.set(name, fn);
        return () => {
          hooks.delete(name);
          removed.push(name);
        };
      },
    };
    let stdinEnded = false;
    const fakeChild = Object.assign(new EventEmitter(), {
      stdin: {
        end() {
          stdinEnded = true;
          queueMicrotask(() => fakeChild.emit("close", 0));
        },
      },
      stdout: { resume() {} },
      stderr: { resume() {} },
      kill() {},
    });
    const dispose = contribute(server, {
      configuration: () => cfg,
      daemonPath: join(dir, "stub-daemon.js"),
      onSupervisorError(msg) { throw new Error("unexpected supervisor error: " + msg); },
      spawn(cmd, args, opts) {
        spawns.push({ cmd, args, opts });
        return fakeChild;
      },
      async socketCall(sd, command, input) {
        sockCalls.push({ sd, command, input });
        if (command === "hook open-before") {
          return input.agentId === "agent1" ? { enrolled: true, role: "role1", configPath: cfgPath } : { enrolled: false };
        }
        if (command === "role get") {
          return {
            record: {
              role_id: "role1",
              generation: "g1",
              ownership_epoch: 1,
              state: "active",
              owner: { host: "h1", server: "s1", agent: "agent1" },
            },
          };
        }
        if (command === "hook agent-idle") {
          return { noted: true };
        }
        throw new Error(`unexpected command: ${command}`);
      },
    });
    try {
      assert.equal(spawns.length, 1);
      assert.match(spawns[0].args[0], /ade_coord_flock_exec\.py$/);
      assert.equal(spawns[0].args[1], "--state-dir");
      assert.equal(spawns[0].args[2], stateDir);
      assert.equal(spawns[0].args[3], "--");
      assert.equal(spawns[0].args[5], join(dir, "stub-daemon.js"));
      assert.deepEqual([...hooks.keys()].sort(), ["agent.close.after", "agent.open.before", "agent.turn.after"]);

      const openHook = hooks.get("agent.open.before");
      assert.equal(await openHook({ request: { agentId: "other", purpose: "run", env: {} } }), undefined);
      const patched = await openHook({ request: { agentId: "agent1", purpose: "run", env: { PATH: "/usr/bin" } } });
      assert.equal(patched.env.ADE_COORD_ROLE, "role1");
      assert.equal(patched.env.ADE_COORD_CONFIG, cfgPath);
      assert.ok(patched.env.ADE_COORD_INSTRUCTIONS);
      assert.ok(patched.env.PATH.endsWith(":/usr/bin"));

      await hooks.get("agent.turn.after")({ agentId: "agent1" });
      await hooks.get("agent.close.after")({ agent: { id: "agent1" } });
      await new Promise(r => setTimeout(r, 20));
      const idleCalls = sockCalls.filter(c => c.command === "hook agent-idle");
      assert.equal(idleCalls.length, 2);

      // Draining admission marker triggers secondary role get and denies open
      const { createHash } = await import("node:crypto");
      const markerPath = join(stateDir, `admission-${createHash("sha256").update("role1").digest("hex")}.json`);
      await writeFile(markerPath, JSON.stringify({
        role_id: "role1",
        generation: "g1",
        ownership_epoch: 1,
        owner: { host: "h1", server: "s1", agent: "agent1" },
        state: "draining",
      }));
      await assert.rejects(
        openHook({ request: { agentId: "agent1", purpose: "run", env: {} } }),
        /Enrolled role admission is draining or retired/,
      );
    } finally {
      await dispose();
    }
    assert.equal(stdinEnded, true);
    assert.deepEqual(removed.sort(), ["agent.close.after", "agent.open.before", "agent.turn.after"]);
  } finally {
    if (prevPy !== undefined) process.env.ADE_COORD_PYTHON = prevPy;
    if (prevSynth !== undefined) process.env.ADE_COORD_SYNTHETIC_EXECUTOR = prevSynth;
    if (prevForce !== undefined) process.env.ADE_COORD_FORCE_DAEMON = prevForce;
    await rm(dir, { recursive: true, force: true });
  }
});

test("F1 end-to-end: real socketRequest -> real listenSocket survives async delayed reply (allowHalfOpen)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ade-f1-sock-"));
  try {
    const manifest = join(dir, "gen.json");
    const cfgPath = join(dir, "cfg.json");
    const stateDir = join(dir, "state");
    await writeFile(manifest, JSON.stringify({ generation: "g1", reconciled: true }));
    await writeFile(cfgPath, JSON.stringify({
      generation: "g1",
      generation_manifest: manifest,
      state_dir: stateDir,
      identity: { host: "h1", server: "s1" },
      roles: { r1: { controller: true, wake: true } },
      claims: {},
      aliases: { owner1: "r1" },
      assignments: {},
      broker_url: "nats://127.0.0.1:4222",
    }));

    const daemon = new CoordDaemon({ configPath: cfgPath, releaseId: "r-old" });
    daemon.connected = true;
    daemon.core = {
      generation: "g1",
      async getRole(role) {
        await new Promise(r => setTimeout(r, 40));
        return {
          record: { role_id: role, generation: "g1", ownership_epoch: 1, state: "active", owner: { host: "h1", server: "s1", agent: "owner1" } },
          revision: 1,
        };
      },
    };
    await daemon.listenSocket();
    try {
      const res = await socketRequest(stateDir, "hook open-before", {
        agentId: "owner1",
        purpose: "interactive",
        labels: {},
        generation: "g1",
      }, { timeoutMs: 2000 });
      assert.equal(res.enrolled, true);
      assert.equal(res.role, "r1");
    } finally {
      await daemon.shutdown();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("F2-F7: dirty rerun loop, cursor null-digest safety, upgrade exit 76, half-open auth, SIGKILL escalation, quarantine TTL", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ade-f2-f7-"));
  const prevPy = process.env.ADE_COORD_PYTHON;
  const prevSynth = process.env.ADE_COORD_SYNTHETIC_EXECUTOR;
  delete process.env.ADE_COORD_PYTHON;
  delete process.env.ADE_COORD_SYNTHETIC_EXECUTOR;
  try {
    const manifest = join(dir, "gen.json");
    const cfgPath = join(dir, "cfg.json");
    const stateDir = join(dir, "state");
    await writeFile(manifest, JSON.stringify({ generation: "g1", reconciled: true }));
    await writeFile(cfgPath, JSON.stringify({
      generation: "g1",
      generation_manifest: manifest,
      state_dir: stateDir,
      identity: { host: "h1", server: "s1" },
      roles: { r1: { controller: true, wake: true } },
      claims: {},
      aliases: { owner1: "r1" },
      assignments: {},
      broker_url: "nats://127.0.0.1:4222",
    }));

    // F6: SIGTERM-trapping boundary script escalates to SIGKILL within bounded deadline
    const trapBin = join(dir, "trap-boundary");
    await makeFakeBoundaryScript(trapBin, "trap '' TERM; printf 'Vpartial'; sleep 10");
    await chmod(trapBin, 0o700);
    await assert.rejects(
      fetchMachineSecret("SLOW_KEY", { credential_boundary: trapBin }, { timeoutMs: 80, killGraceMs: 120 }),
      { code: "MANAGED_BOUNDARY_UNAVAILABLE" },
    );

    // F2, F3, F4, F5, F7 on CoordDaemon
    let latestRel = "rel-1";
    const exitCodes = [];
    let currentTok = "tok-1";
    const daemon = new CoordDaemon({
      configPath: cfgPath,
      releaseId: "rel-1",
      deps: {
        authCircuitCooldownMs: 40,
        readBuildReleaseId: () => latestRel,
        onUpgradeExit: code => exitCodes.push(code),
        fetchSecret: async () => currentTok,
      },
    });
    try {
      // F3: null-digest cursor row resets gracefully instead of throwing GENERATION, and failed getMessage is not saved
      daemon.cursorStore.setCursor({ generation: "g1", stream_created: "t0", seq: 4, subject: null, sha256: null });
      daemon.core = {
        generation: "g1",
        manager: {
          streams: {
            async info() { return { created: "t0", state: { last_seq: 4, first_seq: 1, subjects: {} } }; },
            async getMessage() { throw new Error("transient drop"); },
          },
        },
        async getRole() { return null; },
        async subjectMap() { return {}; },
      };
      daemon.connected = true;
      await daemon._persistSeq(4, "t0");
      assert.equal(daemon.cursorStore.getCursor().sha256, null);
      const v = await daemon._verifyStreamAndCursor();
      assert.equal(v.startSeq, 4);

      // F2: dirty rerun loop processes report triggered mid-pass
      let passes = 0;
      daemon._processRoleInbox = async () => {
        passes++;
        if (passes === 1) daemon.enqueueRoleProcessing("r1");
        return { recorded: 1 };
      };
      await daemon.enqueueRoleProcessing("r1");
      assert.equal(passes, 2);

      // F7: quarantine expires cleanly after TTL
      daemon.cursorStore.quarantine("r1", "m-temp", "REPORT_ASSIGNMENT_MISMATCH");
      assert.equal(daemon.cursorStore.isQuarantined("r1", "m-temp", { ttlMs: 60_000 }), true);
      assert.equal(daemon.cursorStore.isQuarantined("r1", "m-temp", { ttlMs: 0 }), false);

      // F5: auth circuit breaker opens when token unchanged, then half-opens after cooldown and heals on new token
      await daemon.resolveEndpointAndCredentials();
      daemon.failedTokenHash = daemon.currentTokenHash;
      await assert.rejects(daemon.refreshAuthSingleFlight(), { code: "AUTH_TOKEN_UNCHANGED" });
      assert.equal(daemon._isAuthCircuitOpen(), true);
      await new Promise(r => setTimeout(r, 60));
      assert.equal(daemon._isAuthCircuitOpen(), false);
      currentTok = "tok-2-rotated";
      await daemon.refreshAuthSingleFlight();
      assert.equal(daemon.authCircuitOpen, false);

      // F4: release mismatch exits with code 76
      latestRel = "rel-2";
      await daemon._heartbeat();
      assert.deepEqual(exitCodes, [76]);
      assert.equal(daemon.stopped, true);
    } finally {
      await daemon.shutdown();
    }

    // F4 + F9 on hook.mjs: exit 76 respawns immediately, exit 75 does not respawn, SOCKET_UNAVAILABLE falls back for static aliases
    let spawnCount = 0;
    const emittedChildren = [];
    const hooks = new Map();
    const dispose = contribute({ addHook(name, fn) { hooks.set(name, fn); return () => {}; } }, {
      configuration: () => ({
        generation: "g1",
        state_dir: stateDir,
        identity: { host: "h1", server: "s1" },
        roles: { r1: { controller: true } },
        aliases: { a1: "r1" },
        _adeConfigPath: cfgPath,
      }),
      daemonPath: join(dir, "stub.js"),
      startupGraceMs: 50,
      onSupervisorError(msg) { throw new Error("unexpected supervisor error: " + msg); },
      spawn() {
        spawnCount++;
        const ch = Object.assign(new EventEmitter(), {
          stdin: { end() { queueMicrotask(() => ch.emit("close", 0)); } },
          stdout: { resume() {} },
          stderr: { resume() {} },
          kill() {},
        });
        emittedChildren.push(ch);
        return ch;
      },
      socketCall: async () => { throw Object.assign(new Error("enoent"), { code: "SOCKET_UNAVAILABLE" }); },
      fallbackExecute: async () => ({
        record: { role_id: "r1", generation: "g1", ownership_epoch: 1, state: "active", owner: { host: "h1", server: "s1", agent: "a1" } },
      }),
    });
    try {
      assert.equal(spawnCount, 1);
      const patched = await hooks.get("agent.open.before")({ request: { agentId: "a1", purpose: "interactive", env: { PATH: "/bin" } } });
      assert.equal(patched.env.ADE_COORD_ROLE, "r1");
      emittedChildren[0].emit("close", 76);
      await new Promise(r => setTimeout(r, 180));
      assert.equal(spawnCount, 2);
      emittedChildren[1].emit("close", 75);
      await new Promise(r => setTimeout(r, 150));
      assert.equal(spawnCount, 2);
    } finally {
      await dispose();
    }
  } finally {
    if (prevPy !== undefined) process.env.ADE_COORD_PYTHON = prevPy;
    if (prevSynth !== undefined) process.env.ADE_COORD_SYNTHETIC_EXECUTOR = prevSynth;
    await rm(dir, { recursive: true, force: true });
  }
});

test("R2-1..R2-5: release current symlink detection, O(delta) heartbeat, single-flight IPC reconnect, quarantine dedup", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ade-r2-"));
  try {
    const manifest = join(dir, "gen.json");
    const cfgPath = join(dir, "cfg.json");
    const stateDir = join(dir, "state");
    await writeFile(manifest, JSON.stringify({ generation: "g1", reconciled: true }));
    await writeFile(cfgPath, JSON.stringify({
      generation: "g1",
      generation_manifest: manifest,
      state_dir: stateDir,
      identity: { host: "h1", server: "s1" },
      roles: { r1: { controller: true, wake: true } },
      claims: {},
      aliases: {},
      assignments: {},
      broker_url: "nats://127.0.0.1:4222",
    }));

    const installRoot = join(dir, "coord");
    const relA = join(installRoot, "releases/aaa");
    const relB = join(installRoot, "releases/bbb");
    await mkdir(relA, { recursive: true });
    await mkdir(relB, { recursive: true });
    await writeFile(join(relA, "ade-runtime-build.json"), JSON.stringify({ source_head: "sha-a" }));
    await writeFile(join(relB, "ade-runtime-build.json"), JSON.stringify({ source_head: "sha-b" }));
    const { symlink } = await import("node:fs/promises");
    await symlink(relB, join(installRoot, "current"));

    let subjectMapCalls = 0;
    const exitCodes = [];
    const daemon = new CoordDaemon({
      configPath: cfgPath,
      releaseId: "sha-a",
      deps: { onUpgradeExit: code => exitCodes.push(code) },
    });
    try {
      daemon.runtimeRoot = relA;
      assert.equal(daemon._readBuildReleaseId({ checkCurrent: false }), "sha-a");
      assert.equal(daemon._readBuildReleaseId({ checkCurrent: true }), "sha-b");

      // R2-5: quarantine returns true only on first insert or changed reason
      assert.equal(daemon.cursorStore.quarantine("r1", "m1", "REPORT_ASSIGNMENT_MISMATCH"), true);
      assert.equal(daemon.cursorStore.quarantine("r1", "m1", "REPORT_ASSIGNMENT_MISMATCH"), false);

      // R2-4 + R2-3: small receipt-only delta skips subjectMap, and upgrade manifest exits 76
      daemon.lastObservedSeq = 4;
      daemon.connected = true;
      daemon.core = {
        generation: "g1",
        manager: {
          streams: {
            async info() { return { created: "t0", state: { last_seq: 5, first_seq: 1 } }; },
            async getMessage(_s, { seq }) { return { subject: "ade.v1.receipt.r1.m1.processed", data: Buffer.from("{}"), seq }; },
          },
        },
        async subjectMap() { subjectMapCalls++; return {}; },
      };
      await daemon._heartbeat();
      assert.equal(subjectMapCalls, 0);
      assert.equal(daemon.lastObservedSeq, 5);
      assert.deepEqual(exitCodes, [76]);
    } finally {
      await daemon.shutdown();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("Slice 2: dynamic subjects, guard-batch enroll/policy/alias/assignment/claim, registry merge, and inbox pull/ack", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ade-secg2-"));
  try {
    // 1. Extended subject tokens
    assert.equal(subject("alias", "agent_1"), "ade.v1.alias.agent_1");
    assert.equal(subject("claim", "claim_1"), "ade.v1.claim.claim_1");
    assert.equal(subject("assignment", "lead_paseo", "worker_1"), "ade.v1.assignment.lead_paseo.worker_1");
    assert.throws(() => subject("role", "lead.with.dot"), { code: "INVALID" });

    // 2. Registry lock + fail-closed merge
    const stateDir = join(dir, "state");
    const manifest = join(dir, "gen.json");
    const cfgPath = join(dir, "cfg.json");
    await writeFile(manifest, JSON.stringify({ generation: "g1", reconciled: true }));
    await writeFile(cfgPath, JSON.stringify({
      generation: "g1",
      generation_manifest: manifest,
      state_dir: stateDir,
      identity: { host: "h1", server: "s1" },
      roles: { r_static: { controller: true } },
      claims: {},
      aliases: { a_static: "r_static" },
      assignments: {},
      broker_url: "nats://127.0.0.1:4222",
    }));

    const regWritten = writeEnrolledRegistry(stateDir, {
      version: 1,
      generation: "g1",
      updated_at: new Date().toISOString(),
      roles: { lead_paseo: { controller: true, wake: true, controlled_pilot: true } },
      aliases: { a_dyn: "lead_paseo" },
      assignments: { w1: { recipient_role: "lead_paseo", message_id: "m1", assignment_revision: 5 } },
      claims: {},
    });
    assert.equal(regWritten.roles.lead_paseo.wake, true);
    const loadedReg = readEnrolledRegistry(stateDir, "g1");
    assert.equal(loadedReg.aliases.a_dyn, "lead_paseo");
    const merged = mergeConfigWithRegistry({
      generation: "g1",
      roles: { r_static: { controller: true } },
      aliases: { a_static: "r_static" },
      assignments: {},
      claims: {},
    }, loadedReg);
    assert.equal(merged.aliases.a_dyn, "lead_paseo");
    assert.ok(merged.roles.lead_paseo);

    // Static alias conflict fails closed
    assert.throws(() => mergeConfigWithRegistry({
      generation: "g1",
      roles: { r_static: {}, lead_paseo: {} },
      aliases: { a_dyn: "r_static" },
      assignments: {},
      claims: {},
    }, loadedReg), { code: "INVALID_ENROLLMENT_OR_GENERATION" });

    // Assignment subset matching & strict mismatch rejection
    assert.equal(assignmentMatches({
      role_id: "lead_paseo",
      message_id: "m1",
      producer_assignment: { recipient_role: "lead_paseo", message_id: "m1" },
    }, loadedReg.assignments.w1, "lead_paseo"), true);
    assert.equal(assignmentMatches({
      role_id: "lead_paseo",
      message_id: "m1",
      producer_assignment: { recipient_role: "lead_paseo", message_id: "m1", assignment_revision: 99 },
    }, loadedReg.assignments.w1, "lead_paseo"), false);

    // 3. Mock in-memory JetStream backing Coordination dynamic operations + inbox pull/ack
    let nextSeq = 1;
    let beforeCommit;
    const store = new Map();
    const putSubj = (subj, dataObj, expectSeq) => {
      const history = store.get(subj) ?? [];
      const curRev = history.length ? history[history.length - 1].seq : 0;
      if (expectSeq !== undefined && Number(expectSeq) !== curRev) {
        const err = new Error("wrong last sequence");
        err.api_error = { err_code: 10071 };
        throw err;
      }
      const seq = nextSeq++;
      history.push({ seq, subject: subj, data: Buffer.from(JSON.stringify(dataObj)) });
      store.set(subj, history);
      return { seq };
    };
    const fakeManager = {
      streams: {
        async info(_s, opts = {}) {
          const filter = opts?.subjects_filter;
          const subjects = {};
          const re = filter ? new RegExp("^" + filter.replace(/\./g, "\\.").replace(/\*/g, "[^.]+").replace(/>$/g, ".*") + "$") : null;
          for (const [subj, hist] of store.entries()) {
            if (!re || re.test(subj)) subjects[subj] = hist.length;
          }
          return { created: "t0", config: {}, state: { subjects, last_seq: nextSeq - 1 } };
        },
        async getMessage(_s, { last_by_subj, seq }) {
          if (last_by_subj) {
            const h = store.get(last_by_subj);
            return h?.length ? h[h.length - 1] : null;
          }
          for (const h of store.values()) {
            const hit = h.find(m => m.seq === seq);
            if (hit) return hit;
          }
          return null;
        },
      },
    };
    const fakeJs = {
      async publish(subj, bytes, opts = {}) {
        return putSubj(subj, JSON.parse(Buffer.from(bytes).toString("utf8")), opts?.expect?.lastSubjectSequence);
      },
      async startBatch(firstSubj, firstBytes, { headers: fh } = {}) {
        const queued = [{
          subj: firstSubj,
          obj: JSON.parse(Buffer.from(firstBytes).toString("utf8")),
          checkSubj: fh?.get("Nats-Expected-Last-Subject-Sequence-Subject") || firstSubj,
          expectSeq: fh?.get("Nats-Expected-Last-Subject-Sequence"),
        }];
        return {
          add(subj, bytes, { headers: ah } = {}) {
            queued.push({
              subj,
              obj: JSON.parse(Buffer.from(bytes).toString("utf8")),
              checkSubj: ah?.get("Nats-Expected-Last-Subject-Sequence-Subject") || subj,
              expectSeq: ah?.get("Nats-Expected-Last-Subject-Sequence"),
            });
          },
          async commit(lastSubj, lastBytes, { headers: ch } = {}) {
            queued.push({
              subj: lastSubj,
              obj: JSON.parse(Buffer.from(lastBytes).toString("utf8")),
              checkSubj: ch?.get("Nats-Expected-Last-Subject-Sequence-Subject") || lastSubj,
              expectSeq: ch?.get("Nats-Expected-Last-Subject-Sequence"),
            });
            if (beforeCommit) {
              const callback = beforeCommit;
              beforeCommit = undefined;
              await callback();
            }
            for (const item of queued) {
              if (item.expectSeq !== undefined && item.expectSeq !== "") {
                const cur = store.get(item.checkSubj);
                const curRev = cur?.length ? cur[cur.length - 1].seq : 0;
                if (Number(item.expectSeq) !== curRev) {
                  const err = new Error("batch expectation mismatch");
                  err.api_error = { err_code: 10071 };
                  throw err;
                }
              }
            }
            let lastAck = null;
            for (const item of queued) {
              lastAck = putSubj(item.subj, item.obj);
            }
            return lastAck;
          },
        };
      },
    };
    const core = new Coordination({ info: { version: "2.14.4" }, options: {} }, fakeManager, "g1");
    core.js = fakeJs;

    const enrolled = await core.enrollRole({
      role_id: "lead_plektra-djbclark",
      owner: { host: "h1", server: "s1", agent: "ag1" },
      controller: true,
      wake: true,
      controlled_pilot: true,
    });
    assert.equal(enrolled.created, true);
    assert.equal(enrolled.alias.record.role_id, "lead_plektra-djbclark");
    syncRegistryAfterCommand(stateDir, "g1", "role enroll", enrolled);

    // Worker assignment + immutability check
    const a1 = await core.bindAssignment(enrolled.role, { worker_id: "w_plektra", message_id: "m_p1" });
    assert.equal(a1.record.message_id, "m_p1");
    await assert.rejects(
      core.bindAssignment(enrolled.role, { worker_id: "w_plektra", message_id: "m_mutated" }),
      { code: "IMMUTABLE" },
    );

    const roleId = enrolled.role.record.role_id;
    const workerId = "w_plektra";
    syncRegistryAfterCommand(stateDir, "g1", "role assign-worker", a1);
    const nextRound = { worker_id: workerId, message_id: "m_p2", new_round: true, actor: "ag1" };
    await assert.rejects(core.bindAssignment(enrolled.role, { ...nextRound, actor: "old_lead" }), {
      code: "CURRENT_OWNER_REQUIRED",
    });
    await assert.rejects(core.bindAssignment(enrolled.role, { ...nextRound, worker_id: "unassigned" }), {
      code: "PRODUCER_ASSIGNMENT_REQUIRED",
    });
    await assert.rejects(core.bindAssignment(enrolled.role, { ...nextRound, message_id: "m_p1" }), {
      code: "IMMUTABLE",
    });
    assert.equal(await core.getAssignment(roleId, workerId, { messageId: "m_p2" }), null);
    const a2 = await executeOnlineCommand({ core, stateDir }, "role assign-worker", {
      snapshot: enrolled.role, ...nextRound,
    });
    assert.equal(a2.record.message_id, "m_p2");
    assert.equal(a2.record.enrollment_revision, a1.revision);
    assert.deepEqual(await core.bindAssignment(enrolled.role, nextRound), a2);
    assert.deepEqual(await core.getAssignment(roleId, workerId), a1);
    assert.deepEqual(await core.getAssignment(roleId, workerId, { messageId: "m_p1" }), a1);
    assert.deepEqual(await executeOnlineCommand({ core }, "assignment get", {
      role_id: roleId, worker_id: workerId, message_id: "m_p2",
    }), a2);
    assert.equal(readEnrolledRegistry(stateDir, "g1").assignments[workerId].message_id, "m_p1");
    assert.equal((await core.exportRegistryProjection()).assignments[workerId].message_id, "m_p1");

    const reportFor = (assignment, title) => ({
      role_id: roleId,
      message_id: assignment.record.message_id,
      producer_assignment: {
        recipient_role: roleId,
        message_id: assignment.record.message_id,
        assignment_revision: assignment.revision,
        ownership_epoch: assignment.record.ownership_epoch,
      },
      payload: { sender: workerId, title },
    });
    const first = await core.publishReport(reportFor(a1, "first round"));
    const secondRound = await core.publishReport(reportFor(a2, "second round"));
    assert.deepEqual(await core.publishReport(reportFor(a2, "second round")), secondRound);
    await assert.rejects(core.publishReport(reportFor(a1, "changed round")), { code: "IMMUTABLE" });
    const pulled = await executeOnlineCommand({
      core, stateDir, delivery: { async authority() {} },
    }, "inbox pull", { snapshot: enrolled.role, dry_run: true });
    assert.deepEqual(pulled.messages, [first, secondRound]);
    assert.deepEqual(pulled.quarantined, []);

    // Cross-role assignment conflict check
    const second = await core.enrollRole({
      role_id: "lead_other",
      owner: { host: "h1", server: "s1", agent: "ag2" },
    });
    await assert.rejects(
      core.bindAssignment(second.role, { worker_id: "w_plektra", message_id: "m_other" }),
      { code: "CONFLICT" },
    );

    // Dynamic claim bind updates role bindings & writes claim subject
    const wtPath = join(dir, "wt-plektra");
    const bound = await core.bindClaim(enrolled.role, { claim_id: "cl_1", resources: [wtPath] });
    assert.ok(bound.role.record.bindings.includes(wtPath));
    syncRegistryAfterCommand(stateDir, "g1", "role bind-resources", bound);
    assert.deepEqual(readEnrolledRegistry(stateDir, "g1").claims.cl_1.resources, [wtPath]);

    // Update policy preserves epoch & owner
    const pol = await core.updateRolePolicy(bound.role, { wake: false });
    assert.equal(pol.record.wake, false);
    assert.equal(pol.record.ownership_epoch, 1);
    await assert.rejects(core.bindAssignment(enrolled.role, { ...nextRound, message_id: "m_p3" }), {
      code: "STALE",
    });
    beforeCommit = () => core.bindAssignment(pol, { worker_id: workerId, message_id: "m_p1", revoked: true });
    await assert.rejects(core.bindAssignment(pol, { ...nextRound, message_id: "m_p3" }), {
      code: "CONFLICT",
    });
    assert.equal(await core.getAssignment(roleId, workerId, { messageId: "m_p3" }), null);
    assert.equal(await core.getAssignment(roleId, workerId, { messageId: "m_p2" }), null);
    await core.bindAssignment(pol, { worker_id: workerId, message_id: "m_reenrolled" });
    assert.equal(await core.getAssignment(roleId, workerId, { messageId: "m_p2" }), null);
    await assert.rejects(core.bindAssignment(pol, nextRound), { code: "IMMUTABLE" });

    // patchEnrolledRegistry increments clean
    patchEnrolledRegistry(stateDir, "g1", reg => { reg.aliases.ag_extra = "lead_plektra-djbclark"; });
    assert.equal(readEnrolledRegistry(stateDir, "g1").aliases.ag_extra, "lead_plektra-djbclark");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("Codex P1/P2 fixes: default releaseId deps order, startup credential retry + heartbeat, role-change reprocessing", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ade-codex-fixes-"));
  try {
    const manifest = join(dir, "gen.json");
    const cfgPath = join(dir, "cfg.json");
    const stateDir = join(dir, "state");
    await writeFile(manifest, JSON.stringify({ generation: "g1", reconciled: true }));
    await writeFile(cfgPath, JSON.stringify({
      generation: "g1",
      generation_manifest: manifest,
      state_dir: stateDir,
      identity: { host: "h1", server: "s1" },
      roles: { r1: { controller: true, wake: true } },
      claims: {},
      aliases: {},
      assignments: {},
      broker_url: "nats://127.0.0.1:4222",
    }));

    const daemon = new CoordDaemon({
      configPath: cfgPath,
      deps: { readBuildReleaseId: () => "custom-rel" },
    });
    assert.equal(daemon.releaseId, "custom-rel");
    try {
      await daemon.listenSocket();
      assert.ok(daemon.heartbeatTimer, "listenSocket installs recovery heartbeatTimer");

      const processed = [];
      daemon.enqueueRoleProcessing = async role => { processed.push(role); };
      await daemon._handleConsumerMessage({ seq: 3, subject: "ade.v1.role.r1" }, "t0");
      assert.deepEqual(processed, ["r1"]);

      daemon.connected = true;
      daemon.lastObservedSeq = 3;
      daemon.core = {
        generation: "g1",
        manager: {
          streams: {
            async info() { return { created: "t0", state: { last_seq: 4, first_seq: 1 } }; },
            async getMessage(_s, { seq }) { return { subject: "ade.v1.role.r1", data: Buffer.from("{}"), seq }; },
          },
        },
      };
      await daemon._heartbeat();
      assert.deepEqual(processed, ["r1", "r1"]);
      daemon.connected = false;
      daemon.core = null;
    } finally {
      await daemon.shutdown();
    }

    let credCalls = 0;
    let connectCalls = 0;
    const daemon2 = new CoordDaemon({
      configPath: cfgPath,
      releaseId: "r2",
      deps: {
        connectRetryMs: 10,
        async connect() {
          connectCalls++;
          throw new CoordError("UNSUPPORTED", "test-stop");
        },
      },
    });
    daemon2.resolveEndpointAndCredentials = async () => {
      credCalls++;
      if (credCalls === 1) throw new CoordError("MANAGED_BOUNDARY_UNAVAILABLE", "transient boundary busy");
      daemon2.approvedBrokerUrl = "nats://127.0.0.1:4222";
      daemon2.currentToken = "tok-recovered";
    };
    await assert.rejects(() => daemon2.connectBroker(), { code: "UNSUPPORTED" });
    assert.equal(credCalls, 2);
    assert.equal(connectCalls, 1);
    await daemon2.shutdown();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("Slice 2 adversary regressions: static policy preservation, command conflict guards, inbox validation before intake, 0o022, and atomic revoke", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ade-secg2-adv-"));
  try {
    // 1. rolePolicyFromRecord omits unset optional policy flags (I.1)
    const plain = rolePolicyFromRecord({
      role_id: "r_plain",
      owner: { host: "h1", server: "s1", agent: "a1" },
      state: "active",
      ownership_epoch: 1,
      bindings: ["/wt"],
    });
    assert.equal("controlled_pilot" in plain, false);
    assert.equal("resource_free" in plain, false);
    assert.equal("successors" in plain, false);

    // 2. Static role flags win over dynamic entries; remote claims filtered; 0o022 rejected (I.1, I.6, II.1)
    const stateDir = join(dir, "state");
    await mkdir(stateDir, { recursive: true, mode: 0o700 });
    const manifest = join(dir, "gen.json");
    const cfgPath = join(dir, "cfg.json");
    await writeFile(manifest, JSON.stringify({ generation: "g1", reconciled: true }));
    const staticCfg = {
      generation: "g1",
      generation_manifest: manifest,
      state_dir: stateDir,
      identity: { host: "h1", server: "s1" },
      roles: {
        r_static: { controller: true, controlled_pilot: true, resource_free: true, successors: [{ host: "h1", server: "s1", agent: "succ" }] },
      },
      claims: {},
      aliases: { a_static: "r_static" },
      assignments: {},
      broker_url: "nats://127.0.0.1:4222",
    };
    await writeFile(cfgPath, JSON.stringify(staticCfg));

    writeEnrolledRegistry(stateDir, {
      version: 1,
      generation: "g1",
      updated_at: new Date().toISOString(),
      roles: {
        r_static: { owner: { host: "h1", server: "s1", agent: "a_static" }, state: "active", ownership_epoch: 2, controlled_pilot: false, resource_free: false, successors: [] },
        r_remote: { owner: { host: "h2", server: "s2", agent: "a_rem" }, state: "active", ownership_epoch: 1 },
      },
      aliases: { a_dyn_conflict: "r_static" },
      assignments: {},
      claims: {
        c_remote: { role_id: "r_remote", resources: ["/shared/path"], owner: { host: "h2", server: "s2", agent: "a_rem" } },
      },
    });
    const merged = mergeConfigWithRegistry(staticCfg, readEnrolledRegistry(stateDir, "g1"));
    assert.equal(merged.roles.r_static.controlled_pilot, true);
    assert.equal(merged.roles.r_static.resource_free, true);
    assert.equal(merged.roles.r_static.ownership_epoch, 2);
    assert.equal(merged.claims.c_remote, undefined);

    await chmod(join(stateDir, "enrolled_registry.json"), 0o660);
    assert.throws(() => readEnrolledRegistry(stateDir, "g1"), { code: "INVALID_ENROLLMENT_OR_GENERATION" });
    await chmod(join(stateDir, "enrolled_registry.json"), 0o600);

    // 3. CoordDaemon constructor starts even if enrolled_registry.json has a static alias conflict (I.3)
    writeEnrolledRegistry(stateDir, {
      version: 1,
      generation: "g1",
      updated_at: new Date().toISOString(),
      roles: { other_r: {} },
      aliases: { a_static: "other_r" },
      assignments: {},
      claims: {},
    });
    const resilientDaemon = new CoordDaemon({ configPath: cfgPath, deps: { readBuildReleaseId: () => "rel" } });
    await resilientDaemon.shutdown();
    await rm(join(stateDir, "enrolled_registry.json"));

    // 4. executeOnlineCommand rejects static conflicts & unsafe paths; inbox pull validates before intake (I.3, I.4, I.6, II.2, II.3)
    let nextSeq = 1;
    const store = new Map();
    const putSubj = (subj, dataObj, expectSeq) => {
      const history = store.get(subj) ?? [];
      const curRev = history.length ? history[history.length - 1].seq : 0;
      if (expectSeq !== undefined && Number(expectSeq) !== curRev) {
        const err = new Error("wrong last sequence");
        err.api_error = { err_code: 10071 };
        throw err;
      }
      const seq = nextSeq++;
      history.push({ seq, subject: subj, data: Buffer.from(JSON.stringify(dataObj)) });
      store.set(subj, history);
      return { seq };
    };
    const fakeManager = {
      streams: {
        async info(_s, opts = {}) {
          const filter = opts?.subjects_filter;
          const subjects = {};
          const re = filter ? new RegExp("^" + filter.replace(/\./g, "\\.").replace(/\*/g, "[^.]+").replace(/>$/g, ".*") + "$") : null;
          for (const [subj, hist] of store.entries()) if (!re || re.test(subj)) subjects[subj] = hist.length;
          return { created: "t0", config: {}, state: { subjects, last_seq: nextSeq - 1 } };
        },
        async getMessage(_s, { last_by_subj }) {
          const h = store.get(last_by_subj);
          return h?.length ? h[h.length - 1] : null;
        },
      },
    };
    const fakeJs = {
      async publish(subj, bytes, opts = {}) { return putSubj(subj, JSON.parse(Buffer.from(bytes).toString("utf8")), opts?.expect?.lastSubjectSequence); },
      async startBatch(firstSubj, firstBytes, { headers: fh } = {}) {
        const queued = [{ subj: firstSubj, obj: JSON.parse(Buffer.from(firstBytes).toString("utf8")), checkSubj: fh?.get("Nats-Expected-Last-Subject-Sequence-Subject") || firstSubj, expectSeq: fh?.get("Nats-Expected-Last-Subject-Sequence") }];
        return {
          add(subj, bytes, { headers: ah } = {}) { queued.push({ subj, obj: JSON.parse(Buffer.from(bytes).toString("utf8")), checkSubj: ah?.get("Nats-Expected-Last-Subject-Sequence-Subject") || subj, expectSeq: ah?.get("Nats-Expected-Last-Subject-Sequence") }); },
          async commit(lastSubj, lastBytes, { headers: ch } = {}) {
            queued.push({ subj: lastSubj, obj: JSON.parse(Buffer.from(lastBytes).toString("utf8")), checkSubj: ch?.get("Nats-Expected-Last-Subject-Sequence-Subject") || lastSubj, expectSeq: ch?.get("Nats-Expected-Last-Subject-Sequence") });
            for (const item of queued) {
              if (item.expectSeq !== undefined && item.expectSeq !== "") {
                const cur = store.get(item.checkSubj);
                if (Number(item.expectSeq) !== (cur?.length ? cur[cur.length - 1].seq : 0)) {
                  const err = new Error("mismatch"); err.api_error = { err_code: 10071 }; throw err;
                }
              }
            }
            let ack = null; for (const item of queued) ack = putSubj(item.subj, item.obj); return ack;
          },
        };
      },
    };
    const core = new Coordination({ info: { version: "2.14.4" }, options: {} }, fakeManager, "g1");
    core.js = fakeJs;
    const localState = new LocalState(stateDir);
    const fakeArtifacts = { async readArtifact() { return new Uint8Array(); } };
    const delivery = new Delivery(core, localState, fakeArtifacts);
    const cursorStore = new DaemonCursorStore(stateDir);

    const enrolled = await core.enrollRole({ role_id: "r_dyn", owner: { host: "h1", server: "s1", agent: "a_dyn" }, controller: true });
    await assert.rejects(
      executeOnlineCommand({ core, delivery, artifacts: fakeArtifacts, localState, stateDir, staticCfg, cursorStore }, "alias bind", { snapshot: enrolled.role, agent_id: "a_static" }),
      { code: "CONFLICT" },
    );
    await assert.rejects(core.bindClaim(enrolled.role, { claim_id: "c_root", resources: ["/"] }), { code: "INVALID" });
    await assert.rejects(core.bindClaim(enrolled.role, { claim_id: "c_home", resources: [process.env.HOME || "/"] }), { code: "INVALID" });

    // Atomic bindClaim + revoke removes unreferenced path
    const bound = await core.bindClaim(enrolled.role, { claim_id: "c_wt", resources: [join(dir, "wt1")] });
    assert.deepEqual(bound.role.record.bindings, [join(dir, "wt1")]);
    const revoked = await core.bindClaim(bound.role, { claim_id: "c_wt", resources: [join(dir, "wt1")], revoked: true });
    assert.deepEqual(revoked.role.record.bindings, []);

    // Inbox pull skips unassigned report without issuing ADE-inbox-recorded receipt, returns valid report, and allows rejected ack
    await core.bindAssignment(revoked.role, { worker_id: "w_good", message_id: "m_good" });
    await core.publishReport({
      role_id: "r_dyn",
      message_id: "m_bad",
      producer_assignment: { recipient_role: "r_dyn", message_id: "m_bad" },
      payload: { sender: "w_rogue", status: "DONE" },
    });
    await core.publishReport({
      role_id: "r_dyn",
      message_id: "m_good",
      producer_assignment: { recipient_role: "r_dyn", message_id: "m_good" },
      payload: { sender: "w_good", status: "DONE" },
    });
    const roleSnap = await core.getRole("r_dyn");
    const auth = { owner: roleSnap.record.owner, ownership_epoch: 1, generation: "g1", revision: roleSnap.revision };
    const pulled = await executeOnlineCommand(
      { core, delivery, artifacts: fakeArtifacts, localState, stateDir, staticCfg, cursorStore },
      "inbox pull",
      { snapshot: roleSnap, authority: auth },
    );
    assert.deepEqual(pulled.messages.map(m => m.record.report.message_id), ["m_good"]);
    assert.deepEqual(pulled.quarantined.map(q => q.message_id), ["m_bad"]);
    assert.equal(await core.receiptStatus("r_dyn", "m_bad", "ADE-inbox-recorded"), null);
    assert.ok(await core.receiptStatus("r_dyn", "m_good", "ADE-inbox-recorded"));

    const rejAck = await executeOnlineCommand(
      { core, delivery, artifacts: fakeArtifacts, localState, stateDir, staticCfg, cursorStore },
      "inbox ack",
      { snapshot: roleSnap, authority: auth, message_id: "m_bad", disposition: "rejected" },
    );
    assert.equal(rejAck.disposition, "rejected");
    assert.equal(await core.receiptStatus("r_dyn", "m_bad", "ADE-inbox-recorded"), null);
    assert.equal((await core.receiptStatus("r_dyn", "m_bad", "processed"))?.record?.disposition, "rejected");

    // 5. Slice 3: transferRole atomic bind_alias, recoverRole, retireRole, and syncRegistryAfterCommand
    const tRole = await core.enrollRole({ role_id: "r_xfer", owner: { host: "h1", server: "s1", agent: "a_old" }, controller: true, wake: true });
    let snap = tRole.role;
    snap = await core.transitionRole(snap, { state: "draining" });
    const drainRev = snap.revision;
    snap = await core.transitionRole(snap, {
      state: "quiescent",
      quiescence: { prior_revision: drainRev, prior_epoch: 1, prior_owner: snap.record.owner, processes_stopped: true, jobs_stopped: true, operations_reconciled: true },
    });
    const chkDigest = "b".repeat(64);
    snap = await core.transitionRole(snap, { state: "checkpointed", checkpoint_digest: chkDigest });
    const transferred = await executeOnlineCommand(
      { core, delivery, artifacts: fakeArtifacts, localState, stateDir, staticCfg, cursorStore },
      "role transfer",
      {
        snapshot: snap,
        priorOwner: snap.record.owner,
        priorEpoch: 1,
        nextOwner: { host: "h1", server: "s1", agent: "a_new" },
        quiescence: snap.record.quiescence,
        checkpoint_digest: chkDigest,
        bind_alias: true,
      },
    );
    assert.equal(transferred.record.owner.agent, "a_new");
    assert.equal(transferred.record.ownership_epoch, 2);
    assert.equal((await core.getAlias("a_new"))?.record?.role_id, "r_xfer");
    assert.equal(readEnrolledRegistry(stateDir, "g1").aliases.a_new, "r_xfer");

    // recoverRole from draining state
    const recRole = await core.enrollRole({ role_id: "r_rec", owner: { host: "h1", server: "s1", agent: "a_dead" }, controller: true, wake: true });
    const recDrain = await core.transitionRole(recRole.role, { state: "draining" });
    const recovered = await executeOnlineCommand(
      { core, delivery, artifacts: fakeArtifacts, localState, stateDir, staticCfg, cursorStore },
      "role recover-transfer",
      {
        snapshot: recDrain,
        priorOwner: recDrain.record.owner,
        priorEpoch: 1,
        nextOwner: { host: "h1", server: "s1", agent: "a_rescued" },
        recovery_evidence: {
          prior_revision: recDrain.revision,
          prior_epoch: 1,
          prior_owner: recDrain.record.owner,
          processes_stopped: true,
          jobs_stopped: true,
          operations_reconciled: true,
        },
        bind_alias: true,
      },
    );
    assert.equal(recovered.record.owner.agent, "a_rescued");
    assert.equal(recovered.record.ownership_epoch, 2);
    assert.equal((await core.getAlias("a_rescued"))?.record?.role_id, "r_rec");
    assert.equal(readEnrolledRegistry(stateDir, "g1").aliases.a_rescued, "r_rec");

    // retireRole blocks on unprocessed inbox unless abandon_unprocessed: true
    const retRole = await core.enrollRole({ role_id: "r_ret", owner: { host: "h1", server: "s1", agent: "a_ret" }, controller: true, wake: true });
    await core.bindAssignment(retRole.role, { worker_id: "w_ret", message_id: "m_ret" });
    await core.publishReport({ role_id: "r_ret", message_id: "m_unproc", payload: { sender: "w1", status: "DONE" } });
    const retDrain = await core.transitionRole(retRole.role, { state: "draining" });
    const retEv = {
      prior_revision: retDrain.revision,
      prior_epoch: 1,
      prior_owner: retDrain.record.owner,
      processes_stopped: true,
      jobs_stopped: true,
      operations_reconciled: true,
    };
    await assert.rejects(
      executeOnlineCommand(
        { core, delivery, artifacts: fakeArtifacts, localState, stateDir, staticCfg, cursorStore },
        "role retire",
        { snapshot: retDrain, priorOwner: retDrain.record.owner, priorEpoch: 1, retirement_evidence: retEv, abandon_unprocessed: false },
      ),
      { code: "UNPROCESSED_INBOX_BLOCKS_RETIRE" },
    );
    const retired = await executeOnlineCommand(
      { core, delivery, artifacts: fakeArtifacts, localState, stateDir, staticCfg, cursorStore },
      "role retire",
      { snapshot: retDrain, priorOwner: retDrain.record.owner, priorEpoch: 1, retirement_evidence: retEv, abandon_unprocessed: true },
    );
    assert.equal(retired.record.state, "retired");
    assert.equal(retired.record.controller, false);
    assert.equal(retired.record.wake, false);
    assert.equal(retired.record.retirement.abandoned_inbox_count, 1);
    const regAfterRetire = readEnrolledRegistry(stateDir, "g1");
    assert.equal(regAfterRetire.roles.r_ret.state, "retired");
    assert.equal(regAfterRetire.roles.r_ret.controller, false);
    assert.equal(regAfterRetire.roles.r_ret.wake, false);

    const projection = await syncEnrolledRegistry(core, stateDir, staticCfg);
    assert.equal(projection.roles.r_ret.state, "retired");
    assert.equal(projection.aliases.a_ret, undefined);
    assert.equal(projection.assignments.w_ret, undefined);
    assert.equal(projection.aliases.a_rescued, "r_rec");
    assert.equal(readEnrolledRegistry(stateDir, "g1").aliases.a_ret, undefined);
    assert.equal(readEnrolledRegistry(stateDir, "g1").assignments.w_ret, undefined);
    await assert.rejects(core.bindAlias(retired, { agent_id: "a_ret" }), { code: "STALE" });
    await assert.rejects(core.bindAlias(retired, { agent_id: "a_rescued", revoked: true }), { code: "CONFLICT" });
    await assert.rejects(core.bindAlias(retDrain, { agent_id: "a_ret", revoked: true }), { code: "STALE" });
    assert.equal((await core.bindAlias(retired, { agent_id: "a_ret", revoked: true })).record.revoked, true);

    const retiredAssignment = { worker_id: "w_ret", message_id: "m_ret" };
    await assert.rejects(core.bindAssignment(retired, retiredAssignment), { code: "STALE" });
    await assert.rejects(core.bindAssignment(retDrain, { ...retiredAssignment, revoked: true }), { code: "STALE" });
    await assert.rejects(
      core.bindAssignment(retired, { ...retiredAssignment, message_id: "different", revoked: true }),
      { code: "IMMUTABLE" },
    );
    assert.equal((await core.bindAssignment(retired, { ...retiredAssignment, revoked: true })).record.revoked, true);
    await core.bindAssignment(recovered, { worker_id: "w_ret", message_id: "m_reassigned" });
    await assert.rejects(core.bindAssignment(retired, { ...retiredAssignment, revoked: true }), { code: "CONFLICT" });
    assert.equal((await core.getAssignment("r_rec", "w_ret")).record.message_id, "m_reassigned");

    // Non-boolean string "false" must NOT satisfy abandon_unprocessed or bind_alias (II.1 / II.2)
    const retStrRole = await core.enrollRole({ role_id: "r_ret_str", owner: { host: "h1", server: "s1", agent: "a_ret_str" }, controller: true, wake: true });
    await core.publishReport({ role_id: "r_ret_str", message_id: "m_unproc2", payload: { sender: "w1", status: "DONE" } });
    const retStrDrain = await core.transitionRole(retStrRole.role, { state: "draining" });
    await assert.rejects(
      core.retireRole(retStrDrain, {
        priorOwner: retStrDrain.record.owner,
        priorEpoch: 1,
        retirement_evidence: {
          prior_revision: retStrDrain.revision,
          prior_epoch: 1,
          prior_owner: retStrDrain.record.owner,
          processes_stopped: true,
          jobs_stopped: true,
          operations_reconciled: true,
        },
        abandon_unprocessed: "false",
      }),
      { code: "UNPROCESSED_INBOX_BLOCKS_RETIRE" },
    );

    const noAliasRole = await core.enrollRole({ role_id: "r_noalias", owner: { host: "h1", server: "s1", agent: "a_noalias_old" }, controller: true, wake: true });
    const noAliasDrain = await core.transitionRole(noAliasRole.role, { state: "draining" });
    await executeOnlineCommand(
      { core, delivery, artifacts: fakeArtifacts, localState, stateDir, staticCfg, cursorStore },
      "role recover-transfer",
      {
        snapshot: noAliasDrain,
        priorOwner: noAliasDrain.record.owner,
        priorEpoch: 1,
        nextOwner: { host: "h1", server: "s1", agent: "a_noalias_new" },
        recovery_evidence: {
          prior_revision: noAliasDrain.revision,
          prior_epoch: 1,
          prior_owner: noAliasDrain.record.owner,
          processes_stopped: true,
          jobs_stopped: true,
          operations_reconciled: true,
        },
        bind_alias: false,
      },
    );
    assert.equal(await core.getAlias("a_noalias_new"), null);
    assert.equal(readEnrolledRegistry(stateDir, "g1").aliases.a_noalias_new, undefined);

    localState.close();
    cursorStore.close();

    // 5. Codex PR #1135 P1: connectBroker initial sync filters static conflicts cleanly
    const syncDir = join(dir, "sync-test");
    const syncStateDir = join(syncDir, "state");
    await mkdir(syncStateDir, { recursive: true, mode: 0o700 });
    const syncManifest = join(syncDir, "gen.json");
    const syncCfgPath = join(syncDir, "cfg.json");
    await writeFile(syncManifest, JSON.stringify({ generation: "g1", reconciled: true }));
    await writeFile(syncCfgPath, JSON.stringify({ ...staticCfg, generation_manifest: syncManifest, state_dir: syncStateDir }));

    let syncConnects = 0;
    const syncDaemon = new CoordDaemon({
      configPath: syncCfgPath,
      releaseId: "r-sync",
      deps: {
        connectRetryMs: 10,
        async connect() {
          syncConnects++;
          if (syncConnects > 1) throw new CoordError("UNSUPPORTED", "unexpected reconnect loop");
          return {
            info: { version: "2.14.4" },
            options: {},
            async *status() {},
            closed: () => new Promise(() => {}),
            async close() {},
          };
        },
        async connectCoordination() {
          return {
            generation: "g1",
            async exportRegistryProjection() {
              return {
                generation: "g1",
                roles: { r_static: { owner: { host: "h1", server: "s1", agent: "a_static" }, state: "active", ownership_epoch: 1 } },
                aliases: { a_static: "other_role", a_clean: "r_static" },
                assignments: {},
                claims: {},
              };
            },
          };
        },
      },
    });
    syncDaemon.resolveEndpointAndCredentials = async () => {
      syncDaemon.approvedBrokerUrl = "nats://127.0.0.1:4222";
      syncDaemon.currentToken = "tok-sync";
    };
    syncDaemon.attachTailer = async () => {};
    await syncDaemon.connectBroker();
    assert.equal(syncDaemon.connected, true);
    const syncedReg = readEnrolledRegistry(syncStateDir, "g1");
    assert.equal(syncedReg.aliases.a_static, undefined);
    assert.equal(syncedReg.aliases.a_clean, "r_static");
    await syncDaemon.shutdown();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("Slice 4 review fixes: worker slot cap (B1), cursor deferral/monotonicity/shutdown (B3), Electron node:sqlite resolution (I1)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ade-secg4-unit-"));
  try {
    const manifest = join(dir, "gen.json");
    const cfgPath = join(dir, "cfg.json");
    const stateDir = join(dir, "state");
    await mkdir(stateDir, { recursive: true, mode: 0o700 });
    await writeFile(manifest, JSON.stringify({ generation: "g1", reconciled: true }));
    await writeFile(cfgPath, JSON.stringify({
      generation: "g1",
      generation_manifest: manifest,
      state_dir: stateDir,
      identity: { host: "h1", server: "s1" },
      roles: {},
      claims: {},
      aliases: {},
      assignments: {},
      broker_url: "nats://127.0.0.1:4222",
    }));

    // B1: concurrent burst + mid-flight dirty re-enqueue never exceeds MAX_CONCURRENT_ROLE_WORKERS = 2
    const d1 = new CoordDaemon({ configPath: cfgPath, releaseId: "r-b1" });
    let inFlight = 0;
    let peak = 0;
    const processedCounts = new Map();
    d1._processRoleInbox = async role => {
      inFlight++;
      peak = Math.max(peak, inFlight);
      assert.ok(inFlight <= 2, `active worker concurrency breached cap: ${inFlight}`);
      const n = (processedCounts.get(role) ?? 0) + 1;
      processedCounts.set(role, n);
      if (role === "r0" && n === 1) {
        d1.enqueueRoleProcessing("r0");
        d1.enqueueRoleProcessing("r8");
      }
      await new Promise(r => setTimeout(r, 15));
      inFlight--;
    };
    await Promise.all(Array.from({ length: 8 }, (_, i) => d1.enqueueRoleProcessing(`r${i}`)));
    assert.equal(peak, 2);
    assert.equal(processedCounts.get("r0"), 2);
    assert.equal(processedCounts.get("r8"), 1);
    assert.equal(d1.stats().active_role_queues, 0);
    await d1.shutdown();

    // B3: monotonic setCursor refuses older seq within same generation/stream
    const store = new DaemonCursorStore(stateDir);
    store.setCursor({ generation: "g1", stream_created: "t0", seq: 10, subject: "ade.v1.role.r1", sha256: "abc" });
    store.setCursor({ generation: "g1", stream_created: "t0", seq: 5, subject: "ade.v1.role.r2", sha256: "def" });
    assert.equal(store.getCursor().seq, 10);
    store.setCursor({ generation: "g1", stream_created: "t1", seq: 2, subject: "ade.v1.role.r1", sha256: "ghi" });
    assert.equal(store.getCursor().seq, 2);
    store.close();

    // B3: flushCursor defers across retry timers + active registry sync + keeps cursorDirty on getMessage failure + clean shutdown flush
    const d3 = new CoordDaemon({ configPath: cfgPath, releaseId: "r-b3" });
    let failGetMsg = true;
    d3.cfg = { generation: "g1", roles: {} };
    d3.core = {
      generation: "g1",
      manager: {
        streams: {
          async getMessage(_s, { seq }) {
            if (failGetMsg) throw new Error("transient");
            return { subject: "ade.v1.role.r1", data: Buffer.from("{}"), seq };
          },
        },
      },
    };
    d3.lastCursorFlush = { seq: 12, streamCreated: "t1" };
    d3.cursorDirty = true;

    const fakeRetry = setTimeout(() => {}, 60_000);
    fakeRetry.unref?.();
    d3.roleRetryTimers.set("r1", fakeRetry);
    await d3.flushCursor();
    assert.equal(d3.cursorDirty, true, "must defer cursor flush while retry timer pending");
    assert.equal(d3.cursorStore.getCursor().seq, 2);
    clearTimeout(fakeRetry);
    d3.roleRetryTimers.delete("r1");

    d3._registrySyncPromise = Promise.resolve();
    await d3.flushCursor();
    assert.equal(d3.cursorDirty, true, "must defer cursor flush while registry sync in flight");
    d3._registrySyncPromise = null;

    await d3.flushCursor();
    assert.equal(d3.cursorDirty, true, "must retain cursorDirty when _persistSeq fails");
    failGetMsg = false;

    // Clean shutdown flushes cursor when pending work is empty
    await d3.shutdown();
    assert.equal(d3.cursorDirty, false);
    const verifyClean = new DaemonCursorStore(stateDir);
    assert.equal(verifyClean.getCursor().seq, 12);
    verifyClean.close();

    // Shutdown with active retry timer must NOT advance persisted cursor
    const d4 = new CoordDaemon({ configPath: cfgPath, releaseId: "r-b4" });
    d4.cfg = { generation: "g1", roles: {} };
    d4.core = d3.core;
    d4.lastCursorFlush = { seq: 15, streamCreated: "t1" };
    d4.cursorDirty = true;
    const activeRetry = setTimeout(() => {}, 60_000);
    d4.roleRetryTimers.set("r2", activeRetry);
    await d4.shutdown();
    clearTimeout(activeRetry);
    const verifyPending = new DaemonCursorStore(stateDir);
    assert.equal(verifyPending.getCursor().seq, 12, "shutdown with pending retry must not advance cursor");
    verifyPending.close();

    // I1: Electron standalone Node resolution checks node:sqlite support, trust, and explicit overrides
    const fakeUid = process.getuid?.() ?? 501;
    const statsByPath = {
      "/opt/homebrew/bin/node": { isFile: () => true, mode: 0o100777, uid: fakeUid }, // untrusted g+w/o+w -> skip
      "/run/current-system/sw/bin/node": { isFile: () => true, mode: 0o100755, uid: fakeUid }, // old Node <22 -> skip
      "/usr/local/bin/node": { isFile: () => true, mode: 0o100755, uid: 0 }, // valid >=22 with node:sqlite -> pick
      [process.execPath]: { isFile: () => true, mode: 0o100555, uid: fakeUid },
      "/custom/node": { isFile: () => true, mode: 0o100555, uid: fakeUid },
    };
    const commonDeps = {
      execPath: process.execPath,
      env: {},
      versions: { electron: "35.0.0" },
      realpathFn: p => p,
      statFn: p => {
        if (!statsByPath[p]) throw new Error("ENOENT");
        return statsByPath[p];
      },
      supportsSqliteFn: p => p === "/usr/local/bin/node",
    };
    assert.equal(resolveNodeInterpreter({}, commonDeps), "/usr/local/bin/node");
    assert.equal(
      resolveNodeInterpreter({}, { ...commonDeps, supportsSqliteFn: () => false }),
      process.execPath,
      "falls back to Electron execPath when no standalone Node supports node:sqlite",
    );
    assert.equal(
      resolveNodeInterpreter({ node_binary: "/custom/node" }, commonDeps),
      "/custom/node",
      "explicit node_binary overrides Electron standalone preference",
    );

    // B2: decodeBase64Bytes handles 8 MiB payloads without RegExp stack overflow and rejects invalid framing
    assert.deepEqual(decodeBase64Bytes(""), new Uint8Array());
    assert.equal(decodeBase64Bytes(Buffer.alloc(8 * 1024 * 1024, 0x33).toString("base64")).length, 8 * 1024 * 1024);
    for (const bad of ["AAA", "A=AA", "AA=A", "A===", "AB$D"]) {
      assert.throws(() => decodeBase64Bytes(bad), { code: "INVALID" });
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("CoordDaemon._runWakeProcess succeeds with unset ADE_COORD_ENROLLMENT_MARKER and audits subprocess failures", async t => {
  const dir = await mkdtemp(join(tmpdir(), "ade-wk-"));
  await chmod(dir, 0o700);
  const prevEnv = {
    HOME: process.env.HOME,
    ADE_COORD_CONFIG: process.env.ADE_COORD_CONFIG,
    ADE_COORD_ENROLLMENT_MARKER: process.env.ADE_COORD_ENROLLMENT_MARKER,
  };
  let daemon = null;
  t.after(async () => {
    for (const [k, v] of Object.entries(prevEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    try { await daemon?.shutdown(); } catch {}
    await rm(dir, { recursive: true, force: true });
  });

  const fakeHome = join(dir, "home");
  const defaultMarker = join(fakeHome, ".local/state/ade-coord/enrollment.json");
  await mkdir(join(fakeHome, ".local/state/ade-coord"), { recursive: true, mode: 0o700 });
  const fakeBin = join(dir, "bin");
  await mkdir(fakeBin, { recursive: true, mode: 0o700 });
  const paseoCalls = join(dir, "paseo-calls.log");
  await writeFile(paseoCalls, "", { mode: 0o600 });
  const fakePaseo = join(fakeBin, "fake-paseo");
  await writeFile(
    fakePaseo,
    `#!/bin/sh
printf '%s\\n' "$*" >> ${JSON.stringify(paseoCalls)}
if [ "$1" = "daemon" ] && [ "$2" = "status" ]; then
  printf '{"serverId":"s1"}\\n'
  exit 0
fi
if [ "$1" = "agent" ] && [ "$2" = "inspect" ]; then
  printf '{"Id":"ag_wk_1","Archived":false,"Status":"idle","PendingPermissions":[]}\\n'
  exit 0
fi
if [ "$1" = "send" ]; then
  printf '{"status":"sent"}\\n'
  exit 0
fi
exit 2
`,
    { mode: 0o700 },
  );

  const stateDir = join(dir, "st");
  await mkdir(stateDir, { recursive: true, mode: 0o700 });
  const manifestPath = join(dir, "gen.json");
  const cfgPath = join(dir, "cfg.json");
  await writeFile(manifestPath, JSON.stringify({ generation: "g1", reconciled: true }), { mode: 0o600 });
  await writeFile(cfgPath, JSON.stringify({
    generation: "g1",
    generation_manifest: manifestPath,
    state_dir: stateDir,
    identity: { host: "h1", server: "s1" },
    broker_url: "nats://127.0.0.1:4222",
    credential_boundary: "/usr/bin/true",
    roles: { role_wk_1: { controller: true, wake: true } },
    claims: {},
    aliases: { ag_wk_1: "role_wk_1" },
    assignments: { w_wk_1: { recipient_role: "role_wk_1" } },
  }), { mode: 0o600 });
  await writeFile(defaultMarker, JSON.stringify({ config: cfgPath }), { mode: 0o600 });

  process.env.HOME = fakeHome;
  delete process.env.ADE_COORD_CONFIG;
  delete process.env.ADE_COORD_ENROLLMENT_MARKER;

  // Empty string env vars must fall back cleanly to default HOME marker.
  const cfgEmptyEnv = readValidatedConfiguration();
  assert.equal(cfgEmptyEnv.generation, "g1");
  process.env.ADE_COORD_CONFIG = "";
  process.env.ADE_COORD_ENROLLMENT_MARKER = "";
  assert.equal(readValidatedConfiguration().generation, "g1");
  delete process.env.ADE_COORD_CONFIG;
  delete process.env.ADE_COORD_ENROLLMENT_MARKER;

  // Mock in-memory JetStream backing dynamic role + report + shared-operation calls over coord.sock.
  let nextSeq = 1;
  const store = new Map();
  const artifacts = new Map();
  const putSubj = (subj, dataObj, expectSeq) => {
    const history = store.get(subj) ?? [];
    const curRev = history.length ? history[history.length - 1].seq : 0;
    if (expectSeq !== undefined && expectSeq !== "" && Number(expectSeq) !== curRev) {
      const err = new Error("wrong last sequence");
      err.api_error = { err_code: 10071 };
      throw err;
    }
    const seq = nextSeq++;
    history.push({ seq, subject: subj, data: Buffer.from(JSON.stringify(dataObj)) });
    store.set(subj, history);
    return { seq };
  };
  const core = new Coordination({ info: { version: "2.14.4" }, options: {} }, {
    streams: {
      async info(_s, opts = {}) {
        const filter = opts?.subjects_filter;
        const subjects = {};
        const re = filter ? new RegExp("^" + filter.replace(/\./g, "\\.").replace(/\*/g, "[^.]+").replace(/>$/g, ".*") + "$") : null;
        for (const [subj, hist] of store.entries()) {
          if (!re || re.test(subj)) subjects[subj] = hist.length;
        }
        return { created: "t0", config: {}, state: { subjects, last_seq: nextSeq - 1 } };
      },
      async getMessage(_s, { last_by_subj, seq }) {
        if (last_by_subj) {
          const h = store.get(last_by_subj);
          return h?.length ? h[h.length - 1] : null;
        }
        for (const h of store.values()) {
          const hit = h.find(m => m.seq === seq);
          if (hit) return hit;
        }
        return null;
      },
    },
  }, "g1");
  core.js = {
    async publish(subj, bytes, opts = {}) {
      return putSubj(subj, JSON.parse(Buffer.from(bytes).toString("utf8")), opts?.expect?.lastSubjectSequence);
    },
    async startBatch(firstSubj, firstBytes, { headers: fh } = {}) {
      const queued = [{
        subj: firstSubj,
        obj: JSON.parse(Buffer.from(firstBytes).toString("utf8")),
        checkSubj: fh?.get("Nats-Expected-Last-Subject-Sequence-Subject") || firstSubj,
        expectSeq: fh?.get("Nats-Expected-Last-Subject-Sequence"),
      }];
      return {
        add(subj, bytes, { headers: ah } = {}) {
          queued.push({
            subj,
            obj: JSON.parse(Buffer.from(bytes).toString("utf8")),
            checkSubj: ah?.get("Nats-Expected-Last-Subject-Sequence-Subject") || subj,
            expectSeq: ah?.get("Nats-Expected-Last-Subject-Sequence"),
          });
        },
        async commit(lastSubj, lastBytes, { headers: ch } = {}) {
          queued.push({
            subj: lastSubj,
            obj: JSON.parse(Buffer.from(lastBytes).toString("utf8")),
            checkSubj: ch?.get("Nats-Expected-Last-Subject-Sequence-Subject") || lastSubj,
            expectSeq: ch?.get("Nats-Expected-Last-Subject-Sequence"),
          });
          for (const item of queued) {
            if (item.expectSeq !== undefined && item.expectSeq !== "") {
              const cur = store.get(item.checkSubj);
              const curRev = cur?.length ? cur[cur.length - 1].seq : 0;
              if (Number(item.expectSeq) !== curRev) {
                const err = new Error("batch expectation mismatch");
                err.api_error = { err_code: 10071 };
                throw err;
              }
            }
          }
          let lastAck = null;
          for (const item of queued) lastAck = putSubj(item.subj, item.obj);
          return lastAck;
        },
      };
    },
  };
  const fakeArtifacts = {
    async upload(bytes, media_type) {
      const sha256 = createHash("sha256").update(bytes).digest("hex");
      artifacts.set(sha256, bytes);
      return { sha256, size: bytes.length, media_type, reference: { kind: "nats-object", bucket: "ADE_ARTIFACTS_V1", name: sha256 } };
    },
    async readArtifact(ref) { return artifacts.get(ref.sha256) ?? new Uint8Array(); },
  };

  await core.enrollRole({
    role_id: "role_wk_1",
    owner: { host: "h1", server: "s1", agent: "ag_wk_1" },
    controller: true,
    wake: true,
  });

  daemon = new CoordDaemon({ configPath: cfgPath, releaseId: "r-wk", deps: { paseoBinary: fakePaseo } });
  assert.equal(daemon.markerPath, null);
  daemon.core = core;
  daemon.delivery = new Delivery(core, daemon.localState, fakeArtifacts);
  daemon.connected = true;
  await daemon.listenSocket();

  await daemon.delivery.publish({
    role_id: "role_wk_1",
    message_id: "wk_msg_1",
    producer_assignment: { recipient_role: "role_wk_1" },
    payload: { sender: "w_wk_1", detail: "DONE" },
  });
  await daemon.enqueueRoleProcessing("role_wk_1");

  const deadline = Date.now() + 10_000;
  let auditLines = [];
  while (Date.now() < deadline) {
    try {
      const raw = await readFile(join(stateDir, "daemon-audit.jsonl"), "utf8");
      auditLines = raw.trim().split("\n").filter(Boolean).map(l => JSON.parse(l));
      if (auditLines.some(e => e.command === "daemon wake" && e.outcome === "accepted")) break;
    } catch {}
    await new Promise(r => setTimeout(r, 50));
  }
  assert.ok(auditLines.some(e => e.command === "daemon wake" && e.role_id === "role_wk_1" && e.outcome === "accepted"), "expected daemon wake accepted audit");
  assert.equal(daemon.stats().subprocesses_spawned, 1);
  assert.equal(daemon.stats().wake_errors, 0);

  const wakesDb = new DatabaseSync(join(stateDir, "wakes.sqlite"));
  const wakeRows = wakesDb.prepare("SELECT status FROM wakes WHERE role=?").all("role_wk_1");
  wakesDb.close();
  assert.equal(wakeRows.length, 1);
  assert.equal(wakeRows[0].status, "ACCEPTED");
  const paseoLog = await readFile(paseoCalls, "utf8");
  assert.match(paseoLog, /send --json --no-wait --behavior queue ag_wk_1 --prompt/);

  // Removing default marker must audit EXPLICIT_ENROLLMENT_CONFIRMATION_REQUIRED instead of silently failing.
  await rm(defaultMarker);
  await daemon._runWakeProcess("role_wk_1");
  assert.equal(daemon.stats().wake_errors, 1);
  assert.equal(daemon.stats().subprocesses_spawned, 2);
  const afterFail = (await readFile(join(stateDir, "daemon-audit.jsonl"), "utf8"))
    .trim().split("\n").filter(Boolean).map(l => JSON.parse(l));
  assert.ok(
    afterFail.some(e => e.command === "daemon wake" && e.role_id === "role_wk_1" && e.outcome === "error:EXPLICIT_ENROLLMENT_CONFIRMATION_REQUIRED"),
    "expected failed wake audit entry",
  );
});

test("I1 + M1-M6 wake hardening: upgrade exits while deferred-busy, child env omits empty marker, coalescing, and audit sanitization", async t => {
  const dir = await mkdtemp(join(tmpdir(), "ade-wkh-"));
  await chmod(dir, 0o700);
  const prevMarker = process.env.ADE_COORD_ENROLLMENT_MARKER;
  delete process.env.ADE_COORD_ENROLLMENT_MARKER;
  const daemons = [];
  t.after(async () => {
    if (prevMarker === undefined) delete process.env.ADE_COORD_ENROLLMENT_MARKER;
    else process.env.ADE_COORD_ENROLLMENT_MARKER = prevMarker;
    for (const d of daemons) {
      try { await d.shutdown(); } catch {}
    }
    await rm(dir, { recursive: true, force: true });
  });

  const stateDir = join(dir, "st");
  await mkdir(stateDir, { recursive: true, mode: 0o700 });
  const manifestPath = join(dir, "gen.json");
  const cfgPath = join(dir, "cfg.json");
  await writeFile(manifestPath, JSON.stringify({ generation: "g1", reconciled: true }), { mode: 0o600 });
  await writeFile(cfgPath, JSON.stringify({
    generation: "g1",
    generation_manifest: manifestPath,
    state_dir: stateDir,
    identity: { host: "h1", server: "s1" },
    broker_url: "nats://127.0.0.1:4222",
    credential_boundary: "/usr/bin/true",
    roles: { role_h1: { controller: true, wake: true } },
    claims: {},
    aliases: {},
    assignments: {},
  }), { mode: 0o600 });

  // 1. I1: release upgrade must fire even when a role is deferred-busy
  let upgradeCode = null;
  const dUpg = new CoordDaemon({
    configPath: cfgPath,
    releaseId: "rel-1",
    deps: {
      readBuildReleaseId: () => "rel-2",
      onUpgradeExit: code => { upgradeCode = code; },
    },
  });
  daemons.push(dUpg);
  dUpg.connected = true;
  dUpg.core = { manager: { streams: { async info() { return { created: "t0", state: { last_seq: 0 } }; } } } };
  dUpg.deferredBusyRoles.set("ag_busy", new Set(["role_h1"]));
  await dUpg._heartbeat();
  assert.equal(upgradeCode, 76, "release upgrade must not livelock behind deferred-busy retries");
  assert.equal(dUpg.wakeTimers.size, 0);

  // 2. M2, M3, M6: env omission pinned independently, coalesced wakeDirty, UTF-8 chunk split, sync spawn throw, sanitized audit code
  const seenSpawns = [];
  let spawnCount = 0;
  let releaseFirstWake = null;
  const dWake = new CoordDaemon({
    configPath: cfgPath,
    releaseId: "rel-2",
    deps: {
      spawn(_py, _argv, opts) {
        spawnCount++;
        seenSpawns.push(opts);
        if (spawnCount === 3) throw new Error("ERR_INVALID_ARG_VALUE");
        const ch = new EventEmitter();
        ch.stdout = new EventEmitter();
        ch.kill = () => {};
        if (spawnCount === 1) {
          releaseFirstWake = () => {
            const okBuf = Buffer.from('{"ok":true,"result":{"status":"deferred-busy","owner_agent":"ag_🚀_h1"}}', "utf8");
            const splitIdx = okBuf.indexOf(Buffer.from("🚀", "utf8")) + 2;
            ch.stdout.emit("data", okBuf.subarray(0, splitIdx));
            ch.stdout.emit("data", okBuf.subarray(splitIdx));
            ch.emit("close", 0, null);
          };
        } else {
          queueMicrotask(() => {
            const payload = Buffer.from('{"ok":false,"error":{"code":"[bad\\n]"}}', "utf8");
            ch.stdout.emit("data", payload);
            ch.emit("close", 1, null);
          });
        }
        return ch;
      },
    },
  });
  daemons.push(dWake);

  const pFirst = dWake._runWakeProcess("role_h1");
  // While first wake is in flight, scheduling again sets wakeDirty and queues one follow-up run
  dWake._scheduleWake("role_h1", 0);
  assert.equal(dWake.wakeDirty.has("role_h1"), true);
  assert.equal(spawnCount, 1);
  assert.equal(Object.hasOwn(seenSpawns[0].env, "ADE_COORD_ENROLLMENT_MARKER"), false);
  assert.equal(seenSpawns[0].cwd, "/");
  assert.equal(seenSpawns[0].detached, true);

  releaseFirstWake();
  await pFirst;
  assert.equal(dWake.deferredBusyRoles.get("ag_🚀_h1")?.has("role_h1"), true, "split UTF-8 owner_agent must decode intact");

  const waitUntil = Date.now() + 3000;
  while (Date.now() < waitUntil && spawnCount < 2) await new Promise(r => setTimeout(r, 20));
  while (Date.now() < waitUntil && dWake.wakeInFlight.size > 0) await new Promise(r => setTimeout(r, 20));
  assert.equal(spawnCount, 2, "expected wakeDirty coalesced re-run");
  assert.equal(dWake.stats().wake_errors, 1);

  // Sync spawn throw must audit error:SPAWN_ERROR and increment wake_errors
  await dWake._runWakeProcess("role_h1");
  assert.equal(dWake.stats().wake_errors, 2);

  // Untrusted cfg.python_binary must fail closed without spawning and audit PYTHON_BINARY_UNTRUSTED
  const untrustedPy = join(dir, "bad-python");
  await writeFile(untrustedPy, "#!/bin/sh\nexit 0\n", { mode: 0o777 });
  await chmod(untrustedPy, 0o777);
  await writeFile(cfgPath, JSON.stringify({
    generation: "g1",
    generation_manifest: manifestPath,
    state_dir: stateDir,
    identity: { host: "h1", server: "s1" },
    broker_url: "nats://127.0.0.1:4222",
    credential_boundary: "/usr/bin/true",
    python_binary: untrustedPy,
    roles: { role_h1: { controller: true, wake: true } },
    claims: {},
    aliases: {},
    assignments: {},
  }), { mode: 0o600 });
  dWake.cfg = readValidatedConfiguration({ configPath: cfgPath });
  await dWake._runWakeProcess("role_h1");
  assert.equal(dWake.stats().wake_errors, 3);
  assert.equal(dWake.stats().subprocesses_spawned, 3);

  // The hook and daemon both reject a trusted-looking binary in an unsafe parent.
  await chmod(untrustedPy, 0o755);
  await chmod(dir, 0o777);
  await dWake._runWakeProcess("role_h1");
  assert.equal(dWake.stats().wake_errors, 4);
  assert.equal(dWake.stats().subprocesses_spawned, 3);

  const audits = (await readFile(join(stateDir, "daemon-audit.jsonl"), "utf8"))
    .trim().split("\n").filter(Boolean).map(l => JSON.parse(l));
  assert.ok(audits.some(e => e.outcome === "error:WAKE_SUBPROCESS_FAILED"), "bad error.code must sanitize to WAKE_SUBPROCESS_FAILED");
  assert.ok(audits.some(e => e.outcome === "error:SPAWN_ERROR"), "sync spawn throw must audit SPAWN_ERROR");
  assert.ok(audits.some(e => e.outcome === "error:PYTHON_BINARY_UNTRUSTED"), "untrusted python_binary must audit PYTHON_BINARY_UNTRUSTED");
});

test("Registry sync coalesces in-flight triggers, prevents stale overwrites, and backfills concurrent projections", async t => {
  const dir = await mkdtemp(join(tmpdir(), "ade-regsync-"));
  await chmod(dir, 0o700);
  const daemons = [];
  t.after(async () => {
    for (const d of daemons) {
      try { await d.shutdown(); } catch {}
    }
    await rm(dir, { recursive: true, force: true });
  });

  const stateDir = join(dir, "st");
  await mkdir(stateDir, { recursive: true, mode: 0o700 });
  const manifestPath = join(dir, "gen.json");
  const cfgPath = join(dir, "cfg.json");
  await writeFile(manifestPath, JSON.stringify({ generation: "g1", reconciled: true }), { mode: 0o600 });
  await writeFile(cfgPath, JSON.stringify({
    generation: "g1",
    generation_manifest: manifestPath,
    state_dir: stateDir,
    identity: { host: "h1", server: "s1" },
    broker_url: "nats://127.0.0.1:4222",
    credential_boundary: "/usr/bin/true",
    roles: {},
    claims: {},
    aliases: {},
    assignments: {},
  }), { mode: 0o600 });

  // 1. In-flight _scheduleRegistrySync triggers must mark registrySyncDirty and drain cleanly after pass 1.
  let projCount = 0;
  let releaseFirstExport = null;
  let includeSecondAndThird = false;
  const mockCore1 = {
    generation: "g1",
    manager: { streams: { async info() { return { created: "t0", state: { last_seq: 0 } }; } } },
    async exportRegistryProjection() {
      projCount++;
      if (projCount === 1) {
        await new Promise(resolve => { releaseFirstExport = resolve; });
        return {
          generation: "g1",
          min_safe_revision: 136,
          max_revision: 136,
          roles: {
            "lead_plektra-djbclark": { owner: { host: "h1", server: "s1", agent: "ag_1" }, state: "active", ownership_epoch: 1, controller: true, wake: true },
          },
          aliases: { ag_1: "lead_plektra-djbclark" },
          assignments: {},
          claims: {},
        };
      }
      return {
        generation: "g1",
        min_safe_revision: includeSecondAndThird ? 140 : 136,
        max_revision: includeSecondAndThird ? 140 : 136,
        roles: {
          "lead_plektra-djbclark": { owner: { host: "h1", server: "s1", agent: "ag_1" }, state: "active", ownership_epoch: 1, controller: true, wake: true },
          ...(includeSecondAndThird ? {
            lead_paseo: { owner: { host: "h1", server: "s1", agent: "ag_2" }, state: "active", ownership_epoch: 1, controller: true, wake: true },
            "lead_paseo-plugins": { owner: { host: "h1", server: "s1", agent: "ag_3" }, state: "active", ownership_epoch: 1, controller: true, wake: true },
          } : {}),
        },
        aliases: {
          ag_1: "lead_plektra-djbclark",
          ...(includeSecondAndThird ? { ag_2: "lead_paseo", ag_3: "lead_paseo-plugins" } : {}),
        },
        assignments: {},
        claims: {},
      };
    },
  };
  const d1 = new CoordDaemon({ configPath: cfgPath, releaseId: "r-rs1" });
  daemons.push(d1);
  d1.core = mockCore1;
  d1.connected = true;
  d1._scheduleRegistrySync(5);
  while (!releaseFirstExport) await new Promise(r => setTimeout(r, 10));

  // Mutate backing state & queue two more syncs while pass 1 is still in flight.
  includeSecondAndThird = true;
  d1._scheduleRegistrySync(5);
  d1._scheduleRegistrySync(5);
  assert.equal(d1.registrySyncDirty, true);
  assert.equal(d1._hasPendingRoleWork(), true);
  releaseFirstExport();

  const waitUntil = Date.now() + 3000;
  while (Date.now() < waitUntil && (projCount < 2 || d1._registrySyncPromise || d1.registrySyncDirty)) {
    await new Promise(r => setTimeout(r, 15));
  }
  assert.equal(projCount, 2, "must re-run registry sync once after in-flight pass");
  assert.equal(Object.keys(d1.cfg.roles).length, 3);
  assert.equal(d1.cfg.aliases.ag_2, "lead_paseo");
  assert.equal(d1.cfg.aliases.ag_3, "lead_paseo-plugins");
  const diskReg1 = readEnrolledRegistry(stateDir, "g1");
  assert.equal(diskReg1.roles.lead_paseo.state, "active");
  assert.equal(diskReg1.roles["lead_paseo-plugins"].state, "active");

  // 2. Heartbeat catch-up (delta <= 25) sees alias/assignment/claim subjects and triggers registry sync.
  d1.lastObservedSeq = 140;
  let heartbeatSynced = false;
  mockCore1.manager = {
    streams: {
      async info() { return { created: "t0", state: { last_seq: 141 } }; },
      async getMessage(_s, { seq }) {
        if (seq === 141) return { subject: "ade.v1.alias.ag_4", data: Buffer.from("{}"), seq };
        return null;
      },
    },
  };
  mockCore1.exportRegistryProjection = async () => {
    heartbeatSynced = true;
    return {
      generation: "g1",
      min_safe_revision: 141,
      max_revision: 141,
      roles: { ...diskReg1.roles },
      aliases: { ...diskReg1.aliases },
      assignments: {},
      claims: {},
    };
  };
  await d1._heartbeat();
  const hbDeadline = Date.now() + 3000;
  while (Date.now() < hbDeadline && (!heartbeatSynced || d1._registrySyncPromise)) {
    await new Promise(r => setTimeout(r, 15));
  }
  assert.equal(heartbeatSynced, true, "heartbeat delta <= 25 must trigger registry sync for alias subject");

  // 3. Stale syncEnrolledRegistry export vs concurrent syncRegistryAfterCommand must never clobber newer write.
  const stateDir2 = join(dir, "st2");
  await mkdir(stateDir2, { recursive: true, mode: 0o700 });
  let slowAttempt = 0;
  let releaseSlowExport = null;
  const raceCore = {
    generation: "g1",
    async exportRegistryProjection() {
      slowAttempt++;
      if (slowAttempt === 1) {
        await new Promise(resolve => { releaseSlowExport = resolve; });
        return {
          generation: "g1",
          min_safe_revision: 10,
          max_revision: 10,
          roles: { r1: { owner: { host: "h1", server: "s1", agent: "a1" }, state: "active", ownership_epoch: 1 } },
          aliases: { a1: "r1" },
          assignments: {},
          claims: {},
        };
      }
      return {
        generation: "g1",
        min_safe_revision: 13,
        max_revision: 13,
        roles: {
          r1: { owner: { host: "h1", server: "s1", agent: "a1" }, state: "active", ownership_epoch: 1 },
          r2: { owner: { host: "h1", server: "s1", agent: "a2" }, state: "active", ownership_epoch: 1 },
        },
        aliases: { a1: "r1", a2: "r2" },
        assignments: {},
        claims: {},
      };
    },
  };
  const syncPromise = syncEnrolledRegistry(raceCore, stateDir2);
  while (!releaseSlowExport) await new Promise(r => setTimeout(r, 10));
  syncRegistryAfterCommand(stateDir2, "g1", "role enroll", {
    role: { record: { role_id: "r2", owner: { host: "h1", server: "s1", agent: "a2" }, state: "active", ownership_epoch: 1 }, revision: 12 },
    alias: { record: { agent_id: "a2", role_id: "r2", revoked: false }, revision: 13 },
  });
  releaseSlowExport();
  const res2 = await syncPromise;
  assert.equal(slowAttempt, 2, "stale projection must retry instead of overwriting newer command revision");
  assert.equal(res2.roles.r2.state, "active");
  assert.equal(res2.max_revision, 13);
  assert.equal(readEnrolledRegistry(stateDir2, "g1").roles.r2.state, "active");

  // Always-stale export across 3 attempts returns { stale: true } without overwriting newer on-disk registry.
  const alwaysStaleCore = {
    generation: "g1",
    async exportRegistryProjection() {
      return { generation: "g1", min_safe_revision: 5, max_revision: 5, roles: {}, aliases: {}, assignments: {}, claims: {} };
    },
  };
  const staleRes = await syncEnrolledRegistry(alwaysStaleCore, stateDir2);
  assert.equal(staleRes.stale, true);
  assert.equal(readEnrolledRegistry(stateDir2, "g1").roles.r2.state, "active");

  // 4. Coordination.exportRegistryProjection backfills missing referenced roles and retries torn subject maps.
  let scanPhase = 0;
  const tornMgr = {
    streams: {
      async info(_s, opts = {}) {
        const f = opts?.subjects_filter;
        if (!f) return { state: { last_seq: scanPhase === 0 ? 10 : 12 } };
        if (f === "ade.v1.role.>") return { state: { subjects: scanPhase < 1 ? { "ade.v1.role.r1": 1 } : { "ade.v1.role.r1": 1, "ade.v1.role.r2": 1 } } };
        if (f === "ade.v1.alias.>") {
          scanPhase = 1; // concurrent role + alias commit landed between roleMap and aliasMap
          return { state: { subjects: { "ade.v1.alias.a1": 1, "ade.v1.alias.a2": 1 } } };
        }
        return { state: { subjects: {} } };
      },
      async getMessage(_s, { last_by_subj }) {
        if (last_by_subj === "ade.v1.role.r1") return { seq: 10, data: Buffer.from(JSON.stringify({ generation: "g1", role_id: "r1", owner: { host: "h1", server: "s1", agent: "a1" }, state: "active", ownership_epoch: 1 })) };
        if (last_by_subj === "ade.v1.role.r2") return { seq: 11, data: Buffer.from(JSON.stringify({ generation: "g1", role_id: "r2", owner: { host: "h1", server: "s1", agent: "a2" }, state: "active", ownership_epoch: 1 })) };
        if (last_by_subj === "ade.v1.alias.a1") return { seq: 10, data: Buffer.from(JSON.stringify({ generation: "g1", agent_id: "a1", role_id: "r1", revoked: false })) };
        if (last_by_subj === "ade.v1.alias.a2") return { seq: 12, data: Buffer.from(JSON.stringify({ generation: "g1", agent_id: "a2", role_id: "r2", revoked: false })) };
        return null;
      },
    },
  };
  const coordTorn = new Coordination({ info: { version: "2.14.4" }, options: {} }, tornMgr, "g1");
  const projTorn = await coordTorn.exportRegistryProjection();
  assert.equal(projTorn.roles.r2.owner.agent, "a2");
  assert.equal(projTorn.aliases.a2, "r2");
  assert.equal(projTorn.min_safe_revision, 12);
  assert.equal(projTorn.max_revision, 12);

  // 5. M4: Backfill runs even when roleMap omits r2 across all 3 attempts (landing on attempt 2 via claimMap drift).
  let claimCalls = 0;
  const finalBackfillMgr = {
    streams: {
      async info(_s, opts = {}) {
        const f = opts?.subjects_filter;
        if (!f) return { state: { last_seq: 20 } };
        if (f === "ade.v1.role.>") return { state: { subjects: { "ade.v1.role.r1": 1 } } };
        if (f === "ade.v1.alias.>") return { state: { subjects: { "ade.v1.alias.a1": 1, "ade.v1.alias.a2": 1 } } };
        if (f === "ade.v1.claim.>") {
          claimCalls++;
          // Initial scans (calls 1, 3) see {}, end-checks (calls 2, 4) see {c0} -> forces attempt 2 (call 5) without changing roleMap.
          if (claimCalls === 2 || claimCalls === 4) return { state: { subjects: { "ade.v1.claim.c0": 1 } } };
          return { state: { subjects: {} } };
        }
        return { state: { subjects: {} } };
      },
      async getMessage(_s, { last_by_subj }) {
        if (last_by_subj === "ade.v1.role.r1") return { seq: 19, data: Buffer.from(JSON.stringify({ generation: "g1", role_id: "r1", owner: { host: "h1", server: "s1", agent: "a1" }, state: "active", ownership_epoch: 1 })) };
        if (last_by_subj === "ade.v1.role.r2") return { seq: 20, data: Buffer.from(JSON.stringify({ generation: "g1", role_id: "r2", owner: { host: "h1", server: "s1", agent: "a2" }, state: "active", ownership_epoch: 1 })) };
        if (last_by_subj === "ade.v1.alias.a1") return { seq: 19, data: Buffer.from(JSON.stringify({ generation: "g1", agent_id: "a1", role_id: "r1", revoked: false })) };
        if (last_by_subj === "ade.v1.alias.a2") return { seq: 20, data: Buffer.from(JSON.stringify({ generation: "g1", agent_id: "a2", role_id: "r2", revoked: false })) };
        return null;
      },
    },
  };
  const coordBackfill = new Coordination({ info: { version: "2.14.4" }, options: {} }, finalBackfillMgr, "g1");
  const projBackfill = await coordBackfill.exportRegistryProjection();
  assert.equal(claimCalls, 5, "must land on final attempt 2 after two subject-map stability retries");
  assert.equal(projBackfill.roles.r2?.owner?.agent, "a2", "final attempt 2 must still backfill referenced role missing from roleMap");
  assert.equal(projBackfill.aliases.a2, "r2");
});

test("Registry sync backoff unblocks upgrade/cursor, filters orphans via staticCfg, and marks dirty on role update-policy", async t => {
  const { symlink } = await import("node:fs/promises");
  const dir = await mkdtemp(join(tmpdir(), "ade-regsync-r2-"));
  await chmod(dir, 0o700);
  const daemons = [];
  t.after(async () => {
    for (const d of daemons) {
      try { await d.shutdown(); } catch {}
    }
    await rm(dir, { recursive: true, force: true });
  });

  // 1. M9: sanitizeProjectionForStaticConfig drops orphan alias, assignment, and claim when staticCfg lacks the target role.
  const orphanState = join(dir, "st-orphan");
  await mkdir(orphanState, { recursive: true, mode: 0o700 });
  const staticCfg = {
    roles: { static_r: { owner: { host: "h1", server: "s1", agent: "ag_static" }, state: "active", ownership_epoch: 1 } },
    aliases: {},
    assignments: {},
    claims: {},
  };
  const orphanCore = {
    generation: "g1",
    async exportRegistryProjection() {
      return {
        generation: "g1",
        min_safe_revision: 30,
        max_revision: 30,
        roles: {},
        aliases: { ag_static: "static_r", ag_orphan: "orphan_r" },
        assignments: {
          w_static: { recipient_role: "static_r", message_id: "m1", assignment_revision: 28, ownership_epoch: 1 },
          w_orphan: { recipient_role: "orphan_r", message_id: "m2", assignment_revision: 29, ownership_epoch: 1 },
        },
        claims: { c_orphan: { role_id: "orphan_r", resources: [] } },
      };
    },
  };
  const sanitized = await syncEnrolledRegistry(orphanCore, orphanState, staticCfg);
  assert.equal(sanitized.aliases.ag_static, "static_r");
  assert.equal(Object.hasOwn(sanitized.aliases, "ag_orphan"), false);
  assert.equal(sanitized.assignments.w_static.recipient_role, "static_r");
  assert.equal(Object.hasOwn(sanitized.assignments, "w_orphan"), false);
  assert.equal(Object.hasOwn(sanitized.claims, "c_orphan"), false);
  const diskOrphan = readEnrolledRegistry(orphanState, "g1");
  assert.equal(Object.hasOwn(diskOrphan.aliases, "ag_orphan"), false);
  assert.equal(Object.hasOwn(diskOrphan.assignments, "w_orphan"), false);

  // Without static configuration, projection cannot distinguish an orphan
  // from a valid reference to a statically enrolled role.
  const unsanitized = await syncEnrolledRegistry(orphanCore, orphanState, null);
  assert.equal(unsanitized.aliases.ag_orphan, "orphan_r");
  assert.equal(readEnrolledRegistry(orphanState, "g1").aliases.ag_orphan, "orphan_r");

  // 2. M7: handleCommand("role update-policy") during in-flight _registrySyncPromise sets registrySyncDirty = true immediately.
  const cmdState = join(dir, "st-cmd");
  await mkdir(cmdState, { recursive: true, mode: 0o700 });
  const cmdManifest = join(dir, "gen-cmd.json");
  const cmdCfgPath = join(dir, "cfg-cmd.json");
  await writeFile(cmdManifest, JSON.stringify({ generation: "g1", reconciled: true }), { mode: 0o600 });
  await writeFile(cmdCfgPath, JSON.stringify({
    generation: "g1",
    generation_manifest: cmdManifest,
    state_dir: cmdState,
    identity: { host: "h1", server: "s1" },
    broker_url: "nats://127.0.0.1:4222",
    credential_boundary: "/usr/bin/true",
    roles: {},
    claims: {},
    aliases: {},
    assignments: {},
  }), { mode: 0o600 });

  let cmdProjCalls = 0;
  let releaseCmdSync = null;
  const cmdCore = {
    generation: "g1",
    manager: { streams: { async info() { return { created: "t0", state: { last_seq: 0 } }; } } },
    async updateRolePolicy(snapshot, patch) {
      return {
        record: { ...snapshot.record, controller: Boolean(patch.controller), ownership_epoch: 1 },
        revision: 20,
      };
    },
    async exportRegistryProjection() {
      cmdProjCalls++;
      if (cmdProjCalls === 1) {
        await new Promise(resolve => { releaseCmdSync = resolve; });
      }
      return {
        generation: "g1",
        min_safe_revision: 20,
        max_revision: 20,
        roles: { r_up: { owner: { host: "h1", server: "s1", agent: "ag_u" }, state: "active", ownership_epoch: 1, controller: false } },
        aliases: { ag_u: "r_up" },
        assignments: {},
        claims: {},
      };
    },
  };
  const dCmd = new CoordDaemon({ configPath: cmdCfgPath, releaseId: "r-cmd" });
  daemons.push(dCmd);
  dCmd.core = cmdCore;
  dCmd.connected = true;
  dCmd.delivery = {};
  dCmd.artifacts = {};
  dCmd.localState = {};
  dCmd._scheduleRegistrySync(5);
  while (!releaseCmdSync) await new Promise(r => setTimeout(r, 10));
  assert.equal(dCmd.registrySyncDirty, false, "in-flight pass should have cleared registrySyncDirty");

  await dCmd.handleCommand("role update-policy", {
    generation: "g1",
    snapshot: {
      record: { role_id: "r_up", owner: { host: "h1", server: "s1", agent: "ag_u" }, state: "active", ownership_epoch: 1, controller: true },
      revision: 19,
    },
    controller: false,
  });
  assert.equal(dCmd.registrySyncDirty, true, "M7: role update-policy during in-flight sync must set registrySyncDirty immediately");
  releaseCmdSync();
  const cmdDeadline = Date.now() + 3000;
  while (Date.now() < cmdDeadline && (cmdProjCalls < 2 || dCmd._registrySyncPromise || dCmd.registrySyncDirty)) {
    await new Promise(r => setTimeout(r, 15));
  }
  assert.equal(cmdProjCalls, 2, "queued dirty pass must drain cleanly after command mutation");
  assert.equal(dCmd.cfg.roles.r_up.controller, false);

  // 3. Finding I + M8 + M10: throwing/stale sync backs off exponentially, keeps _hasPendingRoleWork() === false so flushCursor & upgrade exit 76 run unblocked, and recovery resets failures.
  const errState = join(dir, "st-err");
  await mkdir(errState, { recursive: true, mode: 0o700 });
  // Seed newer on-disk registry max_revision = 50 so stale export triggers { stale: true } in M10 phase.
  syncRegistryAfterCommand(errState, "g1", "role enroll", {
    role: { record: { role_id: "r_seed", owner: { host: "h1", server: "s1", agent: "ag_seed" }, state: "active", ownership_epoch: 1 }, revision: 50 },
    alias: { record: { agent_id: "ag_seed", role_id: "r_seed", revoked: false }, revision: 50 },
  });
  const errManifest = join(dir, "gen-err.json");
  const errCfgPath = join(dir, "cfg-err.json");
  await writeFile(errManifest, JSON.stringify({ generation: "g1", reconciled: true }), { mode: 0o600 });
  await writeFile(errCfgPath, JSON.stringify({
    generation: "g1",
    generation_manifest: errManifest,
    state_dir: errState,
    identity: { host: "h1", server: "s1" },
    broker_url: "nats://127.0.0.1:4222",
    credential_boundary: "/usr/bin/true",
    roles: {},
    claims: {},
    aliases: {},
    assignments: {},
  }), { mode: 0o600 });

  const installRoot = join(dir, "coord-install");
  const relA = join(installRoot, "releases/aaa");
  const relB = join(installRoot, "releases/bbb");
  await mkdir(relA, { recursive: true });
  await mkdir(relB, { recursive: true });
  await writeFile(join(relA, "ade-runtime-build.json"), JSON.stringify({ source_head: "sha-a" }));
  await writeFile(join(relB, "ade-runtime-build.json"), JSON.stringify({ source_head: "sha-b" }));

  let syncMode = "throw";
  const attemptModes = [];
  const scheduledDelays = [];
  const upgradeCodes = [];
  const dErr = new CoordDaemon({
    configPath: errCfgPath,
    releaseId: "sha-a",
    deps: {
      registrySyncBackoffMs: [40, 120, 240],
      onUpgradeExit: code => upgradeCodes.push(code),
    },
  });
  daemons.push(dErr);
  const scheduleRegistrySync = dErr._scheduleRegistrySync.bind(dErr);
  dErr._scheduleRegistrySync = delay => {
    scheduledDelays.push(delay);
    scheduleRegistrySync(delay);
  };
  dErr.runtimeRoot = relA;
  dErr.connected = true;
  dErr.lastObservedSeq = 4;
  dErr.core = {
    generation: "g1",
    manager: {
      streams: {
        async info() { return { created: "t0", state: { last_seq: 5 } }; },
        async getMessage(_s, { seq }) { return { subject: "ade.v1.receipt.r_seed.m1.processed", data: Buffer.from("{}"), seq }; },
      },
    },
    async exportRegistryProjection() {
      attemptModes.push(syncMode);
      if (syncMode === "throw") throw new Error("transient export failure");
      if (syncMode === "stale") {
        return { generation: "g1", min_safe_revision: 10, max_revision: 10, roles: {}, aliases: {}, assignments: {}, claims: {} };
      }
      return {
        generation: "g1",
        min_safe_revision: 60,
        max_revision: 60,
        roles: {
          r_seed: { owner: { host: "h1", server: "s1", agent: "ag_seed" }, state: "active", ownership_epoch: 1 },
          r_rec: { owner: { host: "h1", server: "s1", agent: "ag_rec" }, state: "active", ownership_epoch: 1 },
        },
        aliases: { ag_seed: "r_seed", ag_rec: "r_rec" },
        assignments: {},
        claims: {},
      };
    },
  };

  dErr._scheduleRegistrySync(5);
  const errWait = Date.now() + 3000;
  while (Date.now() < errWait && (dErr.registrySyncFailures < 2 || dErr._registrySyncPromise)) {
    await new Promise(r => setTimeout(r, 10));
  }
  assert.ok(dErr.registrySyncFailures >= 2, "M8: throwing exportRegistryProjection must increment registrySyncFailures");
  assert.equal(dErr._hasPendingRoleWork(), false, "Finding I: backoff must not hold _hasPendingRoleWork() true");

  // Trigger M10 stale mode for next retry, then observe recovery.
  const preStaleAttempts = attemptModes.length;
  syncMode = "stale";
  while (Date.now() < errWait && (!attemptModes.includes("stale") || dErr._registrySyncPromise)) {
    await new Promise(r => setTimeout(r, 10));
  }
  assert.ok(dErr.registrySyncFailures > preStaleAttempts, "M10: res.stale must increment registrySyncFailures and schedule backoff");
  assert.equal(dErr._hasPendingRoleWork(), false, "M10: stale backoff must keep _hasPendingRoleWork() false");
  assert.deepEqual(scheduledDelays, [5, 40, 120, 240], "each consecutive failure must increase the retry delay");

  // Recover -> resets registrySyncFailures to 0 and converges r_rec.
  syncMode = "ok";
  while (Date.now() < errWait && (dErr.registrySyncDirty || dErr._registrySyncPromise || dErr.registrySyncTimer)) {
    await new Promise(r => setTimeout(r, 10));
  }
  assert.equal(dErr.registrySyncFailures, 0, "clean recovery must reset registrySyncFailures to 0");
  assert.equal(dErr.cfg.roles.r_rec.state, "active");

  // A failed static config read must leave the pass dirty so restoring the
  // file lets the next pass converge without another dirty trigger.
  const validConfig = await readFile(errCfgPath);
  const beforeBadConfig = attemptModes.length;
  await writeFile(errCfgPath, "invalid JSON");
  dErr.registrySyncDirty = true;
  await dErr._runRegistrySyncLoop();
  assert.equal(dErr.registrySyncDirty, true);
  assert.equal(dErr.registrySyncFailures, 1);
  assert.equal(attemptModes.length, beforeBadConfig);
  await writeFile(errCfgPath, validConfig);
  await dErr._runRegistrySyncLoop();
  assert.equal(dErr.registrySyncDirty, false);
  assert.equal(dErr.registrySyncFailures, 0);
  assert.equal(attemptModes.length, beforeBadConfig + 1);

  // Re-enter backoff with persistent throws and prove flushCursor + onUpgradeExit(76) are NOT blocked by backoff.
  syncMode = "throw";
  dErr._scheduleRegistrySync(5);
  const failAgainWait = Date.now() + 2000;
  while (Date.now() < failAgainWait && (dErr.registrySyncFailures < 1 || dErr._registrySyncPromise)) {
    await new Promise(r => setTimeout(r, 10));
  }
  assert.equal(dErr.registrySyncFailures, 1);
  assert.equal(dErr._hasPendingRoleWork(), false);
  await symlink(relB, join(installRoot, "current"));
  await dErr._heartbeat();
  assert.equal(dErr.cursorDirty, false, "Finding I: flushCursor must persist during registry sync backoff");
  assert.deepEqual(upgradeCodes, [76], "Finding I: onUpgradeExit(76) must run unblocked during registry sync backoff");
});

test("wake subprocess timeout escalates to SIGKILL and audits TIMEOUT", { timeout: 3000 }, async t => {
  const dir = await mkdtemp(join(tmpdir(), "ade-wake-timeout-"));
  let daemon;
  t.after(async () => {
    await daemon?.shutdown();
    await rm(dir, { recursive: true, force: true });
  });
  const configPath = join(dir, "config.json");
  const manifestPath = join(dir, "generation.json");
  await writeFile(manifestPath, JSON.stringify({ generation: "g1", reconciled: true }), { mode: 0o600 });
  await writeFile(configPath, JSON.stringify({
    generation: "g1",
    generation_manifest: manifestPath,
    state_dir: dir,
    identity: { host: "h1", server: "s1" },
    broker_url: "nats://127.0.0.1:4222",
    roles: {},
    claims: {},
    aliases: {},
    assignments: {},
  }), { mode: 0o600 });
  const child = new EventEmitter();
  child.pid = 42424;
  child.stdout = Object.assign(new EventEmitter(), { destroy() {} });
  const signals = [];
  t.mock.method(process, "kill", (pid, signal) => {
    signals.push([pid, signal]);
    if (signal === "SIGKILL") queueMicrotask(() => child.emit("close", null, signal));
    return true;
  });
  daemon = new CoordDaemon({
    configPath,
    deps: { spawn: () => child, wakeTimeoutMs: 5, killGraceMs: 5 },
  });
  // The fake child owns no active handles. Keep the unref'd kill timers alive.
  const keepAlive = setTimeout(() => {}, 2000);
  t.after(() => clearTimeout(keepAlive));
  await daemon._runWakeProcess("r_timeout");
  assert.deepEqual(signals, [[-child.pid, "SIGTERM"], [-child.pid, "SIGKILL"]]);
  const audit = JSON.parse((await readFile(join(dir, "daemon-audit.jsonl"), "utf8")).trim());
  assert.equal(audit.outcome, "error:TIMEOUT");
  assert.equal(daemon.stats().wake_errors, 1);
  assert.equal(daemon.wakeInFlight.has("r_timeout"), false);
});

function createInMemoryCoordination(generation = "g1") {
  let nextSeq = 1;
  const store = new Map();
  const putSubj = (subj, dataObj, expectSeq) => {
    const history = store.get(subj) ?? [];
    const curRev = history.length ? history[history.length - 1].seq : 0;
    if (expectSeq !== undefined && Number(expectSeq) !== curRev) {
      const err = new Error("wrong last sequence");
      err.api_error = { err_code: 10071 };
      throw err;
    }
    const seq = nextSeq++;
    history.push({ seq, subject: subj, data: Buffer.from(JSON.stringify(dataObj)) });
    store.set(subj, history);
    return { seq };
  };
  const fakeManager = {
    streams: {
      async info(_s, opts = {}) {
        const filter = opts?.subjects_filter;
        const subjects = {};
        const re = filter ? new RegExp("^" + filter.replace(/\./g, "\\.").replace(/\*/g, "[^.]+").replace(/>$/g, ".*") + "$") : null;
        for (const [subj, hist] of store.entries()) if (!re || re.test(subj)) subjects[subj] = hist.length;
        return { created: "t0", config: {}, state: { subjects, last_seq: nextSeq - 1 } };
      },
      async getMessage(_s, { last_by_subj }) {
        const h = store.get(last_by_subj);
        return h?.length ? h[h.length - 1] : null;
      },
    },
  };
  const fakeJs = {
    async publish(subj, bytes, opts = {}) {
      return putSubj(subj, JSON.parse(Buffer.from(bytes).toString("utf8")), opts?.expect?.lastSubjectSequence);
    },
    async startBatch(firstSubj, firstBytes, { headers: fh } = {}) {
      const queued = [{ subj: firstSubj, obj: JSON.parse(Buffer.from(firstBytes).toString("utf8")), checkSubj: fh?.get("Nats-Expected-Last-Subject-Sequence-Subject") || firstSubj, expectSeq: fh?.get("Nats-Expected-Last-Subject-Sequence") }];
      return {
        add(subj, bytes, { headers: ah } = {}) {
          queued.push({ subj, obj: JSON.parse(Buffer.from(bytes).toString("utf8")), checkSubj: ah?.get("Nats-Expected-Last-Subject-Sequence-Subject") || subj, expectSeq: ah?.get("Nats-Expected-Last-Subject-Sequence") });
        },
        async commit(lastSubj, lastBytes, { headers: ch } = {}) {
          queued.push({ subj: lastSubj, obj: JSON.parse(Buffer.from(lastBytes).toString("utf8")), checkSubj: ch?.get("Nats-Expected-Last-Subject-Sequence-Subject") || lastSubj, expectSeq: ch?.get("Nats-Expected-Last-Subject-Sequence") });
          for (const item of queued) {
            if (item.expectSeq !== undefined && item.expectSeq !== "") {
              const cur = store.get(item.checkSubj);
              if (Number(item.expectSeq) !== (cur?.length ? cur[cur.length - 1].seq : 0)) {
                const err = new Error("mismatch");
                err.api_error = { err_code: 10071 };
                throw err;
              }
            }
          }
          let ack = null;
          for (const item of queued) ack = putSubj(item.subj, item.obj);
          return ack;
        },
      };
    },
  };
  const core = new Coordination({ info: { version: "2.14.4" }, options: {} }, fakeManager, generation);
  core.js = fakeJs;
  return core;
}

test("assignment rounds enumerates exact worker bindings and rejects a missing round", async () => {
  const core = createInMemoryCoordination();
  const role = await core.createRole({
    role_id: "r", owner: { host: "h", server: "s", agent: "lead" },
    generation: "g1", ownership_epoch: 1, state: "active",
  });
  const worker_id = "worker";
  const request = { worker_id };
  const lookup = () => executeOnlineCommand({ core }, "assignment rounds", request);
  assert.deepEqual(await lookup(), []);
  const initial = await core.bindAssignment(role, { worker_id, message_id: "m1" });
  await core.bindAssignment(role, { worker_id: "other", message_id: "other1" });
  const round = await core.bindAssignment(role, {
    worker_id, message_id: "m2", new_round: true, actor: "lead",
  });
  assert.deepEqual(await lookup(), [initial, round]);

  const read = core.read.bind(core);
  core.read = async subj => subj === "ade.v1.assignment_round.r.worker.m2" ? null : read(subj);
  await assert.rejects(lookup, { code: "UNKNOWN" });
  core.read = read;

  const revoked = await core.bindAssignment(role, { worker_id, message_id: "m1", revoked: true });
  assert.deepEqual(await lookup(), [revoked]);
  const reEnrolled = await core.bindAssignment(role, { worker_id, message_id: "m3" });
  assert.deepEqual(await lookup(), [reEnrolled]);
});


test("inbox pull quarantines poison reports with unsafe payload.sender instead of throwing INVALID", async t => {
  const dir = await mkdtemp(join(tmpdir(), "ade-poison-pull-"));
  const stateDir = join(dir, "state");
  await mkdir(stateDir, { mode: 0o700 });
  const localState = new LocalState(stateDir);
  const cursorStore = new DaemonCursorStore(stateDir);
  t.after(async () => {
    cursorStore.close();
    localState.close();
    await rm(dir, { recursive: true, force: true });
  });

  const core = createInMemoryCoordination("g1");
  const fakeArtifacts = { async readArtifact() { return new Uint8Array(); } };
  const delivery = new Delivery(core, localState, fakeArtifacts);
  const staticCfg = {
    generation: "g1",
    state_dir: stateDir,
    identity: { host: "h1", server: "s1" },
    roles: { r_poison: { controller: true } },
    claims: {},
    aliases: {},
    assignments: {},
  };

  const enrolled = await core.enrollRole({
    role_id: "r_poison",
    owner: { host: "h1", server: "s1", agent: "lead_poison" },
    controller: true,
  });
  await core.bindAssignment(enrolled.role, { worker_id: "w_good", message_id: "m_good" });

  // Publish poison reports with unsafe payload.sender and a safe-but-unassigned sender BEFORE a valid report.
  for (const [msgId, badSender] of [
    ["m_dot", "a.b"],
    ["m_space", "bad worker"],
    ["m_obj", { nested: true }],
    ["m_unassigned", "w_unassigned"],
  ]) {
    await core.publishReport({
      role_id: "r_poison",
      message_id: msgId,
      producer_assignment: { recipient_role: "r_poison", message_id: msgId },
      payload: { sender: badSender, status: "DONE" },
    });
  }
  await core.publishReport({
    role_id: "r_poison",
    message_id: "m_good",
    producer_assignment: { recipient_role: "r_poison", message_id: "m_good" },
    payload: { sender: "w_good", status: "DONE" },
  });

  const roleSnap = await core.getRole("r_poison");
  const auth = { owner: roleSnap.record.owner, ownership_epoch: 1, generation: "g1", revision: roleSnap.revision };
  const pulled = await executeOnlineCommand(
    { core, delivery, artifacts: fakeArtifacts, localState, stateDir, staticCfg, cursorStore },
    "inbox pull",
    { snapshot: roleSnap, authority: auth },
  );

  assert.deepEqual(pulled.messages.map(m => m.record.report.message_id), ["m_good"]);
  assert.deepEqual(
    pulled.quarantined.map(q => ({ message_id: q.message_id, sender: q.sender, reason: q.reason })),
    [
      { message_id: "m_dot", sender: null, reason: "REPORT_ASSIGNMENT_MISMATCH" },
      { message_id: "m_space", sender: null, reason: "REPORT_ASSIGNMENT_MISMATCH" },
      { message_id: "m_obj", sender: null, reason: "REPORT_ASSIGNMENT_MISMATCH" },
      { message_id: "m_unassigned", sender: "w_unassigned", reason: "REPORT_ASSIGNMENT_MISMATCH" },
    ],
  );
  for (const msgId of ["m_dot", "m_space", "m_obj", "m_unassigned"]) {
    assert.equal(cursorStore.isQuarantined("r_poison", msgId), true);
    assert.equal(await core.receiptStatus("r_poison", msgId, "ADE-inbox-recorded"), null);
  }
  assert.ok(await core.receiptStatus("r_poison", "m_good", "ADE-inbox-recorded"));

  // Subsequent inbox pull skips already-quarantined poison reports without throwing.
  const pulledAgain = await executeOnlineCommand(
    { core, delivery, artifacts: fakeArtifacts, localState, stateDir, staticCfg, cursorStore },
    "inbox pull",
    { snapshot: roleSnap, authority: auth, dry_run: true },
  );
  assert.deepEqual(pulledAgain.messages.map(m => m.record.report.message_id), ["m_good"]);
  assert.deepEqual(
    pulledAgain.quarantined.map(q => ({ message_id: q.message_id, reason: q.reason })),
    [
      { message_id: "m_dot", reason: "QUARANTINED" },
      { message_id: "m_space", reason: "QUARANTINED" },
      { message_id: "m_obj", reason: "QUARANTINED" },
      { message_id: "m_unassigned", reason: "QUARANTINED" },
    ],
  );

  // Defense-in-depth: INVALID thrown by core.getAssignment quarantines; transient UNKNOWN propagates without quarantining.
  await core.publishReport({
    role_id: "r_poison",
    message_id: "m_get_invalid",
    producer_assignment: { recipient_role: "r_poison", message_id: "m_get_invalid" },
    payload: { sender: "w_inv", status: "DONE" },
  });
  await core.publishReport({
    role_id: "r_poison",
    message_id: "m_get_transient",
    producer_assignment: { recipient_role: "r_poison", message_id: "m_get_transient" },
    payload: { sender: "w_tmp", status: "DONE" },
  });
  const origGetAssignment = core.getAssignment.bind(core);
  core.getAssignment = async (role, worker, opts) => {
    if (worker === "w_inv") throw new CoordError("INVALID", "synthetic invalid");
    if (worker === "w_tmp") throw new CoordError("UNKNOWN", "synthetic transient");
    return origGetAssignment(role, worker, opts);
  };
  await assert.rejects(
    executeOnlineCommand(
      { core, delivery, artifacts: fakeArtifacts, localState, stateDir, staticCfg, cursorStore },
      "inbox pull",
      { snapshot: roleSnap, authority: auth, dry_run: true },
    ),
    { code: "UNKNOWN" },
  );
  assert.equal(cursorStore.isQuarantined("r_poison", "m_get_invalid"), true);
  assert.equal(cursorStore.isQuarantined("r_poison", "m_get_transient"), false);
});

test("CoordDaemon._processRoleInbox quarantines poison reports with unsafe payload.sender without wedging role intake", async t => {
  const dir = await mkdtemp(join(tmpdir(), "ade-daemon-poison-"));
  const stateDir = join(dir, "state");
  await mkdir(stateDir, { mode: 0o700 });
  const manifestPath = join(dir, "generation.json");
  const configPath = join(dir, "config.json");
  await writeFile(manifestPath, JSON.stringify({ generation: "g1", reconciled: true }), { mode: 0o600 });
  await writeFile(configPath, JSON.stringify({
    generation: "g1",
    generation_manifest: manifestPath,
    state_dir: stateDir,
    identity: { host: "h1", server: "s1" },
    broker_url: "nats://127.0.0.1:4222",
    roles: { r_daemon_poison: { controller: true, wake: false } },
    claims: {},
    aliases: {},
    assignments: {},
  }), { mode: 0o600 });

  const core = createInMemoryCoordination("g1");
  const fakeArtifacts = { async readArtifact() { return new Uint8Array(); } };
  const daemon = new CoordDaemon({ configPath });
  const localState = new LocalState(stateDir);
  t.after(async () => {
    await daemon.shutdown();
    localState.close();
    await rm(dir, { recursive: true, force: true });
  });
  daemon.core = core;
  daemon.delivery = new Delivery(core, localState, fakeArtifacts);

  const enrolled = await core.enrollRole({
    role_id: "r_daemon_poison",
    owner: { host: "h1", server: "s1", agent: "lead_daemon" },
    controller: true,
  });
  await core.bindAssignment(enrolled.role, { worker_id: "w_good", message_id: "m_good" });

  for (const [msgId, badSender] of [
    ["m_dot", "a.b"],
    ["m_space", "bad worker"],
    ["m_arr", ["x"]],
  ]) {
    await core.publishReport({
      role_id: "r_daemon_poison",
      message_id: msgId,
      producer_assignment: { recipient_role: "r_daemon_poison", message_id: msgId },
      payload: { sender: badSender, status: "DONE" },
    });
  }
  await core.publishReport({
    role_id: "r_daemon_poison",
    message_id: "m_good",
    producer_assignment: { recipient_role: "r_daemon_poison", message_id: "m_good" },
    payload: { sender: "w_good", status: "DONE" },
  });

  const res = await daemon._processRoleInbox("r_daemon_poison");
  assert.deepEqual(res, { role_id: "r_daemon_poison", recorded: 1 });

  for (const msgId of ["m_dot", "m_space", "m_arr"]) {
    assert.equal(daemon.cursorStore.isQuarantined("r_daemon_poison", msgId), true);
    assert.equal(await core.receiptStatus("r_daemon_poison", msgId, "ADE-inbox-recorded"), null);
  }
  assert.ok(await core.receiptStatus("r_daemon_poison", "m_good", "ADE-inbox-recorded"));

  const auditLines = (await readFile(join(stateDir, "daemon-audit.jsonl"), "utf8"))
    .trim()
    .split("\n")
    .map(line => JSON.parse(line));
  assert.deepEqual(
    auditLines.map(entry => ({ message_id: entry.message_id, outcome: entry.outcome })),
    [
      { message_id: "m_dot", outcome: "quarantined:REPORT_ASSIGNMENT_MISMATCH" },
      { message_id: "m_space", outcome: "quarantined:REPORT_ASSIGNMENT_MISMATCH" },
      { message_id: "m_arr", outcome: "quarantined:REPORT_ASSIGNMENT_MISMATCH" },
    ],
  );

  // Defense-in-depth: INVALID from core.getAssignment quarantines; transient UNKNOWN propagates without quarantining.
  await core.publishReport({
    role_id: "r_daemon_poison",
    message_id: "m_get_invalid",
    producer_assignment: { recipient_role: "r_daemon_poison", message_id: "m_get_invalid" },
    payload: { sender: "w_inv", status: "DONE" },
  });
  await core.publishReport({
    role_id: "r_daemon_poison",
    message_id: "m_get_transient",
    producer_assignment: { recipient_role: "r_daemon_poison", message_id: "m_get_transient" },
    payload: { sender: "w_tmp", status: "DONE" },
  });
  const origGetAssignment = core.getAssignment.bind(core);
  core.getAssignment = async (role, worker, opts) => {
    if (worker === "w_inv") throw new CoordError("INVALID", "synthetic invalid");
    if (worker === "w_tmp") throw new CoordError("UNKNOWN", "synthetic transient");
    return origGetAssignment(role, worker, opts);
  };
  await assert.rejects(daemon._processRoleInbox("r_daemon_poison"), { code: "UNKNOWN" });
  assert.equal(daemon.cursorStore.isQuarantined("r_daemon_poison", "m_get_invalid"), true);
  assert.equal(daemon.cursorStore.isQuarantined("r_daemon_poison", "m_get_transient"), false);
});

test("Round 2 voluntary retirement: coord.sock caller_owner boundary, outbox admission fence, recovery clear, and unresolved assignments", async t => {
  const { symlink, unlink } = await import("node:fs/promises");
  const dir = await mkdtemp(join(tmpdir(), "ade-vol-r2-"));
  const stateDir = join(dir, "state");
  await mkdir(stateDir, { mode: 0o700 });
  const manifestPath = join(dir, "generation.json");
  const configPath = join(dir, "config.json");
  const markerPath = join(dir, "enrollment.json");
  await writeFile(manifestPath, JSON.stringify({ generation: "g1", reconciled: true }), { mode: 0o600 });
  await writeFile(configPath, JSON.stringify({
    generation: "g1",
    generation_manifest: manifestPath,
    state_dir: stateDir,
    identity: { host: "h1", server: "s1" },
    broker_url: "nats://127.0.0.1:4222",
    roles: { r_vol: { controller: true, wake: false } },
    claims: {},
    aliases: {},
    assignments: {},
  }), { mode: 0o600 });
  await writeFile(markerPath, JSON.stringify({ config: configPath }), { mode: 0o600 });

  const core = createInMemoryCoordination("g1");
  const fakeArtifacts = { async readArtifact() { return new Uint8Array(); } };
  const daemon = new CoordDaemon({ configPath, markerPath });
  const localState = daemon.localState;
  const delivery = new Delivery(core, localState, fakeArtifacts);
  daemon.core = core;
  daemon.connected = true;
  daemon.delivery = delivery;
  daemon.artifacts = fakeArtifacts;
  t.after(async () => {
    await daemon.shutdown();
    await rm(dir, { recursive: true, force: true });
  });

  const owner = { host: "h1", server: "s1", agent: "owner_r2" };
  const enrolled = await core.enrollRole({ role_id: "r_vol", owner, controller: true });
  const active = enrolled.role;

  // Finding 1: coord.sock handleCommand & executeOnlineCommand reject missing/wrong/foreign caller_owner.
  for (const badCaller of [undefined, { host: "h1", server: "s1", agent: "other" }, { host: "other", server: "s1", agent: "owner_r2" }]) {
    const req = { generation: "g1", snapshot: active, state: "draining", voluntary_retirement: true };
    if (badCaller !== undefined) req.caller_owner = badCaller;
    await assert.rejects(daemon.handleCommand("role transition", req), { code: "CURRENT_OWNER_REQUIRED" });
    await assert.rejects(
      executeOnlineCommand({ core, delivery, artifacts: fakeArtifacts, localState, stateDir, identity: { host: "h1", server: "s1" } }, "role transition", req),
      { code: "CURRENT_OWNER_REQUIRED" },
    );
  }
  assert.equal((await core.getRole("r_vol")).record.state, "active");

  // Finding 4: unresolved assignment blocks voluntary drain and retire; read commands work via executeOnlineCommand.
  await core.bindAssignment(active, { worker_id: "w_r2", message_id: "m_r2" });
  const unresolvedList = await executeOnlineCommand({ core, delivery, artifacts: fakeArtifacts, localState, stateDir }, "assignment unresolved", { role_id: "r_vol" });
  assert.equal(unresolvedList.length, 1);
  assert.equal(unresolvedList[0].worker_id, "w_r2");
  await assert.rejects(
    daemon.handleCommand("role transition", { generation: "g1", snapshot: active, state: "draining", voluntary_retirement: true, caller_owner: owner }),
    { code: "UNRESOLVED_ASSIGNMENTS_BLOCK_RETIRE" },
  );
  await core.publishReport({ role_id: "r_vol", message_id: "m_r2", payload: { sender: "w_r2", status: "DONE" } });
  await core.commitReceipt(active, { message_id: "m_r2", stage: "processed", disposition: "done" });
  const receiptRead = await executeOnlineCommand({ core, delivery, artifacts: fakeArtifacts, localState, stateDir }, "receipt status", { role_id: "r_vol", message_id: "m_r2", stage: "processed" });
  assert.equal(receiptRead.record.disposition, "done");
  assert.deepEqual(await core.listUnresolvedAssignments("r_vol"), []);

  const draining = await daemon.handleCommand("role transition", {
    generation: "g1", snapshot: active, state: "draining", voluntary_retirement: true, caller_owner: owner,
  });
  assert.equal(draining.record.state, "draining");
  assert.equal(draining.record.voluntary_retirement, true);

  const volEv = {
    kind: "voluntary", prior_owner: owner, prior_epoch: 1,
    prior_revision: draining.revision, operations_reconciled: true,
  };
  for (const badCaller of [undefined, { host: "h1", server: "s1", agent: "other" }, { host: "h1", server: "foreign", agent: "owner_r2" }]) {
    const req = { generation: "g1", snapshot: draining, priorOwner: owner, priorEpoch: 1, retirement_evidence: volEv };
    if (badCaller !== undefined) req.caller_owner = badCaller;
    await assert.rejects(daemon.handleCommand("role retire", req), { code: "CURRENT_OWNER_REQUIRED" });
  }

  // Finding 4: voluntary retire re-checks unresolved assignments on the draining record.
  const origUnresolved = core.listUnresolvedAssignments.bind(core);
  core.listUnresolvedAssignments = async () => [{ worker_id: "w_late", message_id: "m_late", kind: "initial", revision: 99 }];
  await assert.rejects(
    daemon.handleCommand("role retire", {
      generation: "g1", snapshot: draining, priorOwner: owner, priorEpoch: 1,
      retirement_evidence: volEv, caller_owner: owner,
    }),
    { code: "UNRESOLVED_ASSIGNMENTS_BLOCK_RETIRE" },
  );
  core.listUnresolvedAssignments = origUnresolved;

  // Finding 2: recoverRole and non-voluntary retireRole clear voluntary_retirement; active roles accept publishReport.
  const recovered = await core.recoverRole(draining, {
    priorOwner: owner, priorEpoch: 1, nextOwner: { host: "h1", server: "s1", agent: "rescuer" },
    recovery_evidence: {
      prior_revision: draining.revision, prior_epoch: 1, prior_owner: owner,
      processes_stopped: true, jobs_stopped: true, operations_reconciled: true,
    },
  });
  assert.equal(recovered.record.state, "active");
  assert.equal("voluntary_retirement" in recovered.record, false);
  assert.ok(await core.publishReport({ role_id: "r_vol", message_id: "m_after_rec", payload: { sender: "w_x" } }));

  const owner2 = { host: "h1", server: "s1", agent: "owner_r2_rr" };
  const rRet2 = await core.enrollRole({ role_id: "r_vol_rr", owner: owner2, controller: true });
  const rRet2Drain = await core.transitionRole(rRet2.role, { state: "draining", voluntary_retirement: true, caller_owner: owner2 });
  const rRet2Done = await core.retireRole(rRet2Drain, {
    priorOwner: owner2, priorEpoch: 1,
    retirement_evidence: {
      prior_revision: rRet2Drain.revision, prior_epoch: 1, prior_owner: owner2,
      processes_stopped: true, jobs_stopped: true, operations_reconciled: true,
    },
  });
  assert.equal(rRet2Done.record.state, "retired");
  assert.equal("voluntary_retirement" in rRet2Done.record, false);

  // Finding 3 (Round 3): unresolved assignment requires payload.sender === workerId, non-rejected disposition, and matching generation.
  const owner3 = { host: "h1", server: "s1", agent: "owner_r3_settle" };
  const rSettle = (await core.enrollRole({ role_id: "r_settle", owner: owner3, controller: true })).role;
  await core.bindAssignment(rSettle, { worker_id: "w_no_sender", message_id: "m_no_sender" });
  await core.publishReport({ role_id: "r_settle", message_id: "m_no_sender", payload: { status: "DONE" } });
  await core.commitReceipt(rSettle, { message_id: "m_no_sender", stage: "processed", disposition: "done" });
  assert.deepEqual((await core.listUnresolvedAssignments("r_settle")).map(r => r.message_id), ["m_no_sender"]);

  await core.bindAssignment(rSettle, { worker_id: "w_rej", message_id: "m_rej" });
  await core.publishReport({ role_id: "r_settle", message_id: "m_rej", payload: { sender: "w_rej", status: "DONE" } });
  await core.commitReceipt(rSettle, { message_id: "m_rej", stage: "processed", disposition: "rejected" });
  assert.deepEqual((await core.listUnresolvedAssignments("r_settle")).map(r => r.message_id), ["m_no_sender", "m_rej"]);

  await core.bindAssignment(rSettle, { worker_id: "w_gen", message_id: "m_gen" });
  await core.publishReport({ role_id: "r_settle", message_id: "m_gen", payload: { sender: "w_gen", status: "DONE" } });
  await core.js.publish(
    subject("receipt", "r_settle", "m_gen", "processed"),
    new TextEncoder().encode(JSON.stringify({
      role_id: "r_settle", message_id: "m_gen", stage: "processed", disposition: "done", generation: "old_gen",
    })),
  );
  assert.deepEqual((await core.listUnresolvedAssignments("r_settle")).map(r => r.message_id), ["m_no_sender", "m_rej", "m_gen"]);

  const owner4 = { host: "h1", server: "s1", agent: "owner_r3_ok" };
  const rOk = (await core.enrollRole({ role_id: "r_settle_ok", owner: owner4, controller: true })).role;
  await core.bindAssignment(rOk, { worker_id: "w_ok", message_id: "m_ok" });
  await core.publishReport({ role_id: "r_settle_ok", message_id: "m_ok", payload: { sender: "w_ok", status: "DONE" } });
  await core.commitReceipt(rOk, { message_id: "m_ok", stage: "processed", disposition: "done" });
  assert.deepEqual(await core.listUnresolvedAssignments("r_settle_ok"), []);

  // Finding 2 (Round 3): outbox admission fence uses explicit voluntary_retirement boolean, scopes outgoing fence
  // to draining, scopes markers to generation, allows post-retirement sub-lead outgoing reports, and fails closed on corrupt/symlink markers.
  const existingIntent = { role_id: "r_vol", message_id: "m_existing", payload: { sender: "owner_r2" } };
  localState.enqueue(existingIntent);

  const volMarker = join(stateDir, "admission-" + createHash("sha256").update("r_vol").digest("hex") + ".json");
  // Caller-controllable attempt_id: "voluntary-retire" without voluntary_retirement: true does NOT fence.
  await writeFile(volMarker, JSON.stringify({
    role_id: "r_vol", generation: "g1", owner, ownership_epoch: 1,
    state: "draining", attempt_id: "voluntary-retire",
  }), { mode: 0o600 });
  assert.equal(
    localState.enqueue({ role_id: "r_vol", message_id: "m_not_vol_in", payload: { sender: "other_w" } }).id,
    "m_not_vol_in",
  );
  assert.equal(
    localState.enqueue({ role_id: "parent_role", message_id: "m_not_vol_out", payload: { sender: "owner_r2" } }).id,
    "m_not_vol_out",
  );

  // Explicit voluntary_retirement: true while draining blocks BOTH incoming to r_vol and outgoing from owner_r2.
  await writeFile(volMarker, JSON.stringify({
    role_id: "r_vol", generation: "g1", owner, ownership_epoch: 1,
    state: "draining", attempt_id: "v1", voluntary_retirement: true,
  }), { mode: 0o600 });
  assert.throws(
    () => localState.enqueue({ role_id: "r_vol", message_id: "m_blocked_target", payload: { sender: "other_w" } }),
    { code: "STALE" },
  );
  await assert.rejects(
    daemon.handleCommand("report buffer", { report: { role_id: "other_role", message_id: "m_blocked_out", payload: { sender: "owner_r2" } } }),
    { code: "STALE" },
  );
  await assert.rejects(
    executeOnlineCommand({ core, delivery, artifacts: fakeArtifacts, localState, stateDir }, "report publish", {
      report: { role_id: "other_role", message_id: "m_blocked_pub", payload: { sender: "owner_r2" } },
    }),
    { code: "STALE" },
  );
  // Identical retry of an already-recorded intent stays allowed.
  assert.equal(localState.enqueue(existingIntent).id, "m_existing");

  // Post-retirement sub-lead outgoing reports: voluntary retired keeps target r_vol blocked while allowing owner_r2 outgoing to parent_role.
  await writeFile(volMarker, JSON.stringify({
    role_id: "r_vol", generation: "g1", owner, ownership_epoch: 1,
    state: "retired", attempt_id: "v1", voluntary_retirement: true, role_retired: true,
  }), { mode: 0o600 });
  assert.throws(
    () => localState.enqueue({ role_id: "r_vol", message_id: "m_blocked_vol_retired", payload: { sender: "other_w" } }),
    { code: "STALE" },
  );
  assert.equal(
    localState.enqueue({ role_id: "parent_role", message_id: "m_sublead_out_ok", payload: { sender: "owner_r2" } }).id,
    "m_sublead_out_ok",
  );
  assert.equal(
    (await daemon.handleCommand("report buffer", {
      report: { role_id: "parent_role", message_id: "m_sublead_buf_ok", payload: { sender: "owner_r2" } },
    })).id,
    "m_sublead_buf_ok",
  );

  // Non-voluntary retired marker (transfer) blocks old owner outgoing, allows other sender to the role.
  await writeFile(volMarker, JSON.stringify({
    role_id: "r_vol", generation: "g1", owner, ownership_epoch: 1,
    state: "retired", attempt_id: "xfer-1",
  }), { mode: 0o600 });
  assert.equal(
    localState.enqueue({ role_id: "r_vol", message_id: "m_allowed_after_xfer", payload: { sender: "other_w" } }).id,
    "m_allowed_after_xfer",
  );
  assert.throws(
    () => localState.enqueue({ role_id: "other_role", message_id: "m_old_owner_out", payload: { sender: "owner_r2" } }),
    { code: "STALE" },
  );

  // role_retired: true blocks target role as well.
  await writeFile(volMarker, JSON.stringify({
    role_id: "r_vol", generation: "g1", owner, ownership_epoch: 1,
    state: "retired", attempt_id: "rec-retire-1", role_retired: true,
  }), { mode: 0o600 });
  assert.throws(
    () => localState.enqueue({ role_id: "r_vol", message_id: "m_blocked_retired", payload: { sender: "other_w" } }),
    { code: "STALE" },
  );

  // Generation rollover: stale g1 draining and retired markers do NOT block g2 enqueues.
  for (const staleMarker of [
    { role_id: "r_vol", generation: "g1", owner, ownership_epoch: 1, state: "draining", attempt_id: "v1", voluntary_retirement: true },
    { role_id: "r_vol", generation: "g1", owner, ownership_epoch: 1, state: "retired", attempt_id: "v1", voluntary_retirement: true, role_retired: true },
  ]) {
    await writeFile(volMarker, JSON.stringify(staleMarker), { mode: 0o600 });
    assert.equal(
      localState.enqueue({ role_id: "r_vol", message_id: `m_g2_in_${staleMarker.state}`, payload: { sender: "other_w" } }, [], { generation: "g2" }).id,
      `m_g2_in_${staleMarker.state}`,
    );
    assert.equal(
      localState.enqueue({ role_id: "other_role", message_id: `m_g2_out_${staleMarker.state}`, payload: { sender: "owner_r2" } }, [], { generation: "g2" }).id,
      `m_g2_out_${staleMarker.state}`,
    );
  }
  await writeFile(manifestPath, JSON.stringify({ generation: "g2", reconciled: true }), { mode: 0o600 });
  await writeFile(configPath, JSON.stringify({
    generation: "g2",
    generation_manifest: manifestPath,
    state_dir: stateDir,
    identity: { host: "h1", server: "s1" },
    broker_url: "nats://127.0.0.1:4222",
    roles: { r_vol: { controller: true, wake: false } },
    claims: {},
    aliases: {},
    assignments: {},
  }), { mode: 0o600 });
  writeEnrolledRegistry(stateDir, { version: 1, generation: "g2", updated_at: new Date().toISOString(), roles: {}, aliases: {}, assignments: {}, claims: {} });
  assert.equal(
    (await daemon.handleCommand("report buffer", {
      report: { role_id: "r_vol", message_id: "m_g2_daemon_buf", payload: { sender: "owner_r2" } },
    })).id,
    "m_g2_daemon_buf",
  );
  const coreG2 = createInMemoryCoordination("g2");
  const deliveryG2 = new Delivery(coreG2, localState, fakeArtifacts);
  const pubG2 = await executeOnlineCommand(
    { core: coreG2, delivery: deliveryG2, artifacts: fakeArtifacts, localState, stateDir },
    "report publish",
    { report: { role_id: "r_vol", message_id: "m_g2_pub", payload: { sender: "owner_r2" } } },
  );
  assert.equal(pubG2.record.report.message_id, "m_g2_pub");

  // Corrupt marker fails closed with UNKNOWN even under g2.
  await writeFile(volMarker, "{corrupt", { mode: 0o600 });
  assert.throws(
    () => localState.enqueue({ role_id: "any_role", message_id: "m_corrupt", payload: { sender: "w" } }, [], { generation: "g2" }),
    { code: "UNKNOWN" },
  );

  // Symlink marker fails closed with UNKNOWN even under g2.
  const targetFile = join(dir, "real-marker.json");
  await writeFile(targetFile, JSON.stringify({
    role_id: "r_vol", generation: "g1", owner, ownership_epoch: 1,
    state: "draining", attempt_id: "v1", voluntary_retirement: true,
  }), { mode: 0o600 });
  await unlink(volMarker);
  await symlink(targetFile, volMarker);
  assert.throws(
    () => localState.enqueue({ role_id: "any_role", message_id: "m_symlink", payload: { sender: "w" } }, [], { generation: "g2" }),
    { code: "UNKNOWN" },
  );
});

