import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { test } from "node:test";
import { CoordDaemon } from "../daemon.js";
import { Fleet, fleetDoctor, fleetSocketRequest, fleetStreamConfigs, provisionFleet } from "../fleet.js";
import { Coordination, streamConfig } from "../index.js";

const run = promisify(execFile);
const cli = fileURLToPath(new URL("../cli.js", import.meta.url));
const apiError = err_code => Object.assign(new Error("private broker diagnostic"), { api_error: { err_code } });

function broker() {
  const configs = new Map();
  const messages = new Map();
  const calls = [];
  let seq = 0;
  const streams = {
    async info(name, options) {
      calls.push(["info", name]);
      if (!configs.has(name)) throw apiError(10059);
      const subjects = options && Object.fromEntries([...messages.keys()]
        .filter(subject => subject.startsWith(options.subjects_filter.slice(0, -1)))
        .map(subject => [subject, 1]));
      return { config: configs.get(name), state: { subjects } };
    },
    async add(config) {
      calls.push(["add", config.name]);
      configs.set(config.name, config);
    },
    async getMessage(name, { last_by_subj: subject }) {
      calls.push(["get", name, subject]);
      if (!configs.has(name)) throw apiError(10059);
      return messages.get(subject) ?? null;
    },
  };
  const core = {
    generation: "g1",
    manager: { streams },
    js: {
      async publish(subject, data, { expect }) {
        calls.push(["publish", expect.streamName, subject, expect.lastSubjectSequence]);
        assert.ok(configs.has(expect.streamName));
        if (expect.lastSubjectSequence !== undefined &&
            expect.lastSubjectSequence !== (messages.get(subject)?.seq ?? 0)) throw apiError(10071);
        messages.set(subject, { data, seq: ++seq });
        return { seq };
      },
    },
  };
  return { configs, calls, streams, core };
}

test("quota latch state uses its own subject and stream with existing CAS", async () => {
  const { configs, calls, core } = broker();
  for (const spec of fleetStreamConfigs()) configs.set(spec.name, spec);
  const fleet = new Fleet("/unused");
  const key = "quota.latches";
  const record = { schema_version: 1, blocked: { anthropic: { reason: "billing" } } };
  assert.deepEqual(await fleet.stateGet(core, { key }), { key, seq: 0, record: null });
  assert.deepEqual(await fleet.stateCas(core, { key, expected_seq: 0, record }), { key, seq: 1, record });
  assert.deepEqual(await fleet.stateGet(core, { key }), { key, seq: 1, record });
  assert.ok(calls.some(([op, stream, subject, expected]) =>
    op === "publish" && stream === "ADE_FLEET_QUOTA_V1" && subject === "ade.fleet.v1.quota.latches" && expected === 0));
});

test("explicit fleet provisioning creates only disjoint bounded streams and rejects drift", async () => {
  const { calls, configs, streams } = broker();
  const legacy = streamConfig();
  assert.deepEqual(legacy.subjects, ["ade.v1.>"]);
  configs.set(legacy.name, legacy);
  await assert.rejects(provisionFleet(streams, { confirm: legacy.name }), { code: "INVALID" });
  assert.deepEqual(calls, []);
  await assert.rejects(fleetDoctor(streams), { code: "FLEET_NOT_PROVISIONED" });
  assert.equal(calls.some(([op]) => op === "add"), false);

  await provisionFleet(streams, { confirm: "ADE_FLEET_V1" });
  const health = configs.get("ADE_FLEET_HEALTH_V1"),
        state = configs.get("ADE_FLEET_STATE_V1"),
        leases = configs.get("ADE_FLEET_LEASES_V1"),
        leads = configs.get("ADE_FLEET_LEADS_V1");
  assert.deepEqual(health, {
    name: "ADE_FLEET_HEALTH_V1", subjects: ["ade.fleet.v1.health.>"],
    retention: "limits", discard: "old", max_msgs_per_subject: 1,
    max_age: 300_000_000_000, max_bytes: 4194304,
    allow_rollup_hdrs: false, deny_delete: false, deny_purge: false,
  });
  assert.deepEqual(state.subjects, ["ade.fleet.v1.interactive", "ade.fleet.v1.frontier.ledger"]);
  assert.equal(state.max_msgs_per_subject, 64);
  assert.equal(state.max_bytes, 4194304);
  assert.deepEqual(leases, {
    name: "ADE_FLEET_LEASES_V1", subjects: ["ade.fleet.v1.pending.>"],
    retention: "limits", discard: "old", max_msgs_per_subject: 1,
    max_age: 60_000_000_000, max_bytes: 2 * 1024 * 1024,
    allow_rollup_hdrs: false, deny_delete: false, deny_purge: false,
  });
  assert.deepEqual(leads, {
    name: "ADE_FLEET_LEADS_V1", subjects: ["ade.fleet.v1.lead.>"],
    retention: "limits", discard: "new", max_msgs_per_subject: 64,
    max_age: 0, max_bytes: 4 * 1024 * 1024,
    allow_rollup_hdrs: false, deny_delete: false, deny_purge: false,
  });
  await provisionFleet(streams, { confirm: "ADE_FLEET_V1" });
  assert.deepEqual(calls.filter(([op]) => op === "add").map(([, name]) => name), [health.name, state.name, "ADE_FLEET_QUOTA_V1", leases.name, leads.name]);
  assert.ok(calls.every(([, name]) => name !== legacy.name));
  assert.deepEqual(configs.get(legacy.name), streamConfig());

  state.subjects.push("ade.v1.>");
  await assert.rejects(fleetDoctor(streams), { code: "UNSUPPORTED" });
  await assert.rejects(provisionFleet(streams, { confirm: "ADE_FLEET_V1" }), { code: "UNSUPPORTED" });
  const coord = Object.assign(Object.create(Coordination.prototype), { nc: {}, manager: { streams } });
  await coord.doctor();
  legacy.deny_delete = false;
  await assert.rejects(coord.doctor(), { code: "UNSUPPORTED" });
});

test("daemon fleet IPC keeps writes on the persistent broker and returns CAS reconciliation data", async t => {
  const dir = await mkdtemp(join(tmpdir(), "fleet-"));
  const configPath = join(dir, "config.json"), markerPath = join(dir, "marker.json");
  const manifest = join(dir, "generation.json");
  await writeFile(manifest, JSON.stringify({ generation: "g1", reconciled: true }), { mode: 0o600 });
  await writeFile(configPath, JSON.stringify({
    state_dir: dir, generation_manifest: manifest, generation: "g1",
    identity: { host: "mac", server: "s1" }, roles: {}, claims: {}, aliases: {}, assignments: {},
  }), { mode: 0o600 });
  await writeFile(markerPath, JSON.stringify({ config: configPath }), { mode: 0o600 });
  const { configs, calls, core } = broker();
  for (const spec of fleetStreamConfigs()) configs.set(spec.name, spec);
  const daemon = new CoordDaemon({ configPath, markerPath });
  t.after(async () => {
    await daemon.shutdown();
    await rm(dir, { recursive: true, force: true });
  });
  daemon.core = core;
  daemon.connected = true;
  await daemon.listenSocket();
  const call = (command, input = {}) => fleetSocketRequest(dir, command, { generation: "g1", ...input });
  assert.deepEqual((await call("fleet doctor")).streams, [...configs.keys()]);
  await assert.rejects(call("fleet health publish", {
    host: "mac", beacon: {}, subject: "ade.v1.role.mac",
  }), { code: "INVALID" });
  assert.deepEqual(await call("fleet health publish", { host: "mac.a", beacon: { cores: 8 } }), {
    ok: true, host: "mac.a", seq: 1,
  });
  const listed = await call("fleet health list");
  assert.deepEqual(listed.beacons, { "mac.a": { seq: 1, beacon: { cores: 8 } } });
  const key = "interactive";
  assert.deepEqual(await call("fleet state get", { key }), { key, seq: 0, record: null });
  const record = { interactive_host: "mac" };
  const contenders = await Promise.allSettled([
    call("fleet state cas", { key, expected_seq: 0, record }),
    call("fleet state cas", { key, expected_seq: 0, record }),
  ]);
  assert.equal(contenders.filter(result => result.status === "fulfilled").length, 1);
  const conflict = contenders.find(result => result.status === "rejected").reason;
  assert.equal(conflict.code, "CAS_CONFLICT");
  assert.deepEqual(conflict.current, { seq: 2, record });
  assert.deepEqual(await call("fleet state get", { key: "frontier.ledger" }), { key: "frontier.ledger", seq: 0, record: null });
  assert.deepEqual(await call("fleet state get", { key }), { key, seq: 2, record });

  // Phase 2C disjoint two-phase anti-herd leases on ADE_FLEET_LEASES_V1 (zero CAS on ADE_FLEET_STATE_V1).
  const leaseRec = {
    schema_version: 1, lease_id: "ls-abc123", host: "vps-hub", caller_host: "bigmac",
    slice: "s1", phase: "launching", created_at_ms: 1000, spawned_at_ms: null, agent_id: null, expires_at_ms: 46000,
  };
  const pubLease = await call("fleet lease publish", {
    host: "vps-hub", caller_host: "bigmac", lease_id: "ls-abc123", lease: leaseRec,
  });
  assert.equal(pubLease.ok, true);
  assert.equal(pubLease.host, "vps-hub");
  const allLeases = await call("fleet lease list");
  assert.equal(allLeases.provisioned, true);
  assert.equal(allLeases.leases.length, 1);
  assert.deepEqual(allLeases.leases[0].lease, leaseRec);
  const daemonStats = await call("daemon stats");
  assert.ok(Array.isArray(daemonStats.capabilities) && daemonStats.capabilities.includes("fleet_leads_v1"));
  const filteredEmpty = await call("fleet lease list", { host: "mac" });
  assert.equal(filteredEmpty.leases.length, 0);
  const filteredHit = await call("fleet lease list", { host: "vps-hub" });
  assert.equal(filteredHit.leases.length, 1);
  assert.equal((await stat(join(dir, "fleet_leases.json"))).mode & 0o777, 0o600);

  // Phase 2D single-epoch CAS lead authority on ADE_FLEET_LEADS_V1.
  const leadEmpty = await call("fleet lead get", { repo: "djbclark-ade" });
  assert.equal(leadEmpty.seq, 0);
  assert.equal(leadEmpty.record, null);
  const leadRec = {
    repo: "djbclark-ade", epoch: 1, state: "creating", owner: null,
    candidate: { host: "vps-hub", server_id: "srv_VPS", agent_id: null, attempt_id: "att-1", fence_deadline_ms: 999999 },
    predecessor: null,
  };
  const cas1 = await call("fleet lead cas", { repo: "djbclark-ade", expected_seq: 0, record: leadRec });
  assert.ok(cas1.seq > 0);
  await assert.rejects(
    call("fleet lead cas", { repo: "djbclark-ade", expected_seq: 0, record: leadRec }),
    { code: "CAS_CONFLICT" },
  );
  const listedLeads = await call("fleet lead list");
  assert.equal(listedLeads.provisioned, true);
  assert.equal(listedLeads.leads.length, 1);
  assert.deepEqual(listedLeads.leads[0].record, leadRec);
  const auditLines = (await readFile(join(dir, "daemon-audit.jsonl"), "utf8"))
    .trim().split("\n").map(line => JSON.parse(line));
  assert.ok(auditLines.some(e => e.command === "fleet lead cas" && e.repo === "djbclark-ade" && e.outcome === "ok"));
  assert.ok(auditLines.some(e => e.command === "fleet lead cas" && e.repo === "djbclark-ade" && e.outcome === "err:CAS_CONFLICT"));

  for (const [file, expected] of [
    ["fleet_beacons.json", listed],
    ["fleet_interactive_cache.json", { key, seq: 2, record }],
  ]) {
    const path = join(dir, file);
    assert.equal((await stat(path)).mode & 0o777, 0o600);
    assert.deepEqual(JSON.parse(await readFile(path)), expected);
  }
  assert.ok(calls.every(([op, stream]) => op !== "add" && stream !== "ADE_COORD_V1"));

  // An outstanding fleet request cannot delay the coordination heartbeat.
  const info = core.manager.streams.info;
  const { promise, resolve } = Promise.withResolvers();
  core.manager.streams.info = async (name, options) => {
    if (name === "ADE_COORD_V1") return { state: { last_seq: 0 } };
    if (options) await promise;
    return info(name, options);
  };
  try {
    await daemon._heartbeat();
    assert.ok(daemon.fleet.refreshing);
  } finally {
    resolve();
    await daemon.fleet.refreshing;
  }

  assert.equal(daemon.telemetry.secretspec_calls, 0);
  daemon.connected = false;
  await assert.rejects(call("fleet health publish", { host: "mac", beacon: {} }), { code: "BROKER_UNAVAILABLE" });
  assert.equal(daemon.telemetry.secretspec_calls, 0);
});

test("rejects malformed subjects, secret-shaped fields, and oversize UTF-8 beacons before broker calls", async () => {
  const fleet = new Fleet("/unused");
  for (const host of ["mac.*", "mac..a", "mac.", "ade.v1.role", "Mac", "mac\n", "a".repeat(65), null]) {
    await assert.rejects(fleet.healthPublish(null, { host, beacon: {} }), { code: "INVALID" });
  }
  for (const key of ["ade.v1.interactive", "health.mac", "frontier", "__proto__"]) {
    await assert.rejects(fleet.stateGet(null, { key }), { code: "INVALID" });
  }
  for (const expected_seq of [-1, 0.5, true, "0", Number.MAX_SAFE_INTEGER + 1]) {
    await assert.rejects(fleet.stateCas(null, { key: "interactive", expected_seq, record: {} }), { code: "INVALID" });
  }
  for (const beacon of [{ text: "é".repeat(16384) }, { nested: [{ api_key: "sensitive-fixture" }] }]) {
    await assert.rejects(fleet.healthPublish(null, { host: "mac", beacon }), { code: "INVALID" });
  }
  // Lease validation: dotted hosts, malformed lease_id, bad phase, mismatched subject fields, credential-shaped keys.
  const baseLease = { lease_id: "ls-1", host: "vps-hub", caller_host: "bigmac", phase: "launching" };
  await assert.rejects(fleet.leasePublish(null, { host: "mac.a", caller_host: "bigmac", lease_id: "ls-1", lease: { ...baseLease, host: "mac.a" } }), { code: "INVALID" });
  await assert.rejects(fleet.leasePublish(null, { host: "vps-hub", caller_host: "bigmac", lease_id: "ls.1", lease: { ...baseLease, lease_id: "ls.1" } }), { code: "INVALID" });
  await assert.rejects(fleet.leasePublish(null, { host: "vps-hub", caller_host: "bigmac", lease_id: "ls-1", lease: { ...baseLease, phase: "bogus" } }), { code: "INVALID" });
  await assert.rejects(fleet.leasePublish(null, { host: "vps-hub", caller_host: "bigmac", lease_id: "ls-1", lease: { ...baseLease, host: "mac" } }), { code: "INVALID" });
  await assert.rejects(fleet.leasePublish(null, { host: "vps-hub", caller_host: "bigmac", lease_id: "ls-1", lease: { ...baseLease, token: "x" } }), { code: "INVALID" });

  // Unprovisioned ADE_FLEET_LEASES_V1 & ADE_FLEET_LEADS_V1 degrade gracefully during rollout.
  const emptyBroker = broker();
  const unprov = await fleet.leaseList(emptyBroker.core, {});
  assert.deepEqual(unprov.leases, []);
  assert.equal(unprov.provisioned, false);
  const unprovLead = await fleet.leadGet(emptyBroker.core, { repo: "demo" });
  assert.equal(unprovLead.provisioned, false);
  assert.equal(unprovLead.record, null);
  await assert.rejects(fleet.leadCas(null, { repo: "bad.repo", expected_seq: 0, record: { repo: "bad.repo", epoch: 1, state: "active" } }), { code: "INVALID" });
  await assert.rejects(fleet.leadCas(null, { repo: "demo", expected_seq: 0, record: { repo: "demo", epoch: 0, state: "active" } }), { code: "INVALID" });
  await assert.rejects(fleet.leadCas(null, { repo: "demo", expected_seq: 0, record: { repo: "demo", epoch: 1, state: "bogus" } }), { code: "INVALID" });
  // Active and transferring records require a valid owner; creating and transferring require a valid candidate.
  await assert.rejects(fleet.leadCas(null, { repo: "demo", expected_seq: 0, record: { repo: "demo", epoch: 1, state: "active" } }), { code: "INVALID" });
  await assert.rejects(fleet.leadCas(null, { repo: "demo", expected_seq: 0, record: { repo: "demo", epoch: 1, state: "creating", owner: null } }), { code: "INVALID" });
  await assert.rejects(fleet.leadCas(null, {
    repo: "demo", expected_seq: 0,
    record: { repo: "demo", epoch: 1, state: "transferring", owner: null, candidate: { host: "vps-hub", server_id: "srv_VPS", attempt_id: "a1", fence_deadline_ms: 100 } },
  }), { code: "INVALID" });
});

test("direct JS fleet publish fails unavailable before broker config or credentials are needed", async t => {
  const dir = await mkdtemp(join(tmpdir(), "fleet-cli-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const child = run(process.execPath, [cli, "fleet", "health", "publish", "--state-dir", dir], {
    env: { ADE_COORD_CONFIG: join(dir, "absent"), ADE_NATS_URL: "invalid" },
    timeout: 5000,
  });
  child.child.stdin.end("{}");
  await assert.rejects(child, error => JSON.parse(error.stdout).error.code === "DAEMON_UNAVAILABLE");
});
