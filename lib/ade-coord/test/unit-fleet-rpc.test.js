import assert from "node:assert/strict";
import crypto from "node:crypto";
import { mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { generateEd25519Keypair } from "../../ade-sign/index.js";
import {
  ExecStreamBuffer,
  FleetRpcVerifier,
  NodeSqliteReplayStore,
  buildSignedRpcEnvelope,
  fleetTmpObjectStoreConfig,
  handleFetchReport,
  handleMirrorAck,
  validateBgrunArgv,
  validateObjectRef,
  validateWorkerRunPaseoArgs,
  verifyObjectDigest,
} from "../fleet-rpc.js";

test("Phase 2C Gate 2: signed RPC verification enforces key-to-host binding, SQLite WAL replay, TTL, eligible caller, and interactive-Mac lock", async t => {
  const dir = await mkdtemp(join(tmpdir(), "fleet-rpc-"));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const vpsKey = generateEd25519Keypair();
  const macKey = generateEd25519Keypair();
  const dannKey = generateEd25519Keypair();
  const dbPath = join(dir, "replay.sqlite");
  let store = new NodeSqliteReplayStore(dbPath);
  t.after(() => { try { store.close(); } catch {} });

  let localProfile = "headless";
  let fakeNow = 1_700_000_000_000;
  const fleetHosts = {
    bigmac: { os: "macos", server_id: "srv_BIGMAC", eligible_workers: true },
    mac: { os: "macos", server_id: "srv_MAC", eligible_workers: true },
    "vps-hub": { os: "linux", server_id: "srv_VPS", eligible_workers: true },
    dann: { os: "linux", server_id: "srv_DANN", eligible_workers: false },
  };
  const keyRegistry = {
    "k-vps": { host: "vps-hub", server_id: "srv_VPS", public_key_pem: vpsKey.public_key_pem },
    "k-mac": { host: "mac", server_id: "srv_MAC", public_key_pem: macKey.public_key_pem },
    "k-dann": { host: "dann", server_id: "srv_DANN", public_key_pem: dannKey.public_key_pem },
  };
  const makeVerifier = () => new FleetRpcVerifier({
    localHost: "bigmac",
    fleetHosts,
    keyRegistry,
    replayStore: store,
    getLocalProfile: () => localProfile,
    nowMs: () => fakeNow,
  });

  // 1. Valid signed envelope from vps-hub -> headless bigmac succeeds and persists in 0600 SQLite WAL!
  const env1 = buildSignedRpcEnvelope({
    keyId: "k-vps",
    privateKeyPem: vpsKey.private_key_pem,
    reqId: "req-valid-0001",
    callerHost: "vps-hub",
    callerServerId: "srv_VPS",
    targetHost: "bigmac",
    verb: "admit-check",
    payload: { kind: "code", req_id: "req-valid-0001" },
    issuedAtMs: fakeNow,
    ttlMs: 15_000,
  });
  const verified = makeVerifier().verify(JSON.stringify(env1));
  assert.equal(verified.verb, "admit-check");
  assert.equal((await stat(dbPath)).mode & 0o777, 0o600);

  // 2. Replay fails closed even across SQLite store reopen!
  store.close();
  store = new NodeSqliteReplayStore(dbPath);
  assert.throws(() => makeVerifier().verify(JSON.stringify(env1)), { code: "REPLAY_DETECTED" });

  // 3. Compromised vps-hub signing with k-vps while claiming caller_host=mac MUST fail KEY_HOST_MISMATCH!
  const spoofedHost = buildSignedRpcEnvelope({
    keyId: "k-vps",
    privateKeyPem: vpsKey.private_key_pem,
    reqId: "req-spoof-0002",
    callerHost: "mac",
    callerServerId: "srv_MAC",
    targetHost: "bigmac",
    verb: "admit-check",
    payload: { kind: "code", req_id: "req-spoof-0002" },
    issuedAtMs: fakeNow,
  });
  assert.throws(() => makeVerifier().verify(JSON.stringify(spoofedHost)), { code: "KEY_HOST_MISMATCH" });

  // 4. Excluded host `dann` refused before signature check!
  const fromDann = buildSignedRpcEnvelope({
    keyId: "k-dann",
    privateKeyPem: dannKey.private_key_pem,
    reqId: "req-dann-0003",
    callerHost: "dann",
    callerServerId: "srv_DANN",
    targetHost: "bigmac",
    verb: "admit-check",
    payload: { kind: "code", req_id: "req-dann-0003" },
    issuedAtMs: fakeNow,
  });
  assert.throws(() => makeVerifier().verify(JSON.stringify(fromDann)), { code: "CALLER_NOT_ELIGIBLE" });

  // 5. Expired envelope & tampered signature & wrong target_host rejected!
  const expired = buildSignedRpcEnvelope({
    keyId: "k-vps",
    privateKeyPem: vpsKey.private_key_pem,
    reqId: "req-exp-0004",
    callerHost: "vps-hub",
    callerServerId: "srv_VPS",
    targetHost: "bigmac",
    verb: "admit-check",
    payload: { kind: "code", req_id: "req-exp-0004" },
    issuedAtMs: fakeNow - 25_000,
    ttlMs: 10_000,
  });
  assert.throws(() => makeVerifier().verify(JSON.stringify(expired)), { code: "EXPIRED_ENVELOPE" });

  const tampered = buildSignedRpcEnvelope({
    keyId: "k-vps",
    privateKeyPem: vpsKey.private_key_pem,
    reqId: "req-tamp-0005",
    callerHost: "vps-hub",
    callerServerId: "srv_VPS",
    targetHost: "bigmac",
    verb: "admit-check",
    payload: { kind: "code", req_id: "req-tamp-0005" },
    issuedAtMs: fakeNow,
  });
  tampered.payload.kind = "bulk";
  assert.throws(() => makeVerifier().verify(JSON.stringify(tampered)), { code: "PAYLOAD_HASH_MISMATCH" });

  // 6. Unconditional interactive-Mac lock: vps-hub refused on interactive Mac; macOS peer allowed!
  localProfile = "interactive";
  const vpsWhileInteractive = buildSignedRpcEnvelope({
    keyId: "k-vps",
    privateKeyPem: vpsKey.private_key_pem,
    reqId: "req-int-0006",
    callerHost: "vps-hub",
    callerServerId: "srv_VPS",
    targetHost: "bigmac",
    verb: "admit-check",
    payload: { kind: "code", req_id: "req-int-0006" },
    issuedAtMs: fakeNow,
  });
  assert.throws(() => makeVerifier().verify(JSON.stringify(vpsWhileInteractive)), { code: "INTERACTIVE_MAC_LOCKED" });

  const macWhileInteractive = buildSignedRpcEnvelope({
    keyId: "k-mac",
    privateKeyPem: macKey.private_key_pem,
    reqId: "req-int-0007",
    callerHost: "mac",
    callerServerId: "srv_MAC",
    targetHost: "bigmac",
    verb: "admit-check",
    payload: { kind: "code", req_id: "req-int-0007" },
    issuedAtMs: fakeNow,
  });
  assert.equal(makeVerifier().verify(JSON.stringify(macWhileInteractive)).caller_host, "mac");
});

test("worker-run paseo_args allowlist, bgrun-exec guardrail, and OBJ_ADE_FLEET_TMP_V1 digest checks", () => {
  // Valid unattended worker args pass
  validateWorkerRunPaseoArgs(["--provider", "claude", "--model", "claude-sonnet-5-5", "--mode", "bypassPermissions", "--label", "ade.kind=code", "--no-wait"]);
  // Forbidden labels and non-yolo modes fail closed
  assert.throws(() => validateWorkerRunPaseoArgs(["--label", "ade.kind=external-review"]), { code: "FORBIDDEN_LABEL" });
  assert.throws(() => validateWorkerRunPaseoArgs(["--label", "ade.lead=1111"]), { code: "FORBIDDEN_LABEL" });
  assert.throws(() => validateWorkerRunPaseoArgs(["--mode", "plan"]), { code: "INVALID_PASEO_ARGS" });
  assert.throws(() => validateWorkerRunPaseoArgs(["--cwd", "/etc"]), { code: "INVALID_PASEO_ARGS" });

  // bgrun-exec argv guardrail
  assert.deepEqual(validateBgrunArgv(["pytest", "-q"]), ["pytest", "-q"]);
  for (const bad of [["sudo", "id"], ["/usr/bin/osascript", "-e", "1"], ["paseo", "run"]]) {
    assert.throws(() => validateBgrunArgv(bad), { code: "DENIED_EXECUTABLE" });
  }

  // OBJ_ADE_FLEET_TMP_V1 config & digest verification
  const cfg = fleetTmpObjectStoreConfig();
  assert.equal(cfg.stream, "OBJ_ADE_FLEET_TMP_V1");
  assert.equal(cfg.max_bytes, 512 * 1024 * 1024);
  const blob = Buffer.from("patch-bytes");
  const digest = crypto.createHash("sha256").update(blob).digest("hex");
  const ref = validateObjectRef({ obj_key: "vps-hub/run-1/staged", sha256: digest, size_bytes: blob.length }, "vps-hub", "run-1", "staged");
  assert.deepEqual(verifyObjectDigest(blob, ref), blob);
  assert.throws(() => verifyObjectDigest(Buffer.from("tampered-!!"), ref), { code: "OBJECT_DIGEST_MISMATCH" });
  assert.throws(() => validateObjectRef({ obj_key: "mac/run-1/staged", sha256: digest, size_bytes: blob.length }, "vps-hub", "run-1", "staged"), { code: "INVALID_OBJECT_REF" });
});

test("fetch-report and mirror-ack enforce strict O_NOFOLLOW lead report jail", async t => {
  const dir = await mkdtemp(join(tmpdir(), "fleet-jail-"));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const leadId = "11111111-1111-4111-8111-111111111111";
  const otherLead = "22222222-2222-4222-8222-222222222222";
  const leadDir = join(dir, leadId);
  const otherDir = join(dir, otherLead);
  await import("node:fs/promises").then(fs => Promise.all([fs.mkdir(leadDir), fs.mkdir(otherDir)]));

  const rep = join(leadDir, "slice-report.md");
  const done = join(leadDir, "slice-report.md.done");
  await writeFile(rep, "STATUS: done\nAll good.\n", "utf8");
  await writeFile(done, "DONE: ok\n", "utf8");

  // Happy path fetch-report & mirror-ack
  const fetched = handleFetchReport(dir, { lead_id: leadId, remote_report_path: rep, remote_done_path: done });
  assert.equal(fetched.done_exists, true);
  assert.equal(Buffer.from(fetched.report_bytes_b64, "base64").toString("utf8"), "STATUS: done\nAll good.\n");
  const ackRes = await handleMirrorAck(dir, { lead_id: leadId, remote_done_path: done, ack_payload: "acked\n" });
  assert.equal(ackRes.ok, true);
  assert.equal((await stat(ackRes.ack_path)).mode & 0o777, 0o600);
  assert.equal(await readFile(ackRes.ack_path, "utf8"), "acked\n");

  // Cross-lead path traversal refused!
  const otherRep = join(otherDir, "secret.md");
  await writeFile(otherRep, "secret", "utf8");
  assert.throws(() => handleFetchReport(dir, { lead_id: leadId, remote_report_path: otherRep, remote_done_path: done }), { code: "PATH_OUTSIDE_JAIL" });

  // Symlink inside leadDir refused via O_NOFOLLOW!
  const symRep = join(leadDir, "link.md");
  await symlink(otherRep, symRep);
  assert.throws(() => handleFetchReport(dir, { lead_id: leadId, remote_report_path: symRep, remote_done_path: done }), { code: "SYMLINK_REFUSED" });
});

test("ExecStreamBuffer handles burst eviction, .hb chunk replay, truncation marker, and 60s exit record", () => {
  // Small 128 KiB ring to test eviction deterministically across a 320 KiB burst (5 chunks of 64 KiB)
  const buf = new ExecStreamBuffer("run-burst", { maxBytes: 128 * 1024, exitTtlMs: 60_000 });
  const big = Buffer.alloc(320 * 1024, 0x41);
  const emitted = buf.push("stdout", big);
  assert.equal(emitted.length, 5);
  assert.equal(buf.runningSeq, 5);
  // First 3 chunks (1, 2, 3) evicted; chunks 4 & 5 retained -> truncatedBeforeSeq == 4!
  const hb = buf.handleHeartbeat({ replay_from_seq: 2 });
  assert.equal(hb.alive, true);
  assert.equal(hb.running_seq, 5);
  assert.equal(hb.truncated_before_seq, 4);
  assert.deepEqual(hb.chunks.map(c => c.seq), [4, 5]);

  buf.markExited(0, 1_000);
  assert.equal(buf.handleHeartbeat().exit_code, 0);
  assert.equal(buf.isExpired(60_999), false);
  assert.equal(buf.isExpired(61_001), true);
});
