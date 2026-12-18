/**
 * Phase 2C symmetric 7-verb signed Core NATS RPC core (`docs/fleet-load-distribution.md` §XII.B):
 * - Domain-separated Ed25519 envelope verification (`ADE-FLEET-EXEC-V1\x00`) with strict key-to-host binding
 * - Node-native `node:sqlite` WAL replay store (`>= 25 h` retention, pre-check before verify/exec, atomic commit)
 * - Unconditional interactive-Mac isolation for non-Mac callers
 * - Closed 7-verb schema validators, `worker-run` `paseo_args` allowlist, `bgrun-exec` argv guardrail,
 *   `OBJ_ADE_FLEET_TMP_V1` config/object-ref SHA-256 verification, jailed `fetch-report` & `mirror-ack`,
 *   and `ExecStreamBuffer` (4 MiB ring buffer + `.hb` replay + 60 s exit retention).
 */
import crypto from "node:crypto";
import { constants as fsConstants, chmodSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, closeSync } from "node:fs";
import { rename, unlink, writeFile } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  ALLOWED_ALGS,
  CONTRACT_VERSION,
  FLEET_EXEC_TYPE,
  canonicalize,
  decodeStrictUtf8,
  parseStrictJson,
  sha256Digest,
  signObject,
  timingSafeDigestEqual,
  verifyObjectSignature,
} from "../ade-sign/index.js";
import { CoordError } from "./index.js";

export const FLEET_TMP_BUCKET = "ADE_FLEET_TMP_V1";
export const FLEET_TMP_STREAM = "OBJ_ADE_FLEET_TMP_V1";
export const FLEET_TMP_MAX_BYTES = 512 * 1024 * 1024;
export const FLEET_TMP_MAX_AGE_NS = 600_000_000_000; // 10 min

export const MAX_RPC_TTL_MS = 30_000;
export const MAX_RPC_CLOCK_SKEW_MS = 5_000;
export const MIN_REPLAY_RETENTION_MS = 25 * 3600 * 1000; // 25 hours
export const MAX_ENVELOPE_BYTES = 512 * 1024;
export const MAX_REPORT_BYTES = 8 * 1024 * 1024;
export const MAX_ACK_BYTES = 4 * 1024;
export const DEFAULT_RING_BYTES = 4 * 1024 * 1024;
export const DEFAULT_CHUNK_BYTES = 64 * 1024;
export const DEFAULT_REPLAY_REPLY_BYTES = 256 * 1024;
export const EXIT_RECORD_TTL_MS = 60_000;

export const ALLOWED_VERBS = new Set([
  "admit-check",
  "remote-worktree",
  "worker-run",
  "fetch-report",
  "mirror-ack",
  "bgrun-exec",
  "archive-window",
]);

const INTERACTIVE_BLOCKED_VERBS = new Set(["admit-check", "worker-run", "bgrun-exec"]);

const ENVELOPE_KEYS = new Set([
  "type",
  "v",
  "alg",
  "key_id",
  "req_id",
  "caller_host",
  "caller_server_id",
  "target_host",
  "issued_at_ms",
  "ttl_ms",
  "verb",
  "payload_hash",
  "payload",
  "sig",
]);

const VERB_ALLOWED_KEYS = {
  "admit-check": new Set(["kind", "max_agents", "req_id"]),
  "remote-worktree": new Set(["repo", "slice", "base_sha", "origin_url", "push_remote_name", "push_remote_url", "host_tag"]),
  "worker-run": new Set([
    "lead_id", "lead_host", "lead_server_id", "slice", "repo", "worktree", "placement",
    "window_middle", "mcp_list", "reservation_id", "frontier_claim_id",
    "defer_wake_to_sync", "no_footer", "brief_text", "paseo_args", "req_id",
  ]),
  "fetch-report": new Set(["lead_id", "remote_report_path", "remote_done_path"]),
  "mirror-ack": new Set(["lead_id", "remote_done_path", "ack_payload"]),
  "bgrun-exec": new Set([
    "run_id", "repo_slug", "origin_url", "head_sha", "wt_hash", "rel_subdir", "argv",
    "bundle_obj", "staged_patch_obj", "unstaged_patch_obj", "untracked_tar_obj",
    "env_allowlist", "caller_host",
  ]),
  "archive-window": new Set(["lead_id", "placement", "window_middle", "repo", "idle_handled", "dry_run"]),
};

const SAFE_TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HOST_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SHA_RE = /^[0-9a-f]{40}$/i;
const SHA256_RE = /^[0-9a-f]{64}$/;
const OBJ_KINDS = new Set(["bundle", "staged", "unstaged", "untracked"]);

export const ALLOWED_WORKER_KINDS = new Set([
  "code", "research", "judgment", "bulk", "mechanical", "ui-automation", "frontier",
]);

export const ALLOWED_YOLO_MODES = new Set([
  "bypassPermissions", "yolo", "full-auto", "auto", "dangerously-skip-permissions",
]);

export const DENIED_BGRUN_EXECUTABLES = new Set([
  "sudo", "sudo-ask", "launchctl", "osascript", "paseo",
  "adb", "tart", "container", "open", "pbcopy", "ci_release",
]);

export function fleetTmpObjectStoreConfig() {
  return {
    bucket: FLEET_TMP_BUCKET,
    stream: FLEET_TMP_STREAM,
    max_bytes: FLEET_TMP_MAX_BYTES,
    max_age: FLEET_TMP_MAX_AGE_NS,
    discard: "old",
  };
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function assertOnlyKeys(obj, allowed, code, context) {
  if (!isPlainObject(obj)) throw new CoordError(code, `${context} must be an object`);
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) throw new CoordError(code, `Unknown key in ${context}: ${k}`);
  }
}

export function validateObjectRef(ref, callerHost, runId, expectedKind) {
  assertOnlyKeys(ref, new Set(["obj_key", "sha256", "size_bytes"]), "INVALID_OBJECT_REF", "object_ref");
  if (typeof ref.obj_key !== "string" || typeof ref.sha256 !== "string" || !SHA256_RE.test(ref.sha256)) {
    throw new CoordError("INVALID_OBJECT_REF", "Invalid object_ref key or sha256");
  }
  if (!Number.isSafeInteger(ref.size_bytes) || ref.size_bytes < 0 || ref.size_bytes > 64 * 1024 * 1024) {
    throw new CoordError("INVALID_OBJECT_REF", "Invalid object_ref size_bytes");
  }
  if (!OBJ_KINDS.has(expectedKind)) {
    throw new CoordError("INVALID_OBJECT_REF", "Invalid object kind");
  }
  const expectedKey = `${callerHost}/${runId}/${expectedKind}`;
  if (ref.obj_key !== expectedKey) {
    throw new CoordError("INVALID_OBJECT_REF", "object_ref key must match caller_host/run_id/kind");
  }
  return ref;
}

export function verifyObjectDigest(bytes, ref) {
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  if (buf.length !== ref.size_bytes) {
    throw new CoordError("OBJECT_DIGEST_MISMATCH", "Object byte length mismatch");
  }
  const actual = crypto.createHash("sha256").update(buf).digest("hex");
  if (!timingSafeDigestEqual(actual, ref.sha256)) {
    throw new CoordError("OBJECT_DIGEST_MISMATCH", "Object SHA-256 digest mismatch");
  }
  return buf;
}

export function validateWorkerRunPaseoArgs(paseoArgs) {
  if (!Array.isArray(paseoArgs)) {
    throw new CoordError("INVALID_PASEO_ARGS", "paseo_args must be an array");
  }
  let idx = 0;
  while (idx < paseoArgs.length) {
    const arg = paseoArgs[idx];
    if (typeof arg !== "string" || !arg) {
      throw new CoordError("INVALID_PASEO_ARGS", "paseo_args entries must be non-empty strings");
    }
    if (arg === "--no-wait") {
      idx += 1;
      continue;
    }
    if (arg === "--provider" || arg === "--model" || arg === "--thinking") {
      const val = paseoArgs[idx + 1];
      if (typeof val !== "string" || !val || val.startsWith("-") || !/^[A-Za-z0-9._:/-]{1,128}$/.test(val)) {
        throw new CoordError("INVALID_PASEO_ARGS", `Invalid value for ${arg}`);
      }
      idx += 2;
      continue;
    }
    if (arg === "--mode") {
      const val = paseoArgs[idx + 1];
      if (typeof val !== "string" || !ALLOWED_YOLO_MODES.has(val)) {
        throw new CoordError("INVALID_PASEO_ARGS", "paseo_args --mode must be an unattended yolo mode");
      }
      idx += 2;
      continue;
    }
    if (arg === "--label") {
      const val = paseoArgs[idx + 1];
      if (typeof val !== "string" || !val.includes("=")) {
        throw new CoordError("INVALID_PASEO_ARGS", "Invalid --label format");
      }
      const eq = val.indexOf("=");
      const k = val.slice(0, eq);
      const v = val.slice(eq + 1);
      // Only safe `ade.kind` labels are allowed over RPC; forbids `external-review` and all reserved `ade.*` keys.
      if (k !== "ade.kind" || !ALLOWED_WORKER_KINDS.has(v)) {
        throw new CoordError("FORBIDDEN_LABEL", "paseo_args --label restricted to safe ade.kind values");
      }
      idx += 2;
      continue;
    }
    throw new CoordError("INVALID_PASEO_ARGS", `Disallowed paseo_args flag: ${arg}`);
  }
}

export function validateBgrunArgv(argv) {
  if (!Array.isArray(argv) || argv.length === 0 || !argv.every(x => typeof x === "string" && x.length > 0)) {
    throw new CoordError("INVALID_ARGV", "bgrun-exec argv must be a non-empty string array");
  }
  const exe = basename(argv[0]);
  if (DENIED_BGRUN_EXECUTABLES.has(exe)) {
    throw new CoordError("DENIED_EXECUTABLE", `bgrun-exec executable refused by guardrail: ${exe}`);
  }
  return argv;
}

export function validateVerbPayload(verb, payload, callerHost) {
  if (!ALLOWED_VERBS.has(verb)) {
    throw new CoordError("UNKNOWN_VERB", `Unsupported fleet RPC verb: ${verb}`);
  }
  assertOnlyKeys(payload, VERB_ALLOWED_KEYS[verb], "INVALID_PAYLOAD", `verb ${verb}`);
  if (verb === "admit-check") {
    if (typeof payload.kind !== "string" || !SAFE_TOKEN_RE.test(payload.kind)) {
      throw new CoordError("INVALID_PAYLOAD", "admit-check requires valid kind");
    }
    if (typeof payload.req_id !== "string" || !SAFE_TOKEN_RE.test(payload.req_id)) {
      throw new CoordError("INVALID_PAYLOAD", "admit-check requires valid req_id");
    }
    if (payload.max_agents !== undefined && (!Number.isSafeInteger(payload.max_agents) || payload.max_agents < 0)) {
      throw new CoordError("INVALID_PAYLOAD", "admit-check max_agents must be non-negative integer");
    }
  } else if (verb === "remote-worktree") {
    for (const f of ["repo", "slice", "host_tag"]) {
      if (typeof payload[f] !== "string" || !SAFE_TOKEN_RE.test(payload[f])) {
        throw new CoordError("INVALID_PAYLOAD", `remote-worktree invalid ${f}`);
      }
    }
    if (typeof payload.base_sha !== "string" || !SHA_RE.test(payload.base_sha)) {
      throw new CoordError("INVALID_PAYLOAD", "remote-worktree invalid base_sha");
    }
    if (typeof payload.origin_url !== "string" || !payload.origin_url.trim()) {
      throw new CoordError("INVALID_PAYLOAD", "remote-worktree requires origin_url");
    }
  } else if (verb === "worker-run") {
    if (typeof payload.lead_id !== "string" || !UUID_RE.test(payload.lead_id)) {
      throw new CoordError("INVALID_PAYLOAD", "worker-run requires UUID lead_id");
    }
    if (payload.lead_host !== callerHost) {
      throw new CoordError("INVALID_PAYLOAD", "worker-run lead_host must match caller_host");
    }
    if (typeof payload.brief_text !== "string" || payload.brief_text.length === 0) {
      throw new CoordError("INVALID_PAYLOAD", "worker-run requires brief_text");
    }
    validateWorkerRunPaseoArgs(payload.paseo_args);
  } else if (verb === "fetch-report") {
    if (typeof payload.lead_id !== "string" || !UUID_RE.test(payload.lead_id)) {
      throw new CoordError("INVALID_PAYLOAD", "fetch-report requires UUID lead_id");
    }
    if (typeof payload.remote_report_path !== "string" || typeof payload.remote_done_path !== "string") {
      throw new CoordError("INVALID_PAYLOAD", "fetch-report requires remote_report_path and remote_done_path");
    }
  } else if (verb === "mirror-ack") {
    if (typeof payload.lead_id !== "string" || !UUID_RE.test(payload.lead_id)) {
      throw new CoordError("INVALID_PAYLOAD", "mirror-ack requires UUID lead_id");
    }
    if (typeof payload.remote_done_path !== "string" || typeof payload.ack_payload !== "string") {
      throw new CoordError("INVALID_PAYLOAD", "mirror-ack requires remote_done_path and ack_payload");
    }
    if (Buffer.byteLength(payload.ack_payload, "utf8") > MAX_ACK_BYTES) {
      throw new CoordError("PAYLOAD_TOO_LARGE", "mirror-ack ack_payload exceeds 4 KiB");
    }
  } else if (verb === "bgrun-exec") {
    if (payload.caller_host !== callerHost) {
      throw new CoordError("INVALID_PAYLOAD", "bgrun-exec caller_host must match envelope caller_host");
    }
    if (typeof payload.run_id !== "string" || !SAFE_TOKEN_RE.test(payload.run_id)) {
      throw new CoordError("INVALID_PAYLOAD", "bgrun-exec requires valid run_id");
    }
    if (typeof payload.head_sha !== "string" || !SHA_RE.test(payload.head_sha)) {
      throw new CoordError("INVALID_PAYLOAD", "bgrun-exec requires 40-hex head_sha");
    }
    validateBgrunArgv(payload.argv);
    const objFields = [
      ["bundle_obj", "bundle"],
      ["staged_patch_obj", "staged"],
      ["unstaged_patch_obj", "unstaged"],
      ["untracked_tar_obj", "untracked"],
    ];
    for (const [field, kind] of objFields) {
      if (payload[field] !== undefined && payload[field] !== null) {
        validateObjectRef(payload[field], callerHost, payload.run_id, kind);
      }
    }
  } else if (verb === "archive-window") {
    if (typeof payload.lead_id !== "string" || !UUID_RE.test(payload.lead_id)) {
      throw new CoordError("INVALID_PAYLOAD", "archive-window requires UUID lead_id");
    }
    if (typeof payload.placement !== "string" || !SAFE_TOKEN_RE.test(payload.placement)) {
      throw new CoordError("INVALID_PAYLOAD", "archive-window requires placement");
    }
  }
}

/**
 * Node-native `node:sqlite` WAL replay store (`>= 25 h` retention) matching docs/signed-agent-message.md §E2.
 */
export class NodeSqliteReplayStore {
  constructor(dbPath, { retentionMs = MIN_REPLAY_RETENTION_MS } = {}) {
    this.dbPath = dbPath;
    this.retentionMs = Math.max(MIN_REPLAY_RETENTION_MS, retentionMs);
    mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(dbPath);
    this.db.exec("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000;");
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS fleet_rpc_replay (
        req_id TEXT PRIMARY KEY,
        caller_host TEXT NOT NULL,
        verb TEXT NOT NULL,
        issued_at_ms INTEGER NOT NULL,
        retain_until_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_fleet_rpc_replay_retain ON fleet_rpc_replay(retain_until_ms);
    `);
    try {
      chmodSync(dbPath, 0o600);
    } catch {}
    this._hasStmt = this.db.prepare("SELECT 1 FROM fleet_rpc_replay WHERE req_id = ?");
    this._insStmt = this.db.prepare(
      "INSERT OR IGNORE INTO fleet_rpc_replay (req_id, caller_host, verb, issued_at_ms, retain_until_ms) VALUES (?, ?, ?, ?, ?)"
    );
    this._pruneStmt = this.db.prepare("DELETE FROM fleet_rpc_replay WHERE retain_until_ms < ?");
  }

  has(reqId) {
    return this._hasStmt.get(reqId) !== undefined;
  }

  commit(reqId, callerHost, verb, issuedAtMs, nowMs = Date.now()) {
    const retainUntil = Math.max(nowMs, issuedAtMs) + this.retentionMs;
    const info = this._insStmt.run(reqId, callerHost, verb, issuedAtMs, retainUntil);
    return Number(info.changes) === 1;
  }

  prune(nowMs = Date.now()) {
    const info = this._pruneStmt.run(nowMs);
    return Number(info.changes);
  }

  close() {
    this.db.close();
  }
}

/**
 * Fail-closed verifier for `ADE-FLEET-EXEC-V1\x00` envelopes (`docs/fleet-load-distribution.md` §XII.B.1).
 */
export class FleetRpcVerifier {
  constructor({
    localHost,
    fleetHosts,
    keyRegistry,
    replayStore,
    getLocalProfile = () => "headless",
    nowMs = () => Date.now(),
  }) {
    this.localHost = localHost;
    this.fleetHosts = fleetHosts; // Map<hostName, { os, server_id, eligible_workers }> or plain object
    this.keyRegistry = keyRegistry; // Map<keyId, { host, server_id, public_key_pem, revoked? }> or plain object
    this.replayStore = replayStore;
    this.getLocalProfile = getLocalProfile;
    this.nowMs = nowMs;
  }

  _hostCfg(name) {
    if (this.fleetHosts instanceof Map) return this.fleetHosts.get(name) ?? null;
    return Object.prototype.hasOwnProperty.call(this.fleetHosts, name) ? this.fleetHosts[name] : null;
  }

  _keyEntry(keyId) {
    if (this.keyRegistry instanceof Map) return this.keyRegistry.get(keyId) ?? null;
    return Object.prototype.hasOwnProperty.call(this.keyRegistry, keyId) ? this.keyRegistry[keyId] : null;
  }

  verify(rawBytes) {
    const buf = Buffer.isBuffer(rawBytes) ? rawBytes : Buffer.from(rawBytes, "utf8");
    if (buf.length > MAX_ENVELOPE_BYTES) {
      throw new CoordError("ENVELOPE_TOO_LARGE", "Signed RPC envelope exceeds size limit");
    }
    let env;
    try {
      env = parseStrictJson(decodeStrictUtf8(buf));
    } catch {
      throw new CoordError("INVALID_ENVELOPE", "Malformed strict JSON RPC envelope");
    }
    assertOnlyKeys(env, ENVELOPE_KEYS, "INVALID_ENVELOPE", "RPC envelope");
    for (const reqKey of ENVELOPE_KEYS) {
      if (!Object.prototype.hasOwnProperty.call(env, reqKey)) {
        throw new CoordError("INVALID_ENVELOPE", `Missing required envelope field: ${reqKey}`);
      }
    }
    if (env.type !== FLEET_EXEC_TYPE || env.v !== CONTRACT_VERSION || !ALLOWED_ALGS.has(env.alg)) {
      throw new CoordError("INVALID_ENVELOPE", "Unsupported RPC envelope type, version, or algorithm");
    }
    if (typeof env.key_id !== "string" || !SAFE_TOKEN_RE.test(env.key_id)) {
      throw new CoordError("INVALID_ENVELOPE", "Invalid key_id");
    }
    if (typeof env.req_id !== "string" || !SAFE_TOKEN_RE.test(env.req_id)) {
      throw new CoordError("INVALID_ENVELOPE", "Invalid req_id");
    }
    if (typeof env.caller_host !== "string" || !HOST_RE.test(env.caller_host)) {
      throw new CoordError("INVALID_ENVELOPE", "Invalid caller_host");
    }
    if (typeof env.target_host !== "string" || env.target_host !== this.localHost) {
      throw new CoordError("TARGET_HOST_MISMATCH", "RPC target_host does not match local host");
    }
    if (!ALLOWED_VERBS.has(env.verb)) {
      throw new CoordError("UNKNOWN_VERB", "RPC verb not in closed 7-verb allowlist");
    }
    if (!Number.isSafeInteger(env.issued_at_ms) || !Number.isSafeInteger(env.ttl_ms) || env.ttl_ms < 1 || env.ttl_ms > MAX_RPC_TTL_MS) {
      throw new CoordError("INVALID_TTL", "RPC ttl_ms must be integer in 1..30000");
    }
    const now = this.nowMs();
    if (now < env.issued_at_ms - MAX_RPC_CLOCK_SKEW_MS || now > env.issued_at_ms + env.ttl_ms) {
      throw new CoordError("EXPIRED_ENVELOPE", "RPC envelope expired or future-skewed");
    }

    // Caller eligibility check (blocks `dann` and unlisted hosts).
    const callerCfg = this._hostCfg(env.caller_host);
    if (!callerCfg || callerCfg.eligible_workers !== true) {
      throw new CoordError("CALLER_NOT_ELIGIBLE", "RPC caller_host is not an eligible fleet peer");
    }
    if (callerCfg.server_id && env.caller_server_id !== callerCfg.server_id) {
      throw new CoordError("CALLER_IDENTITY_MISMATCH", "RPC caller_server_id does not match fleet config");
    }

    // Strict verified-key-to-host binding (closes CodeRabbit Major: compromised host cannot spoof caller_host).
    const keyEntry = this._keyEntry(env.key_id);
    if (!keyEntry || keyEntry.revoked === true) {
      throw new CoordError("UNKNOWN_KEY", "RPC signing key unknown or revoked");
    }
    if (keyEntry.host !== env.caller_host || (keyEntry.server_id && keyEntry.server_id !== env.caller_server_id)) {
      throw new CoordError("KEY_HOST_MISMATCH", "Verified signing key does not belong to claimed caller_host");
    }

    // Pre-check replay BEFORE crypto verify / payload execution (docs/signed-agent-message.md §E2).
    if (this.replayStore.has(env.req_id)) {
      throw new CoordError("REPLAY_DETECTED", "RPC req_id has already been processed");
    }

    // Verify payload digest & Ed25519 signature.
    const expectedHash = sha256Digest(canonicalize(env.payload));
    if (!timingSafeDigestEqual(expectedHash, env.payload_hash)) {
      throw new CoordError("PAYLOAD_HASH_MISMATCH", "RPC payload_hash mismatch");
    }
    if (!verifyObjectSignature(env, keyEntry.public_key_pem)) {
      throw new CoordError("BAD_SIGNATURE", "Invalid Ed25519 RPC signature");
    }

    // Unconditional interactive-Mac lock: non-Mac callers (e.g. vps-hub) can never run work on an interactive Mac.
    const localProfile = this.getLocalProfile();
    if (localProfile === "interactive" && INTERACTIVE_BLOCKED_VERBS.has(env.verb) && callerCfg.os !== "macos") {
      throw new CoordError("INTERACTIVE_MAC_LOCKED", "Non-Mac caller unconditionally refused while local Mac is interactive");
    }

    // Validate verb payload before committing replay token? No: commit replay immediately after signature verification
    // so an attacker cannot re-submit a signed envelope to probe validation errors.
    const committed = this.replayStore.commit(env.req_id, env.caller_host, env.verb, env.issued_at_ms, now);
    if (!committed) {
      throw new CoordError("REPLAY_DETECTED", "Concurrent duplicate req_id refused");
    }

    validateVerbPayload(env.verb, env.payload, env.caller_host);
    return env;
  }
}

export function buildSignedRpcEnvelope({
  keyId,
  privateKeyPem,
  reqId,
  callerHost,
  callerServerId,
  targetHost,
  verb,
  payload,
  issuedAtMs = Date.now(),
  ttlMs = 15_000,
}) {
  const payloadHash = sha256Digest(canonicalize(payload));
  const unsigned = {
    type: FLEET_EXEC_TYPE,
    v: CONTRACT_VERSION,
    alg: "ed25519",
    key_id: keyId,
    req_id: reqId,
    caller_host: callerHost,
    caller_server_id: callerServerId,
    target_host: targetHost,
    issued_at_ms: Math.trunc(issuedAtMs),
    ttl_ms: Math.trunc(ttlMs),
    verb,
    payload_hash: payloadHash,
    payload,
  };
  return signObject(unsigned, privateKeyPem);
}

/**
 * Strictly jail a report/done path under `<reportsRoot>/<leadId>/` using realpath + O_NOFOLLOW.
 */
export function resolveJailedReportPath(reportsRoot, leadId, candidatePath) {
  if (typeof leadId !== "string" || !UUID_RE.test(leadId)) {
    throw new CoordError("INVALID_PATH", "Invalid lead_id for report jail");
  }
  if (typeof candidatePath !== "string" || !isAbsolute(candidatePath)) {
    throw new CoordError("INVALID_PATH", "Report path must be absolute");
  }
  const baseDir = resolve(reportsRoot, leadId);
  let realBase;
  try {
    realBase = realpathSync(baseDir);
  } catch {
    throw new CoordError("REPORT_DIR_ABSENT", "Lead report directory does not exist");
  }
  const parentDir = dirname(candidatePath);
  const name = basename(candidatePath);
  if (!name || name === "." || name === "..") {
    throw new CoordError("INVALID_PATH", "Invalid report filename");
  }
  let realParent;
  try {
    realParent = realpathSync(parentDir);
  } catch {
    throw new CoordError("PATH_OUTSIDE_JAIL", "Report parent directory does not exist");
  }
  const relParent = relative(realBase, realParent);
  if (relParent.startsWith("..") || isAbsolute(relParent)) {
    throw new CoordError("PATH_OUTSIDE_JAIL", "Path escapes lead report directory");
  }
  return join(realParent, name);
}

function readJailedRegularFile(absPath, maxBytes) {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd;
  try {
    fd = openSync(absPath, flags);
  } catch (err) {
    if (err.code === "ENOENT") return null;
    if (err.code === "ELOOP") throw new CoordError("SYMLINK_REFUSED", "Symlink refused inside report jail");
    throw new CoordError("IO_ERROR", `Cannot open jailed report file: ${err.code}`);
  }
  try {
    const st = lstatSync(absPath);
    if (!st.isFile() || st.isSymbolicLink()) {
      throw new CoordError("SYMLINK_REFUSED", "Non-regular file refused inside report jail");
    }
    if (st.size > maxBytes) {
      throw new CoordError("FILE_TOO_LARGE", `File exceeds ${maxBytes} bytes`);
    }
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function handleFetchReport(reportsRoot, { lead_id, remote_report_path, remote_done_path }) {
  const safeReport = resolveJailedReportPath(reportsRoot, lead_id, remote_report_path);
  const safeDone = resolveJailedReportPath(reportsRoot, lead_id, remote_done_path);
  const doneBytes = readJailedRegularFile(safeDone, MAX_ACK_BYTES);
  const reportBytes = readJailedRegularFile(safeReport, MAX_REPORT_BYTES);
  if (reportBytes === null) {
    return { done_exists: doneBytes !== null, report_bytes_b64: null, sha256: null };
  }
  const sha256 = crypto.createHash("sha256").update(reportBytes).digest("hex");
  return {
    done_exists: doneBytes !== null,
    report_bytes_b64: reportBytes.toString("base64"),
    sha256,
  };
}

export async function handleMirrorAck(reportsRoot, { lead_id, remote_done_path, ack_payload }) {
  if (Buffer.byteLength(ack_payload, "utf8") > MAX_ACK_BYTES) {
    throw new CoordError("PAYLOAD_TOO_LARGE", "ack_payload exceeds 4 KiB");
  }
  const safeDone = resolveJailedReportPath(reportsRoot, lead_id, remote_done_path);
  const ackPath = safeDone + ".ack";
  // Refuse if ackPath already exists as a symlink.
  try {
    const st = lstatSync(ackPath);
    if (st.isSymbolicLink()) throw new CoordError("SYMLINK_REFUSED", "Refusing symlink .ack target");
  } catch (err) {
    if (err instanceof CoordError) throw err;
    if (err.code !== "ENOENT") throw new CoordError("IO_ERROR", "Cannot inspect .ack target");
  }
  const tmpPath = join(dirname(ackPath), `.${basename(ackPath)}.${crypto.randomUUID()}.tmp`);
  try {
    await writeFile(tmpPath, ack_payload, { mode: 0o600, flag: "wx", encoding: "utf8" });
    await rename(tmpPath, ackPath);
  } catch (err) {
    await unlink(tmpPath).catch(() => {});
    throw err;
  }
  return { ok: true, ack_path: ackPath };
}

/**
 * Bounded ring buffer + 60 s exit record for `bgrun-exec` sequenced chunks and `.hb` chunk replay.
 */
export class ExecStreamBuffer {
  constructor(runId, { maxBytes = DEFAULT_RING_BYTES, exitTtlMs = EXIT_RECORD_TTL_MS } = {}) {
    this.runId = runId;
    this.maxBytes = maxBytes;
    this.exitTtlMs = exitTtlMs;
    this.chunks = []; // { seq, stream, data_b64, byteLen }
    this.totalBytes = 0;
    this.runningSeq = 0;
    this.truncatedBeforeSeq = null;
    this.alive = true;
    this.exitCode = null;
    this.exitedAtMs = null;
  }

  push(stream, dataBuf) {
    const buf = Buffer.isBuffer(dataBuf) ? dataBuf : Buffer.from(dataBuf);
    const out = [];
    for (let offset = 0; offset < buf.length; offset += DEFAULT_CHUNK_BYTES) {
      const slice = buf.subarray(offset, offset + DEFAULT_CHUNK_BYTES);
      this.runningSeq += 1;
      const entry = {
        run_id: this.runId,
        seq: this.runningSeq,
        stream,
        data_b64: slice.toString("base64"),
        _bytes: slice.length,
      };
      this.chunks.push(entry);
      this.totalBytes += slice.length;
      while (this.totalBytes > this.maxBytes && this.chunks.length > 0) {
        const evicted = this.chunks.shift();
        this.totalBytes -= evicted._bytes;
        this.truncatedBeforeSeq = evicted.seq + 1;
      }
      out.push({ run_id: entry.run_id, seq: entry.seq, stream: entry.stream, data_b64: entry.data_b64 });
    }
    return out;
  }

  markExited(exitCode, nowMs = Date.now()) {
    this.alive = false;
    this.exitCode = exitCode;
    this.exitedAtMs = nowMs;
  }

  isExpired(nowMs = Date.now()) {
    return !this.alive && this.exitedAtMs !== null && (nowMs - this.exitedAtMs) > this.exitTtlMs;
  }

  handleHeartbeat({ replay_from_seq = null, max_replay_bytes = DEFAULT_REPLAY_REPLY_BYTES } = {}) {
    const resp = {
      alive: this.alive,
      running_seq: this.runningSeq,
      exit_code: this.exitCode,
      truncated_before_seq: this.truncatedBeforeSeq,
    };
    if (Number.isSafeInteger(replay_from_seq) && replay_from_seq >= 1) {
      const budget = Math.max(1024, Math.min(DEFAULT_REPLAY_REPLY_BYTES, Number(max_replay_bytes) || DEFAULT_REPLAY_REPLY_BYTES));
      const replayed = [];
      let used = 0;
      for (const ch of this.chunks) {
        if (ch.seq < replay_from_seq) continue;
        if (used + ch._bytes > budget && replayed.length > 0) break;
        replayed.push({ run_id: ch.run_id, seq: ch.seq, stream: ch.stream, data_b64: ch.data_b64 });
        used += ch._bytes;
      }
      resp.chunks = replayed;
    }
    return resp;
  }
}
