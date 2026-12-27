import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, openSync, closeSync, readFileSync, realpathSync, statSync, unlinkSync, writeSync } from "node:fs";
import net from "node:net";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { connect } from "@nats-io/transport-node";
import { tokenAuthenticator } from "@nats-io/nats-core";
import { DeliverPolicy } from "@nats-io/jetstream";
import { ClipCarrier, clipDoctor, clipRuntimeCommands } from "./clip.js";
import { Fleet, FleetConflict, fleetDoctor, fleetRuntimeCommands } from "./fleet.js";
import { Artifacts, Coordination, CoordError, Delivery, LocalState, decodeBase64Bytes, safeToken } from "./index.js";
import {
  assertLocalVoluntaryCaller,
  assignmentMatches,
  executeOnlineCommand,
  flushPendingAssignments,
  isSafeToken,
  mergeConfigWithRegistry,
  patchEnrolledRegistry,
  readEnrolledRegistry,
  rolePolicyFromRecord,
  syncEnrolledRegistry,
} from "./registry.js";

const STREAM = "ADE_COORD_V1";
const MAX_SECRET_BYTES = 64 * 1024;
const MAX_IPC_BYTES = 16 * 1024 * 1024;
const LARGE_IPC_THRESHOLD_BYTES = 64 * 1024;
const MAX_CONCURRENT_LARGE_IPC = 1;
const SAFE_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]{0,255}$/;
const PINNED_BOUNDARIES = ["/usr/local/bin/sudo-secretspec", "/run/current-system/sw/bin/sudo-secretspec", "/usr/bin/sudo-secretspec"];
const AUTH_BACKOFF_MS = [1000, 2000, 5000, 15000, 30000];
const REGISTRY_SYNC_BACKOFF_MS = [250, 1000, 5000, 15000, 30000, 60000];
const TAIL_SUBJECTS = ["ade.v1.report.>", "ade.v1.role.>", "ade.v1.alias.>", "ade.v1.assignment.>", "ade.v1.claim.>"];
const HEARTBEAT_MS = 60_000;
const MAX_CONCURRENT_ROLE_WORKERS = 2;
const REGISTRY_MUTATING_COMMANDS = new Set([
  "role create", "role transition", "role transfer", "role recover-transfer", "role retire",
  "role enroll", "role update-policy",
  "role assign-worker", "role bind-resources", "alias bind", "assignment bind", "claim bind",
]);
const MUTATING_COMMANDS = new Set([
  ...REGISTRY_MUTATING_COMMANDS,
  "report publish", "report flush",
  "inbox intake", "inbox dispose", "inbox pull", "inbox ack", "outbox reconcile", "artifact upload",
  "shared-operation intent", "shared-operation reconcile",
  "fleet lead cas",
  "clip publish", "clip ack",
]);
const sha256Hex = buf => createHash("sha256").update(buf).digest("hex");

function privatePath(path, directory = false) {
  const st = lstatSync(path);
  if (st.isSymbolicLink() || (directory ? !st.isDirectory() : !st.isFile())) {
    throw new CoordError("INVALID", "Private state path must be a real file or directory");
  }
  chmodSync(path, directory ? 0o700 : 0o600);
}

export function validateKeyName(name) {
  if (typeof name !== "string" || !SAFE_KEY_RE.test(name)) {
    throw new CoordError("INVALID", "Invalid managed credential key name");
  }
  return name;
}

function trustedExecutable(candidate, { allowUidOwner = false } = {}) {
  if (typeof candidate !== "string" || !isAbsolute(candidate)) return null;
  let real;
  try { real = realpathSync(candidate); } catch { return null; }
  let st;
  try { st = statSync(real); } catch { return null; }
  if (!st.isFile() || (st.mode & 0o022) !== 0 || (st.mode & 0o111) === 0) return null;
  const uid = process.getuid?.();
  if (uid !== undefined && st.uid !== 0 && (!allowUidOwner || st.uid !== uid)) return null;
  // Also reject a group/world-writable or foreign-owned parent directory (allowing sticky /tmp for explicit test fixtures).
  const parent = dirname(real);
  let pst;
  try { pst = statSync(parent); } catch { return null; }
  const stickyTemp = allowUidOwner && (pst.mode & 0o1000) !== 0;
  if (!stickyTemp && ((pst.mode & 0o022) !== 0 || (uid !== undefined && pst.uid !== 0 && (!allowUidOwner || pst.uid !== uid)))) {
    return null;
  }
  return real;
}

export function resolvePinnedBinary(cfg = {}) {
  if (cfg?.credential_boundary) {
    const verified = trustedExecutable(cfg.credential_boundary, { allowUidOwner: true });
    if (!verified) throw new CoordError("MANAGED_BOUNDARY_UNAVAILABLE", "Configured credential boundary is unavailable or untrusted");
    return verified;
  }
  for (const candidate of PINNED_BOUNDARIES) {
    const verified = trustedExecutable(candidate, { allowUidOwner: false });
    if (verified) return verified;
  }
  throw new CoordError("MANAGED_BOUNDARY_UNAVAILABLE", "No pinned credential boundary binary available");
}

function isAllowedBrokerHostname(hostname, protocol) {
  if (protocol === "tls:") return Boolean(hostname);
  const host = hostname.toLowerCase();
  if (host === "127.0.0.1" || host === "localhost" || host === "[::1]" || host === "::1") return true;
  if (host.endsWith(".ts.net")) return true;
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const a = Number(m[1]), b = Number(m[2]), c = Number(m[3]), d = Number(m[4]);
  if ([a, b, c, d].some(n => n < 0 || n > 255)) return false;
  return a === 100 && b >= 64 && b <= 127;
}

export function validateBrokerUrl(raw) {
  let url;
  try { url = new URL(String(raw ?? "")); } catch { throw new CoordError("INVALID", "Broker URL invalid"); }
  if (!["nats:", "tls:"].includes(url.protocol) || url.username || url.password || url.search || url.hash || (url.pathname && url.pathname !== "/")) {
    throw new CoordError("INVALID", "Broker URL must not contain authentication, query or path");
  }
  if (!isAllowedBrokerHostname(url.hostname, url.protocol)) {
    throw new CoordError("INVALID", "Cleartext broker URL restricted to loopback or tailnet host");
  }
  return url.toString();
}

export async function fetchMachineSecret(key, cfg = {}, deps = {}) {
  validateKeyName(key);
  const bin = resolvePinnedBinary(cfg);
  const pool = cfg?.secretspec_pool;
  if (pool !== undefined && (typeof pool !== "string" || !/^[A-Za-z0-9_.-]{1,128}$/.test(pool))) {
    throw new CoordError("INVALID", "Invalid secretspec pool identifier");
  }
  const argv = [...(pool ? ["--pool", pool] : []), "get", key, "--machine", "--reason=ade-coord daemon broker connection"];
  const timeoutMs = deps.timeoutMs ?? 10_000;
  const killGraceMs = deps.killGraceMs ?? 1500;
  const spawner = deps.spawn ?? spawn;
  const telemetry = deps.telemetry;
  if (telemetry) { telemetry.secretspec_calls++; telemetry.subprocesses_spawned++; }

  const frame = Buffer.alloc(MAX_SECRET_BYTES + 2);
  let len = 0, overflow = false, timedOut = false, spawnErr = false;
  try {
    const child = spawner(bin, argv, {
      cwd: "/",
      env: { PATH: "/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin" },
      detached: true,
      stdio: ["ignore", "pipe", "ignore"],
    });
    const outcome = await new Promise(resolvePromise => {
      let settled = false, stopping = false, killTimer = null, hardTimer = null;
      const finish = res => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (killTimer) clearTimeout(killTimer);
        if (hardTimer) clearTimeout(hardTimer);
        resolvePromise(res);
      };
      const killGroup = sig => {
        try { if (child.pid) process.kill(-child.pid, sig); return; } catch {}
        try { child.kill(sig); } catch {}
      };
      const stopChild = () => {
        if (stopping) return;
        stopping = true;
        try { child.stdout?.destroy?.(); } catch {}
        killGroup("SIGTERM");
        killTimer = setTimeout(() => killGroup("SIGKILL"), killGraceMs);
        killTimer.unref?.();
        hardTimer = setTimeout(() => finish({ code: null, signal: "KILL_TIMEOUT" }), killGraceMs + 1000);
        hardTimer.unref?.();
      };
      const timer = setTimeout(() => { timedOut = true; stopChild(); }, timeoutMs);
      timer.unref?.();
      child.stdout?.on("data", chunk => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        try {
          if (overflow || stopping) return;
          const room = frame.length - len;
          if (buf.length > room) {
            overflow = true;
            stopChild();
            return;
          }
          buf.copy(frame, len);
          len += buf.length;
          if (len === frame.length) {
            overflow = true;
            stopChild();
          }
        } finally {
          buf.fill(0);
        }
      });
      child.once("error", () => { spawnErr = true; finish({ code: null, signal: "ERR" }); });
      child.once("close", (code, signal) => { finish({ code, signal }); });
    });

    if (overflow) throw new CoordError("MESSAGE_TOO_LARGE", "Credential response exceeded maximum size");
    if (spawnErr || timedOut || outcome.code !== 0 || outcome.signal !== null) {
      throw new CoordError("MANAGED_BOUNDARY_UNAVAILABLE", "Managed credential boundary read failed");
    }
    if (len === 1 && frame[0] === 0x4d) throw new CoordError("CREDENTIAL_MISSING", "Declared credential is unset");
    if (len >= 1 && frame[0] === 0x56) {
      if (len === 1) throw new CoordError("CREDENTIAL_EMPTY", "Credential value is empty");
      try {
        // UTF-8 fatal decode preserves exact value without trimming; note JS strings
        // are heap-immutable once constructed even after zeroing `frame`.
        return new TextDecoder("utf-8", { fatal: true }).decode(frame.subarray(1, len));
      } catch {
        throw new CoordError("INVALID", "Credential bytes are not valid UTF-8");
      }
    }
    throw new CoordError("MANAGED_BOUNDARY_UNAVAILABLE", "Malformed credential boundary framing");
  } finally {
    frame.fill(0);
  }
}

export function readValidatedConfiguration({ configPath, markerPath, includeRegistry = true } = {}) {
  let file = configPath || process.env.ADE_COORD_CONFIG;
  if (!file) {
    const marker = markerPath || process.env.ADE_COORD_ENROLLMENT_MARKER || join(homedir(), ".local/state/ade-coord/enrollment.json");
    const mstat = lstatSync(marker);
    if (mstat.isSymbolicLink() || !mstat.isFile()) throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Enrollment marker untrusted");
    file = JSON.parse(readFileSync(marker, "utf8")).config;
  }
  if (typeof file !== "string" || !isAbsolute(file)) throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Absolute config path required");
  const cfg = JSON.parse(readFileSync(file, "utf8"));
  const mf = cfg?.generation_manifest;
  if (typeof mf !== "string" || !isAbsolute(mf)) throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Generation manifest required");
  const manifest = JSON.parse(readFileSync(mf, "utf8"));
  if (manifest.generation !== cfg.generation || manifest.reconciled !== true) {
    throw new CoordError("GENERATION", "Configuration generation differs from reconciled manifest");
  }
  for (const key of ["roles", "claims", "aliases", "assignments"]) {
    if (!cfg[key] || typeof cfg[key] !== "object" || Array.isArray(cfg[key])) {
      throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Malformed coordination config sections");
    }
  }
  if (!isAbsolute(cfg.state_dir ?? "") || !cfg.identity || !["host", "server"].every(k => typeof cfg.identity[k] === "string" && cfg.identity[k])) {
    throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Invalid state_dir or host identity");
  }
  const baseCfg = { ...cfg, _adeConfigPath: file, _manifest: manifest };
  if (!includeRegistry) return baseCfg;
  const reg = readEnrolledRegistry(cfg.state_dir, cfg.generation);
  return mergeConfigWithRegistry(baseCfg, reg);
}

function admissionMarker(stateDir, role) {
  const path = join(stateDir, "admission-" + createHash("sha256").update(role).digest("hex") + ".json");
  try {
    const value = JSON.parse(readFileSync(path, "utf8"));
    if (value.role_id !== role || typeof value.generation !== "string" || !value.owner ||
        (!Number.isSafeInteger(value.ownership_epoch) || value.ownership_epoch < 1) ||
        !["host", "server", "agent"].every(k => typeof value.owner[k] === "string" && value.owner[k]) ||
        !["draining", "retired"].includes(value.state)) {
      throw new Error();
    }
    return value;
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw new CoordError("UNKNOWN", "Enrolled admission marker unavailable");
  }
}

function assertAdmission(marker, current) {
  if (marker && marker.generation === current.record.generation &&
      marker.ownership_epoch === current.record.ownership_epoch &&
      isDeepStrictEqual(marker.owner, current.record.owner)) {
    throw new CoordError("STALE", "Enrolled role admission is draining or retired");
  }
}

export class DaemonCursorStore {
  constructor(stateDir) {
    this.dir = resolve(stateDir);
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    privatePath(this.dir, true);
    const file = join(this.dir, "daemon.sqlite");
    if (!existsSync(file)) {
      try { const fd = openSync(file, "wx", 0o600); closeSync(fd); } catch (e) { if (e.code !== "EEXIST") throw e; }
    }
    privatePath(file);
    for (const suffix of ["-wal", "-shm"]) if (existsSync(file + suffix)) privatePath(file + suffix);
    this.db = new DatabaseSync(file);
    this.db.exec(`PRAGMA busy_timeout=10000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA cache_size=-2000;
      CREATE TABLE IF NOT EXISTS cursor(id INTEGER PRIMARY KEY CHECK (id=1), generation TEXT NOT NULL, stream_created TEXT NOT NULL, seq INTEGER NOT NULL, subject TEXT, sha256 TEXT, updated_at TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS quarantine(role TEXT NOT NULL, id TEXT NOT NULL, reason TEXT NOT NULL, recorded_at TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(role, id));`);
    try { this.db.exec("ALTER TABLE quarantine ADD COLUMN attempts INTEGER NOT NULL DEFAULT 1"); } catch {}
  }
  getCursor() {
    return this.db.prepare("SELECT generation, stream_created, seq, subject, sha256, updated_at FROM cursor WHERE id=1").get() ?? null;
  }
  setCursor({ generation, stream_created, seq, subject: subj = null, sha256 = null }) {
    const now = new Date().toISOString();
    this.db.prepare(
      `INSERT INTO cursor(id, generation, stream_created, seq, subject, sha256, updated_at) VALUES (1,?,?,?,?,?,?)
       ON CONFLICT(id) DO UPDATE SET generation=excluded.generation, stream_created=excluded.stream_created, seq=excluded.seq, subject=excluded.subject, sha256=excluded.sha256, updated_at=excluded.updated_at
       WHERE cursor.generation != excluded.generation OR cursor.stream_created != excluded.stream_created OR excluded.seq >= cursor.seq`
    ).run(generation, stream_created, seq, subj, sha256, now);
  }
  isQuarantined(role, id, { ttlMs = 60_000 } = {}) {
    const r = safeToken(role), i = safeToken(id);
    const row = this.db.prepare("SELECT recorded_at, attempts FROM quarantine WHERE role=? AND id=?").get(r, i);
    if (!row) return false;
    const attempts = Number.isInteger(row.attempts) && row.attempts > 0 ? row.attempts : 1;
    const effectiveTtl = ttlMs === 0 ? 0 : Math.min(3_600_000, ttlMs * (2 ** Math.min(attempts - 1, 6)));
    const ts = Date.parse(row.recorded_at);
    if (Number.isFinite(ts) && (Date.now() - ts) < effectiveTtl) return true;
    return false;
  }
  quarantine(role, id, reason) {
    const r = safeToken(role), i = safeToken(id), rsn = String(reason);
    const existing = this.db.prepare("SELECT reason, attempts FROM quarantine WHERE role=? AND id=?").get(r, i);
    const now = new Date().toISOString();
    if (!existing) {
      this.db.prepare("INSERT INTO quarantine(role, id, reason, recorded_at, attempts) VALUES (?,?,?,?,1)")
        .run(r, i, rsn, now);
      return true;
    }
    const nextAttempts = Math.min((existing.attempts ?? 1) + 1, 10);
    this.db.prepare("UPDATE quarantine SET reason=?, recorded_at=?, attempts=? WHERE role=? AND id=?")
      .run(rsn, now, nextAttempts, r, i);
    return existing.reason !== rsn;
  }
  clearQuarantine(role, id) {
    this.db.prepare("DELETE FROM quarantine WHERE role=? AND id=?").run(safeToken(role), safeToken(id));
  }
  expiredQuarantineRoles(ttlMs = 60_000) {
    const rows = this.db.prepare("SELECT role, recorded_at, attempts FROM quarantine").all();
    const nowMs = Date.now();
    const roles = new Set();
    for (const row of rows) {
      const attempts = Number.isInteger(row.attempts) && row.attempts > 0 ? row.attempts : 1;
      const effectiveTtl = Math.min(3_600_000, ttlMs * (2 ** Math.min(attempts - 1, 6)));
      const ts = Date.parse(row.recorded_at);
      if (!Number.isFinite(ts) || (nowMs - ts) >= effectiveTtl) roles.add(row.role);
    }
    return [...roles];
  }
  close() { this.db.close(); }
}

const authorityOf = s => ({ owner: s.record.owner, ownership_epoch: s.record.ownership_epoch, generation: s.record.generation, revision: s.revision });

function appendAudit(stateDir, entry) {
  try {
    const path = join(stateDir, "daemon-audit.jsonl");
    const fd = openSync(path, "a", 0o600);
    try { writeSync(fd, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + "\n"); }
    finally { closeSync(fd); }
  } catch {}
}

function isAuthError(err) {
  const msg = String(err?.message ?? err ?? "");
  return err?.name === "AuthorizationError" || /authorization violation|authentication|user authentication expired/i.test(msg);
}

export class CoordDaemon {
  constructor({ configPath, markerPath, releaseId = null, deps = {} } = {}) {
    this.configPath = configPath || process.env.ADE_COORD_CONFIG || null;
    this.markerPath = markerPath || process.env.ADE_COORD_ENROLLMENT_MARKER || null;
    this.deps = deps;
    this.releaseId = releaseId ?? this._readBuildReleaseId();
    this.cfg = readValidatedConfiguration({ configPath: this.configPath, markerPath: this.markerPath, includeRegistry: false });
    this.stateDir = resolve(this.cfg.state_dir);
    this.runtimeRoot = resolve(fileURLToPath(new URL("../../", import.meta.url)));
    this.localState = new LocalState(this.stateDir, { generation: this.cfg.generation });
    this.fleet = new Fleet(this.stateDir);
    this.cursorStore = new DaemonCursorStore(this.stateDir);
    this.sockPath = join(this.stateDir, "coord.sock");
    this.sockInode = null;
    this.server = null;
    this.nc = null;
    this.core = null;
    this.artifacts = null;
    this.delivery = null;
    this.connectPromise = null;
    this.approvedBrokerUrl = null;
    this.currentToken = null;
    this.currentTokenHash = null;
    this.failedTokenHash = null;
    this.authCircuitOpen = false;
    this.authCircuitOpenedAt = 0;
    this.authCircuitCooldownMs = deps.authCircuitCooldownMs ?? 60_000;
    this.onUpgradeExit = deps.onUpgradeExit ?? (code => process.exit(code));
    this.authErrorCount = 0;
    this.refreshPromise = null;
    this.stopped = false;
    this.connected = false;
    this._stdinActive = false;
    this.lastObservedSeq = 0;
    this.lastCursorFlush = null;
    this.cursorDirty = false;
    this.cursorFlushTimer = null;
    this.tailHandle = null;
    this.heartbeatTimer = null;
    this.roleQueues = new Map();
    this.roleDirty = new Map();
    this.roleRetryTimers = new Map();
    this._activeRoleWorkers = 0;
    this._roleSlotWaiters = [];
    this._activeLargeIpc = 0;
    this._largeIpcWaiters = [];
    this.wakeTimers = new Map();
    this.wakeInFlight = new Set();
    this.wakeDirty = new Set();
    this.deferredBusyRoles = new Map();
    this.registrySyncTimer = null;
    this._registrySyncPromise = null;
    this.registrySyncDirty = false;
    this.registrySyncFailures = 0;
    this.telemetry = {
      secretspec_calls: 0,
      auth_refreshes: 0,
      subprocesses_spawned: 0,
      wake_errors: 0,
      ipc_requests: 0,
      ipc_errors: 0,
      ipc_fallbacks: 0,
      ipc_latencies_ms: [],
      consumer_recreated: 0,
    };
  }

  _readBuildReleaseId({ checkCurrent = false } = {}) {
    if (this.deps.readBuildReleaseId) return this.deps.readBuildReleaseId({ checkCurrent });
    try {
      const root = this.runtimeRoot ?? resolve(fileURLToPath(new URL("../../", import.meta.url)));
      const manifestFile = checkCurrent && basename(dirname(root)) === "releases"
        ? join(dirname(dirname(root)), "current", "ade-runtime-build.json")
        : join(root, "ade-runtime-build.json");
      const build = JSON.parse(readFileSync(manifestFile, "utf8"));
      return typeof build.source_head === "string" ? build.source_head : null;
    } catch { return null; }
  }

  _recordLatency(ms) {
    const arr = this.telemetry.ipc_latencies_ms;
    arr.push(ms);
    if (arr.length > 500) arr.shift();
  }

  _p95LatencyMs() {
    const arr = this.telemetry.ipc_latencies_ms;
    if (!arr.length) return 0;
    const sorted = [...arr].sort((a, b) => a - b);
    return Math.round(sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))] * 1000) / 1000;
  }

  stats() {
    return {
      running: !this.stopped,
      pid: process.pid,
      connected: this.connected,
      auth_circuit_open: this.authCircuitOpen,
      secretspec_calls: this.telemetry.secretspec_calls,
      auth_refreshes: this.telemetry.auth_refreshes,
      subprocesses_spawned: this.telemetry.subprocesses_spawned,
      wake_errors: this.telemetry.wake_errors,
      ipc_requests: this.telemetry.ipc_requests,
      ipc_errors: this.telemetry.ipc_errors,
      ipc_fallbacks: this.telemetry.ipc_fallbacks,
      ipc_p95_ms: this._p95LatencyMs(),
      consumer_recreated: this.telemetry.consumer_recreated,
      stream_seq: this.lastObservedSeq,
      roles_total: Object.keys(this.cfg?.roles ?? {}).length,
      deferred_busy_count: this.deferredBusyRoles.size,
      active_role_queues: this.roleQueues.size,
      rss_bytes: process.memoryUsage().rss,
      release_id: this.releaseId,
      capabilities: ["fleet_leads_v1"],
    };
  }

  _isAuthCircuitOpen() {
    if (!this.authCircuitOpen) return false;
    return (Date.now() - this.authCircuitOpenedAt) < this.authCircuitCooldownMs;
  }

  async resolveEndpointAndCredentials({ forceTokenRefresh = false } = {}) {
    const freshCfg = readValidatedConfiguration({ configPath: this.configPath, markerPath: this.markerPath });
    this.cfg = freshCfg;
    if (!this.approvedBrokerUrl) {
      if (freshCfg.broker_url) {
        this.approvedBrokerUrl = validateBrokerUrl(freshCfg.broker_url);
      } else {
        const rawUrl = await (this.deps.fetchSecret ?? fetchMachineSecret)("ADE_NATS_URL", freshCfg, { telemetry: this.telemetry });
        this.approvedBrokerUrl = validateBrokerUrl(rawUrl);
      }
    }
    if (!this.currentToken || forceTokenRefresh) {
      const tok = await (this.deps.fetchSecret ?? fetchMachineSecret)("ADE_NATS_TOKEN", freshCfg, { telemetry: this.telemetry });
      const tokHash = sha256Hex(Buffer.from(tok, "utf8"));
      if (forceTokenRefresh && this.failedTokenHash && tokHash === this.failedTokenHash) {
        this.authCircuitOpen = true;
        this.authCircuitOpenedAt = Date.now();
        throw new CoordError("AUTH_TOKEN_UNCHANGED", "Refreshed credential matches failed broker token");
      }
      this.currentToken = tok;
      this.currentTokenHash = tokHash;
      this.failedTokenHash = null;
      this.authCircuitOpen = false;
      this.authCircuitOpenedAt = 0;
      this.authErrorCount = 0;
    }
  }

  async refreshAuthSingleFlight() {
    if (this.refreshPromise) return this.refreshPromise;
    this.refreshPromise = (async () => {
      this.telemetry.auth_refreshes++;
      this.failedTokenHash = this.currentTokenHash;
      await this.resolveEndpointAndCredentials({ forceTokenRefresh: true });
    })().finally(() => { this.refreshPromise = null; });
    return this.refreshPromise;
  }

  _ensureHeartbeat() {
    if (this.stopped || this.heartbeatTimer) return;
    this.heartbeatTimer = setInterval(() => { this._heartbeat().catch(() => {}); }, HEARTBEAT_MS);
    this.heartbeatTimer.unref?.();
  }

  async connectBroker() {
    const connector = this.deps.connect ?? connect;
    let attempt = 0;
    while (!this.stopped) {
      let openedNc = null;
      try {
        if (!this.approvedBrokerUrl || !this.currentToken) {
          await this.resolveEndpointAndCredentials();
        }
        openedNc = await connector({
          servers: [this.approvedBrokerUrl],
          ignoreClusterUpdates: true,
          noRandomize: true,
          maxReconnectAttempts: -1,
          reconnectTimeWait: 2000,
          pingInterval: 15_000,
          timeout: 10_000,
          authenticator: tokenAuthenticator(() => this.currentToken ?? ""),
        });
        this.nc = openedNc;
        const coordConnect = this.deps.connectCoordination ?? Coordination.connect;
        this.core = await coordConnect(openedNc, { generation: this.cfg.generation });
        this.artifacts = new Artifacts(openedNc);
        this.delivery = new Delivery(this.core, this.localState, this.artifacts);
        await this.attachTailer();
        if (typeof this.core.exportRegistryProjection === "function") {
          let staticCfg = null;
          try { staticCfg = readValidatedConfiguration({ configPath: this.configPath, markerPath: this.markerPath, includeRegistry: false }); } catch {}
          await syncEnrolledRegistry(this.core, this.stateDir, staticCfg);
          this.cfg = readValidatedConfiguration({ configPath: this.configPath, markerPath: this.markerPath });
          await flushPendingAssignments(this.core, this.stateDir, this.cfg.identity).catch(() => {});
        }
        this.connected = true;
        this.registrySyncFailures = 0;
        this.failedTokenHash = null;
        this.authCircuitOpen = false;
        this.authCircuitOpenedAt = 0;
        this.authErrorCount = 0;
        this._watchConnectionStatus(openedNc);
        return;
      } catch (err) {
        this.connected = false;
        this.core = null;
        if (openedNc) {
          if (this.nc === openedNc) this.nc = null;
          try { await openedNc.close(); } catch {}
        }
        if (err instanceof CoordError && ["CREDENTIAL_MISSING", "CREDENTIAL_EMPTY", "AUTH_TOKEN_UNCHANGED", "GENERATION", "UNSUPPORTED", "INVALID"].includes(err.code)) {
          throw err;
        }
        if (isAuthError(err) && !this._isAuthCircuitOpen()) {
          try { await this.refreshAuthSingleFlight(); } catch (refreshErr) {
            if (refreshErr instanceof CoordError && ["CREDENTIAL_MISSING", "CREDENTIAL_EMPTY", "AUTH_TOKEN_UNCHANGED"].includes(refreshErr.code)) throw refreshErr;
          }
        }
        const waitMs = this.deps.connectRetryMs ?? AUTH_BACKOFF_MS[Math.min(attempt, AUTH_BACKOFF_MS.length - 1)];
        attempt++;
        await new Promise(r => setTimeout(r, waitMs));
      }
    }
  }

  _watchConnectionStatus(nc) {
    (async () => {
      try {
        for await (const s of nc.status()) {
          if (this.stopped) break;
          if (s.type === "disconnect" || s.type === "reconnecting") this.connected = false;
          else if (s.type === "reconnect") { this.connected = true; this.authErrorCount = 0; }
          else if (s.type === "error" && isAuthError(s.data)) {
            this.connected = false;
            this.authErrorCount++;
            if (!this._isAuthCircuitOpen()) {
              this.refreshAuthSingleFlight().catch(() => {});
            }
          }
        }
      } catch {}
    })();
    nc.closed().then(err => {
      this.connected = false;
      if (this.nc === nc) this.nc = null;
      if (!this.stopped && err && !this.connectPromise) {
        this.connectPromise = this.connectBroker().catch(() => {}).finally(() => { this.connectPromise = null; });
      }
    }).catch(() => {});
  }

  async _verifyStreamAndCursor() {
    const info = await this.core.manager.streams.info(STREAM);
    const saved = this.cursorStore.getCursor();
    const lastSeq = info?.state?.last_seq ?? 0;
    const firstSeq = info?.state?.first_seq ?? 0;
    let startSeq = lastSeq;
    let needsCatchUp = false;
    if (saved) {
      if (saved.generation !== this.cfg.generation || saved.stream_created !== info.created || saved.seq > lastSeq) {
        throw new CoordError("GENERATION", "Persisted tailer cursor conflicts with broker stream identity");
      }
      if (saved.seq > 0) {
        if (!saved.subject || !saved.sha256) {
          needsCatchUp = true;
          startSeq = lastSeq;
        } else {
          const atSeq = await this.core.manager.streams.getMessage(STREAM, { seq: saved.seq });
          if (!atSeq || atSeq.subject !== saved.subject || sha256Hex(atSeq.data) !== saved.sha256) {
            throw new CoordError("GENERATION", "Persisted tailer cursor message digest mismatch");
          }
          if (firstSeq > saved.seq + 1 || (lastSeq - saved.seq) > 1000) {
            needsCatchUp = true;
            startSeq = lastSeq;
          } else {
            startSeq = saved.seq;
          }
        }
      } else if (lastSeq > 0) {
        needsCatchUp = true;
        startSeq = lastSeq;
      } else {
        startSeq = 0;
      }
    } else {
      needsCatchUp = lastSeq > 0;
      startSeq = lastSeq;
    }
    this.lastObservedSeq = startSeq;
    if (needsCatchUp) {
      await this.catchUpLocalRoles();
      await this._persistSeq(lastSeq, info.created);
    } else if (!saved && lastSeq === 0) {
      this.cursorStore.setCursor({ generation: this.cfg.generation, stream_created: info.created, seq: 0 });
    }
    return { info, startSeq };
  }

  async _persistSeq(seq, streamCreated, { allowStopped = false } = {}) {
    if (!seq || !this.core || (this.stopped && !allowStopped)) return false;
    let msg = null;
    try { msg = await this.core.manager.streams.getMessage(STREAM, { seq }); } catch { return false; }
    if (!msg?.subject) return false;
    this.cursorStore.setCursor({
      generation: this.cfg.generation,
      stream_created: streamCreated,
      seq,
      subject: msg.subject,
      sha256: sha256Hex(msg.data),
    });
    return true;
  }

  _hasPendingRoleWork() {
    return (
      this.roleQueues.size > 0 ||
      this.roleRetryTimers.size > 0 ||
      (this.registrySyncDirty && this.registrySyncFailures === 0) ||
      Boolean(this.registrySyncTimer && this.registrySyncFailures === 0) ||
      Boolean(this._registrySyncPromise)
    );
  }

  _scheduleCursorFlush() {
    if (this.stopped || this.cursorFlushTimer) return;
    this.cursorFlushTimer = setTimeout(() => {
      this.cursorFlushTimer = null;
      this.flushCursor().catch(() => {});
    }, 250);
    this.cursorFlushTimer.unref?.();
  }

  async catchUpLocalRoles() {
    const cfg = this.cfg;
    for (const [role, settings] of Object.entries(cfg.roles ?? {})) {
      if (settings?.controller === true) {
        await this.enqueueRoleProcessing(role);
      }
    }
  }

  async attachTailer() {
    if (!this.core || this.stopped) return;
    const { info, startSeq } = await this._verifyStreamAndCursor();
    const consumer = await this.core.js.consumers.get(STREAM, {
      filter_subjects: TAIL_SUBJECTS,
      headers_only: true,
      deliver_policy: DeliverPolicy.StartSequence,
      opt_start_seq: Math.max(1, startSeq + 1),
    });
    const iter = await consumer.consume({ max_messages: 100, expires: 30_000 });
    this.tailHandle = iter;
    (async () => {
      try {
        for await (const status of iter.status()) {
          if (status.type === "ordered_consumer_recreated") {
            this.telemetry.consumer_recreated++;
            await this._verifyStreamAndCursor();
          }
        }
      } catch {}
    })();
    (async () => {
      try {
        for await (const m of iter) {
          if (this.stopped) break;
          await this._handleConsumerMessage(m, info.created);
        }
      } catch {}
    })();
    this._ensureHeartbeat();
  }

  _scheduleRegistrySync(delayMs = 100) {
    if (this.stopped || typeof this.core?.exportRegistryProjection !== "function") return;
    this.registrySyncDirty = true;
    if (this.registrySyncTimer || this._registrySyncPromise) return;
    this.registrySyncTimer = setTimeout(() => {
      this.registrySyncTimer = null;
      if (this.stopped || !this.core || !this.connected || this._registrySyncPromise) return;
      this._registrySyncPromise = this._runRegistrySyncLoop().finally(() => {
        this._registrySyncPromise = null;
        if (this.registrySyncDirty && !this.stopped && this.core && this.connected && !this.registrySyncTimer) {
          const table = this.deps.registrySyncBackoffMs ?? REGISTRY_SYNC_BACKOFF_MS;
          const delay = this.registrySyncFailures > 0
            ? table[Math.min(this.registrySyncFailures - 1, table.length - 1)]
            : 100;
          this._scheduleRegistrySync(delay);
        }
      });
    }, delayMs);
    this.registrySyncTimer.unref?.();
  }

  async _runRegistrySyncLoop() {
    while (!this.stopped && this.core && this.connected && this.registrySyncDirty) {
      this.registrySyncDirty = false;
      const prevRoles = this.cfg?.roles ?? {};
      let staticCfg = null;
      try {
        staticCfg = readValidatedConfiguration({ configPath: this.configPath, markerPath: this.markerPath, includeRegistry: false });
      } catch {
        this.registrySyncFailures += 1;
        this.registrySyncDirty = true;
        break;
      }
      try {
        const res = await syncEnrolledRegistry(this.core, this.stateDir, staticCfg);
        this.cfg = readValidatedConfiguration({ configPath: this.configPath, markerPath: this.markerPath });
        if (res?.stale) {
          this.registrySyncFailures += 1;
          this.registrySyncDirty = true;
        } else {
          this.registrySyncFailures = 0;
        }
        if (this.stopped) break;
        for (const [roleId, rMeta] of Object.entries(this.cfg?.roles ?? {})) {
          if (rMeta?.controller === true && !prevRoles[roleId]?.controller) {
            await this.enqueueRoleProcessing(roleId);
          }
        }
        if (res?.stale) break;
      } catch {
        this.registrySyncFailures += 1;
        this.registrySyncDirty = true;
        break;
      }
    }
  }

  async _handleConsumerMessage(m, streamCreated) {
    const seq = m.seq ?? m.info?.streamSequence ?? 0;
    const subj = m.subject ?? "";
    const parts = subj.split(".");
    if (parts[0] === "ade" && parts[1] === "v1") {
      if ((parts[2] === "report" || parts[2] === "role") && parts[3]) {
        const role = parts[3];
        if (this.cfg?.roles?.[role]?.controller === true) {
          this.enqueueRoleProcessing(role);
        }
      }
      if (["role", "alias", "assignment", "claim"].includes(parts[2])) {
        this._scheduleRegistrySync();
      }
    }
    if (seq > this.lastObservedSeq) {
      this.lastObservedSeq = seq;
      this.lastCursorFlush = { seq, streamCreated };
      this.cursorDirty = true;
      this._scheduleCursorFlush();
    }
  }

  async flushCursor({ allowStopped = false } = {}) {
    if (!this.cursorDirty || !this.lastCursorFlush || !this.core) return;
    if (this.stopped && !allowStopped) return;
    if (this._hasPendingRoleWork()) {
      if (!this.stopped) this._scheduleCursorFlush();
      return;
    }
    const { seq, streamCreated } = this.lastCursorFlush;
    const persisted = await this._persistSeq(seq, streamCreated, { allowStopped });
    if (persisted && this.lastCursorFlush?.seq === seq) {
      this.cursorDirty = false;
    } else if (!persisted && !this.stopped) {
      this._scheduleCursorFlush();
    }
  }

  async _heartbeat() {
    if (this.stopped) return;
    this.cfg = readValidatedConfiguration({ configPath: this.configPath, markerPath: this.markerPath });
    if (!this.connected && !this._isAuthCircuitOpen() && !this.connectPromise) {
      this.connectPromise = this.connectBroker().catch(() => {}).finally(() => { this.connectPromise = null; });
      return;
    }
    if (this.core && this.connected) {
      if (this.core.generation !== this.cfg.generation && this.nc) {
        this.core = await Coordination.connect(this.nc, { generation: this.cfg.generation });
        this.delivery = new Delivery(this.core, this.localState, this.artifacts);
      }
      if (this.core.generation === this.cfg.generation) this.fleet.refresh(this.core);
      if (typeof this.core.exportRegistryProjection === "function") {
        await flushPendingAssignments(this.core, this.stateDir, this.cfg.identity).catch(() => {});
        if (this.registrySyncDirty && !this.registrySyncTimer && !this._registrySyncPromise) {
          this._scheduleRegistrySync(0);
        }
      }
      const info = await this.core.manager.streams.info(STREAM);
      const lastSeq = info?.state?.last_seq ?? 0;
      if (lastSeq > this.lastObservedSeq) {
        const delta = lastSeq - this.lastObservedSeq;
        if (delta <= 25 && this.lastObservedSeq > 0) {
          const touchedRoles = new Set();
          let sawRegistryUpdate = false;
          for (let seq = this.lastObservedSeq + 1; seq <= lastSeq; seq++) {
            try {
              const m = await this.core.manager.streams.getMessage(STREAM, { seq });
              const parts = (m?.subject ?? "").split(".");
              if (parts[0] === "ade" && parts[1] === "v1") {
                if ((parts[2] === "report" || parts[2] === "role") && parts[3] && this.cfg?.roles?.[parts[3]]?.controller === true) {
                  touchedRoles.add(parts[3]);
                }
                if (["role", "alias", "assignment", "claim"].includes(parts[2])) {
                  sawRegistryUpdate = true;
                }
              }
            } catch {}
          }
          if (sawRegistryUpdate) this._scheduleRegistrySync(0);
          for (const role of touchedRoles) await this.enqueueRoleProcessing(role);
        } else {
          this._scheduleRegistrySync(0);
          await this.catchUpLocalRoles();
        }
        this.lastObservedSeq = lastSeq;
        this.lastCursorFlush = { seq: lastSeq, streamCreated: info.created };
        this.cursorDirty = true;
        await this.flushCursor();
      }
      for (const role of this.cursorStore.expiredQuarantineRoles()) {
        if (this.cfg?.roles?.[role]?.controller === true) await this.enqueueRoleProcessing(role);
      }
    }
    // Exit cleanly with code 76 on release upgrade when idle before re-scheduling deferred-busy wakes.
    if (this.releaseId) {
      const latestRelease = this._readBuildReleaseId({ checkCurrent: true });
      if (latestRelease && latestRelease !== this.releaseId && !this._hasPendingRoleWork() && this.wakeTimers.size === 0 && this.wakeInFlight.size === 0) {
        await this.shutdown();
        this.onUpgradeExit(76);
        return;
      }
    }
    if (!this.stopped && this.core && this.connected && this.deferredBusyRoles.size > 0) {
      for (const roles of this.deferredBusyRoles.values()) {
        for (const role of roles) this._scheduleWake(role, 0);
      }
    }
  }

  async _acquireRoleSlot() {
    while (this._activeRoleWorkers >= MAX_CONCURRENT_ROLE_WORKERS && !this.stopped) {
      await new Promise(resolvePromise => { this._roleSlotWaiters.push(resolvePromise); });
    }
    if (this.stopped) return false;
    this._activeRoleWorkers++;
    return true;
  }

  _releaseRoleSlot() {
    this._activeRoleWorkers = Math.max(0, this._activeRoleWorkers - 1);
    const next = this._roleSlotWaiters.shift();
    if (next) next();
  }

  enqueueRoleProcessing(role) {
    this.roleDirty.set(role, true);
    if (this.roleQueues.has(role)) return this.roleQueues.get(role);
    const pendingRetry = this.roleRetryTimers.get(role);
    if (pendingRetry) { clearTimeout(pendingRetry); this.roleRetryTimers.delete(role); }
    const p = (async () => {
      while (!this.stopped && this.roleDirty.has(role)) {
        const acquired = await this._acquireRoleSlot();
        if (!acquired) break;
        try {
          if (this.stopped) break;
          this.roleDirty.delete(role);
          await this._processRoleInbox(role);
        } catch {
          if (!this.stopped && !this.roleRetryTimers.has(role)) {
            const retryTimer = setTimeout(() => {
              this.roleRetryTimers.delete(role);
              if (!this.stopped) this.enqueueRoleProcessing(role);
            }, 5000);
            retryTimer.unref?.();
            this.roleRetryTimers.set(role, retryTimer);
          }
          break;
        } finally {
          this._releaseRoleSlot();
        }
      }
    })().finally(() => { this.roleQueues.delete(role); });
    this.roleQueues.set(role, p);
    return p;
  }

  async _processRoleInbox(role) {
    const cfg = readValidatedConfiguration({ configPath: this.configPath, markerPath: this.markerPath });
    this.cfg = cfg;
    if (cfg.roles?.[role]?.controller !== true) return;
    const current = await this.core.getRole(role);
    if (!current || current.record.state !== "active") return;
    if (current.record.owner.host !== cfg.identity.host || current.record.owner.server !== cfg.identity.server) return;
    const pending = await this.core.listInbox(role);
    let recorded = 0;
    for (const item of pending) {
      const report = item.record.report;
      const msgId = report.message_id;
      if (this.cursorStore.isQuarantined(role, msgId)) continue;
      const sender = report.payload?.sender;
      const senderKey = typeof sender === "string" ? sender : null;
      const assignments = cfg.assignments ?? {};
      let assignment = senderKey && Object.hasOwn(assignments, senderKey) ? assignments[senderKey] : null;
      if ((!assignment || !assignmentMatches(report, assignment, role)) && senderKey &&
          typeof this.core.getAssignment === "function" && isSafeToken(senderKey)) {
        let staticCfg = null;
        try { staticCfg = readValidatedConfiguration({ configPath: this.configPath, markerPath: this.markerPath, includeRegistry: false }); } catch {}
        if (!staticCfg?.assignments || !Object.hasOwn(staticCfg.assignments, senderKey)) {
          let remote = null;
          try {
            remote = await this.core.getAssignment(role, senderKey, { messageId: msgId });
          } catch (err) {
            if (!(err instanceof CoordError && err.code === "INVALID")) throw err;
          }
          if (remote?.record && !remote.record.revoked) {
            assignment = {
              recipient_role: remote.record.recipient_role,
              message_id: remote.record.message_id,
              assignment_revision: remote.revision,
              ownership_epoch: remote.record.ownership_epoch,
            };
            if (remote.record.enrollment_revision === undefined) {
              patchEnrolledRegistry(this.stateDir, cfg.generation, reg => { reg.assignments[senderKey] = assignment; });
              this.cfg = readValidatedConfiguration({ configPath: this.configPath, markerPath: this.markerPath });
            }
          }
        }
      }
      if (!assignmentMatches(report, assignment, role)) {
        if (this.cursorStore.quarantine(role, msgId, "REPORT_ASSIGNMENT_MISMATCH")) {
          appendAudit(this.stateDir, { command: "daemon intake", role_id: role, message_id: msgId, outcome: "quarantined:REPORT_ASSIGNMENT_MISMATCH" });
        }
        continue;
      }
      await this.delivery.intake(current, { message_id: msgId, authority: authorityOf(current) });
      this.cursorStore.clearQuarantine(role, msgId);
      recorded++;
    }
    if (pending.length > 0 && cfg.roles?.[role]?.wake === true) {
      this._scheduleWake(role, 50);
    }
    return { role_id: role, recorded };
  }

  _scheduleWake(role, delayMs) {
    if (this.stopped) return;
    if (this.wakeInFlight.has(role)) {
      this.wakeDirty.add(role);
      return;
    }
    if (this.wakeTimers.has(role)) return;
    const timer = setTimeout(() => {
      this.wakeTimers.delete(role);
      this._runWakeProcess(role).catch(() => {});
    }, delayMs);
    timer.unref?.();
    this.wakeTimers.set(role, timer);
  }

  async _runWakeProcess(role) {
    if (this.stopped) return;
    if (this.wakeInFlight.has(role)) {
      this.wakeDirty.add(role);
      return;
    }
    this.wakeInFlight.add(role);
    try {
      if (this.deps.wakeExecutor) {
        const res = await this.deps.wakeExecutor(role);
        this._handleWakeResult(role, res);
        return;
      }
      const wakeScript = join(this.runtimeRoot, "bin/ade_coord_wake_once.py");
      if (!existsSync(wakeScript)) {
        this.telemetry.wake_errors++;
        appendAudit(this.stateDir, { command: "daemon wake", role_id: role, outcome: "error:WAKE_SCRIPT_MISSING" });
        return;
      }
      let py = this.deps.python;
      if (!py) {
        if (this.cfg?.python_binary) {
          py = trustedExecutable(this.cfg.python_binary, { allowUidOwner: true });
          if (!py) {
            this.telemetry.wake_errors++;
            appendAudit(this.stateDir, { command: "daemon wake", role_id: role, outcome: "error:PYTHON_BINARY_UNTRUSTED" });
            return;
          }
        } else {
          py = "python3";
        }
      }
      this.telemetry.subprocesses_spawned++;
      const env = Object.fromEntries(
        Object.entries(process.env).filter(([k]) =>
          ["PATH", "HOME", "XDG_CONFIG_HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TMP", "TEMP", "PASEO_HOME", "PASEO_DAEMON_HOME", "ADE_STATE_DIR", "ADE_COORD_METRICS"].includes(k),
        ),
      );
      if (this.cfg?._adeConfigPath) env.ADE_COORD_CONFIG = this.cfg._adeConfigPath;
      const marker = this.markerPath || process.env.ADE_COORD_ENROLLMENT_MARKER;
      if (marker) env.ADE_COORD_ENROLLMENT_MARKER = marker;
      if (this.deps.paseoBinary) env.ADE_PASEO_BIN = this.deps.paseoBinary;
      const spawner = this.deps.spawn ?? spawn;
      const timeoutMs = this.deps.wakeTimeoutMs ?? 30_000;
      const killGraceMs = this.deps.killGraceMs ?? 1500;
      const result = await new Promise(resolvePromise => {
        const chunks = [];
        let len = 0;
        let settled = false, spawnErr = false, timedOut = false, stopping = false;
        let timer = null, killTimer = null, hardTimer = null, child = null;
        const finish = outcome => {
          if (settled) return;
          settled = true;
          if (timer) clearTimeout(timer);
          if (killTimer) clearTimeout(killTimer);
          if (hardTimer) clearTimeout(hardTimer);
          const txt = len > 0 ? Buffer.concat(chunks, len).toString("utf8") : "";
          resolvePromise({ txt, ...outcome, spawnErr, timedOut });
        };
        try {
          child = spawner(py, [wakeScript, "--role", role], { cwd: "/", env, detached: true, stdio: ["ignore", "pipe", "ignore"] });
        } catch {
          spawnErr = true;
          finish({ code: null, signal: "ERR" });
          return;
        }
        const killGroup = sig => {
          try { if (child?.pid) { process.kill(-child.pid, sig); return; } } catch {}
          try { child?.kill?.(sig); } catch {}
        };
        const stopChild = () => {
          if (stopping) return;
          stopping = true;
          try { child.stdout?.destroy?.(); } catch {}
          killGroup("SIGTERM");
          killTimer = setTimeout(() => killGroup("SIGKILL"), killGraceMs);
          killTimer.unref?.();
          hardTimer = setTimeout(() => finish({ code: null, signal: "KILL_TIMEOUT" }), killGraceMs + 1000);
          hardTimer.unref?.();
        };
        timer = setTimeout(() => { timedOut = true; stopChild(); }, timeoutMs);
        timer.unref?.();
        child.stdout?.on("data", d => {
          const buf = Buffer.isBuffer(d) ? d : Buffer.from(d);
          const room = 256 * 1024 - len;
          if (room <= 0) return;
          const slice = buf.length > room ? buf.subarray(0, room) : buf;
          chunks.push(slice);
          len += slice.length;
        });
        child.once("error", () => { spawnErr = true; finish({ code: null, signal: "ERR" }); });
        child.once("close", (code, signal) => { finish({ code, signal }); });
      });
      let parsed = null;
      try { parsed = result.txt ? JSON.parse(result.txt) : null; } catch {}
      if (!result.spawnErr && !result.timedOut && result.code === 0 && result.signal === null && parsed?.ok === true) {
        this._handleWakeResult(role, parsed.result);
        if (["accepted", "unknown-no-retry", "accepted-ledger-unknown"].includes(parsed.result?.status)) {
          appendAudit(this.stateDir, { command: "daemon wake", role_id: role, outcome: parsed.result.status });
        }
      } else {
        this.telemetry.wake_errors++;
        const rawCode = result.timedOut
          ? "TIMEOUT"
          : (result.spawnErr ? "SPAWN_ERROR" : String(parsed?.error?.code ?? "WAKE_SUBPROCESS_FAILED"));
        const safeCode = /^[A-Za-z0-9_.-]{1,64}$/.test(rawCode) ? rawCode : "WAKE_SUBPROCESS_FAILED";
        appendAudit(this.stateDir, { command: "daemon wake", role_id: role, outcome: "error:" + safeCode });
      }
    } finally {
      this.wakeInFlight.delete(role);
      if (this.wakeDirty.delete(role) && !this.stopped) this._scheduleWake(role, 50);
    }
  }

  _handleWakeResult(role, result) {
    const status = result?.status;
    if (status === "deferred-busy" && result?.owner_agent) {
      let set = this.deferredBusyRoles.get(result.owner_agent);
      if (!set) { set = new Set(); this.deferredBusyRoles.set(result.owner_agent, set); }
      set.add(role);
    } else {
      for (const [agent, set] of this.deferredBusyRoles.entries()) {
        set.delete(role);
        if (set.size === 0) this.deferredBusyRoles.delete(agent);
      }
    }
  }

  async _handleHookOpenBefore(input) {
    const enrolled = input.labels?.["ade.coord.role"];
    let role = enrolled ?? this.cfg?.aliases?.[input.agentId];
    if (!role && typeof this.core?.getAlias === "function") {
      const aliasSnap = await this.core.getAlias(input.agentId);
      if (aliasSnap?.record?.role_id && !aliasSnap.record.revoked) {
        role = aliasSnap.record.role_id;
        patchEnrolledRegistry(this.stateDir, this.cfg.generation, reg => { reg.aliases[input.agentId] = role; });
      }
    }
    if (!role) return null;
    if (!this.cfg?.roles?.[role] && typeof this.core?.getRole === "function") {
      const remoteRole = await this.core.getRole(role);
      if (remoteRole?.record) {
        patchEnrolledRegistry(this.stateDir, this.cfg.generation, reg => {
          reg.roles[role] = rolePolicyFromRecord(remoteRole.record);
        });
        this.cfg = readValidatedConfiguration({ configPath: this.configPath, markerPath: this.markerPath });
      }
    }
    if (!this.cfg?.roles?.[role]) throw new CoordError("INVALID", "Enrolled role configuration missing");
    const before = admissionMarker(this.stateDir, role);
    const current = await this.core.getRole(role);
    if (current?.record?.state !== "active" ||
        current.record.owner.agent !== input.agentId ||
        current.record.owner.host !== this.cfg.identity?.host ||
        current.record.owner.server !== this.cfg.identity?.server) {
      throw new CoordError("STALE", "Current active local enrolled role authority required");
    }
    assertAdmission(before, current);
    assertAdmission(admissionMarker(this.stateDir, role), current);
    return {
      enrolled: true,
      role,
      purpose: input.purpose ?? "interactive",
      configPath: this.cfg._adeConfigPath,
    };
  }

  async handleCommand(command, rawInput) {
    const started = performance.now();
    this.telemetry.ipc_requests++;
    try {
      if (!rawInput || typeof rawInput !== "object" || Array.isArray(rawInput)) {
        throw new CoordError("INVALID", "Expected JSON object");
      }
      if (command === "daemon stats") return this.stats();
      if (command === "hook agent-idle") {
        const agentId = rawInput.agentId;
        const roles = agentId ? [...(this.deferredBusyRoles.get(agentId) ?? [])] : [];
        for (const r of roles) this._scheduleWake(r, 150);
        return { triggered: roles.length };
      }
      if (command === "broker provision" || command === "broker provision-fleet" || command === "broker provision-clip") {
        throw new CoordError("INVALID", "Broker provisioning requires direct audited CLI");
      }
      // Fleet & clip IPC still validate the generation but do not load the role registry.
      const fleetCommand = fleetRuntimeCommands.has(command) || command === "fleet doctor";
      const clipCommand = clipRuntimeCommands.has(command) || command === "clip doctor";
      const config = readValidatedConfiguration({
        configPath: this.configPath, markerPath: this.markerPath, includeRegistry: !(fleetCommand || clipCommand),
      });
      if (!(fleetCommand || clipCommand)) this.cfg = config;
      if (command === "report buffer") {
        const artifacts = (rawInput.artifacts ?? []).map(a => ({ bytes: decodeBase64Bytes(a.base64), media_type: a.media_type }));
        return this.localState.enqueue(rawInput.report, artifacts, { generation: config.generation });
      }
      if (command === "outbox status") return this.localState.outbox();
      if (command === "operation intent") return this.localState.operationIntent(rawInput.id, rawInput.intent);
      if (command === "operation inspect") return this.localState.operationInspect(rawInput.id);
      if (command === "operation reconcile") return this.localState.operationReconcile(rawInput.id, rawInput);

      if (rawInput.generation !== config.generation) {
        throw new CoordError("GENERATION", "Request generation mismatches reconciled manifest");
      }
      if (fleetCommand) {
        if (Object.hasOwn(rawInput, "subject")) {
          throw new CoordError("INVALID", "Fleet commands derive subjects from host or key");
        }
        if (!this.core || !this.connected) {
          throw new CoordError("BROKER_UNAVAILABLE", "Fleet broker connection unavailable");
        }
        if (this.core.generation !== config.generation) {
          if (this.nc) {
            this.core = await Coordination.connect(this.nc, { generation: config.generation });
            this.delivery = new Delivery(this.core, this.localState, this.artifacts);
          } else {
            throw new CoordError("GENERATION", "Fleet broker generation mismatches reconciled manifest");
          }
        }
        switch (command) {
          case "fleet doctor": return await fleetDoctor(this.core.manager.streams);
          case "fleet health publish": return await this.fleet.healthPublish(this.core, rawInput);
          case "fleet health list": return await this.fleet.healthList(this.core);
          case "fleet state get": return await this.fleet.stateGet(this.core, rawInput);
          case "fleet state cas": return await this.fleet.stateCas(this.core, rawInput);
          case "fleet lease publish": return await this.fleet.leasePublish(this.core, rawInput);
          case "fleet lease list": return await this.fleet.leaseList(this.core, rawInput);
          case "fleet lead get": return await this.fleet.leadGet(this.core, rawInput);
          case "fleet lead cas": {
            const leadRes = await this.fleet.leadCas(this.core, rawInput);
            appendAudit(this.stateDir, {
              command,
              repo: typeof rawInput?.repo === "string" ? rawInput.repo : null,
              outcome: "ok",
            });
            return leadRes;
          }
          case "fleet lead list": return await this.fleet.leadList(this.core);
        }
      }
      if (clipCommand) {
        if (!this.core || !this.connected) {
          throw new CoordError("BROKER_UNAVAILABLE", "Clipboard broker connection unavailable");
        }
        if (this.core.generation !== config.generation) {
          if (this.nc) {
            this.core = await Coordination.connect(this.nc, { generation: config.generation });
            this.delivery = new Delivery(this.core, this.localState, this.artifacts);
          } else {
            throw new CoordError("GENERATION", "Clipboard broker generation mismatches reconciled manifest");
          }
        }
        const clipCarrier = this.clipCarrier ?? (this.clipCarrier = new ClipCarrier());
        switch (command) {
          case "clip doctor": return await clipDoctor(this.core.manager.streams);
          case "clip publish": {
            const clipRes = await clipCarrier.publish(this.core, rawInput);
            appendAudit(this.stateDir, {
              command,
              role_id: clipRes.role_id,
              message_id: clipRes.message_id,
              outcome: "ok",
            });
            return clipRes;
          }
          case "clip pull": return await clipCarrier.pull(this.core, rawInput, { identity: config.identity, clipConfig: config.clip });
          case "clip ack": {
            const ackRes = await clipCarrier.ack(this.core, rawInput, { identity: config.identity, clipConfig: config.clip });
            appendAudit(this.stateDir, {
              command,
              role_id: ackRes.role_id,
              message_id: ackRes.message_id,
              outcome: `ok:${ackRes.disposition}`,
            });
            return ackRes;
          }
          case "clip status": return await clipCarrier.status(this.core, rawInput);
        }
      }
      if ((!this.core || !this.connected) && this.connectPromise) {
        await Promise.race([this.connectPromise, new Promise(r => setTimeout(r, 4000))]);
      }
      if (!this.core || !this.connected) {
        if (this._isAuthCircuitOpen()) throw new CoordError("CREDENTIAL_MISSING", "Broker authentication unavailable");
        if (this.authCircuitOpen) {
          if (!this.connectPromise) {
            this.connectPromise = this.connectBroker().catch(() => {}).finally(() => { this.connectPromise = null; });
          }
          await Promise.race([this.connectPromise, new Promise(r => setTimeout(r, 4000))]);
          if (this._isAuthCircuitOpen()) throw new CoordError("CREDENTIAL_MISSING", "Broker authentication unavailable");
        } else {
          await this.resolveEndpointAndCredentials();
        }
        if (!this.core || !this.connected) throw new CoordError("UNKNOWN", "Coordination broker disconnected");
      }
      if (this.core.generation !== this.cfg.generation) {
        this.core = await Coordination.connect(this.nc, { generation: this.cfg.generation });
        this.delivery = new Delivery(this.core, this.localState, this.artifacts);
      }

      if (command === "hook open-before") return await this._handleHookOpenBefore(rawInput);

      assertLocalVoluntaryCaller(command, rawInput, config.identity);
      let staticCfg = null;
      try { staticCfg = readValidatedConfiguration({ configPath: this.configPath, markerPath: this.markerPath, includeRegistry: false }); } catch {}
      const result = await executeOnlineCommand({
        core: this.core,
        delivery: this.delivery,
        artifacts: this.artifacts,
        localState: this.localState,
        stateDir: this.stateDir,
        staticCfg,
        cursorStore: this.cursorStore,
        identity: config.identity,
      }, command, rawInput);
      if (MUTATING_COMMANDS.has(command)) {
        if (REGISTRY_MUTATING_COMMANDS.has(command) && this._registrySyncPromise) {
          this.registrySyncDirty = true;
        }
        try { this.cfg = readValidatedConfiguration({ configPath: this.configPath, markerPath: this.markerPath }); } catch {}
        appendAudit(this.stateDir, {
          command,
          role_id: rawInput.role_id ?? rawInput.snapshot?.record?.role_id ?? rawInput.report?.role_id ?? null,
          outcome: "ok",
        });
      }
      return result;
    } catch (err) {
      this.telemetry.ipc_errors++;
      if (MUTATING_COMMANDS.has(command)) {
        const auditEntry = {
          command,
          role_id: rawInput?.role_id ?? rawInput?.snapshot?.record?.role_id ?? rawInput?.report?.role_id ?? null,
          outcome: `err:${err instanceof CoordError ? err.code : "UNKNOWN"}`,
        };
        if (command === "fleet lead cas") {
          auditEntry.repo = typeof rawInput?.repo === "string" ? rawInput.repo : null;
        }
        appendAudit(this.stateDir, auditEntry);
      }
      throw err;
    } finally {
      this._recordLatency(performance.now() - started);
    }
  }

  async _acquireLargeIpcSlot() {
    while (this._activeLargeIpc >= MAX_CONCURRENT_LARGE_IPC && !this.stopped) {
      await new Promise(resolvePromise => { this._largeIpcWaiters.push(resolvePromise); });
    }
    if (this.stopped) return false;
    this._activeLargeIpc++;
    return true;
  }

  _releaseLargeIpcSlot() {
    this._activeLargeIpc = Math.max(0, this._activeLargeIpc - 1);
    const next = this._largeIpcWaiters.shift();
    if (next) next();
  }

  async listenSocket() {
    privatePath(this.stateDir, true);
    try {
      const existing = lstatSync(this.sockPath);
      if (existing.isSymbolicLink() || !existing.isSocket()) throw new CoordError("INVALID", "Refusing non-socket path at coord.sock");
      unlinkSync(this.sockPath);
    } catch (e) { if (e.code !== "ENOENT") throw e; }

    this.server = net.createServer({ allowHalfOpen: true }, conn => {
      let chunks = [];
      let totalBytes = 0;
      let scannedChunkIdx = 0;
      let scannedBytes = 0;
      let nlByteOffset = -1;
      let handled = false;
      let holdsLargeSlot = false;
      let acquiringSlot = false;

      const releaseLargeSlot = () => {
        if (holdsLargeSlot) {
          holdsLargeSlot = false;
          this._releaseLargeIpcSlot();
        }
      };

      const armReadTimeout = () => {
        conn.setTimeout(15_000, () => { try { conn.destroy(); } catch {} });
      };
      armReadTimeout();

      const processBuffered = () => {
        if (handled) return;
        if (totalBytes > MAX_IPC_BYTES) {
          handled = true;
          chunks = [];
          conn.setTimeout(0);
          releaseLargeSlot();
          if (!conn.destroyed) conn.end(JSON.stringify({ ok: false, error: { code: "INVALID", message: "Request too large" } }) + "\n");
          return;
        }
        while (scannedChunkIdx < chunks.length && nlByteOffset === -1) {
          const c = chunks[scannedChunkIdx];
          const idx = c.indexOf(0x0a);
          if (idx !== -1) {
            nlByteOffset = scannedBytes + idx;
          } else {
            scannedBytes += c.length;
            scannedChunkIdx++;
          }
        }
        // Serialize large (>64 KiB) IPC streams via socket pause/resume before buffering multi-MiB payloads onto the V8 heap.
        if (totalBytes > LARGE_IPC_THRESHOLD_BYTES && !holdsLargeSlot) {
          if (!acquiringSlot) {
            acquiringSlot = true;
            conn.pause();
            conn.setTimeout(0);
            this._acquireLargeIpcSlot().then(acquired => {
              acquiringSlot = false;
              if (!acquired || handled || conn.destroyed) {
                if (acquired) this._releaseLargeIpcSlot();
                chunks = [];
                try { conn.destroy(); } catch {}
                return;
              }
              holdsLargeSlot = true;
              if (nlByteOffset === -1) {
                armReadTimeout();
                conn.resume();
              } else {
                processBuffered();
              }
            }).catch(() => { try { conn.destroy(); } catch {} });
          }
          return;
        }
        if (nlByteOffset === -1) return;
        handled = true;
        conn.setTimeout(0);
        const lineBuf = chunks.length === 1 ? chunks[0].subarray(0, nlByteOffset) : Buffer.concat(chunks, nlByteOffset);
        chunks = [];
        let reqPromise;
        try {
          const req = JSON.parse(lineBuf.toString("utf8") || "{}");
          if (!req || typeof req !== "object" || typeof req.command !== "string") {
            throw new CoordError("INVALID", "Expected command envelope");
          }
          reqPromise = this.handleCommand(req.command, req.input ?? {});
        } catch (err) {
          reqPromise = Promise.reject(err);
        }
        (async () => {
          try {
            const res = await reqPromise;
            if (!conn.destroyed) conn.end(JSON.stringify({ ok: true, result: res }) + "\n");
          } catch (error) {
            const code = error instanceof CoordError ? error.code : "UNKNOWN";
            const current = error instanceof FleetConflict ? { current: error.current } : {};
            if (!conn.destroyed) conn.end(JSON.stringify({ ok: false, error: { code, ...current, message: "Coordination request failed; check safe status" } }) + "\n");
          } finally {
            releaseLargeSlot();
          }
        })();
      };

      conn.on("data", chunk => {
        if (handled) return;
        chunks.push(chunk);
        totalBytes += chunk.length;
        processBuffered();
      });
      conn.once("close", releaseLargeSlot);
      conn.on("error", () => {});
    });

    await new Promise((resolvePromise, rejectPromise) => {
      this.server.once("error", rejectPromise);
      this.server.listen({ path: this.sockPath, backlog: 511 }, () => {
        try {
          chmodSync(this.sockPath, 0o600);
          this.sockInode = lstatSync(this.sockPath).ino;
        } catch (err) { rejectPromise(err); return; }
        this._ensureHeartbeat();
        resolvePromise();
      });
    });
  }

  async shutdown() {
    if (this.stopped) return;
    const pendingAtShutdown = this._hasPendingRoleWork();
    this.stopped = true;
    while (this._roleSlotWaiters.length) this._roleSlotWaiters.shift()();
    while (this._largeIpcWaiters.length) this._largeIpcWaiters.shift()();
    if (this.heartbeatTimer) { clearInterval(this.heartbeatTimer); this.heartbeatTimer = null; }
    if (this.cursorFlushTimer) { clearTimeout(this.cursorFlushTimer); this.cursorFlushTimer = null; }
    if (this.registrySyncTimer) { clearTimeout(this.registrySyncTimer); this.registrySyncTimer = null; }
    this.registrySyncDirty = false;
    this.registrySyncFailures = 0;
    for (const timer of this.wakeTimers.values()) clearTimeout(timer);
    this.wakeTimers.clear();
    this.wakeDirty.clear();
    for (const timer of this.roleRetryTimers.values()) clearTimeout(timer);
    this.roleRetryTimers.clear();
    if (this._stdinActive) {
      try { process.stdin.pause(); process.stdin.unref?.(); } catch {}
    }
    if (!pendingAtShutdown) {
      try { await this.flushCursor({ allowStopped: true }); } catch {}
    }
    if (this.server) {
      await new Promise(resolvePromise => this.server.close(() => resolvePromise()));
      try {
        if (this.sockInode !== null && lstatSync(this.sockPath).ino === this.sockInode) unlinkSync(this.sockPath);
      } catch {}
    }
    try { await this.tailHandle?.close(); } catch {}
    try { await this.nc?.close(); } catch {}
    try { this.localState?.close(); } catch {}
    try { this.cursorStore?.close(); } catch {}
  }
}

async function main() {
  const args = process.argv.slice(2);
  let stateDir, configPath;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--state-dir" && args[i + 1]) { stateDir = args[++i]; }
    else if (args[i] === "--config" && args[i + 1]) { configPath = args[++i]; }
  }
  const daemon = new CoordDaemon({ configPath });
  if (stateDir && resolve(stateDir) !== daemon.stateDir) {
    throw new CoordError("INVALID", "Daemon state_dir mismatch");
  }
  // Keep the resolved runtime visible to the installer while this process is
  // alive, even when argv names the movable current symlink.
  const runtimeFd = openSync(daemon.runtimeRoot, "r");
  process.once("exit", () => closeSync(runtimeFd));
  await daemon.listenSocket();
  const stop = async () => { await daemon.shutdown(); process.exit(0); };
  process.on("SIGTERM", () => { stop(); });
  process.on("SIGINT", () => { stop(); });
  daemon._stdinActive = true;
  process.stdin.resume();
  process.stdin.on("end", () => { stop(); });
  process.stdin.on("error", () => { stop(); });
  daemon.connectPromise = daemon.connectBroker().catch(err => {
    if (err instanceof CoordError && ["GENERATION", "UNSUPPORTED", "INVALID", "CREDENTIAL_MISSING", "CREDENTIAL_EMPTY", "AUTH_TOKEN_UNCHANGED"].includes(err.code)) {
      throw err;
    }
  }).finally(() => { daemon.connectPromise = null; });
  await Promise.race([daemon.connectPromise, new Promise(r => setTimeout(r, 2500))]);
}

const isEntrypoint = (() => {
  try {
    return Boolean(process.argv[1]) && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch { return false; }
})();

if (isEntrypoint) {
  main().catch(err => {
    const code = err instanceof CoordError ? err.code : "UNKNOWN";
    process.stderr.write(JSON.stringify({ ok: false, error: { code } }) + "\n");
    process.exit(1);
  });
}
