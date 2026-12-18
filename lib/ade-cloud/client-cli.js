/**
 * ade-cloud-client — zero-dependency Node >=22.13 cloud-sandbox NATS WSS/443 client (S9 Phase 2).
 * (`ping`, `hello`, and `send` require Node >=22 and do not import `node:sqlite` at startup;
 * `pull` and `ack-local` lazily load built-in `node:sqlite` requiring Node >=22.13.)
 *
 * Subcommands:
 *   ping      --server wss://cloud-nats.dclark.us:443 --creds PATH [--ca PATH]
 *   hello     --server URL --creds PATH --session-id ID (--challenge-file PATH | --challenge-stdin | --challenge STR)
 *             [--state-dir DIR] [--stream NAME] [--ca PATH]
 *   send      --server URL --creds PATH --session-id ID --to LEAD_UUID --file MSG [--to-inbox ID] [--nonce ID]
 *             [--kind live|report] [--ttl S] [--state-dir DIR] [--stream NAME] [--ca PATH]
 *   pull      --server URL --creds PATH --session-id ID --expected-to ID --expected-from-id ID
 *             --expected-key-id ID --public-key-file PEM [--expected-inbox ID]
 *             [--expected-provenance mac-local|relay] [--batch N] [--drain-local] [--max-bytes B]
 *             [--state-dir DIR] [--replay-file PATH] [--timeout-ms MS] [--ca PATH]
 *   ack-local --session-id ID --expected-to ID --delivery-id ID [--expected-inbox ID]
 *             [--state-dir DIR] [--replay-file PATH]
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { connectNats } from "./nats-ws.js";
import {
  ALLOWED_ALGS,
  CONTRACT_VERSION,
  MSG_TYPE,
  canonicalize,
  parseStrictJson,
  signObject,
  verifyObjectSignature,
} from "../ade-sign/index.js";

const SESSION_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
// Exact Unicode code-point parity with bin/ade_sign.py ID_STR_RE ([^\x00-\x1f\x7f]{1,200}),
// implemented without a control-char regex to satisfy oxlint no-control-regex.
function isValidIdStr(val) {
  if (typeof val !== "string" || val.length === 0) return false;
  let count = 0;
  for (const ch of val) {
    const cp = ch.codePointAt(0);
    if (cp <= 0x1f || cp === 0x7f) return false;
    count += 1;
    if (count > 200) return false;
  }
  return count >= 1;
}
const KEY_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const NONCE_RE = /^[A-Za-z0-9._:-]{8,128}$/;
const LEGACY_NONCE_RE = /^[A-Za-z0-9._-]{16,128}$/;
const DELIVERY_ID_RE = /^[0-9a-f]{32}$/;
const CHALLENGE_RE = /^[A-Za-z0-9_-]{32,128}$/;
const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const UTC_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const POP_DOMAIN = "ade-cloud-pop-v1\n";
const DEFAULT_SKEW_SEC = 60; // Exact parity with bin/ade_sign.py DEFAULT_SKEW_SEC
// Bounded retention horizon past exp_sec for local_acked=1 rows whose broker ACK was never confirmed
// (strictly exceeds ADE_CLOUD_OUT_V1 JetStream stream max-age so intervening pulls never drop settlement state).
const UNCONFIRMED_BROKER_RETENTION_SEC = 7 * 86400;
const MAX_REPLAY_ENTRIES = 10000;
const DEFAULT_DRAIN_BATCH = 10;
const DEFAULT_DRAIN_MAX_BYTES = 4 * 1024 * 1024;
const MAX_DRAIN_MAX_BYTES = 16 * 1024 * 1024;

// Exact item-24 contract parity with bin/ade_sign.py
const ALLOWED_KINDS = new Set(["live", "report"]);
const ALLOWED_PULL_PROVENANCES = new Set(["mac-local", "relay"]);
const MSG_ALLOWED_KEYS = new Set([
  "type",
  "v",
  "alg",
  "from",
  "provenance",
  "kind",
  "to",
  "iat",
  "exp",
  "nonce",
  "payload_hash",
  "payload",
  "sig",
]);
const FROM_ALLOWED_KEYS = new Set(["type", "id", "key_id"]);
const TO_ALLOWED_KEYS = new Set(["id", "inbox"]);
const TTL_POLICY = {
  "cloud:live": { defaultSec: 600, maxSec: 3600 },
  "cloud:report": { defaultSec: 43200, maxSec: 86400 },
  "mac-local:live": { defaultSec: 600, maxSec: 86400 },
  "mac-local:report": { defaultSec: 43200, maxSec: 86400 },
  "relay:live": { defaultSec: 600, maxSec: 3600 },
  "relay:report": { defaultSec: 43200, maxSec: 3600 },
};

function parseArgs(argv) {
  const cmd = argv[0];
  const flags = {};
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) throw new Error(`unexpected argument: ${a}`);
    const eqIdx = a.indexOf("=", 2);
    if (eqIdx !== -1) {
      flags[a.slice(2, eqIdx)] = a.slice(eqIdx + 1);
      continue;
    }
    const key = a.slice(2);
    const val = argv[i + 1];
    if (val === undefined || val.startsWith("--")) {
      flags[key] = true;
    } else {
      flags[key] = val;
      i++;
    }
  }
  return { cmd, flags };
}

function assertPrivateDir(dirPath) {
  const st = fs.lstatSync(dirPath);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`refusing non-directory or symlinked state dir: ${dirPath}`);
  }
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
    throw new Error(`state dir ${dirPath} is not owned by current user`);
  }
  if ((st.mode & 0o077) !== 0) {
    throw new Error(`state dir ${dirPath} must be mode 0700 (no group/world bits)`);
  }
}

function ensurePrivateDir(dirPath) {
  try {
    fs.lstatSync(dirPath);
    assertPrivateDir(dirPath);
    return;
  } catch (err) {
    if (err?.code !== "ENOENT") throw err;
  }
  const parent = path.dirname(dirPath);
  if (parent && parent !== dirPath && !fs.existsSync(parent)) {
    fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
  }
  try {
    fs.mkdirSync(dirPath, { mode: 0o700 });
  } catch (err) {
    if (err?.code !== "EEXIST") throw err;
  }
  assertPrivateDir(dirPath);
}

function assertPrivateRegularFile(filePath, { requirePrivateMode = true } = {}) {
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`refusing symlink or non-regular file: ${filePath}`);
  }
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
    throw new Error(`file ${filePath} is not owned by current user`);
  }
  if (requirePrivateMode && (st.mode & 0o077) !== 0) {
    throw new Error(`file ${filePath} must be mode 0600 (no group/world bits)`);
  }
}

function fsyncDirBestEffort(dirPath) {
  try {
    const dfd = fs.openSync(dirPath, fs.constants.O_RDONLY);
    try {
      fs.fsyncSync(dfd);
    } finally {
      fs.closeSync(dfd);
    }
  } catch {}
}

function resolveSessionStateDir(sessionId, explicitDir) {
  if (!SESSION_ID_RE.test(sessionId)) throw new Error("invalid --session-id");
  const uidTag = typeof process.getuid === "function" ? String(process.getuid()) : "u";
  let base = explicitDir || process.env.ADE_CLOUD_RUNTIME_DIR || "";
  if (!base) {
    base = fs.existsSync("/dev/shm")
      ? path.join("/dev/shm", `ade-cloud-${uidTag}`)
      : path.join(os.tmpdir(), `ade-cloud-${uidTag}`);
  }
  ensurePrivateDir(base);
  const dir = path.join(base, sessionId);
  ensurePrivateDir(dir);
  return dir;
}

function atomicWritePrivateFile(targetPath, content, mode = 0o600) {
  const dir = path.dirname(targetPath);
  assertPrivateDir(dir);
  const tmpPath = path.join(dir, `.${path.basename(targetPath)}.${crypto.randomBytes(6).toString("hex")}.tmp`);
  const fd = fs.openSync(tmpPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, mode);
  try {
    fs.fchmodSync(fd, mode);
    fs.writeFileSync(fd, content, "utf8");
    fs.fsyncSync(fd);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {}
    throw err;
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpPath, targetPath);
  fsyncDirBestEffort(dir);
}

function publishNoReplacePrivateFile(targetPath, content, mode = 0o600) {
  const dir = path.dirname(targetPath);
  assertPrivateDir(dir);
  const tmpPath = path.join(dir, `.${path.basename(targetPath)}.${crypto.randomBytes(6).toString("hex")}.tmp`);
  const fd = fs.openSync(tmpPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, mode);
  try {
    fs.fchmodSync(fd, mode);
    fs.writeFileSync(fd, content, "utf8");
    fs.fsyncSync(fd);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {}
    throw err;
  } finally {
    fs.closeSync(fd);
  }
  try {
    fs.linkSync(tmpPath, targetPath);
    fsyncDirBestEffort(dir);
    return true;
  } catch (err) {
    if (err?.code === "EEXIST") {
      return false;
    }
    throw err;
  } finally {
    try {
      fs.unlinkSync(tmpPath);
    } catch {}
  }
}

function loadOrCreateEphemeralKeypair(sessionDir) {
  assertPrivateDir(sessionDir);
  const privPath = path.join(sessionDir, "ephemeral.key.pem");
  const pubPath = path.join(sessionDir, "ephemeral.pub.pem");

  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  const candidatePrivPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const created = publishNoReplacePrivateFile(privPath, candidatePrivPem, 0o600);

  assertPrivateRegularFile(privPath, { requirePrivateMode: true });
  const privateKeyPem = created ? candidatePrivPem : fs.readFileSync(privPath, "utf8");
  const privKeyObj = crypto.createPrivateKey(privateKeyPem);
  const derivedPubPem = crypto.createPublicKey(privKeyObj).export({ type: "spki", format: "pem" }).toString();

  if (created || !fs.existsSync(pubPath)) {
    atomicWritePrivateFile(pubPath, derivedPubPem, 0o600);
  } else {
    assertPrivateRegularFile(pubPath, { requirePrivateMode: false });
    const existingPubPem = fs.readFileSync(pubPath, "utf8");
    if (existingPubPem.trim() !== derivedPubPem.trim()) {
      throw new Error("ephemeral public key does not match private key");
    }
  }
  return { privateKeyPem, publicKeyPem: derivedPubPem, privPath, pubPath };
}

function loadExistingPrivateKey(sessionDir) {
  assertPrivateDir(sessionDir);
  const privPath = path.join(sessionDir, "ephemeral.key.pem");
  if (!fs.existsSync(privPath)) {
    throw new Error("ephemeral keypair missing; run `ade-cloud-client hello` first");
  }
  assertPrivateRegularFile(privPath, { requirePrivateMode: true });
  return fs.readFileSync(privPath, "utf8");
}

function readChallenge(flags) {
  const count = Number(Boolean(flags["challenge-file"])) + Number(Boolean(flags["challenge-stdin"])) + Number(Boolean(flags.challenge));
  if (count !== 1) {
    throw new Error("hello requires exactly one of --challenge-file PATH, --challenge-stdin, or --challenge STR");
  }
  let raw;
  if (flags["challenge-file"]) {
    assertPrivateRegularFile(flags["challenge-file"], { requirePrivateMode: true });
    raw = fs.readFileSync(flags["challenge-file"], "utf8").trim();
  } else if (flags["challenge-stdin"]) {
    raw = fs.readFileSync(0, "utf8").trim();
  } else {
    raw = String(flags.challenge).trim();
  }
  if (!CHALLENGE_RE.test(raw)) {
    throw new Error("challenge must match ^[A-Za-z0-9_-]{32,128}$");
  }
  return raw;
}

function formatUtc(epochSec) {
  return new Date(epochSec * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function parseUtcSec(text) {
  if (typeof text !== "string" || !UTC_ISO_RE.test(text)) return null;
  const ms = Date.parse(text);
  if (!Number.isFinite(ms)) return null;
  const sec = Math.floor(ms / 1000);
  if (formatUtc(sec) !== text) return null;
  return sec;
}

function sha256Digest(str) {
  return `sha256:${crypto.createHash("sha256").update(str, "utf8").digest("hex")}`;
}

function computeDeliveryId(toId, fromKeyId, nonce) {
  // Unambiguous tuple hash: immune to colons or delimiter collisions inside to_id or from_key_id.
  return crypto
    .createHash("sha256")
    .update(canonicalize([toId, fromKeyId, nonce]), "utf8")
    .digest("hex")
    .slice(0, 32);
}

function migrateLegacyPullTable(db) {
  const cols = db.prepare("PRAGMA table_info(pull_deliveries)").all();
  if (cols.length === 0) return;
  const colNames = new Set(cols.map((c) => c.name));
  if (colNames.has("delivery_id") && colNames.has("from_key_id") && colNames.has("nonce")) {
    return;
  }
  if (!colNames.has("replay_key")) {
    throw new Error("pull_deliveries table has an unrecognized legacy schema; refusing to overwrite");
  }
  db.exec("BEGIN IMMEDIATE");
  try {
    const freshCols = new Set(db.prepare("PRAGMA table_info(pull_deliveries)").all().map((c) => c.name));
    if (freshCols.has("delivery_id") && freshCols.has("from_key_id") && freshCols.has("nonce")) {
      db.exec("ROLLBACK");
      return;
    }
    db.exec(`
      CREATE TABLE pull_deliveries_v2 (
        to_id TEXT NOT NULL,
        from_key_id TEXT NOT NULL,
        nonce TEXT NOT NULL,
        delivery_id TEXT NOT NULL UNIQUE,
        to_inbox TEXT NOT NULL,
        exp_sec INTEGER NOT NULL,
        digest TEXT NOT NULL,
        broker_acked INTEGER NOT NULL DEFAULT 0,
        local_acked INTEGER NOT NULL DEFAULT 0,
        envelope_json TEXT,
        PRIMARY KEY (to_id, from_key_id, nonce)
      )
    `);
    const insertV2 = db.prepare(
      "INSERT INTO pull_deliveries_v2 " +
      "(to_id, from_key_id, nonce, delivery_id, to_inbox, exp_sec, digest, broker_acked, local_acked, envelope_json) " +
      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    );
    const oldStmt = db.prepare(
      "SELECT replay_key, to_id, to_inbox, exp_sec, digest, broker_acked, local_acked, envelope_json " +
      "FROM pull_deliveries ORDER BY rowid ASC"
    );
    for (const r of oldStmt.iterate()) {
      let toId = r.to_id;
      let fromKeyId = null;
      let nonce = null;
      if (typeof r.envelope_json === "string" && r.envelope_json.length > 0) {
        const parsed = parseStrictJson(r.envelope_json);
        if (
          !parsed ||
          typeof parsed !== "object" ||
          typeof parsed.to?.id !== "string" ||
          typeof parsed.from?.key_id !== "string" ||
          typeof parsed.nonce !== "string"
        ) {
          throw new Error("cannot migrate legacy pull_deliveries row: malformed envelope_json");
        }
        toId = parsed.to.id;
        fromKeyId = parsed.from.key_id;
        nonce = parsed.nonce;
      } else {
        const rk = String(r.replay_key || "");
        const prefix = `${toId}:`;
        if (!rk.startsWith(prefix)) {
          throw new Error("cannot migrate legacy pull_deliveries row: replay_key prefix mismatch");
        }
        const rest = rk.slice(prefix.length);
        const lastColon = rest.lastIndexOf(":");
        if (lastColon <= 0) {
          throw new Error("cannot migrate legacy pull_deliveries row: malformed replay_key");
        }
        fromKeyId = rest.slice(0, lastColon);
        nonce = rest.slice(lastColon + 1);
        if (!LEGACY_NONCE_RE.test(nonce)) {
          throw new Error("cannot migrate legacy pull_deliveries row: invalid legacy nonce");
        }
      }
      if (!isValidIdStr(toId) || !KEY_ID_RE.test(fromKeyId) || !NONCE_RE.test(nonce)) {
        throw new Error("cannot migrate legacy pull_deliveries row: invalid identity tuple");
      }
      const deliveryId = computeDeliveryId(toId, fromKeyId, nonce);
      insertV2.run(
        toId,
        fromKeyId,
        nonce,
        deliveryId,
        r.to_inbox ?? "",
        r.exp_sec,
        r.digest,
        r.broker_acked ? 1 : 0,
        r.local_acked ? 1 : 0,
        r.envelope_json ?? null
      );
    }
    db.exec("DROP TABLE pull_deliveries");
    db.exec("ALTER TABLE pull_deliveries_v2 RENAME TO pull_deliveries");
    db.exec(
      "CREATE INDEX IF NOT EXISTS idx_pull_deliveries_endpoint_unacked " +
      "ON pull_deliveries (to_id, to_inbox, local_acked)"
    );
    db.exec("COMMIT");
  } catch (err) {
    try {
      db.exec("ROLLBACK");
    } catch {}
    throw err;
  }
}

async function openPullDb(storePath) {
  // Lazy import so `ping`, `hello`, and `send` run on Node >=22.0 without requiring `node:sqlite`.
  let DatabaseSync;
  try {
    ({ DatabaseSync } = await import("node:sqlite"));
  } catch (err) {
    throw new Error(`pull/ack-local require Node >=22.13 with built-in node:sqlite (${err?.message || err})`);
  }
  const dir = path.dirname(storePath);
  ensurePrivateDir(dir);
  if (fs.existsSync(storePath)) {
    assertPrivateRegularFile(storePath, { requirePrivateMode: true });
  } else {
    const fd = fs.openSync(storePath, fs.constants.O_WRONLY | fs.constants.O_CREAT, 0o600);
    fs.fchmodSync(fd, 0o600);
    fs.closeSync(fd);
    fsyncDirBestEffort(dir);
  }
  const db = new DatabaseSync(storePath, { timeout: 5000 });
  db.exec("PRAGMA journal_mode = WAL");
  db.exec("PRAGMA synchronous = FULL");
  db.exec("PRAGMA busy_timeout = 5000");
  migrateLegacyPullTable(db);
  db.exec(`
    CREATE TABLE IF NOT EXISTS pull_deliveries (
      to_id TEXT NOT NULL,
      from_key_id TEXT NOT NULL,
      nonce TEXT NOT NULL,
      delivery_id TEXT NOT NULL UNIQUE,
      to_inbox TEXT NOT NULL,
      exp_sec INTEGER NOT NULL,
      digest TEXT NOT NULL,
      broker_acked INTEGER NOT NULL DEFAULT 0,
      local_acked INTEGER NOT NULL DEFAULT 0,
      envelope_json TEXT,
      PRIMARY KEY (to_id, from_key_id, nonce)
    )
  `);
  db.exec(
    "CREATE INDEX IF NOT EXISTS idx_pull_deliveries_endpoint_unacked " +
    "ON pull_deliveries (to_id, to_inbox, local_acked)"
  );
  return db;
}

function verifyInboundEnvelope(
  rawText,
  {
    pubKeyPem,
    expectedTo,
    expectedInbox,
    expectedProvenance,
    expectedFromId,
    expectedKeyId,
    nowSec,
  }
) {
  const obj = parseStrictJson(rawText);
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    throw new Error("envelope must be a JSON object");
  }
  for (const k of Object.keys(obj)) {
    if (!MSG_ALLOWED_KEYS.has(k)) {
      throw new Error(`unexpected envelope field: ${k}`);
    }
  }
  if (obj.type !== MSG_TYPE || obj.v !== CONTRACT_VERSION) {
    throw new Error("unsupported message type or version");
  }
  if (!ALLOWED_ALGS.has(obj.alg)) {
    throw new Error("disallowed signature algorithm");
  }
  const fromObj = obj.from;
  if (!fromObj || typeof fromObj !== "object" || Array.isArray(fromObj)) {
    throw new Error("malformed envelope from field");
  }
  for (const k of Object.keys(fromObj)) {
    if (!FROM_ALLOWED_KEYS.has(k)) {
      throw new Error(`unexpected from field: ${k}`);
    }
  }
  if (typeof obj.provenance !== "string" || !ALLOWED_PULL_PROVENANCES.has(obj.provenance)) {
    throw new Error("disallowed outbound provenance");
  }
  if (expectedProvenance && obj.provenance !== expectedProvenance) {
    throw new Error("envelope provenance does not match --expected-provenance");
  }
  if (
    fromObj.type !== "agent" ||
    typeof fromObj.id !== "string" ||
    !isValidIdStr(fromObj.id) ||
    typeof fromObj.key_id !== "string" ||
    !KEY_ID_RE.test(fromObj.key_id)
  ) {
    throw new Error("malformed envelope from field");
  }
  if (expectedFromId && fromObj.id !== expectedFromId) {
    throw new Error("envelope sender from.id does not match --expected-from-id");
  }
  if (expectedKeyId && fromObj.key_id !== expectedKeyId) {
    throw new Error("envelope sender from.key_id does not match --expected-key-id");
  }
  const toObj = obj.to;
  if (!toObj || typeof toObj !== "object" || Array.isArray(toObj)) {
    throw new Error("malformed envelope to field");
  }
  for (const k of Object.keys(toObj)) {
    if (!TO_ALLOWED_KEYS.has(k)) {
      throw new Error(`unexpected to field: ${k}`);
    }
  }
  if (typeof toObj.id !== "string" || !isValidIdStr(toObj.id) || toObj.id !== expectedTo) {
    throw new Error("envelope recipient to.id does not match --expected-to");
  }
  if (toObj.inbox !== undefined) {
    if (typeof toObj.inbox !== "string" || !isValidIdStr(toObj.inbox)) {
      throw new Error("malformed envelope to.inbox field");
    }
  }
  if (expectedInbox !== null && toObj.inbox !== expectedInbox) {
    throw new Error("envelope recipient to.inbox does not match --expected-inbox");
  }
  const kind = obj.kind === undefined ? "live" : obj.kind;
  if (typeof kind !== "string" || !ALLOWED_KINDS.has(kind)) {
    throw new Error("invalid envelope kind (expected live or report)");
  }
  if (typeof obj.nonce !== "string" || !NONCE_RE.test(obj.nonce)) {
    throw new Error("invalid envelope nonce");
  }
  const iatSec = parseUtcSec(obj.iat);
  const expSec = parseUtcSec(obj.exp);
  if (iatSec === null || expSec === null || expSec <= iatSec) {
    throw new Error("invalid envelope iat/exp timestamps");
  }
  const policy = TTL_POLICY[`${obj.provenance}:${kind}`];
  if (!policy || expSec - iatSec > policy.maxSec) {
    throw new Error(`envelope TTL exceeds item-24 limit for ${obj.provenance}/${kind}`);
  }
  if (iatSec > nowSec + DEFAULT_SKEW_SEC) {
    throw new Error("envelope iat is in the future beyond clock skew");
  }
  const isExpired = expSec <= nowSec - DEFAULT_SKEW_SEC;
  if (typeof obj.payload_hash !== "string" || !DIGEST_RE.test(obj.payload_hash)) {
    throw new Error("invalid payload_hash format");
  }
  if (
    obj.payload === null ||
    Array.isArray(obj.payload) ||
    (typeof obj.payload !== "object" && typeof obj.payload !== "string")
  ) {
    throw new Error("invalid payload type (expected JSON object or string)");
  }
  const computedHash = sha256Digest(canonicalize(obj.payload));
  if (!crypto.timingSafeEqual(Buffer.from(computedHash, "utf8"), Buffer.from(obj.payload_hash, "utf8"))) {
    throw new Error("payload_hash mismatch");
  }
  const sigOk = verifyObjectSignature(obj, pubKeyPem);
  if (sigOk !== true) {
    throw new Error("Ed25519 signature verification failed");
  }
  const deliveryId = computeDeliveryId(toObj.id, fromObj.key_id, obj.nonce);
  const envDigest = sha256Digest(canonicalize(obj));
  return {
    obj,
    toId: toObj.id,
    fromKeyId: fromObj.key_id,
    nonce: obj.nonce,
    deliveryId,
    toInbox: toObj.inbox || "",
    expSec,
    isExpired,
    envDigest,
  };
}

async function cmdPing(flags) {
  const serverUrl = flags.server;
  if (!serverUrl) throw new Error("--server is required");
  const t0 = Date.now();
  const nc = await connectNats({ serverUrl, credsFile: flags.creds || null, caFile: flags.ca || null });
  const rttMs = Date.now() - t0;
  const serverName = nc.serverInfo?.server_name || null;
  nc.close();
  return { ok: true, action: "ping", server: serverUrl, server_name: serverName, rtt_ms: rttMs };
}

async function cmdHello(flags) {
  const { server, creds, "session-id": sessionId } = flags;
  if (!server || !creds || !sessionId) {
    throw new Error("hello requires --server, --creds, and --session-id");
  }
  const challenge = readChallenge(flags);
  const sessionDir = resolveSessionStateDir(sessionId, flags["state-dir"] || null);
  const { privateKeyPem, publicKeyPem } = loadOrCreateEphemeralKeypair(sessionDir);
  const normPub = `${publicKeyPem.trim()}\n`;
  const popCanon = canonicalize({ challenge, public_key_pem: normPub, session_id: sessionId });
  const popSig = crypto
    .sign(null, Buffer.from(`${POP_DOMAIN}${popCanon}`, "utf8"), crypto.createPrivateKey(privateKeyPem))
    .toString("base64url");
  const helloObj = {
    v: 1,
    type: "ade.cloud.hello",
    session_id: sessionId,
    challenge,
    public_key_pem: normPub,
    pop_sig_b64u: popSig,
  };
  const msgId = `hello:${sessionId}`;
  const expectedStream = flags.stream || "ADE_CLOUD_IN_V1";
  const nc = await connectNats({ serverUrl: server, credsFile: creds, caFile: flags.ca || null });
  try {
    const subject = `ade.cloud.in.${sessionId}.hello`;
    const pubAck = await nc.jetstreamPublish(subject, JSON.stringify(helloObj), {
      timeoutMs: Number(flags["timeout-ms"] || 10000),
      inboxPrefix: `_INBOX.${sessionId}`,
      headers: { "Nats-Msg-Id": msgId },
      expectedStream,
    });
    return {
      ok: true,
      action: "hello",
      session_id: sessionId,
      subject,
      msg_id: msgId,
      stream: pubAck.stream,
      seq: pubAck.seq,
      duplicate: pubAck.duplicate,
      key_id: `sess-${sessionId}`,
      public_key_pem: normPub,
    };
  } finally {
    nc.close();
  }
}

async function cmdSend(flags) {
  const { server, creds, "session-id": sessionId, to, file } = flags;
  if (!server || !creds || !sessionId || !to || !file) {
    throw new Error("send requires --server, --creds, --session-id, --to, and --file");
  }
  if (!isValidIdStr(to)) throw new Error("invalid --to recipient id");
  if (flags["to-inbox"] !== undefined) {
    if (typeof flags["to-inbox"] !== "string" || !isValidIdStr(flags["to-inbox"])) {
      throw new Error("invalid --to-inbox value");
    }
  }
  const sessionDir = resolveSessionStateDir(sessionId, flags["state-dir"] || null);
  const privateKeyPem = loadExistingPrivateKey(sessionDir);
  const bodyText = fs.readFileSync(file, "utf8");
  const kind = flags.kind || "live";
  if (!ALLOWED_KINDS.has(kind)) throw new Error("--kind must be live or report");
  const policy = TTL_POLICY[`cloud:${kind}`];
  const ttl = flags.ttl !== undefined ? Number(flags.ttl) : policy.defaultSec;
  if (!Number.isSafeInteger(ttl) || ttl < 60 || ttl > policy.maxSec) {
    throw new Error(`--ttl for cloud/${kind} must be an integer between 60 and ${policy.maxSec} seconds`);
  }
  const now = Math.floor(Date.now() / 1000);
  const nonce = flags.nonce ? String(flags.nonce) : `msg-${crypto.randomBytes(16).toString("hex")}`;
  if (!NONCE_RE.test(nonce)) throw new Error("--nonce must match ^[A-Za-z0-9._:-]{8,128}$");
  const payload = { session_id: sessionId, body: bodyText };
  const payloadCanon = canonicalize(payload);
  const unsigned = {
    type: MSG_TYPE,
    v: CONTRACT_VERSION,
    alg: "ed25519",
    from: { type: "agent", id: `cloud:${sessionId}`, key_id: `sess-${sessionId}` },
    provenance: "cloud",
    kind,
    to: flags["to-inbox"] ? { id: to, inbox: flags["to-inbox"] } : { id: to },
    iat: formatUtc(now),
    exp: formatUtc(now + ttl),
    nonce,
    payload_hash: sha256Digest(payloadCanon),
    payload,
  };
  const signed = signObject(unsigned, privateKeyPem);
  const envJson = JSON.stringify(signed);
  const expectedStream = flags.stream || "ADE_CLOUD_IN_V1";

  const nc = await connectNats({ serverUrl: server, credsFile: creds, caFile: flags.ca || null });
  try {
    const subject = `ade.cloud.in.${sessionId}.msg`;
    const msgId = `send:${sessionId}:${nonce}`;
    let pubAck;
    try {
      pubAck = await nc.jetstreamPublish(subject, envJson, {
        timeoutMs: Number(flags["timeout-ms"] || 10000),
        inboxPrefix: `_INBOX.${sessionId}`,
        headers: { "Nats-Msg-Id": msgId },
        expectedStream,
      });
    } catch (err) {
      err.retryInfo = { session_id: sessionId, nonce, msg_id: msgId };
      throw err;
    }
    return {
      ok: true,
      action: "send",
      session_id: sessionId,
      subject,
      nonce,
      msg_id: msgId,
      stream: pubAck.stream,
      seq: pubAck.seq,
      duplicate: pubAck.duplicate,
      key_id: `sess-${sessionId}`,
      to,
    };
  } finally {
    nc.close();
  }
}

function resolvePullDbPath(sessionDir, flags) {
  return flags["replay-file"] ? path.resolve(flags["replay-file"]) : path.join(sessionDir, "pull-store.sqlite");
}

async function cmdAckLocal(flags) {
  const { "session-id": sessionId, "expected-to": expectedTo, "delivery-id": deliveryId } = flags;
  if (!sessionId || !expectedTo || !deliveryId) {
    throw new Error("ack-local requires --session-id, --expected-to, and --delivery-id");
  }
  if (!isValidIdStr(expectedTo)) throw new Error("invalid --expected-to");
  if (!DELIVERY_ID_RE.test(deliveryId)) throw new Error("invalid --delivery-id");
  const hasExpectedInbox = Object.prototype.hasOwnProperty.call(flags, "expected-inbox");
  const expectedInbox = hasExpectedInbox ? flags["expected-inbox"] : null;
  if (hasExpectedInbox && (typeof expectedInbox !== "string" || !isValidIdStr(expectedInbox))) {
    throw new Error("invalid --expected-inbox");
  }
  const sessionDir = resolveSessionStateDir(sessionId, flags["state-dir"] || null);
  const dbPath = resolvePullDbPath(sessionDir, flags);
  const db = await openPullDb(dbPath);
  try {
    db.exec("BEGIN IMMEDIATE");
    try {
      const row = db
        .prepare("SELECT to_id, to_inbox, local_acked FROM pull_deliveries WHERE delivery_id = ?")
        .get(deliveryId);
      if (!row || row.to_id !== expectedTo || (expectedInbox !== null && row.to_inbox !== expectedInbox)) {
        db.exec("ROLLBACK");
        throw new Error(`delivery_id not found for endpoint: ${deliveryId}`);
      }
      db.prepare("UPDATE pull_deliveries SET local_acked = 1, envelope_json = NULL WHERE delivery_id = ?").run(deliveryId);
      db.exec("COMMIT");
    } catch (err) {
      try {
        db.exec("ROLLBACK");
      } catch {}
      throw err;
    }
    return {
      ok: true,
      action: "ack-local",
      session_id: sessionId,
      expected_to: expectedTo,
      delivery_id: deliveryId,
      local_acked: true,
    };
  } finally {
    db.close();
  }
}

async function confirmBrokerAck(nc, replySubj, { timeoutMs, inboxPrefix }) {
  // JetStream double-ACK: send `+ACK` as a request and require an affirmative confirmation reply
  // (reject NATS status errors such as 503 No Responders and unexpected non-empty error payloads).
  const resp = await nc.request(replySubj, "+ACK", { timeoutMs, inboxPrefix });
  const hdr = String(resp?.headersRaw || "");
  if (hdr) {
    const firstLine = hdr.split("\r\n", 1)[0] || "";
    const m = firstLine.match(/^NATS\/1\.0\s+(\d{3})\b/);
    if (!m || Number(m[1]) < 200 || Number(m[1]) >= 300) {
      throw new Error(`JetStream ACK rejected by broker (${firstLine || "unexpected status header"})`);
    }
  }
  if (resp?.payload && resp.payload.length > 0) {
    const bodyText = resp.payload.toString("utf8").trim();
    if (bodyText) {
      throw new Error(`JetStream ACK returned unexpected reply payload: ${bodyText.slice(0, 120)}`);
    }
  }
}

async function cmdPull(flags) {
  const {
    server,
    creds,
    "session-id": sessionId,
    "expected-to": expectedTo,
    "public-key-file": pubKeyFile,
  } = flags;
  if (flags.now !== undefined) {
    throw new Error("--now override is disallowed on pull; wall-clock UTC is always enforced");
  }
  if (!sessionId || !expectedTo) {
    throw new Error("pull requires --session-id and --expected-to");
  }
  if (!isValidIdStr(expectedTo)) throw new Error("invalid --expected-to");
  const hasExpectedInbox = Object.prototype.hasOwnProperty.call(flags, "expected-inbox");
  const expectedInbox = hasExpectedInbox ? flags["expected-inbox"] : null;
  if (hasExpectedInbox && (typeof expectedInbox !== "string" || !isValidIdStr(expectedInbox))) {
    throw new Error("invalid --expected-inbox");
  }
  const sessionDir = resolveSessionStateDir(sessionId, flags["state-dir"] || null);
  const dbPath = resolvePullDbPath(sessionDir, flags);

  // Bounded, paged, endpoint-scoped local recovery: honors --batch and --max-bytes so a full store
  // can always be drained page-by-page and confirmed via `ack-local`.
  if (flags["drain-local"]) {
    const batch = flags.batch !== undefined ? Number(flags.batch) : DEFAULT_DRAIN_BATCH;
    if (!Number.isSafeInteger(batch) || batch < 1 || batch > 100) {
      throw new Error("--batch must be an integer between 1 and 100");
    }
    const maxBytes = flags["max-bytes"] !== undefined ? Number(flags["max-bytes"]) : DEFAULT_DRAIN_MAX_BYTES;
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1024 || maxBytes > MAX_DRAIN_MAX_BYTES) {
      throw new Error(`--max-bytes must be an integer between 1024 and ${MAX_DRAIN_MAX_BYTES}`);
    }
    const db = await openPullDb(dbPath);
    try {
      const stmt = expectedInbox !== null
        ? db.prepare(
            "SELECT delivery_id, broker_acked, envelope_json FROM pull_deliveries " +
            "WHERE local_acked = 0 AND to_id = ? AND to_inbox = ? AND envelope_json IS NOT NULL " +
            "ORDER BY rowid ASC LIMIT ?"
          )
        : db.prepare(
            "SELECT delivery_id, broker_acked, envelope_json FROM pull_deliveries " +
            "WHERE local_acked = 0 AND to_id = ? AND envelope_json IS NOT NULL " +
            "ORDER BY rowid ASC LIMIT ?"
          );
      const iter = expectedInbox !== null
        ? stmt.iterate(expectedTo, expectedInbox, batch + 1)
        : stmt.iterate(expectedTo, batch + 1);
      const deliveries = [];
      let totalBytes = 0;
      let hasMore = false;
      for (const r of iter) {
        if (deliveries.length >= batch) {
          hasMore = true;
          break;
        }
        const rowBytes = Buffer.byteLength(r.envelope_json, "utf8");
        if (deliveries.length > 0 && totalBytes + rowBytes > maxBytes) {
          hasMore = true;
          break;
        }
        totalBytes += rowBytes;
        deliveries.push({
          delivery_id: r.delivery_id,
          broker_acked: Boolean(r.broker_acked),
          envelope: JSON.parse(r.envelope_json),
        });
      }
      return {
        ok: true,
        action: "pull-drain-local",
        delivery_semantics: "at-least-once-until-ack-local",
        session_id: sessionId,
        expected_to: expectedTo,
        count: deliveries.length,
        has_more: hasMore,
        deliveries,
      };
    } finally {
      db.close();
    }
  }

  if (!server || !creds || !pubKeyFile || !flags["expected-from-id"] || !flags["expected-key-id"]) {
    throw new Error(
      "pull requires --server, --creds, --session-id, --expected-to, --expected-from-id, --expected-key-id, and --public-key-file"
    );
  }
  const batch = flags.batch !== undefined ? Number(flags.batch) : 1;
  if (!Number.isSafeInteger(batch) || batch < 1 || batch > 100) {
    throw new Error("--batch must be an integer between 1 and 100");
  }
  const expectedProvenance = flags["expected-provenance"] || "mac-local";
  if (!ALLOWED_PULL_PROVENANCES.has(expectedProvenance)) {
    throw new Error("--expected-provenance must be mac-local or relay");
  }
  const expectedFromId = flags["expected-from-id"];
  const expectedKeyId = flags["expected-key-id"];
  if (typeof expectedFromId !== "string" || !isValidIdStr(expectedFromId)) {
    throw new Error("invalid --expected-from-id");
  }
  if (typeof expectedKeyId !== "string" || !KEY_ID_RE.test(expectedKeyId)) {
    throw new Error("invalid --expected-key-id");
  }
  const pubKeyPem = fs.readFileSync(pubKeyFile, "utf8");

  const db = await openPullDb(dbPath);
  let nc = null;
  try {
    nc = await connectNats({ serverUrl: server, credsFile: creds, caFile: flags.ca || null });
  } catch (err) {
    db.close();
    throw err;
  }
  const deliveries = [];
  const partialFailure = (errMsg) => ({
    ok: false,
    partial: true,
    action: "pull",
    delivery_semantics: "at-least-once-until-ack-local",
    session_id: sessionId,
    expected_to: expectedTo,
    verified: true,
    count: deliveries.length,
    deliveries,
    error: errMsg,
    _exitCode: 1,
  });

  try {
    const reqSubject = `$JS.API.CONSUMER.MSG.NEXT.ADE_CLOUD_OUT_V1.out_${sessionId}`;
    const timeoutMs = Number(flags["timeout-ms"] || 5000);
    const inboxPrefix = `_INBOX.${sessionId}`;
    for (let i = 0; i < batch; i++) {
      let msg;
      try {
        msg = await nc.request(
          reqSubject,
          JSON.stringify({ batch: 1, no_wait: true }),
          { timeoutMs, inboxPrefix }
        );
      } catch (err) {
        if (deliveries.length > 0) return partialFailure(err?.message || "pull interrupted mid-batch");
        throw err;
      }
      if (msg.headersRaw.includes("404 No Messages")) {
        break;
      }
      const rawText = msg.payload.toString("utf8");
      const nowSec = Math.floor(Date.now() / 1000);
      let verified;
      try {
        verified = verifyInboundEnvelope(rawText, {
          pubKeyPem,
          expectedTo,
          expectedInbox,
          expectedProvenance,
          expectedFromId,
          expectedKeyId,
          nowSec,
        });
      } catch (err) {
        if (msg.reply) {
          try {
            nc.publish(msg.reply, "-NAK");
            await nc.flush();
          } catch {}
        }
        const reason = `outbound message rejected before ACK: ${err.message}`;
        if (deliveries.length > 0) return partialFailure(reason);
        throw new Error(reason);
      }

      // Single ACID SQLite transaction:
      // 1. Check for an existing durable record FIRST (before pruning) so an expired broker redelivery
      //    of a previously accepted envelope settles cleanly with +ACK instead of entering a -NAK loop.
      // 2. If identical envelope already stored (matching digest & endpoint): settle broker ACK cleanly;
      //    emit locally ONLY if unexpired AND broker_acked=0 AND local_acked=0 (never re-emit stale/acked duplicates).
      // 3. If same (to_id, from_key_id, nonce) with DIFFERENT digest/endpoint: reject as replay (-NAK).
      // 4. For brand-new deliveries: enforce freshness (`!verified.isExpired`), prune expired local_acked=1
      //    rows, enforce capacity, and insert durably.
      let storeOutcome;
      try {
        db.exec("BEGIN IMMEDIATE");
        try {
          const existing = db
            .prepare(
              "SELECT delivery_id, to_inbox, digest, broker_acked, local_acked, envelope_json " +
              "FROM pull_deliveries WHERE to_id = ? AND from_key_id = ? AND nonce = ?"
            )
            .get(verified.toId, verified.fromKeyId, verified.nonce);
          if (existing) {
            if (existing.digest === verified.envDigest && existing.to_inbox === verified.toInbox) {
              // Prune OTHER retired local_acked=1 rows: broker_acked=1 rows retire at expiry+skew,
              // while broker_acked=0 rows stay retained up to UNCONFIRMED_BROKER_RETENTION_SEC past expiry.
              db.prepare(
                "DELETE FROM pull_deliveries " +
                "WHERE local_acked = 1 AND delivery_id != ? AND (" +
                "  (broker_acked = 1 AND exp_sec <= ?) OR " +
                "  (broker_acked = 0 AND exp_sec <= ?)" +
                ")"
              ).run(existing.delivery_id, nowSec - DEFAULT_SKEW_SEC, nowSec - UNCONFIRMED_BROKER_RETENTION_SEC);
              db.exec("COMMIT");
              const eligibleToEmit =
                !verified.isExpired && existing.broker_acked === 0 && existing.local_acked === 0;
              storeOutcome = {
                status: eligibleToEmit ? "redelivery_unacked" : "redelivery_settled",
                deliveryId: existing.delivery_id,
                alreadyBrokerAcked: existing.broker_acked === 1,
                envelope: existing.envelope_json ? JSON.parse(existing.envelope_json) : verified.obj,
              };
            } else {
              db.exec("ROLLBACK");
              storeOutcome = { status: "replay" };
            }
          } else if (verified.isExpired) {
            db.exec("ROLLBACK");
            storeOutcome = { status: "expired" };
          } else {
            db.prepare(
              "DELETE FROM pull_deliveries " +
              "WHERE local_acked = 1 AND (" +
              "  (broker_acked = 1 AND exp_sec <= ?) OR " +
              "  (broker_acked = 0 AND exp_sec <= ?)" +
              ")"
            ).run(nowSec - DEFAULT_SKEW_SEC, nowSec - UNCONFIRMED_BROKER_RETENTION_SEC);
            const cnt = db.prepare("SELECT COUNT(*) AS n FROM pull_deliveries").get().n;
            if (cnt >= MAX_REPLAY_ENTRIES) {
              db.exec("ROLLBACK");
              storeOutcome = { status: "capacity" };
            } else {
              db.prepare(
                "INSERT INTO pull_deliveries " +
                "(to_id, from_key_id, nonce, delivery_id, to_inbox, exp_sec, digest, broker_acked, local_acked, envelope_json) " +
                "VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?)"
              ).run(
                verified.toId,
                verified.fromKeyId,
                verified.nonce,
                verified.deliveryId,
                verified.toInbox,
                verified.expSec,
                verified.envDigest,
                JSON.stringify(verified.obj)
              );
              db.exec("COMMIT");
              storeOutcome = { status: "stored", deliveryId: verified.deliveryId, envelope: verified.obj };
            }
          }
        } catch (err) {
          try {
            db.exec("ROLLBACK");
          } catch {}
          throw err;
        }
      } catch (err) {
        if (msg.reply) {
          try {
            nc.publish(msg.reply, "-NAK");
            await nc.flush();
          } catch {}
        }
        const reason = `pull store error: ${err.message}`;
        if (deliveries.length > 0) return partialFailure(reason);
        throw new Error(reason);
      }

      if (
        storeOutcome.status === "replay" ||
        storeOutcome.status === "capacity" ||
        storeOutcome.status === "expired"
      ) {
        const reason =
          storeOutcome.status === "replay"
            ? "outbound message rejected before ACK: envelope nonce already replayed"
            : storeOutcome.status === "expired"
              ? "outbound message rejected before ACK: envelope is expired"
              : "outbound message rejected before ACK: pull replay store at capacity";
        if (msg.reply) {
          try {
            nc.publish(msg.reply, "-NAK");
            await nc.flush();
          } catch {}
        }
        if (deliveries.length > 0) return partialFailure(reason);
        throw new Error(reason);
      }

      // Confirm broker ACK via JetStream double-ACK ONLY when msg.reply is present, and recheck
      // local_acked atomically inside SQLite so a concurrent `--drain-local` + `ack-local` during
      // the broker ACK wait suppresses duplicate local emission.
      let brokerAcked = Boolean(storeOutcome.alreadyBrokerAcked);
      let locallyAckedNow = false;
      try {
        if (msg.reply) {
          await confirmBrokerAck(nc, msg.reply, { timeoutMs, inboxPrefix });
          brokerAcked = true;
          db.exec("BEGIN IMMEDIATE");
          try {
            if (!storeOutcome.alreadyBrokerAcked) {
              db.prepare("UPDATE pull_deliveries SET broker_acked = 1 WHERE delivery_id = ?").run(storeOutcome.deliveryId);
            }
            const cur = db
              .prepare("SELECT local_acked FROM pull_deliveries WHERE delivery_id = ?")
              .get(storeOutcome.deliveryId);
            locallyAckedNow = !cur || cur.local_acked === 1;
            db.exec("COMMIT");
          } catch (err) {
            try {
              db.exec("ROLLBACK");
            } catch {}
            throw err;
          }
        } else {
          const cur = db
            .prepare("SELECT local_acked FROM pull_deliveries WHERE delivery_id = ?")
            .get(storeOutcome.deliveryId);
          locallyAckedNow = !cur || cur.local_acked === 1;
        }
      } catch (err) {
        const reason = `post-store broker ACK/update failed (item remains recoverable via --drain-local): ${err.message}`;
        if (deliveries.length > 0) return partialFailure(reason);
        throw new Error(reason);
      }

      // If this was a broker redelivery of an item that was already broker-ACKed or locally acknowledged
      // (including concurrently via `ack-local` during the double-ACK wait), settle cleanly without re-emitting.
      if (storeOutcome.status === "redelivery_settled" || locallyAckedNow) {
        const reason = "outbound message already replayed (broker redelivery settled)";
        if (deliveries.length > 0) return partialFailure(reason);
        throw new Error(reason);
      }

      deliveries.push({
        delivery_id: storeOutcome.deliveryId,
        broker_acked: brokerAcked,
        envelope: storeOutcome.envelope,
      });
    }
    return {
      ok: true,
      action: "pull",
      delivery_semantics: "at-least-once-until-ack-local",
      session_id: sessionId,
      expected_to: expectedTo,
      verified: true,
      count: deliveries.length,
      deliveries,
    };
  } finally {
    nc.close();
    db.close();
  }
}

async function writeStdoutAndWait(text) {
  await new Promise((resolve, reject) => {
    process.stdout.write(text, (err) => (err ? reject(err) : resolve()));
  });
}

export async function runCli(argv = process.argv.slice(2)) {
  const { cmd, flags } = parseArgs(argv);
  let res;
  if (cmd === "ping") res = await cmdPing(flags);
  else if (cmd === "hello") res = await cmdHello(flags);
  else if (cmd === "send") res = await cmdSend(flags);
  else if (cmd === "pull") res = await cmdPull(flags);
  else if (cmd === "ack-local") res = await cmdAckLocal(flags);
  else throw new Error(`unsupported subcommand: ${cmd || "(none)"} (expected ping|hello|send|pull|ack-local)`);
  const exitCode = res._exitCode || 0;
  if ("_exitCode" in res) delete res._exitCode;
  await writeStdoutAndWait(`${JSON.stringify(res, null, 2)}\n`);
  process.exitCode = exitCode;
}

export async function runCliAndExit(argv = process.argv.slice(2)) {
  try {
    await runCli(argv);
  } catch (err) {
    const payload = {
      ok: false,
      error: err?.message || "client error",
      ...(err?.retryInfo ? err.retryInfo : {}),
    };
    try {
      await writeStdoutAndWait(`${JSON.stringify(payload)}\n`);
    } catch {}
    process.exitCode = 1;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runCliAndExit(process.argv.slice(2));
}
