import { randomUUID } from "node:crypto";
import { lstatSync } from "node:fs";
import { rename, unlink, writeFile } from "node:fs/promises";
import net from "node:net";
import { isAbsolute, join } from "node:path";
import { JetStreamApiCodes } from "@nats-io/jetstream";
import { CoordError } from "./index.js";

const PREFIX = "ade.fleet.v1.";
const HEALTH = "ADE_FLEET_HEALTH_V1";
const STATE = "ADE_FLEET_STATE_V1";
const QUOTA = "ADE_FLEET_QUOTA_V1";
const QUOTA_KEY = "quota.latches";
const LEASES = "ADE_FLEET_LEASES_V1";
const LEADS = "ADE_FLEET_LEADS_V1";
const STATE_KEYS = ["interactive", "frontier.ledger"];
const LEASE_PHASES = new Set(["launching", "spawned", "released"]);
const LEAD_STATES = new Set(["active", "creating", "transferring"]);
const HOST = /^[a-z0-9][a-z0-9._-]{0,63}(?![\s\S])/;
const LEASE_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}(?![\s\S])/;
const REPO_SLUG = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}(?![\s\S])/;
const MAX_BEACON_BYTES = 32 * 1024;
// 2 state keys * 64 msgs/subject * 24 KiB = 3 MiB < 4 MiB stream max_bytes, so one key's
// full history can never cause discard:"old" to evict another key's latest record.
const MAX_STATE_BYTES = 24 * 1024;
const MAX_LEASE_BYTES = 4 * 1024;
const MAX_LEAD_BYTES = 8 * 1024;
const MAX_IPC_BYTES = 16 * 1024 * 1024;
const HEALTH_CACHE = "fleet_beacons.json";
const INTERACTIVE_CACHE = "fleet_interactive_cache.json";
const LEASES_CACHE = "fleet_leases.json";
export const fleetRuntimeCommands = new Set([
  "fleet health publish", "fleet health list", "fleet state get", "fleet state cas",
  "fleet lease publish", "fleet lease list",
  "fleet lead get", "fleet lead cas", "fleet lead list",
]);

export function fleetStreamConfigs() {
  const bounds = {
    retention: "limits", discard: "old", max_bytes: 4 * 1024 * 1024,
    allow_rollup_hdrs: false, deny_delete: false, deny_purge: false,
  };
  return [
    { ...bounds, name: HEALTH, subjects: [PREFIX + "health.>"], max_msgs_per_subject: 1, max_age: 300_000_000_000 },
    { ...bounds, name: STATE, subjects: STATE_KEYS.map(key => PREFIX + key), max_msgs_per_subject: 64, max_age: 0 },
    { ...bounds, name: QUOTA, subjects: [PREFIX + QUOTA_KEY], max_msgs_per_subject: 8, max_age: 0 },
    {
      ...bounds, name: LEASES, subjects: [PREFIX + "pending.>"],
      max_msgs_per_subject: 1, max_age: 60_000_000_000, max_bytes: 2 * 1024 * 1024,
    },
    {
      // discard:"new" prevents stream-wide max_bytes pressure from evicting a quiet repo's sole active
      // lead authority record while per-subject max_msgs_per_subject: 64 still trims per-repo history.
      ...bounds, name: LEADS, subjects: [PREFIX + "lead.>"],
      discard: "new", max_msgs_per_subject: 64, max_age: 0, max_bytes: 4 * 1024 * 1024,
    },
  ];
}

function checkStream(actual, expected) {
  for (const [key, value] of Object.entries(expected)) {
    if (key === "subjects") {
      if (Array.isArray(actual.subjects) && actual.subjects.length === value.length &&
          value.every(subject => actual.subjects.includes(subject))) continue;
    } else if (actual[key] === value || (value === false && actual[key] === undefined)) {
      continue;
    }
    throw new CoordError("UNSUPPORTED", "Unsafe fleet stream configuration");
  }
  // Reject inbound replication or republishing into another namespace.
  if (actual.mirror || actual.sources?.length || actual.republish || actual.subject_transform) {
    throw new CoordError("UNSUPPORTED", "Unsafe fleet stream routing");
  }
}

function apiCode(error) {
  return error?.api_error?.err_code ?? error?.code;
}

export function requireFleetConfirmation(input) {
  if (input.confirm !== "ADE_FLEET_V1") {
    throw new CoordError("INVALID", "Explicit fleet provisioning confirmation required");
  }
}

export async function provisionFleet(streams, input) {
  requireFleetConfirmation(input);
  const missing = [];
  for (const spec of fleetStreamConfigs()) {
    try {
      checkStream((await streams.info(spec.name)).config, spec);
    } catch (error) {
      if (apiCode(error) !== JetStreamApiCodes.StreamNotFound) throw error;
      missing.push(spec);
    }
  }
  for (const spec of missing) await streams.add(spec);
  return { ...(await fleetDoctor(streams)), implicit: false };
}

export async function fleetDoctor(streams) {
  const specs = fleetStreamConfigs();
  for (const spec of specs) {
    try {
      checkStream((await streams.info(spec.name)).config, spec);
    } catch (error) {
      if (apiCode(error) === JetStreamApiCodes.StreamNotFound) {
        throw new CoordError("FLEET_NOT_PROVISIONED", "Fleet stream missing");
      }
      throw error;
    }
  }
  return { streams: specs.map(spec => spec.name) };
}

function validateHost(host) {
  if (typeof host !== "string" || !HOST.test(host) || host.startsWith("ade.v1.") ||
      host.endsWith(".") || host.includes("..")) {
    throw new CoordError("INVALID", "Invalid fleet host");
  }
  return host;
}

function validateLeaseHost(host) {
  validateHost(host);
  // Per-lease subjects use `.` as the token separator (`pending.<target>.<caller>.<lease_id>`).
  if (host.includes(".")) {
    throw new CoordError("INVALID", "Fleet lease host must not contain dots");
  }
  return host;
}

function validateLeaseId(leaseId) {
  if (typeof leaseId !== "string" || !LEASE_ID.test(leaseId)) {
    throw new CoordError("INVALID", "Invalid fleet lease id");
  }
  return leaseId;
}

function validateLeaseRecord(lease, host, callerHost, leaseId) {
  const bytes = payload(lease, MAX_LEASE_BYTES);
  if (!LEASE_PHASES.has(lease.phase)) {
    throw new CoordError("INVALID", "Invalid fleet lease phase");
  }
  if (lease.host !== host || lease.caller_host !== callerHost || lease.lease_id !== leaseId) {
    throw new CoordError("INVALID", "Fleet lease fields must match subject tokens");
  }
  return bytes;
}

function validateRepoSlug(repo) {
  if (typeof repo !== "string" || !REPO_SLUG.test(repo)) {
    throw new CoordError("INVALID", "Invalid fleet lead repo slug");
  }
  return repo;
}

function validLeadOwner(owner) {
  return isObject(owner) &&
    typeof owner.host === "string" && owner.host.length > 0 &&
    typeof owner.server_id === "string" && owner.server_id.length > 0 &&
    typeof owner.agent_id === "string" && owner.agent_id.length > 0;
}

function validLeadCandidate(cand) {
  return isObject(cand) &&
    typeof cand.host === "string" && cand.host.length > 0 &&
    typeof cand.server_id === "string" && cand.server_id.length > 0 &&
    typeof cand.attempt_id === "string" && cand.attempt_id.length > 0 &&
    Number.isSafeInteger(cand.fence_deadline_ms) && cand.fence_deadline_ms > 0;
}

function validateLeadRecord(record, repo) {
  const bytes = payload(record, MAX_LEAD_BYTES);
  if (record.repo !== repo) {
    throw new CoordError("INVALID", "Fleet lead record repo must match subject");
  }
  if (!Number.isSafeInteger(record.epoch) || record.epoch < 1) {
    throw new CoordError("INVALID", "Fleet lead epoch must be a positive integer");
  }
  if (!LEAD_STATES.has(record.state)) {
    throw new CoordError("INVALID", "Invalid fleet lead state");
  }
  if (record.state === "active" || record.state === "transferring") {
    if (!validLeadOwner(record.owner)) {
      throw new CoordError("INVALID", `Fleet lead ${record.state} record requires a valid owner`);
    }
  } else if (record.owner !== null && record.owner !== undefined && !validLeadOwner(record.owner)) {
    throw new CoordError("INVALID", "Fleet lead creating record owner must be null or valid owner");
  }
  if (record.state === "creating" || record.state === "transferring") {
    if (!validLeadCandidate(record.candidate)) {
      throw new CoordError("INVALID", `Fleet lead ${record.state} record requires a valid candidate`);
    }
  }
  return bytes;
}

function stateSubject(key) {
  if (key !== QUOTA_KEY && !STATE_KEYS.includes(key)) throw new CoordError("INVALID", "Invalid fleet state key");
  return PREFIX + key;
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function payload(value, maxBytes = Infinity) {
  if (!isObject(value)) throw new CoordError("INVALID", "Expected fleet JSON object");
  const bytes = Buffer.from(JSON.stringify(value));
  if (bytes.length > maxBytes) throw new CoordError("INVALID", "Fleet payload too large");
  const pending = [value];
  while (pending.length) {
    for (const [key, field] of Object.entries(pending.pop())) {
      if (/(?:password|passwd|secret|credential|authorization|cookie|api[_-]?key|private[_-]?key|token)/i.test(key) ||
          (typeof field === "string" &&
           /(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|\bBearer +\S+|\b(?:nats|tls|https?):\/\/[^ /]*:[^ /]*@)/i.test(field))) {
        throw new CoordError("INVALID", "Fleet payload contains credential material");
      }
      if (field !== null && typeof field === "object") pending.push(field);
    }
  }
  return bytes;
}

async function readLatest(streams, stream, subject, maxBytes) {
  let message;
  try {
    message = await streams.getMessage(stream, { last_by_subj: subject });
  } catch (error) {
    if (apiCode(error) !== 10037) throw error;
  }
  if (!message) return { seq: 0, record: null };
  const record = JSON.parse(Buffer.from(message.data).toString("utf8"));
  payload(record, maxBytes);
  return { seq: message.seq, record };
}

async function writeCache(dir, filename, value) {
  const destination = join(dir, filename);
  const temp = join(dir, "." + filename + "." + randomUUID() + ".tmp");
  try {
    await writeFile(temp, JSON.stringify(value) + "\n", { mode: 0o600, flag: "wx" });
    await rename(temp, destination);
  } catch (error) {
    await unlink(temp).catch(() => {});
    throw error;
  }
}

export class FleetConflict extends CoordError {
  constructor(current) {
    super("CAS_CONFLICT", "Fleet state changed");
    this.current = current;
  }
}

export class Fleet {
  constructor(stateDir) {
    this.stateDir = stateDir;
    this.beacons = Object.create(null);
    this.healthQueue = Promise.resolve();
    this.interactiveQueue = Promise.resolve();
    this.refreshing = null;
  }

  async healthPublish(core, { host, beacon }) {
    validateHost(host);
    const bytes = payload(beacon, MAX_BEACON_BYTES);
    return await this.queue("healthQueue", async () => {
      const { seq } = await core.js.publish(PREFIX + "health." + host, bytes, { expect: { streamName: HEALTH } });
      this.beacons[host] = { seq, beacon };
      // The broker acknowledged the write. A later refresh can repair the local mirror.
      await this.writeBeacons().catch(() => {});
      return { ok: true, host, seq };
    });
  }

  async healthList(core) {
    return await this.queue("healthQueue", async () => {
      const streams = core.manager.streams;
      const prefix = PREFIX + "health.";
      const info = await streams.info(HEALTH, { subjects_filter: prefix + ">" });
      const beacons = Object.create(null);
      const subjects = Object.keys(info.state?.subjects ?? {}).filter(subject => subject.startsWith(prefix));
      for (let offset = 0; offset < subjects.length; offset += 16) {
        await Promise.all(subjects.slice(offset, offset + 16).map(async subject => {
          const host = validateHost(subject.slice(prefix.length));
          const { seq, record } = await readLatest(streams, HEALTH, subject, MAX_BEACON_BYTES);
          if (seq) beacons[host] = { seq, beacon: record };
        }));
      }
      this.beacons = beacons;
      return await this.writeBeacons();
    });
  }

  async writeBeacons() {
    const result = { beacons: { ...this.beacons }, updated_at: new Date().toISOString() };
    await writeCache(this.stateDir, HEALTH_CACHE, result);
    return result;
  }

  async stateGet(core, { key }) {
    const subject = stateSubject(key);
    const stream = key === QUOTA_KEY ? QUOTA : STATE;
    const read = async () => {
      const result = { key, ...(await readLatest(core.manager.streams, stream, subject, MAX_STATE_BYTES)) };
      if (key === "interactive") {
        await writeCache(this.stateDir, INTERACTIVE_CACHE, result).catch(() => {});
      }
      return result;
    };
    return key === "interactive" ? await this.queue("interactiveQueue", read) : await read();
  }

  async stateCas(core, { key, expected_seq, record }) {
    const subject = stateSubject(key);
    const stream = key === QUOTA_KEY ? QUOTA : STATE;
    if (!Number.isSafeInteger(expected_seq) || expected_seq < 0) {
      throw new CoordError("INVALID", "Invalid fleet expected sequence");
    }
    const bytes = payload(record, MAX_STATE_BYTES);
    let seq;
    try {
      ({ seq } = await core.js.publish(subject, bytes, {
        expect: { streamName: stream, lastSubjectSequence: expected_seq },
      }));
    } catch (error) {
      if (apiCode(error) !== 10071) throw error;
      throw new FleetConflict(await readLatest(core.manager.streams, stream, subject, MAX_STATE_BYTES));
    }
    return { key, seq, record };
  }

  async leasePublish(core, { host, caller_host, lease_id, lease }) {
    validateLeaseHost(host);
    validateLeaseHost(caller_host);
    validateLeaseId(lease_id);
    const bytes = validateLeaseRecord(lease, host, caller_host, lease_id);
    const subject = `${PREFIX}pending.${host}.${caller_host}.${lease_id}`;
    const { seq } = await core.js.publish(subject, bytes, { expect: { streamName: LEASES } });
    return { ok: true, host, caller_host, lease_id, seq };
  }

  async leaseList(core, input = {}) {
    const filterHost = input?.host !== undefined && input?.host !== null ? validateLeaseHost(input.host) : null;
    const streams = core.manager.streams;
    const prefix = PREFIX + "pending.";
    const filter = filterHost ? `${prefix}${filterHost}.>` : `${prefix}>`;
    let info;
    try {
      info = await streams.info(LEASES, { subjects_filter: filter });
    } catch (error) {
      if (apiCode(error) === JetStreamApiCodes.StreamNotFound) {
        return { leases: [], provisioned: false, updated_at: new Date().toISOString() };
      }
      throw error;
    }
    const subjects = Object.keys(info.state?.subjects ?? {}).filter(subject => subject.startsWith(prefix));
    const leases = [];
    for (let offset = 0; offset < subjects.length; offset += 16) {
      await Promise.all(subjects.slice(offset, offset + 16).map(async subject => {
        const rest = subject.slice(prefix.length).split(".");
        if (rest.length !== 3) return;
        const [host, caller_host, lease_id] = rest;
        try {
          validateLeaseHost(host);
          validateLeaseHost(caller_host);
          validateLeaseId(lease_id);
        } catch {
          return;
        }
        const { seq, record } = await readLatest(streams, LEASES, subject, MAX_LEASE_BYTES);
        if (!seq || !record) return;
        try {
          validateLeaseRecord(record, host, caller_host, lease_id);
        } catch {
          return;
        }
        leases.push({ host, caller_host, lease_id, seq, lease: record });
      }));
    }
    leases.sort((a, b) => (a.host + "/" + a.caller_host + "/" + a.lease_id).localeCompare(b.host + "/" + b.caller_host + "/" + b.lease_id));
    const result = { leases, provisioned: true, updated_at: new Date().toISOString() };
    if (!filterHost) {
      await writeCache(this.stateDir, LEASES_CACHE, result).catch(() => {});
    }
    return result;
  }

  async leadGet(core, { repo }) {
    validateRepoSlug(repo);
    const subject = PREFIX + "lead." + repo;
    try {
      const latest = await readLatest(core.manager.streams, LEADS, subject, MAX_LEAD_BYTES);
      return { repo, provisioned: true, ...latest };
    } catch (error) {
      if (apiCode(error) === JetStreamApiCodes.StreamNotFound) {
        return { repo, provisioned: false, seq: 0, record: null };
      }
      throw error;
    }
  }

  async leadCas(core, { repo, expected_seq, record }) {
    validateRepoSlug(repo);
    if (!Number.isSafeInteger(expected_seq) || expected_seq < 0) {
      throw new CoordError("INVALID", "Invalid fleet lead expected sequence");
    }
    const bytes = validateLeadRecord(record, repo);
    const subject = PREFIX + "lead." + repo;
    let seq;
    try {
      ({ seq } = await core.js.publish(subject, bytes, {
        expect: { streamName: LEADS, lastSubjectSequence: expected_seq },
      }));
    } catch (error) {
      if (apiCode(error) !== 10071) throw error;
      throw new FleetConflict(await readLatest(core.manager.streams, LEADS, subject, MAX_LEAD_BYTES));
    }
    return { repo, seq, record };
  }

  async leadList(core) {
    const streams = core.manager.streams;
    const prefix = PREFIX + "lead.";
    let info;
    try {
      info = await streams.info(LEADS, { subjects_filter: prefix + ">" });
    } catch (error) {
      if (apiCode(error) === JetStreamApiCodes.StreamNotFound) {
        return { leads: [], provisioned: false, updated_at: new Date().toISOString() };
      }
      throw error;
    }
    const subjects = Object.keys(info.state?.subjects ?? {}).filter(subject => subject.startsWith(prefix));
    const leads = [];
    for (let offset = 0; offset < subjects.length; offset += 16) {
      await Promise.all(subjects.slice(offset, offset + 16).map(async subject => {
        const repo = subject.slice(prefix.length);
        try {
          validateRepoSlug(repo);
        } catch {
          return;
        }
        const { seq, record } = await readLatest(streams, LEADS, subject, MAX_LEAD_BYTES);
        if (!seq || !record) return;
        try {
          validateLeadRecord(record, repo);
        } catch {
          return;
        }
        leads.push({ repo, seq, record });
      }));
    }
    leads.sort((a, b) => a.repo.localeCompare(b.repo));
    return { leads, provisioned: true, updated_at: new Date().toISOString() };
  }

  queue(name, run) {
    const result = this[name].then(run);
    this[name] = result.catch(() => {});
    return result;
  }

  refresh(core) {
    if (!this.refreshing) {
      this.refreshing = Promise.allSettled([
        this.healthList(core), this.stateGet(core, { key: "interactive" }),
      ]).finally(() => { this.refreshing = null; });
    }
  }
}

export function fleetSocketRequest(stateDir, command, input) {
  const unavailable = () => new CoordError("DAEMON_UNAVAILABLE", "Fleet coordination daemon unavailable");
  if (!stateDir || !isAbsolute(stateDir)) throw unavailable();
  const socketPath = join(stateDir, "coord.sock");
  try {
    const dir = lstatSync(stateDir), sock = lstatSync(socketPath);
    const uid = process.getuid?.();
    if (!dir.isDirectory() || !sock.isSocket() || (uid !== undefined && (dir.uid !== uid || sock.uid !== uid))) {
      throw new CoordError("COORD_SOCKET_UNTRUSTED", "Untrusted coordination socket");
    }
  } catch (error) {
    if (error.code === "ENOENT") throw unavailable();
    throw error;
  }
  return new Promise((resolve, reject) => {
    const conn = net.createConnection(socketPath);
    const chunks = [];
    let sent = false, size = 0;
    const fail = error => { conn.destroy(); reject(error); };
    const unknown = () => new CoordError("UNKNOWN_COORDINATION_OUTCOME", "Fleet IPC did not return a result");
    conn.setTimeout(20_000, () => fail(sent ? unknown() : unavailable()));
    conn.once("connect", () => {
      sent = true;
      conn.write(JSON.stringify({ command, input }) + "\n");
    });
    conn.once("error", error => fail(!sent && ["ENOENT", "ECONNREFUSED"].includes(error.code) ? unavailable() : unknown()));
    conn.once("end", () => fail(unknown()));
    conn.on("data", chunk => {
      size += chunk.length;
      if (size > MAX_IPC_BYTES) { fail(unknown()); return; }
      chunks.push(chunk);
      if (!chunk.includes(10)) return;
      try {
        const response = JSON.parse(Buffer.concat(chunks).toString("utf8").split("\n", 1)[0]);
        if (response.ok === true) resolve(response.result);
        else if (response.error?.code === "CAS_CONFLICT") reject(new FleetConflict(response.error.current));
        else if (/^[A-Z][A-Z0-9_]{0,63}$/.test(response.error?.code)) reject(new CoordError(response.error.code, "Fleet IPC failed"));
        else reject(unknown());
      } catch { reject(unknown()); }
      conn.destroy();
    });
  });
}
