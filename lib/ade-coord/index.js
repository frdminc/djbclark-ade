import { createHash, randomUUID } from "node:crypto";
import { realpathSync } from "node:fs";
import { homedir } from "node:os";
import { resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { headers } from "@nats-io/nats-core";
import { jetstream, jetstreamManager } from "@nats-io/jetstream";

const FORBIDDEN_BIND_ROOTS = new Set(["/", "/Users", "/home", "/private", "/tmp", "/var", "/etc", "/opt", "/usr", "/bin", "/sbin", "/Library", "/System"]);

export function validateWorkspaceBindPath(rawPath) {
  if (typeof rawPath !== "string" || !rawPath.startsWith("/") || rawPath.includes("\0")) {
    throw new CoordError("INVALID", "Claim resource must be an absolute path");
  }
  const trimmed = rawPath.replace(/\/+$/, "") || "/";
  if (FORBIDDEN_BIND_ROOTS.has(trimmed)) {
    throw new CoordError("INVALID", "Refusing non-workspace root resource binding");
  }
  const home = resolve(process.env.HOME || homedir()).replace(/\/+$/, "");
  let realHome = home;
  try { realHome = realpathSync(home).replace(/\/+$/, ""); } catch {}
  let resolvedTrimmed = resolve(trimmed).replace(/\/+$/, "") || "/";
  try { resolvedTrimmed = realpathSync(resolvedTrimmed).replace(/\/+$/, "") || "/"; } catch {}
  if (FORBIDDEN_BIND_ROOTS.has(resolvedTrimmed) || trimmed === home || resolvedTrimmed === home || resolvedTrimmed === realHome) {
    throw new CoordError("INVALID", "Refusing home or non-workspace root resource binding");
  }
  return rawPath;
}

export function rolePolicyFromRecord(record) {
  const out = {
    owner: record.owner,
    state: record.state,
    ownership_epoch: record.ownership_epoch,
  };
  for (const k of ["controller", "wake", "controlled_pilot", "resource_free"]) {
    if (typeof record[k] === "boolean") out[k] = record[k];
  }
  if (Array.isArray(record.bindings)) out.bindings = [...record.bindings];
  if (Array.isArray(record.successors)) out.successors = [...record.successors];
  return out;
}

export class CoordError extends Error {
  constructor(code, message, cause) { super(message, { cause }); this.name = "CoordError"; this.code = code; }
}

/** Validate and decode base64 without quantifier backtracking so multi-MiB checkpoints cannot overflow the V8 RegExp stack. */
export function decodeBase64Bytes(rawBase64) {
  if (typeof rawBase64 !== "string" || rawBase64.length % 4 !== 0) {
    throw new CoordError("INVALID", "Invalid base64 artifact");
  }
  if (rawBase64.length === 0) return new Uint8Array();
  const eq = rawBase64.indexOf("=");
  if (eq !== -1 && (eq < rawBase64.length - 2 || (eq === rawBase64.length - 2 && rawBase64[rawBase64.length - 1] !== "="))) {
    throw new CoordError("INVALID", "Invalid base64 artifact");
  }
  const body = eq === -1 ? rawBase64 : rawBase64.slice(0, eq);
  if (/[^A-Za-z0-9+/]/.test(body)) {
    throw new CoordError("INVALID", "Invalid base64 artifact");
  }
  return new Uint8Array(Buffer.from(rawBase64, "base64"));
}
export function safeToken(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(value)) throw new CoordError("INVALID", "Expected opaque safe subject token");
  return value;
}
export function subject(kind, role, message, stage) {
  if (!["role", "report", "receipt", "guard", "alias", "claim", "assignment", "assignment_worker", "assignment_round"].includes(kind)) {
    throw new CoordError("INVALID", "Unknown subject kind");
  }
  const parts = ["ade", "v1", kind, safeToken(role)];
  if (["report", "receipt", "guard", "assignment", "assignment_round"].includes(kind)) parts.push(safeToken(message));
  if (kind === "receipt" || kind === "assignment_round") parts.push(safeToken(stage));
  return parts.join(".");
}
function canonical(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number" && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) if (!Object.hasOwn(value, i)) throw new CoordError("INVALID", "Sparse arrays are not JSON values");
    return "[" + value.map(canonical).join(",") + "]";
  }
  if (value && Object.getPrototypeOf(value) === Object.prototype) return "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  throw new CoordError("INVALID", "Only finite JSON values are supported");
}
const encode = value => new TextEncoder().encode(canonical(value));
export const digest = value => createHash("sha256").update(encode(value)).digest("hex");
export const streamConfig = () => ({ name: "ADE_COORD_V1", subjects: ["ade.v1.>"], storage: "file", retention: "limits", discard: "new", max_age: 0, max_msgs: 1000000, max_bytes: 1073741824, max_msgs_per_subject: -1, allow_atomic: true, allow_direct: false, deny_delete: true, deny_purge: true });
const STREAM = "ADE_COORD_V1";
const STAGES = ["ADE-inbox-recorded", "processed"];
function owner(value) { for (const k of ["host", "server", "agent"]) safeToken(value?.[k]); return value; }
function assertCallerOwner(recordOwner, callerOwner) {
  if (!callerOwner || typeof callerOwner !== "object" || Array.isArray(callerOwner) ||
      Object.getPrototypeOf(callerOwner) !== Object.prototype) {
    throw new CoordError("CURRENT_OWNER_REQUIRED", "Voluntary retirement requires caller_owner");
  }
  const keys = Object.keys(callerOwner).sort();
  if (keys.length !== 3 || keys[0] !== "agent" || keys[1] !== "host" || keys[2] !== "server") {
    throw new CoordError("CURRENT_OWNER_REQUIRED", "Voluntary retirement requires caller_owner with host, server and agent");
  }
  for (const k of ["host", "server", "agent"]) {
    try { safeToken(callerOwner[k]); }
    catch { throw new CoordError("CURRENT_OWNER_REQUIRED", "Invalid caller_owner identity"); }
  }
  if (callerOwner.host !== recordOwner.host || callerOwner.server !== recordOwner.server ||
      callerOwner.agent !== recordOwner.agent || digest(recordOwner) !== digest(callerOwner)) {
    throw new CoordError("CURRENT_OWNER_REQUIRED", "caller_owner does not match role owner");
  }
}
function revision(value) { if (!Number.isSafeInteger(value) || value < 1) throw new CoordError("INVALID", "Invalid role revision"); }
function failure(err) {
  if (err instanceof CoordError) return err;
  const code = err?.api_error?.err_code;
  return new CoordError(code === 10071 ? "CONFLICT" : "UNKNOWN", "Coordination publish failed; reconcile stable id before retry", err);
}

/** generation must come from independently retained, reconciled authority evidence.
 * This library cannot detect a restored broker without that external high-water input. */
export class Coordination {
  constructor(nc, manager, generation) { this.nc = nc; this.manager = manager; this.js = jetstream(nc); this.generation = safeToken(generation); }
  static async connect(nc, { generation }) { return new Coordination(nc, await jetstreamManager(nc), generation); }
  async doctor() {
    const { config, state } = await this.manager.streams.info(STREAM);
    if (config.retention !== "limits" || config.discard !== "new" || config.storage !== "file" || config.max_age !== 0 || !config.allow_atomic || config.max_msgs_per_subject !== -1 || !config.deny_delete || !config.deny_purge) throw new CoordError("UNSUPPORTED", "Unsafe coordination stream configuration");
    const messages = state?.messages ?? 0, max_msgs = config.max_msgs ?? 0;
    const bytes = state?.bytes ?? 0, max_bytes = config.max_bytes ?? 0;
    const usage_pct = max_msgs > 0 ? Math.round((messages / max_msgs) * 10000) / 100 : 0;
    const bytes_pct = max_bytes > 0 ? Math.round((bytes / max_bytes) * 10000) / 100 : 0;
    return {
      stream: STREAM,
      server: this.nc.info?.version,
      generation: this.generation,
      persistence: "server sync_interval=always must be verified by deployment",
      capacity: {
        messages,
        max_msgs,
        usage_pct,
        bytes,
        max_bytes,
        bytes_pct,
        num_subjects: state?.num_subjects ?? 0,
        last_seq: state?.last_seq ?? 0,
        first_seq: state?.first_seq ?? 0,
        warning: usage_pct >= 70 || bytes_pct >= 70,
      },
    };
  }
  async subjectMap(filter) {
    // @nats-io/jetstream pages internally across 100k subjects and mutates its
    // input options object, so always pass a fresh options object per call.
    const info = await this.manager.streams.info(STREAM, { subjects_filter: filter });
    return info?.state?.subjects ?? {};
  }
  async read(subj) {
    try {
      // STREAM.MSG.GET is served by the leader; never use direct/follower reads.
      const m = await this.manager.streams.getMessage(STREAM, { last_by_subj: subj });
      if (m === null) return null; // Current nats.js returns null for absent subjects.
      return { record: JSON.parse(new TextDecoder().decode(m.data)), revision: m.seq };
    } catch (e) { if (e?.api_error?.err_code === 10037) return null; throw e; }
  }
  async getRole(role) { const s = await this.read(subject("role", role)); if (s && s.record.generation !== this.generation) throw new CoordError("GENERATION", "Role generation differs from reconciled authority"); return s; }
  async createRole(record) {
    safeToken(record.role_id); owner(record.owner);
    if (record.generation !== this.generation || record.ownership_epoch !== 1 || record.state !== "active") throw new CoordError("INVALID", "New role requires current generation, epoch 1, active state");
    try { const ack = await this.js.publish(subject("role", record.role_id), encode(record), { expect: { lastSubjectSequence: 0 } }); return { record, revision: ack.seq }; } catch (e) { throw failure(e); }
  }
  async assertSnapshot(snapshot) {
    revision(snapshot.revision);
    if (snapshot.record.generation !== this.generation) throw new CoordError("GENERATION", "Stale generation");
    const current = await this.getRole(snapshot.record.role_id);
    if (!current || current.revision !== snapshot.revision || digest(current.record) !== digest(snapshot.record)) throw new CoordError("STALE", "Role snapshot differs from current authority");
  }
  async transitionRole(snapshot, { state, quiescence, checkpoint_digest, voluntary_retirement, caller_owner }) {
    await this.assertSnapshot(snapshot);
    const r = snapshot.record;
    const next = { active: "draining", draining: "quiescent", quiescent: "checkpointed" }[r.state];
    if (state !== next || !next) throw new CoordError("INVALID", "Lifecycle transition skipped or reversed");
    const record = { ...r, state };
    const expect = { lastSubjectSequence: snapshot.revision };
    if (voluntary_retirement !== undefined) {
      if (voluntary_retirement !== true || state !== "draining" || r.controlled_pilot === true || !Array.isArray(r.bindings) || r.bindings.length !== 0) {
        throw new CoordError("INVALID", "Voluntary drain requires a role without bindings");
      }
      assertCallerOwner(r.owner, caller_owner);
      // Guard the inbox and assignment scans against any intervening stream write,
      // including a report from a producer still using the unguarded protocol.
      expect.lastSequence = (await this.manager.streams.info(STREAM)).state.last_seq;
      if ((await this.listInbox(r.role_id)).length !== 0) {
        throw new CoordError("UNPROCESSED_INBOX_BLOCKS_RETIRE", "Voluntary drain requires an empty inbox");
      }
      if ((await this.listUnresolvedAssignments(r.role_id)).length !== 0) {
        throw new CoordError("UNRESOLVED_ASSIGNMENTS_BLOCK_RETIRE", "Voluntary drain requires settled worker assignments");
      }
      record.voluntary_retirement = true;
    }
    if (r.voluntary_retirement === true) throw new CoordError("INVALID", "Use voluntary retirement to finish this drain");
    if (state === "draining") {
      if (quiescence !== undefined || checkpoint_digest !== undefined) throw new CoordError("INVALID", "Draining does not establish quiescence or checkpoint");
    } else if (state === "quiescent") {
      if (!quiescence || quiescence.prior_revision !== snapshot.revision || quiescence.prior_epoch !== r.ownership_epoch || digest(quiescence.prior_owner) !== digest(r.owner) || quiescence.processes_stopped !== true || quiescence.jobs_stopped !== true || quiescence.operations_reconciled !== true || checkpoint_digest !== undefined) throw new CoordError("INVALID", "Quiescence evidence must bind the draining owner, epoch and revision");
      const { SharedOperations } = await import("./operations.js");
      if ((await new SharedOperations(this).list(r.role_id)).some(op => op.record.state === "UNKNOWN")) throw new CoordError("UNKNOWN", "Shared unresolved operations block quiescence");
      record.quiescence = quiescence;
    } else {
      if (typeof checkpoint_digest !== "string" || !/^[a-f0-9]{64}$/.test(checkpoint_digest) || (quiescence !== undefined && digest(quiescence) !== digest(r.quiescence)) || (r.quiescence.checkpoint_digest !== undefined && r.quiescence.checkpoint_digest !== checkpoint_digest)) throw new CoordError("INVALID", "Durable checkpoint digest and unchanged quiescence required");
      record.checkpoint_digest = checkpoint_digest;
      record.quiescent_revision = snapshot.revision;
    }
    try { const ack = await this.js.publish(subject("role", r.role_id), encode(record), { expect }); return { record, revision: ack.seq }; } catch (e) { throw failure(e); }
  }
  async transferRole(snapshot, { priorOwner, priorEpoch, nextOwner, quiescence, checkpoint_digest, bind_alias = false }) {
    await this.assertSnapshot(snapshot);
    const r = snapshot.record; owner(priorOwner); owner(nextOwner);
    if (digest(r.owner) !== digest(priorOwner) || r.ownership_epoch !== priorEpoch) throw new CoordError("STALE", "Prior owner/epoch mismatch");
    if (r.state !== "checkpointed" || !r.quiescence || typeof r.checkpoint_digest !== "string" || !/^[a-f0-9]{64}$/.test(r.checkpoint_digest) || !Number.isSafeInteger(r.quiescent_revision) || !(r.quiescence.prior_revision < r.quiescent_revision && r.quiescent_revision < snapshot.revision) || digest(quiescence) !== digest(r.quiescence) || (checkpoint_digest !== undefined && checkpoint_digest !== r.checkpoint_digest)) throw new CoordError("INVALID", "Transfer requires persisted checkpointed lifecycle and matching proof");
    if (!Number.isSafeInteger(priorEpoch + 1)) throw new CoordError("INVALID", "Ownership epoch exhausted");
    const record = { ...r, owner: nextOwner, ownership_epoch: priorEpoch + 1, state: "active", handoff: { quiescence: r.quiescence, checkpoint_digest: r.checkpoint_digest, quiescent_revision: r.quiescent_revision, checkpoint_revision: snapshot.revision } };
    delete record.voluntary_retirement; delete record.quiescence; delete record.checkpoint_digest; delete record.quiescent_revision;
    if (bind_alias !== true) {
      try { const ack = await this.js.publish(subject("role", r.role_id), encode(record), { expect: { lastSubjectSequence: snapshot.revision } }); return { record, revision: ack.seq }; } catch (e) { throw failure(e); }
    }
    const existingAlias = await this.getAlias(nextOwner.agent, { includeRevoked: true });
    if (existingAlias && !existingAlias.record.revoked && existingAlias.record.role_id !== r.role_id) {
      throw new CoordError("CONFLICT", "Next owner alias already bound to another active role");
    }
    const aliasRecord = {
      agent_id: nextOwner.agent,
      role_id: r.role_id,
      generation: this.generation,
      ownership_epoch: priorEpoch + 1,
      revoked: false,
    };
    try {
      const roleHeaders = headers();
      roleHeaders.set("Nats-Expected-Last-Subject-Sequence", String(snapshot.revision));
      const batch = await this.js.startBatch(subject("role", r.role_id), encode(record), { headers: roleHeaders });
      const aliasHeaders = headers();
      aliasHeaders.set("Nats-Expected-Last-Subject-Sequence", String(existingAlias?.revision ?? 0));
      await batch.commit(subject("alias", nextOwner.agent), encode(aliasRecord), { headers: aliasHeaders });
    } catch (e) {
      const retryRole = await this.getRole(r.role_id);
      if (retryRole && retryRole.record.ownership_epoch === priorEpoch + 1 && digest(retryRole.record.owner) === digest(nextOwner) && retryRole.record.handoff?.checkpoint_digest === r.checkpoint_digest) {
        await this.bindAlias(retryRole, { agent_id: nextOwner.agent });
        return retryRole;
      }
      throw failure(e);
    }
    return await this.getRole(r.role_id);
  }
  async recoverRole(snapshot, { priorOwner, priorEpoch, nextOwner, recovery_evidence, bind_alias = false }) {
    await this.assertSnapshot(snapshot);
    const r = snapshot.record; owner(priorOwner); owner(nextOwner);
    if (r.state !== "draining") throw new CoordError("INVALID", "Recovery transfer requires draining role state");
    if (digest(r.owner) !== digest(priorOwner) || r.ownership_epoch !== priorEpoch) throw new CoordError("STALE", "Prior owner/epoch mismatch");
    if (!recovery_evidence || typeof recovery_evidence !== "object" || Array.isArray(recovery_evidence) ||
        recovery_evidence.prior_revision !== snapshot.revision || recovery_evidence.prior_epoch !== priorEpoch ||
        digest(recovery_evidence.prior_owner) !== digest(r.owner) || recovery_evidence.processes_stopped !== true ||
        recovery_evidence.jobs_stopped !== true || recovery_evidence.operations_reconciled !== true) {
      throw new CoordError("INVALID", "Recovery evidence must bind draining owner, epoch, revision and checks");
    }
    const { SharedOperations } = await import("./operations.js");
    if ((await new SharedOperations(this).list(r.role_id)).some(op => op.record.state === "UNKNOWN")) {
      throw new CoordError("UNKNOWN", "Shared unresolved operations block recovery");
    }
    if (!Number.isSafeInteger(priorEpoch + 1)) throw new CoordError("INVALID", "Ownership epoch exhausted");
    const record = { ...r, owner: nextOwner, ownership_epoch: priorEpoch + 1, state: "active", recovery: recovery_evidence };
    delete record.voluntary_retirement; delete record.quiescence; delete record.checkpoint_digest; delete record.quiescent_revision;
    if (bind_alias !== true) {
      try { const ack = await this.js.publish(subject("role", r.role_id), encode(record), { expect: { lastSubjectSequence: snapshot.revision } }); return { record, revision: ack.seq }; } catch (e) { throw failure(e); }
    }
    const existingAlias = await this.getAlias(nextOwner.agent, { includeRevoked: true });
    if (existingAlias && !existingAlias.record.revoked && existingAlias.record.role_id !== r.role_id) {
      throw new CoordError("CONFLICT", "Next owner alias already bound to another active role");
    }
    const aliasRecord = {
      agent_id: nextOwner.agent,
      role_id: r.role_id,
      generation: this.generation,
      ownership_epoch: priorEpoch + 1,
      revoked: false,
    };
    try {
      const roleHeaders = headers();
      roleHeaders.set("Nats-Expected-Last-Subject-Sequence", String(snapshot.revision));
      const batch = await this.js.startBatch(subject("role", r.role_id), encode(record), { headers: roleHeaders });
      const aliasHeaders = headers();
      aliasHeaders.set("Nats-Expected-Last-Subject-Sequence", String(existingAlias?.revision ?? 0));
      await batch.commit(subject("alias", nextOwner.agent), encode(aliasRecord), { headers: aliasHeaders });
    } catch (e) {
      const retryRole = await this.getRole(r.role_id);
      if (retryRole && retryRole.record.ownership_epoch === priorEpoch + 1 && digest(retryRole.record.owner) === digest(nextOwner) && digest(retryRole.record.recovery) === digest(recovery_evidence)) {
        await this.bindAlias(retryRole, { agent_id: nextOwner.agent });
        return retryRole;
      }
      throw failure(e);
    }
    return await this.getRole(r.role_id);
  }
  async retireRole(snapshot, { priorOwner, priorEpoch, retirement_evidence, abandon_unprocessed = false, caller_owner }) {
    await this.assertSnapshot(snapshot);
    const r = snapshot.record; owner(priorOwner);
    if (r.state !== "draining") throw new CoordError("INVALID", "Role retirement requires draining role state");
    if (digest(r.owner) !== digest(priorOwner) || r.ownership_epoch !== priorEpoch) throw new CoordError("STALE", "Prior owner/epoch mismatch");
    if (!retirement_evidence || typeof retirement_evidence !== "object" || Array.isArray(retirement_evidence)) {
      throw new CoordError("INVALID", "Retirement evidence must bind draining owner, epoch, revision and checks");
    }
    if (retirement_evidence.kind !== undefined && retirement_evidence.kind !== "voluntary") {
      throw new CoordError("INVALID", "Unsupported retirement evidence kind");
    }
    const voluntary = retirement_evidence.kind === "voluntary";
    if (voluntary) {
      assertCallerOwner(r.owner, caller_owner);
      if (r.voluntary_retirement !== true || r.controlled_pilot === true ||
          !Array.isArray(r.bindings) || r.bindings.length !== 0 || abandon_unprocessed !== false) {
        throw new CoordError("INVALID", "Voluntary retirement requires its own empty drain");
      }
    }
    if (retirement_evidence.prior_revision !== snapshot.revision || retirement_evidence.prior_epoch !== priorEpoch ||
        digest(retirement_evidence.prior_owner) !== digest(r.owner) || retirement_evidence.operations_reconciled !== true ||
        (!voluntary && (retirement_evidence.processes_stopped !== true || retirement_evidence.jobs_stopped !== true))) {
      throw new CoordError("INVALID", "Retirement evidence must bind draining owner, epoch, revision and checks");
    }
    const { SharedOperations } = await import("./operations.js");
    if ((await new SharedOperations(this).list(r.role_id)).some(op => op.record.state === "UNKNOWN")) {
      throw new CoordError("UNKNOWN", "Shared unresolved operations block retirement");
    }
    const expect = { lastSubjectSequence: snapshot.revision };
    if (voluntary) {
      expect.lastSequence = (await this.manager.streams.info(STREAM)).state.last_seq;
      if ((await this.listUnresolvedAssignments(r.role_id)).length > 0) {
        throw new CoordError("UNRESOLVED_ASSIGNMENTS_BLOCK_RETIRE", "Voluntary retirement requires settled worker assignments");
      }
    }
    const pending = await this.listInbox(r.role_id);
    if (pending.length > 0 && abandon_unprocessed !== true) {
      throw new CoordError("UNPROCESSED_INBOX_BLOCKS_RETIRE", "Unprocessed inbox items require abandon_unprocessed: true");
    }
    const record = {
      ...r,
      state: "retired",
      controller: false,
      wake: false,
      retirement: { ...retirement_evidence, abandoned_inbox_count: pending.length },
    };
    if (!voluntary) delete record.voluntary_retirement;
    delete record.quiescence; delete record.checkpoint_digest; delete record.quiescent_revision;
    try {
      const ack = await this.js.publish(subject("role", r.role_id), encode(record), { expect });
      return { record, revision: ack.seq };
    } catch (e) { throw failure(e); }
  }
  async reportStatus(role, id) { return this.read(subject("report", role, id)); }
  async publishReport(report) {
    const subj = subject("report", report.role_id, report.message_id);
    const envelope = { report, digest: digest(report) };
    let current = await this.getRole(report.role_id);
    for (let attempt = 0; ; attempt++) {
      try {
        if (current?.record.state === "retired" || (current?.record.state === "draining" && current?.record.voluntary_retirement === true)) {
          throw new CoordError("STALE", "Role retirement has closed the role inbox");
        }
        const roleRevision = current?.revision ?? 0;
        const guardHeaders = headers();
        guardHeaders.set("Nats-Expected-Last-Subject-Sequence", String(roleRevision));
        guardHeaders.set("Nats-Expected-Last-Subject-Sequence-Subject", subject("role", report.role_id));
        const batch = await this.js.startBatch(subject("guard", report.role_id, randomUUID()),
          encode({ role_revision: roleRevision }), { headers: guardHeaders });
        const reportHeaders = headers();
        reportHeaders.set("Nats-Expected-Last-Subject-Sequence", "0");
        const ack = await batch.commit(subj, encode(envelope), { headers: reportHeaders });
        return { record: envelope, revision: ack.seq };
      } catch (e) {
        // Reconcile duplicate IDs and ambiguous acknowledgements before any retry.
        const found = await this.reportStatus(report.role_id, report.message_id);
        if (found) {
          if (found.record.digest !== envelope.digest) throw new CoordError("IMMUTABLE", "Same report id has different content", e);
          return found;
        }
        if (e instanceof CoordError || attempt === 4) throw failure(e);
        const latest = await this.getRole(report.role_id);
        if (latest?.revision === current?.revision) throw failure(e);
        // Reports still follow the stable role through normal ownership changes.
        current = latest;
      }
    }
  }
  async receiptStatus(role, id, stage) { return this.read(subject("receipt", role, id, stage)); }
  async commitReceipt(snapshot, { message_id, stage, disposition }) {
    if (!STAGES.includes(stage)) throw new CoordError("INVALID", "Receipt stage must be ADE-inbox-recorded or processed");
    revision(snapshot.revision);
    const r = snapshot.record;
    if (r.generation !== this.generation) throw new CoordError("GENERATION", "Stale generation");
    await this.assertSnapshot(snapshot);
    if (r.state !== "active") throw new CoordError("STALE", "Only active roles can commit receipts");
    const record = { role_id: r.role_id, message_id, stage, disposition, owner: r.owner, ownership_epoch: r.ownership_epoch, generation: r.generation, role_revision: snapshot.revision };
    if (!await this.reportStatus(r.role_id, message_id)) throw new CoordError("INVALID", "Receipt requires retained report");
    try {
      // Guard is a separate subject: do not rewrite the role within this batch.
      const guardHeaders = headers();
      guardHeaders.set("Nats-Expected-Last-Subject-Sequence", String(snapshot.revision));
      guardHeaders.set("Nats-Expected-Last-Subject-Sequence-Subject", subject("role", r.role_id));
      const batch = await this.js.startBatch(subject("guard", r.role_id, randomUUID()), encode(record), { headers: guardHeaders });
      const receiptHeaders = headers();
      receiptHeaders.set("Nats-Expected-Last-Subject-Sequence", "0");
      await batch.commit(subject("receipt", r.role_id, message_id, stage), encode(record), { headers: receiptHeaders });
    } catch (e) {
      const found = await this.receiptStatus(r.role_id, message_id, stage);
      if (found && digest(found.record) === digest(record)) return found;
      if (found) throw new CoordError("IMMUTABLE", "Receipt already committed with different content", e);
      throw failure(e);
    }
    return this.receiptStatus(r.role_id, message_id, stage);
  }
  async listInbox(role) {
    safeToken(role);
    // Fetch reports BEFORE processed receipts (sequentially, never Promise.all) so
    // an atomic report->processed transition during the two reads cannot drop an unread
    // report; consumer ack state has no correctness role.
    const reportSubjects = await this.subjectMap(`ade.v1.report.${role}.>`);
    const prefix = `ade.v1.report.${role}.`;
    const candidates = Object.keys(reportSubjects).filter(s => s.startsWith(prefix));
    if (candidates.length === 0) return [];
    const processedSubjects = await this.subjectMap(`ade.v1.receipt.${role}.*.processed`);
    const result = [];
    for (const subj of candidates) {
      if (reportSubjects[subj] !== 1) throw new CoordError("IMMUTABLE", "Unexpected duplicate subject count on report");
      const message_id = subj.slice(prefix.length);
      if (!message_id || message_id.includes(".")) continue;
      const receiptSubj = subject("receipt", role, message_id, "processed");
      if (Object.hasOwn(processedSubjects, receiptSubj)) continue;
      const found = await this.reportStatus(role, message_id);
      if (found && !await this.receiptStatus(role, message_id, "processed")) result.push(found);
    }
    result.sort((a, b) => a.revision - b.revision);
    return result;
  }

  async listUnresolvedAssignments(role) {
    safeToken(role);
    const assignPrefix = `ade.v1.assignment.${role}.`;
    const roundPrefix = `ade.v1.assignment_round.${role}.`;
    const assignMap = await this.subjectMap(`${assignPrefix}>`);
    const roundMap = await this.subjectMap(`${roundPrefix}>`);
    const assignEntries = Object.keys(assignMap)
      .filter(s => s.startsWith(assignPrefix))
      .map(s => s.slice(assignPrefix.length))
      .filter(workerId => workerId && !workerId.includes("."));
    const roundEntries = Object.keys(roundMap)
      .filter(s => s.startsWith(roundPrefix))
      .map(s => s.slice(roundPrefix.length).split("."))
      .filter(parts => parts.length === 2 && parts[0] && parts[1]);
    if (assignEntries.length === 0 && roundEntries.length === 0) return [];
    const processedSubjects = await this.subjectMap(`ade.v1.receipt.${role}.*.processed`);
    const isSettled = async (workerId, messageId) => {
      const receiptSubj = subject("receipt", role, messageId, "processed");
      if (!Object.hasOwn(processedSubjects, receiptSubj)) return false;
      const receipt = await this.receiptStatus(role, messageId, "processed");
      const rec = receipt?.record;
      if (!rec || typeof rec !== "object" ||
          rec.generation !== this.generation ||
          rec.role_id !== role ||
          rec.message_id !== messageId ||
          rec.stage !== "processed" ||
          rec.disposition === undefined || rec.disposition === null || rec.disposition === "" ||
          rec.disposition === "rejected") {
        return false;
      }
      const rep = await this.reportStatus(role, messageId);
      const reportObj = rep?.record?.report;
      if (!reportObj || typeof reportObj !== "object" ||
          reportObj.role_id !== role ||
          reportObj.message_id !== messageId) {
        return false;
      }
      const payload = reportObj.payload;
      if (!payload || typeof payload !== "object" || payload.sender !== workerId) {
        return false;
      }
      return true;
    };
    const unresolved = [];
    for (const workerId of assignEntries) {
      const initial = await this.getAssignment(role, workerId, { includeRevoked: true });
      if (!initial || initial.record.revoked) continue;
      if (!await isSettled(workerId, initial.record.message_id)) {
        unresolved.push({ worker_id: workerId, message_id: initial.record.message_id, kind: "initial", revision: initial.revision });
      }
    }
    for (const [workerId, messageId] of roundEntries) {
      const round = await this.getAssignment(role, workerId, { messageId });
      if (!round) continue;
      if (!await isSettled(workerId, messageId)) {
        unresolved.push({ worker_id: workerId, message_id: messageId, kind: "round", revision: round.revision });
      }
    }
    unresolved.sort((a, b) => a.revision - b.revision);
    return unresolved;
  }

  async _commitGuardBatch(roleSnapshot, targetSubj, expectedTargetRev, targetRecord, extraMessages = []) {
    const r = roleSnapshot.record;
    const guardHeaders = headers();
    guardHeaders.set("Nats-Expected-Last-Subject-Sequence", String(roleSnapshot.revision));
    guardHeaders.set("Nats-Expected-Last-Subject-Sequence-Subject", subject("role", r.role_id));
    const batch = await this.js.startBatch(subject("guard", r.role_id, randomUUID()), encode({ role_id: r.role_id, revision: roleSnapshot.revision, subject: targetSubj }), { headers: guardHeaders });
    for (const extra of extraMessages) {
      const h = headers();
      if (extra.expectedRev !== undefined) h.set("Nats-Expected-Last-Subject-Sequence", String(extra.expectedRev));
      if (extra.expectedSubject) h.set("Nats-Expected-Last-Subject-Sequence-Subject", extra.expectedSubject);
      await batch.add(extra.subject, encode(extra.record), { ack: true, headers: h });
    }
    const targetHeaders = headers();
    targetHeaders.set("Nats-Expected-Last-Subject-Sequence", String(expectedTargetRev ?? 0));
    await batch.commit(targetSubj, encode(targetRecord), { headers: targetHeaders });
  }

  async getAlias(agentId, { includeRevoked = false } = {}) {
    safeToken(agentId);
    const s = await this.read(subject("alias", agentId));
    if (!s) return null;
    if (s.record.generation !== this.generation) throw new CoordError("GENERATION", "Alias generation differs from reconciled authority");
    if (s.record.revoked && !includeRevoked) return null;
    return s;
  }

  async bindAlias(snapshot, { agent_id, revoked = false, expectedAliasRevision } = {}) {
    await this.assertSnapshot(snapshot);
    const retired = snapshot.record.state === "retired";
    if (snapshot.record.state !== "active" && !(retired && revoked === true)) {
      throw new CoordError("STALE", "Only active roles can bind aliases");
    }
    safeToken(agent_id);
    const existing = await this.getAlias(agent_id, { includeRevoked: true });
    if (existing && !existing.record.revoked && existing.record.role_id !== snapshot.record.role_id) {
      throw new CoordError("CONFLICT", "Alias already bound to another active role");
    }
    if (retired) {
      if (existing?.record.role_id !== snapshot.record.role_id) {
        throw new CoordError("CONFLICT", "No alias to revoke on the retired role");
      }
      if (existing.record.revoked) return existing;
    }
    if (!revoked && existing && !existing.record.revoked && existing.record.role_id === snapshot.record.role_id) {
      return existing;
    }
    const expectedRev = expectedAliasRevision ?? existing?.revision ?? 0;
    const record = {
      agent_id,
      role_id: snapshot.record.role_id,
      generation: this.generation,
      ownership_epoch: snapshot.record.ownership_epoch,
      revoked: Boolean(revoked),
    };
    try {
      await this._commitGuardBatch(snapshot, subject("alias", agent_id), expectedRev, record);
    } catch (e) {
      const found = await this.getAlias(agent_id, { includeRevoked: true });
      if (found && digest(found.record) === digest(record)) return found;
      throw failure(e);
    }
    return this.getAlias(agent_id, { includeRevoked: true });
  }

  async listAssignmentRounds(workerId) {
    safeToken(workerId);
    const initials = await this.subjectMap(`ade.v1.assignment.*.${workerId}`);
    const rounds = await this.subjectMap(`ade.v1.assignment_round.*.${workerId}.*`);
    const enrollments = new Map();
    const result = [];
    let activeRole;
    for (const subj of Object.keys(initials)) {
      const role = subj.split(".")[3];
      const entry = await this.getAssignment(role, workerId, { includeRevoked: true });
      const rec = entry?.record;
      if (!rec || rec.sender !== workerId || rec.recipient_role !== role) {
        throw new CoordError("UNKNOWN", "Worker enrollment cannot be verified");
      }
      safeToken(rec.message_id);
      if (!rec.revoked) {
        if (activeRole) throw new CoordError("CONFLICT", "Worker has multiple active enrollments");
        activeRole = role;
      }
      enrollments.set(role, entry);
      result.push(entry);
    }
    for (const [subj, count] of Object.entries(rounds)) {
      const [, , , role, , messageId] = subj.split(".");
      const initial = enrollments.get(role);
      const entry = await this.read(subj);
      const rec = entry?.record;
      if (count !== 1 || !initial || !rec || rec.sender !== workerId || rec.recipient_role !== role ||
          rec.message_id !== messageId || rec.generation !== this.generation ||
          !Number.isSafeInteger(rec.enrollment_revision) || rec.enrollment_revision <= 0 ||
          rec.enrollment_revision > initial.revision) {
        throw new CoordError("UNKNOWN", "Worker assignment round cannot be verified");
      }
      // A revoked or replaced initial binding invalidates its dynamic rounds.
      if (!initial.record.revoked && rec.enrollment_revision === initial.revision) result.push(entry);
    }
    return result.sort((a, b) => a.revision - b.revision);
  }

  async getAssignment(roleId, workerId, { includeRevoked = false, messageId } = {}) {
    if (messageId !== undefined) safeToken(messageId);
    const initial = await this.read(subject("assignment", roleId, workerId));
    if (!initial) return null;
    if (initial.record.generation !== this.generation) throw new CoordError("GENERATION", "Assignment generation differs from reconciled authority");
    if (messageId === undefined || messageId === initial.record.message_id) {
      return initial.record.revoked && !includeRevoked ? null : initial;
    }
    if (initial.record.revoked) return null;
    const round = await this.read(subject("assignment_round", roleId, workerId, messageId));
    if (!round) return null;
    if (round.record.generation !== this.generation) throw new CoordError("GENERATION", "Round assignment generation differs from reconciled authority");
    return round.record.enrollment_revision === initial.revision ? round : null;
  }

  async _getWorkerAssignmentLock(workerId) {
    safeToken(workerId);
    const s = await this.read(subject("assignment_worker", workerId));
    if (!s) return null;
    if (s.record.generation !== this.generation) throw new CoordError("GENERATION", "Assignment worker lock generation differs from reconciled authority");
    return s;
  }

  async bindAssignment(snapshot, { worker_id, message_id, revoked = false, new_round = false, actor } = {}) {
    await this.assertSnapshot(snapshot);
    const retired = snapshot.record.state === "retired";
    if (snapshot.record.state !== "active" && !(retired && revoked === true)) {
      throw new CoordError("STALE", "Only active roles can bind worker assignments");
    }
    safeToken(worker_id); safeToken(message_id);
    const roleId = snapshot.record.role_id;
    if (typeof new_round !== "boolean" || (new_round && revoked)) throw new CoordError("INVALID", "New rounds require an active assignment");
    if (new_round && actor !== snapshot.record.owner.agent) {
      throw new CoordError("CURRENT_OWNER_REQUIRED", "Only the current lead can bind a new round");
    }
    const workerLock = await this._getWorkerAssignmentLock(worker_id);
    if (retired && workerLock && workerLock.record.role_id !== roleId) {
      throw new CoordError("CONFLICT", "Worker assignment lock belongs to another role");
    }
    if (workerLock && !workerLock.record.revoked && workerLock.record.role_id !== roleId) {
      throw new CoordError("CONFLICT", "Worker assignment already active on another role");
    }
    const allWorkerAssignments = await this.subjectMap(`ade.v1.assignment.*.${worker_id}`);
    for (const subj of Object.keys(allWorkerAssignments)) {
      const otherRole = subj.split(".")[3];
      if (!otherRole || otherRole === roleId) continue;
      const other = await this.getAssignment(otherRole, worker_id, { includeRevoked: false });
      if (other) throw new CoordError("CONFLICT", "Worker assignment already active on another role");
    }
    const existing = await this.getAssignment(roleId, worker_id, { includeRevoked: true });
    if (retired) {
      if (!existing || existing.record.message_id !== message_id) {
        throw new CoordError("IMMUTABLE", "Retired role revocation requires the enrolled message_id");
      }
      if (existing.record.revoked) return existing;
    }
    if (new_round) return this._bindRoundAssignment(snapshot, existing, worker_id, message_id);
    if (existing && !existing.record.revoked) {
      if (!revoked && existing.record.message_id === message_id) return existing;
      if (existing.record.message_id !== message_id) throw new CoordError("IMMUTABLE", "Worker assignment message_id cannot be mutated");
    }
    const record = {
      sender: worker_id,
      recipient_role: roleId,
      message_id,
      generation: this.generation,
      ownership_epoch: snapshot.record.ownership_epoch,
      revoked: Boolean(revoked),
    };
    const lockRecord = {
      worker_id,
      role_id: roleId,
      message_id,
      generation: this.generation,
      ownership_epoch: snapshot.record.ownership_epoch,
      revoked: Boolean(revoked),
    };
    try {
      await this._commitGuardBatch(
        snapshot,
        subject("assignment", roleId, worker_id),
        existing?.revision ?? 0,
        record,
        [{ subject: subject("assignment_worker", worker_id), record: lockRecord, expectedRev: workerLock?.revision ?? 0 }],
      );
    } catch (e) {
      const found = await this.getAssignment(roleId, worker_id, { includeRevoked: true });
      if (found && digest(found.record) === digest(record)) return found;
      if (found && found.record.message_id !== message_id) throw new CoordError("IMMUTABLE", "Worker assignment message_id cannot be mutated", e);
      throw failure(e);
    }
    return this.getAssignment(roleId, worker_id, { includeRevoked: true });
  }

  async _bindRoundAssignment(snapshot, initial, workerId, messageId) {
    const roleId = snapshot.record.role_id;
    if (!initial || initial.record.revoked) throw new CoordError("PRODUCER_ASSIGNMENT_REQUIRED", "New rounds require an enrolled worker");
    if (initial.record.message_id === messageId) throw new CoordError("IMMUTABLE", "New rounds require a fresh message_id");

    const target = subject("assignment_round", roleId, workerId, messageId);
    const record = {
      sender: workerId,
      recipient_role: roleId,
      message_id: messageId,
      generation: this.generation,
      ownership_epoch: snapshot.record.ownership_epoch,
      enrollment_revision: initial.revision,
    };
    const existing = await this.read(target);
    if (existing) {
      if (existing.record.generation === this.generation && existing.record.enrollment_revision === initial.revision) return existing;
      throw new CoordError("IMMUTABLE", "A round message_id cannot be reassigned");
    }

    // Fence both the current lead and concurrent revocation of the initial binding.
    const initialGuard = {
      subject: subject("guard", roleId, randomUUID()),
      record: { role_id: roleId, revision: initial.revision, subject: target },
      expectedRev: initial.revision,
      expectedSubject: subject("assignment", roleId, workerId),
    };
    try {
      await this._commitGuardBatch(snapshot, target, 0, record, [initialGuard]);
    } catch (err) {
      const found = await this.getAssignment(roleId, workerId, { messageId });
      if (found && digest(found.record) === digest(record)) return found;
      throw failure(err);
    }
    const committed = await this.getAssignment(roleId, workerId, { messageId });
    if (!committed) throw new CoordError("STALE", "Worker enrollment changed while binding the new round");
    return committed;
  }

  async getClaimBinding(claimId, { includeRevoked = false } = {}) {
    safeToken(claimId);
    const s = await this.read(subject("claim", claimId));
    if (!s) return null;
    if (s.record.generation !== this.generation) throw new CoordError("GENERATION", "Claim binding generation differs from reconciled authority");
    if (s.record.revoked && !includeRevoked) return null;
    return s;
  }

  async bindClaim(snapshot, { claim_id, resources = [], revoked = false } = {}) {
    await this.assertSnapshot(snapshot);
    if (snapshot.record.state !== "active") throw new CoordError("STALE", "Only active roles can bind claims");
    safeToken(claim_id);
    if (!Array.isArray(resources)) throw new CoordError("INVALID", "Claim resources must be a list");
    const normResources = resources.map(p => validateWorkspaceBindPath(p));
    if (!revoked && normResources.length === 0) throw new CoordError("INVALID", "Active claim binding requires at least one resource");
    const existing = await this.getClaimBinding(claim_id, { includeRevoked: true });
    if (existing && !existing.record.revoked && existing.record.role_id !== snapshot.record.role_id) {
      throw new CoordError("CONFLICT", "Claim already bound to another role");
    }
    const curBindings = [...(snapshot.record.bindings ?? [])];
    let nextBindings = curBindings;
    if (!revoked) {
      const missing = normResources.filter(p => !curBindings.includes(p));
      if (missing.length > 0) nextBindings = [...curBindings, ...missing];
    } else if (curBindings.length > 0) {
      const releaseCandidates = new Set(normResources.length > 0 ? normResources : (existing?.record?.resources ?? []));
      if (releaseCandidates.size > 0) {
        const stillBound = new Set();
        const claimMap = await this.subjectMap("ade.v1.claim.>");
        for (const subj of Object.keys(claimMap)) {
          const otherId = subj.slice("ade.v1.claim.".length);
          if (!otherId || otherId === claim_id || otherId.includes(".")) continue;
          const other = await this.getClaimBinding(otherId, { includeRevoked: false });
          if (other?.record?.role_id === snapshot.record.role_id) {
            for (const p of other.record.resources ?? []) stillBound.add(p);
          }
        }
        nextBindings = curBindings.filter(p => !releaseCandidates.has(p) || stillBound.has(p));
      }
    }
    const record = {
      claim_id,
      role_id: snapshot.record.role_id,
      resources: normResources,
      generation: this.generation,
      ownership_epoch: snapshot.record.ownership_epoch,
      revoked: Boolean(revoked),
    };
    const bindingsChanged = digest(nextBindings) !== digest(curBindings);
    if (!revoked && !bindingsChanged && existing && !existing.record.revoked && digest(existing.record) === digest(record)) {
      return { role: snapshot, claim: existing };
    }
    const roleSubj = subject("role", snapshot.record.role_id);
    const claimSubj = subject("claim", claim_id);
    try {
      if (bindingsChanged) {
        const updatedRole = { ...snapshot.record, bindings: nextBindings };
        const roleHeaders = headers();
        roleHeaders.set("Nats-Expected-Last-Subject-Sequence", String(snapshot.revision));
        const batch = await this.js.startBatch(roleSubj, encode(updatedRole), { headers: roleHeaders });
        const claimHeaders = headers();
        claimHeaders.set("Nats-Expected-Last-Subject-Sequence", String(existing?.revision ?? 0));
        await batch.commit(claimSubj, encode(record), { headers: claimHeaders });
      } else {
        await this._commitGuardBatch(snapshot, claimSubj, existing?.revision ?? 0, record);
      }
    } catch (e) {
      const found = await this.getClaimBinding(claim_id, { includeRevoked: true });
      const curRole = await this.getRole(snapshot.record.role_id);
      if (found && digest(found.record) === digest(record) && curRole && digest(curRole.record.bindings ?? []) === digest(nextBindings)) {
        return { role: curRole, claim: found };
      }
      throw failure(e);
    }
    return {
      role: await this.getRole(snapshot.record.role_id),
      claim: await this.getClaimBinding(claim_id, { includeRevoked: true }),
    };
  }

  async enrollRole({ role_id, owner: roleOwner, controller = false, wake = false, controlled_pilot = false, resource_free = false, bindings = [], successors = [] }) {
    safeToken(role_id); owner(roleOwner);
    if (!Array.isArray(bindings)) throw new CoordError("INVALID", "Bindings must be a list of paths");
    for (const p of bindings) validateWorkspaceBindPath(p);
    if (!Array.isArray(successors) || !successors.every(s => s && typeof s === "object" && owner(s))) {
      throw new CoordError("INVALID", "Successors must be valid owners");
    }
    const existingRole = await this.getRole(role_id);
    if (existingRole) {
      if (existingRole.record.state !== "active" || digest(existingRole.record.owner) !== digest(roleOwner)) {
        throw new CoordError("CONFLICT", "Role already exists with different state or owner");
      }
      const aliasSnap = await this.bindAlias(existingRole, { agent_id: roleOwner.agent });
      return { role: existingRole, alias: aliasSnap, created: false };
    }
    const existingAlias = await this.getAlias(roleOwner.agent, { includeRevoked: true });
    if (existingAlias && !existingAlias.record.revoked && existingAlias.record.role_id !== role_id) {
      throw new CoordError("CONFLICT", "Owner agent alias already bound to another role");
    }
    const roleRecord = {
      role_id,
      generation: this.generation,
      ownership_epoch: 1,
      state: "active",
      owner: roleOwner,
      bindings: [...bindings],
      successors: [...successors],
      controller: Boolean(controller),
      wake: Boolean(wake),
      controlled_pilot: Boolean(controlled_pilot),
      resource_free: Boolean(resource_free),
    };
    const aliasRecord = {
      agent_id: roleOwner.agent,
      role_id,
      generation: this.generation,
      ownership_epoch: 1,
      revoked: false,
    };
    try {
      const roleHeaders = headers();
      roleHeaders.set("Nats-Expected-Last-Subject-Sequence", "0");
      const batch = await this.js.startBatch(subject("role", role_id), encode(roleRecord), { headers: roleHeaders });
      const aliasHeaders = headers();
      aliasHeaders.set("Nats-Expected-Last-Subject-Sequence", String(existingAlias?.revision ?? 0));
      await batch.commit(subject("alias", roleOwner.agent), encode(aliasRecord), { headers: aliasHeaders });
    } catch (e) {
      const retryRole = await this.getRole(role_id);
      if (retryRole && retryRole.record.state === "active" && digest(retryRole.record.owner) === digest(roleOwner)) {
        const retryAlias = await this.bindAlias(retryRole, { agent_id: roleOwner.agent });
        return { role: retryRole, alias: retryAlias, created: false };
      }
      throw failure(e);
    }
    return {
      role: await this.getRole(role_id),
      alias: await this.getAlias(roleOwner.agent, { includeRevoked: true }),
      created: true,
    };
  }

  async updateRolePolicy(snapshot, patch = {}) {
    await this.assertSnapshot(snapshot);
    const r = snapshot.record;
    if (r.state !== "active") throw new CoordError("STALE", "Only active roles can update policy");
    const allowedKeys = new Set(["controller", "wake", "controlled_pilot", "resource_free", "bindings", "successors"]);
    for (const key of Object.keys(patch)) {
      if (!allowedKeys.has(key)) throw new CoordError("INVALID", `Unsupported policy field: ${key}`);
    }
    const next = { ...r };
    for (const boolKey of ["controller", "wake", "controlled_pilot", "resource_free"]) {
      if (Object.hasOwn(patch, boolKey)) {
        if (typeof patch[boolKey] !== "boolean") throw new CoordError("INVALID", `Policy ${boolKey} must be boolean`);
        next[boolKey] = patch[boolKey];
      }
    }
    if (Object.hasOwn(patch, "bindings")) {
      if (!Array.isArray(patch.bindings)) throw new CoordError("INVALID", "Bindings must be absolute paths");
      for (const p of patch.bindings) validateWorkspaceBindPath(p);
      next.bindings = [...patch.bindings];
    }
    if (Object.hasOwn(patch, "successors")) {
      if (!Array.isArray(patch.successors) || !patch.successors.every(s => s && typeof s === "object" && owner(s))) {
        throw new CoordError("INVALID", "Successors must be valid owners");
      }
      next.successors = [...patch.successors];
    }
    try {
      const ack = await this.js.publish(subject("role", r.role_id), encode(next), { expect: { lastSubjectSequence: snapshot.revision } });
      return { record: next, revision: ack.seq };
    } catch (e) { throw failure(e); }
  }

  async exportRegistryProjection() {
    for (let attempt = 0; attempt < 3; attempt++) {
      const startInfo = this.manager?.streams?.info ? await this.manager.streams.info(STREAM) : null;
      const minSafeRev = Number.isSafeInteger(startInfo?.state?.last_seq) ? startInfo.state.last_seq : 0;
      let maxRev = minSafeRev;
      const roles = {}, aliases = {}, assignments = {}, claims = {};
      const roleMap = await this.subjectMap("ade.v1.role.>");
      for (const subj of Object.keys(roleMap)) {
        const roleId = subj.slice("ade.v1.role.".length);
        if (!roleId || roleId.includes(".")) continue;
        const snap = await this.getRole(roleId);
        if (snap) {
          roles[roleId] = rolePolicyFromRecord(snap.record);
          maxRev = Math.max(maxRev, snap.revision ?? 0);
        }
      }
      const aliasMap = await this.subjectMap("ade.v1.alias.>");
      for (const subj of Object.keys(aliasMap)) {
        const agentId = subj.slice("ade.v1.alias.".length);
        if (!agentId || agentId.includes(".")) continue;
        const snap = await this.getAlias(agentId, { includeRevoked: false });
        if (snap) {
          aliases[agentId] = snap.record.role_id;
          maxRev = Math.max(maxRev, snap.revision ?? 0);
        }
      }
      const assignMap = await this.subjectMap("ade.v1.assignment.>");
      for (const subj of Object.keys(assignMap)) {
        const rest = subj.slice("ade.v1.assignment.".length).split(".");
        if (rest.length !== 2) continue;
        const [roleId, workerId] = rest;
        const snap = await this.getAssignment(roleId, workerId, { includeRevoked: false });
        if (snap) {
          assignments[workerId] = {
            recipient_role: snap.record.recipient_role,
            message_id: snap.record.message_id,
            assignment_revision: snap.revision,
            ownership_epoch: snap.record.ownership_epoch,
          };
          maxRev = Math.max(maxRev, snap.revision ?? 0);
        }
      }
      const claimMap = await this.subjectMap("ade.v1.claim.>");
      for (const subj of Object.keys(claimMap)) {
        const claimId = subj.slice("ade.v1.claim.".length);
        if (!claimId || claimId.includes(".")) continue;
        const snap = await this.getClaimBinding(claimId, { includeRevoked: false });
        if (snap) {
          claims[claimId] = { role_id: snap.record.role_id, resources: snap.record.resources };
          maxRev = Math.max(maxRev, snap.revision ?? 0);
        }
      }
      // Backfill roles referenced by concurrent aliases/assignments/claims committed mid-scan.
      const referencedRoles = new Set([
        ...Object.values(aliases),
        ...Object.values(assignments).map(a => a.recipient_role),
        ...Object.values(claims).map(c => c.role_id),
      ]);
      for (const refRole of referencedRoles) {
        if (!Object.hasOwn(roles, refRole)) {
          const rSnap = await this.getRole(refRole);
          if (rSnap) {
            roles[refRole] = rolePolicyFromRecord(rSnap.record);
            maxRev = Math.max(maxRev, rSnap.revision ?? 0);
          }
        }
      }
      for (const [agentId, roleId] of Object.entries(aliases)) {
        if (roles[roleId]?.state === "retired") delete aliases[agentId];
      }
      for (const [workerId, assignment] of Object.entries(assignments)) {
        if (roles[assignment.recipient_role]?.state === "retired") delete assignments[workerId];
      }
      for (const entry of Object.values(claims)) {
        const roleOwner = roles[entry.role_id]?.owner;
        if (roleOwner) entry.owner = roleOwner;
      }
      if (attempt < 2) {
        const [roleMap2, aliasMap2, assignMap2, claimMap2] = await Promise.all([
          this.subjectMap("ade.v1.role.>"),
          this.subjectMap("ade.v1.alias.>"),
          this.subjectMap("ade.v1.assignment.>"),
          this.subjectMap("ade.v1.claim.>"),
        ]);
        if (!isDeepStrictEqual([roleMap, aliasMap, assignMap, claimMap], [roleMap2, aliasMap2, assignMap2, claimMap2])) {
          continue;
        }
      }
      return { generation: this.generation, min_safe_revision: minSafeRev, max_revision: maxRev, roles, aliases, assignments, claims };
    }
  }
}

export { canonical as canonicalJSON };
export { LocalState, Delivery, Artifacts, artifactReference } from "./delivery.js";

export { SharedOperations } from "./operations.js";
