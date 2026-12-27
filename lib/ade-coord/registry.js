import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { randomUUID } from "node:crypto";
import { isAbsolute, join, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { CoordError, SharedOperations, decodeBase64Bytes, rolePolicyFromRecord, safeToken } from "./index.js";

const REGISTRY_FILENAME = "enrolled_registry.json";
const LOCK_FILENAME = "registry.lock";
const LOCK_STALE_MS = 30_000;
const LOCK_TIMEOUT_MS = 5_000;
const SLEEP_ARR = new Int32Array(new SharedArrayBuffer(4));

const isPlainObject = v => Boolean(v && typeof v === "object" && !Array.isArray(v));

export function isSafeToken(value) {
  try {
    safeToken(value);
    return true;
  } catch {
    return false;
  }
}

function syncSleepMs(ms) {
  Atomics.wait(SLEEP_ARR, 0, 0, ms);
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code !== "ESRCH";
  }
}

export function verifyPrivateStateDir(stateDir) {
  if (typeof stateDir !== "string" || !isAbsolute(stateDir)) {
    throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Absolute state_dir required");
  }
  const dir = resolve(stateDir);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = lstatSync(dir);
  const uid = process.getuid?.();
  if (st.isSymbolicLink() || !st.isDirectory() || (st.mode & 0o022) !== 0 || (uid !== undefined && st.uid !== uid)) {
    throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Untrusted state directory");
  }
  return dir;
}

export function withRegistryLock(stateDir, fn) {
  const dir = verifyPrivateStateDir(stateDir);
  const lockPath = join(dir, LOCK_FILENAME);
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  while (true) {
    try {
      const fd = openSync(lockPath, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
      try {
        writeSync(fd, JSON.stringify({ pid: process.pid, ts: Date.now() }));
      } finally {
        closeSync(fd);
      }
      break;
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
      try {
        const lst = lstatSync(lockPath);
        if (lst.isSymbolicLink()) throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Symlink at registry.lock refused");
        const ageMs = Date.now() - lst.mtimeMs;
        let dead = false;
        if (ageMs > LOCK_STALE_MS) {
          try {
            const meta = JSON.parse(readFileSync(lockPath, "utf8"));
            if (!isPidAlive(meta?.pid)) dead = true;
          } catch {
            dead = true;
          }
        }
        if (dead) {
          try { unlinkSync(lockPath); continue; } catch {}
        }
      } catch (inner) {
        if (inner instanceof CoordError) throw inner;
      }
      if (Date.now() >= deadline) {
        throw new CoordError("UNKNOWN", "Timed out acquiring enrolled registry lock");
      }
      syncSleepMs(15);
    }
  }
  try {
    return fn(dir);
  } finally {
    try { unlinkSync(lockPath); } catch {}
  }
}

export function validateRegistryShape(reg, expectedGeneration) {
  if (!isPlainObject(reg) || reg.version !== 1 || reg.generation !== expectedGeneration) {
    throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Enrolled registry version or generation mismatch");
  }
  if (reg.max_revision !== undefined && (!Number.isSafeInteger(reg.max_revision) || reg.max_revision < 0)) {
    throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Malformed enrolled registry max_revision");
  }
  for (const key of ["roles", "aliases", "assignments", "claims"]) {
    if (!isPlainObject(reg[key])) {
      throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Malformed enrolled registry sections");
    }
  }
  for (const [roleId, roleMeta] of Object.entries(reg.roles)) {
    safeToken(roleId);
    if (!isPlainObject(roleMeta)) throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Malformed dynamic role metadata");
  }
  for (const [agentId, roleId] of Object.entries(reg.aliases)) {
    safeToken(agentId);
    safeToken(roleId);
  }
  for (const [workerId, assignMeta] of Object.entries(reg.assignments)) {
    safeToken(workerId);
    if (!isPlainObject(assignMeta) || typeof assignMeta.recipient_role !== "string" || typeof assignMeta.message_id !== "string") {
      throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Malformed dynamic assignment entry");
    }
    safeToken(assignMeta.recipient_role);
    safeToken(assignMeta.message_id);
  }
  for (const [claimId, claimMeta] of Object.entries(reg.claims)) {
    safeToken(claimId);
    if (!isPlainObject(claimMeta) || typeof claimMeta.role_id !== "string" || !Array.isArray(claimMeta.resources) ||
        !claimMeta.resources.every(p => typeof p === "string" && isAbsolute(p) && !p.includes("\0"))) {
      throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Malformed dynamic claim binding entry");
    }
    safeToken(claimMeta.role_id);
  }
  return reg;
}

export function readEnrolledRegistry(stateDir, expectedGeneration) {
  const dir = verifyPrivateStateDir(stateDir);
  const regPath = join(dir, REGISTRY_FILENAME);
  let lst;
  try {
    lst = lstatSync(regPath);
  } catch (err) {
    if (err?.code === "ENOENT") return null;
    throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Enrolled registry unreadable");
  }
  const uid = process.getuid?.();
  if (lst.isSymbolicLink() || !lst.isFile() || (lst.mode & 0o022) !== 0 || (uid !== undefined && lst.uid !== 0 && lst.uid !== uid)) {
    throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Untrusted enrolled registry file");
  }
  let parsed;
  try {
    const fd = openSync(regPath, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      const fst = fstatSync(fd);
      if (!fst.isFile() || (fst.mode & 0o022) !== 0 || (uid !== undefined && fst.uid !== 0 && fst.uid !== uid)) {
        throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Untrusted enrolled registry file");
      }
      parsed = JSON.parse(readFileSync(fd, "utf8"));
    } finally {
      closeSync(fd);
    }
  } catch (err) {
    if (err instanceof CoordError) throw err;
    throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Corrupt or unreadable enrolled registry JSON");
  }
  return validateRegistryShape(parsed, expectedGeneration);
}

export function mergeConfigWithRegistry(staticCfg, reg) {
  if (!reg) return staticCfg;
  validateRegistryShape(reg, staticCfg.generation);
  const staticRoles = staticCfg.roles ?? {};
  const roles = { ...staticRoles };
  for (const [roleId, dynRole] of Object.entries(reg.roles)) {
    if (Object.hasOwn(staticRoles, roleId)) {
      const stRole = staticRoles[roleId];
      const merged = { ...dynRole, ...stRole };
      if (dynRole.owner) merged.owner = dynRole.owner;
      if (typeof dynRole.state === "string") merged.state = dynRole.state;
      if (dynRole.ownership_epoch !== undefined) merged.ownership_epoch = dynRole.ownership_epoch;
      roles[roleId] = merged;
    } else {
      roles[roleId] = { ...dynRole };
    }
  }
  const aliases = { ...staticCfg.aliases };
  for (const [agentId, roleId] of Object.entries(reg.aliases)) {
    if (Object.hasOwn(staticCfg.aliases ?? {}, agentId) && staticCfg.aliases[agentId] !== roleId) {
      throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Dynamic alias conflicts with static enrollment config");
    }
    aliases[agentId] = roleId;
  }
  const assignments = { ...staticCfg.assignments };
  for (const [workerId, assignMeta] of Object.entries(reg.assignments)) {
    if (Object.hasOwn(staticCfg.assignments ?? {}, workerId)) {
      const stA = staticCfg.assignments[workerId];
      if (stA.recipient_role !== assignMeta.recipient_role || (stA.message_id && stA.message_id !== assignMeta.message_id)) {
        throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Dynamic assignment conflicts with static enrollment config");
      }
    }
    assignments[workerId] = { ...assignMeta };
  }
  const claims = { ...staticCfg.claims };
  const ident = staticCfg.identity;
  for (const [claimId, claimMeta] of Object.entries(reg.claims)) {
    if (Object.hasOwn(staticCfg.claims ?? {}, claimId) && staticCfg.claims[claimId].role_id !== claimMeta.role_id) {
      throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Dynamic claim conflicts with static enrollment config");
    }
    if (!Object.hasOwn(roles, claimMeta.role_id)) {
      throw new CoordError("INVALID_ENROLLMENT_OR_GENERATION", "Dynamic claim references unknown role");
    }
    const claimOwner = claimMeta.owner ?? roles[claimMeta.role_id]?.owner;
    if (claimOwner && ident && (claimOwner.host !== ident.host || claimOwner.server !== ident.server)) {
      continue;
    }
    claims[claimId] = { ...claimMeta };
  }
  return {
    ...staticCfg,
    roles,
    aliases,
    assignments,
    claims,
    aliases_dynamic: Boolean(staticCfg.aliases_dynamic),
    roles_dynamic: Boolean(staticCfg.roles_dynamic),
  };
}

function sanitizeProjectionForStaticConfig(proj, staticCfg) {
  if (!staticCfg) return proj;
  const roles = { ...proj.roles };
  const hasRole = roleId => Object.hasOwn(roles, roleId) || Object.hasOwn(staticCfg.roles ?? {}, roleId);
  const aliases = {};
  for (const [agentId, roleId] of Object.entries(proj.aliases ?? {})) {
    if (!hasRole(roleId)) continue;
    if (Object.hasOwn(staticCfg.aliases ?? {}, agentId) && staticCfg.aliases[agentId] !== roleId) continue;
    aliases[agentId] = roleId;
  }
  const assignments = {};
  for (const [workerId, meta] of Object.entries(proj.assignments ?? {})) {
    if (!hasRole(meta?.recipient_role)) continue;
    const stA = staticCfg.assignments?.[workerId];
    if (stA && (stA.recipient_role !== meta.recipient_role || (stA.message_id && stA.message_id !== meta.message_id))) continue;
    assignments[workerId] = meta;
  }
  const claims = {};
  for (const [claimId, meta] of Object.entries(proj.claims ?? {})) {
    const stC = staticCfg.claims?.[claimId];
    if (stC && stC.role_id !== meta.role_id) continue;
    if (!hasRole(meta.role_id)) continue;
    claims[claimId] = meta;
  }
  return { ...proj, roles, aliases, assignments, claims };
}

function writeAtomicRegistryUnlocked(dir, reg) {
  const regPath = join(dir, REGISTRY_FILENAME);
  const tmpPath = join(dir, `.${REGISTRY_FILENAME}.${process.pid}.${randomUUID()}.tmp`);
  const payload = JSON.stringify(reg, null, 2) + "\n";
  const fd = openSync(tmpPath, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
  try {
    writeSync(fd, payload);
    fsyncSync(fd);
  } catch (err) {
    closeSync(fd);
    try { unlinkSync(tmpPath); } catch {}
    throw err;
  }
  closeSync(fd);
  renameSync(tmpPath, regPath);
}

export function writeEnrolledRegistry(stateDir, reg) {
  validateRegistryShape(reg, reg?.generation);
  return withRegistryLock(stateDir, dir => {
    writeAtomicRegistryUnlocked(dir, reg);
    return reg;
  });
}

export function patchEnrolledRegistry(stateDir, generation, mutator) {
  return withRegistryLock(stateDir, dir => {
    let cur = null;
    try {
      cur = readEnrolledRegistry(dir, generation);
    } catch {
      cur = null;
    }
    if (!cur) {
      cur = { version: 1, generation, updated_at: new Date().toISOString(), roles: {}, aliases: {}, assignments: {}, claims: {} };
    }
    mutator(cur);
    cur.version = 1;
    cur.generation = generation;
    cur.updated_at = new Date().toISOString();
    validateRegistryShape(cur, generation);
    writeAtomicRegistryUnlocked(dir, cur);
    return cur;
  });
}

export async function syncEnrolledRegistry(core, stateDir, staticCfg = null) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const rawProj = await core.exportRegistryProjection();
    const proj = sanitizeProjectionForStaticConfig(rawProj, staticCfg);
    const out = withRegistryLock(stateDir, dir => {
      let cur = null;
      try {
        cur = readEnrolledRegistry(dir, proj.generation);
      } catch {
        cur = null;
      }
      if (Number.isSafeInteger(rawProj.min_safe_revision) && Number.isSafeInteger(cur?.max_revision) && cur.max_revision > rawProj.min_safe_revision) {
        return attempt < 2 ? { __retry: true } : { ...cur, stale: true };
      }
      const nextMax = Math.max(
        cur?.max_revision ?? 0,
        Number.isSafeInteger(rawProj.max_revision) ? rawProj.max_revision : 0,
        Number.isSafeInteger(rawProj.min_safe_revision) ? rawProj.min_safe_revision : 0,
      );
      const next = {
        version: 1,
        generation: proj.generation,
        updated_at: new Date().toISOString(),
        ...(nextMax > 0 ? { max_revision: nextMax } : {}),
        roles: proj.roles,
        aliases: proj.aliases,
        assignments: proj.assignments,
        claims: proj.claims,
      };
      validateRegistryShape(next, proj.generation);
      writeAtomicRegistryUnlocked(dir, next);
      return next;
    });
    if (out?.__retry) continue;
    return out;
  }
}

export { rolePolicyFromRecord };

export function syncRegistryAfterCommand(stateDir, generation, command, res, staticCfg = null, input = null) {
  if (!stateDir || !res) return;
  const cmdRev = Math.max(res.role?.revision ?? 0, res.alias?.revision ?? 0, res.claim?.revision ?? 0, res.revision ?? 0);
  const stampRev = reg => {
    if (Number.isSafeInteger(cmdRev) && cmdRev > 0) reg.max_revision = Math.max(reg.max_revision ?? 0, cmdRev);
  };
  if (command === "role enroll") {
    patchEnrolledRegistry(stateDir, generation, reg => {
      const roleRec = res.role?.record;
      if (roleRec?.role_id) reg.roles[roleRec.role_id] = rolePolicyFromRecord(roleRec);
      const aliasRec = res.alias?.record;
      if (aliasRec?.agent_id) {
        if (aliasRec.revoked) delete reg.aliases[aliasRec.agent_id];
        else if (!Object.hasOwn(staticCfg?.aliases ?? {}, aliasRec.agent_id) || staticCfg.aliases[aliasRec.agent_id] === aliasRec.role_id) {
          reg.aliases[aliasRec.agent_id] = aliasRec.role_id;
        }
      }
      stampRev(reg);
    });
  } else if (["role create", "role transition", "role transfer", "role recover-transfer", "role retire", "role update-policy"].includes(command)) {
    const rec = res.record;
    if (!rec?.role_id) return;
    patchEnrolledRegistry(stateDir, generation, reg => {
      reg.roles[rec.role_id] = rolePolicyFromRecord(rec);
      if ((command === "role transfer" || command === "role recover-transfer") && rec.owner?.agent && input?.bind_alias === true) {
        const aid = rec.owner.agent;
        if (!Object.hasOwn(staticCfg?.aliases ?? {}, aid) || staticCfg.aliases[aid] === rec.role_id) {
          reg.aliases[aid] = rec.role_id;
        }
      }
      stampRev(reg);
    });
  } else if (command === "alias bind") {
    const rec = res.record;
    if (!rec?.agent_id) return;
    patchEnrolledRegistry(stateDir, generation, reg => {
      if (rec.revoked) delete reg.aliases[rec.agent_id];
      else if (!Object.hasOwn(staticCfg?.aliases ?? {}, rec.agent_id) || staticCfg.aliases[rec.agent_id] === rec.role_id) {
        reg.aliases[rec.agent_id] = rec.role_id;
      }
      stampRev(reg);
    });
  } else if (command === "role assign-worker" || command === "assignment bind") {
    const rec = res.record;
    if (!rec?.sender || rec.enrollment_revision !== undefined) return;
    patchEnrolledRegistry(stateDir, generation, reg => {
      if (rec.revoked) delete reg.assignments[rec.sender];
      else {
        const stA = staticCfg?.assignments?.[rec.sender];
        if (!stA || (stA.recipient_role === rec.recipient_role && (!stA.message_id || stA.message_id === rec.message_id))) {
          reg.assignments[rec.sender] = {
            recipient_role: rec.recipient_role,
            message_id: rec.message_id,
            assignment_revision: res.revision,
            ownership_epoch: rec.ownership_epoch,
          };
        }
      }
      stampRev(reg);
    });
  } else if (command === "role bind-resources" || command === "claim bind") {
    const roleRec = res.role?.record;
    const claimRec = res.claim?.record ?? (res.record?.claim_id ? res.record : null);
    patchEnrolledRegistry(stateDir, generation, reg => {
      if (roleRec?.role_id) reg.roles[roleRec.role_id] = rolePolicyFromRecord(roleRec);
      if (claimRec?.claim_id) {
        if (claimRec.revoked) delete reg.claims[claimRec.claim_id];
        else if (!Object.hasOwn(staticCfg?.claims ?? {}, claimRec.claim_id) || staticCfg.claims[claimRec.claim_id].role_id === claimRec.role_id) {
          const entry = { role_id: claimRec.role_id, resources: claimRec.resources };
          const claimOwner = roleRec?.owner ?? reg.roles[claimRec.role_id]?.owner;
          if (claimOwner) entry.owner = claimOwner;
          reg.claims[claimRec.claim_id] = entry;
        }
      }
      stampRev(reg);
    });
  }
}

export function assertLocalVoluntaryCaller(command, input, localIdentity = null) {
  const isVoluntaryTransition = command === "role transition" && input?.voluntary_retirement !== undefined;
  const isVoluntaryRetire = command === "role retire" && input?.retirement_evidence?.kind === "voluntary";
  if (!isVoluntaryTransition && !isVoluntaryRetire) return;
  const caller = input?.caller_owner;
  if (!isPlainObject(caller)) {
    throw new CoordError("CURRENT_OWNER_REQUIRED", "Voluntary retirement requires caller_owner");
  }
  const keys = Object.keys(caller).sort();
  if (keys.length !== 3 || keys[0] !== "agent" || keys[1] !== "host" || keys[2] !== "server") {
    throw new CoordError("CURRENT_OWNER_REQUIRED", "Voluntary retirement requires caller_owner with host, server and agent");
  }
  for (const k of ["host", "server", "agent"]) {
    try { safeToken(caller[k]); }
    catch { throw new CoordError("CURRENT_OWNER_REQUIRED", "Invalid caller_owner identity"); }
  }
  if (localIdentity && (caller.host !== localIdentity.host || caller.server !== localIdentity.server)) {
    throw new CoordError("CURRENT_OWNER_REQUIRED", "caller_owner does not match local daemon identity");
  }
  const recordOwner = input?.snapshot?.record?.owner;
  if (recordOwner !== undefined && !isDeepStrictEqual(caller, recordOwner)) {
    throw new CoordError("CURRENT_OWNER_REQUIRED", "caller_owner does not match role owner");
  }
}

export async function executeOnlineCommand({ core, delivery, artifacts, localState, stateDir, staticCfg = null, cursorStore = null, identity = null }, command, input) {
  assertLocalVoluntaryCaller(command, input, identity ?? staticCfg?.identity ?? null);
  if (staticCfg) {
    if (command === "role enroll") {
      const aid = input.owner?.agent;
      if (aid && Object.hasOwn(staticCfg.aliases ?? {}, aid) && staticCfg.aliases[aid] !== input.role_id) {
        throw new CoordError("CONFLICT", "Owner agent alias conflicts with static enrollment config");
      }
    } else if (command === "alias bind" && !input.revoked) {
      const roleId = input.snapshot?.record?.role_id;
      if (Object.hasOwn(staticCfg.aliases ?? {}, input.agent_id) && staticCfg.aliases[input.agent_id] !== roleId) {
        throw new CoordError("CONFLICT", "Alias conflicts with static enrollment config");
      }
    } else if ((command === "role assign-worker" || command === "assignment bind") && !input.revoked) {
      const stA = staticCfg.assignments?.[input.worker_id];
      const roleId = input.snapshot?.record?.role_id;
      if (stA && (input.new_round === true || stA.recipient_role !== roleId ||
                  (stA.message_id && stA.message_id !== input.message_id))) {
        throw new CoordError("CONFLICT", "Worker assignment conflicts with static enrollment config");
      }
    } else if ((command === "role bind-resources" || command === "claim bind") && !input.revoked) {
      const stC = staticCfg.claims?.[input.claim_id];
      const roleId = input.snapshot?.record?.role_id;
      if (stC && stC.role_id !== roleId) {
        throw new CoordError("CONFLICT", "Claim conflicts with static enrollment config");
      }
    } else if (command === "role update-policy") {
      const roleId = input.snapshot?.record?.role_id;
      if (roleId && Object.hasOwn(staticCfg.roles ?? {}, roleId)) {
        for (const k of ["controller", "wake", "controlled_pilot", "resource_free", "successors"]) {
          if (Object.hasOwn(input, k)) {
            throw new CoordError("CONFLICT", `Static policy field ${k} cannot be modified dynamically`);
          }
        }
      }
    } else if ((command === "role transfer" || command === "role recover-transfer") && input.bind_alias === true) {
      const aid = input.nextOwner?.agent;
      const roleId = input.snapshot?.record?.role_id;
      if (aid && Object.hasOwn(staticCfg.aliases ?? {}, aid) && staticCfg.aliases[aid] !== roleId) {
        throw new CoordError("CONFLICT", "Next owner alias conflicts with static enrollment config");
      }
    }
  }
  let result;
  switch (command) {
    case "role get": result = await core.getRole(input.role_id); break;
    case "role create": result = await core.createRole(input.record); break;
    case "role transition": result = await core.transitionRole(input.snapshot, input); break;
    case "role transfer": result = await core.transferRole(input.snapshot, input); break;
    case "role recover-transfer": result = await core.recoverRole(input.snapshot, input); break;
    case "role retire": result = await core.retireRole(input.snapshot, input); break;
    case "role enroll": result = await core.enrollRole(input); break;
    case "role update-policy": {
      const { snapshot, generation: _gen, ...patch } = input;
      result = await core.updateRolePolicy(snapshot, patch);
      break;
    }
    case "role assign-worker":
    case "assignment bind":
      result = await core.bindAssignment(input.snapshot, input);
      break;
    case "assignment get":
      result = await core.getAssignment(input.role_id, input.worker_id, {
        includeRevoked: Boolean(input.include_revoked),
        messageId: input.message_id,
      });
      break;
    case "assignment rounds":
      result = await core.listAssignmentRounds(input.worker_id);
      break;
    case "assignment unresolved":
      result = await core.listUnresolvedAssignments(input.role_id);
      break;
    case "receipt status":
      result = await core.receiptStatus(input.role_id, input.message_id, input.stage);
      break;
    case "alias get":
      result = await core.getAlias(input.agent_id, { includeRevoked: Boolean(input.include_revoked) });
      break;
    case "alias bind":
      result = await core.bindAlias(input.snapshot, {
        agent_id: input.agent_id,
        revoked: Boolean(input.revoked),
        expectedAliasRevision: input.expected_alias_revision,
      });
      break;
    case "role bind-resources":
    case "claim bind":
      result = await core.bindClaim(input.snapshot, input);
      break;
    case "claim get":
      result = await core.getClaimBinding(input.claim_id, { includeRevoked: Boolean(input.include_revoked) });
      break;
    case "report publish": {
      const arts = (input.artifacts ?? []).map(a => ({ bytes: decodeBase64Bytes(a.base64), media_type: a.media_type }));
      const pending = localState.enqueue(input.report, arts, { generation: core.generation });
      result = await delivery.flush(pending);
      break;
    }
    case "report flush": {
      const row = localState.reportStatus(input.role_id, input.message_id);
      if (!row) throw new CoordError("INVALID", "Persisted report intent required");
      result = await delivery.flush(row);
      break;
    }
    case "report status": result = await core.reportStatus(input.role_id, input.message_id); break;
    case "inbox list":
      await delivery.authority(input.snapshot, input.authority);
      result = await core.listInbox(input.snapshot.record.role_id);
      break;
    case "inbox read":
      await delivery.authority(input.snapshot, input.authority);
      result = await core.reportStatus(input.snapshot.record.role_id, input.message_id);
      break;
    case "inbox intake": result = await delivery.intake(input.snapshot, input); break;
    case "inbox dispose": result = await delivery.dispose(input.snapshot, input); break;
    case "inbox pull": {
      await delivery.authority(input.snapshot, input.authority);
      const roleId = input.snapshot.record.role_id;
      const items = await core.listInbox(roleId);
      const staticAssignments = staticCfg?.assignments ?? {};
      let mergedReg = null;
      try { mergedReg = stateDir ? readEnrolledRegistry(stateDir, core.generation) : null; } catch {}
      const cachedAssignments = { ...staticAssignments, ...mergedReg?.assignments };
      const limit = Number.isInteger(input.limit) && input.limit > 0 ? input.limit : null;
      const accepted = [];
      const quarantined = [];
      for (const item of items) {
        if (limit !== null && accepted.length >= limit) break;
        const report = item.record.report;
        const msgId = report.message_id;
        if (cursorStore?.isQuarantined(roleId, msgId)) {
          quarantined.push({ message_id: msgId, reason: "QUARANTINED" });
          continue;
        }
        const sender = report.payload?.sender;
        const senderKey = typeof sender === "string" ? sender : null;
        let assignment = senderKey && Object.hasOwn(cachedAssignments, senderKey) ? cachedAssignments[senderKey] : null;
        if (!assignmentMatches(report, assignment, roleId) && senderKey &&
            !Object.hasOwn(staticAssignments, senderKey) && typeof core.getAssignment === "function" &&
            isSafeToken(senderKey)) {
          let remote = null;
          try {
            remote = await core.getAssignment(roleId, senderKey, { messageId: msgId });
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
          }
        }
        if (!assignmentMatches(report, assignment, roleId)) {
          cursorStore?.quarantine(roleId, msgId, "REPORT_ASSIGNMENT_MISMATCH");
          quarantined.push({
            message_id: msgId,
            sender: typeof sender === "string" && isSafeToken(sender) ? sender : null,
            reason: "REPORT_ASSIGNMENT_MISMATCH",
          });
          continue;
        }
        if (!input.dry_run) {
          await delivery.intake(input.snapshot, { message_id: msgId, authority: input.authority });
          cursorStore?.clearQuarantine(roleId, msgId);
        }
        accepted.push(item);
      }
      result = { role_id: roleId, count: accepted.length, messages: accepted, quarantined };
      break;
    }
    case "inbox ack": {
      await delivery.authority(input.snapshot, input.authority);
      const disposition = typeof input.disposition === "string" && input.disposition ? input.disposition : "processed";
      const roleId = input.snapshot.record.role_id;
      let receipt;
      if (disposition === "rejected") {
        const rep = await core.reportStatus(roleId, input.message_id);
        if (!rep) throw new CoordError("INVALID", "Report not found");
        localState.beginDisposition(input.snapshot, input.message_id, disposition);
        receipt = await core.commitReceipt(input.snapshot, { message_id: input.message_id, stage: "processed", disposition });
        localState.confirmDisposition(roleId, input.message_id, receipt);
        cursorStore?.clearQuarantine(roleId, input.message_id);
      } else {
        await delivery.intake(input.snapshot, { message_id: input.message_id, authority: input.authority });
        receipt = await delivery.dispose(input.snapshot, {
          message_id: input.message_id,
          authority: input.authority,
          disposition,
        });
        cursorStore?.clearQuarantine(roleId, input.message_id);
      }
      result = {
        status: "processed",
        role_id: roleId,
        message_id: input.message_id,
        disposition: receipt.record.disposition,
        revision: receipt.revision,
      };
      break;
    }
    case "outbox reconcile": result = await delivery.reconcile(); break;
    case "artifact upload": {
      result = await artifacts.upload(decodeBase64Bytes(input.base64), input.media_type);
      break;
    }
    case "artifact read": result = { base64: Buffer.from(await artifacts.readArtifact(input.artifact)).toString("base64") }; break;
    case "shared-operation intent": result = await new SharedOperations(core).intent(input.snapshot, input.id, input.intent); break;
    case "shared-operation inspect": result = await new SharedOperations(core).inspect(input.role_id, input.id); break;
    case "shared-operation list": result = await new SharedOperations(core).list(input.role_id); break;
    case "shared-operation reconcile": result = await new SharedOperations(core).reconcile(input.snapshot, input.id, input); break;
    case "doctor check": result = await core.doctor(); break;
    default: throw new CoordError("INVALID", "Unsupported command");
  }
  syncRegistryAfterCommand(stateDir, core.generation, command, result, staticCfg, input);
  return result;
}

export function assignmentMatches(report, assignment, expectedRole) {
  if (!assignment || assignment.recipient_role !== expectedRole) return false;
  const pa = report?.producer_assignment;
  if (!isPlainObject(pa)) return false;
  const isDynamic = Object.hasOwn(assignment, "assignment_revision") || Object.hasOwn(assignment, "ownership_epoch");
  if (isDynamic && assignment.message_id && assignment.message_id !== report?.message_id) return false;
  if (isDeepStrictEqual(pa, assignment)) return true;
  if (pa.recipient_role !== expectedRole || pa.message_id !== report?.message_id) return false;
  if (assignment.message_id && pa.message_id !== assignment.message_id) return false;
  const dynamicKeys = new Set(["recipient_role", "message_id", "assignment_revision", "ownership_epoch"]);
  for (const key of Object.keys(pa)) {
    if (!dynamicKeys.has(key) && !Object.hasOwn(assignment, key)) return false;
    if (Object.hasOwn(assignment, key) && !isDeepStrictEqual(pa[key], assignment[key])) return false;
  }
  return true;
}

export async function flushPendingAssignments(core, stateDir, identity) {
  const dir = verifyPrivateStateDir(stateDir);
  const pendingPath = join(dir, "pending_assignments.json");
  let lst;
  try {
    lst = lstatSync(pendingPath);
  } catch (err) {
    if (err?.code === "ENOENT") return 0;
    return 0;
  }
  const uid = process.getuid?.();
  if (lst.isSymbolicLink() || !lst.isFile() || (uid !== undefined && lst.uid !== 0 && lst.uid !== uid)) return 0;
  let items;
  try {
    items = JSON.parse(readFileSync(pendingPath, "utf8"));
  } catch { return 0; }
  if (!Array.isArray(items) || items.length === 0) return 0;
  const doneKeys = new Set();
  let flushed = 0;
  for (const entry of items) {
    const roleId = entry?.role_id, workerId = entry?.worker_id, msgId = entry?.message_id;
    const key = `${roleId}\0${workerId}\0${msgId}`;
    if (!roleId || !workerId || !msgId) { doneKeys.add(key); continue; }
    try {
      const snap = await core.getRole(roleId);
      if (!snap || snap.record.state !== "active") continue;
      if (identity && (snap.record.owner.host !== identity.host || snap.record.owner.server !== identity.server)) continue;
      const res = await core.bindAssignment(snap, { worker_id: workerId, message_id: msgId });
      syncRegistryAfterCommand(dir, core.generation, "role assign-worker", res);
      doneKeys.add(key);
      flushed++;
    } catch (err) {
      if (err instanceof CoordError && ["IMMUTABLE", "CONFLICT", "INVALID"].includes(err.code)) doneKeys.add(key);
    }
  }
  if (doneKeys.size > 0) {
    withRegistryLock(dir, lockedDir => {
      let latest = [];
      try { latest = JSON.parse(readFileSync(join(lockedDir, "pending_assignments.json"), "utf8")); } catch {}
      const next = Array.isArray(latest)
        ? latest.filter(e => !doneKeys.has(`${e?.role_id}\0${e?.worker_id}\0${e?.message_id}`))
        : [];
      const tmp = join(lockedDir, `.pending_assignments.${process.pid}.${randomUUID()}.tmp`);
      const fd = openSync(tmp, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
      try {
        writeSync(fd, JSON.stringify(next, null, 2) + "\n");
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      renameSync(tmp, join(lockedDir, "pending_assignments.json"));
    });
  }
  return flushed;
}
