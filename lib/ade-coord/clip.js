/**
 * Disjoint bounded, deletable JetStream carrier for Linux-to-Mac clipboard relay (`ADE_CLIP_V1`).
 *
 * Completely separate from `ADE_COORD_V1` (`ade.v1.>`):
 * - Subjects: `ade.clip.v1.>` (`ade.clip.v1.msg.<role>.<id>`, `ade.clip.v1.ack.<role>.<id>`)
 * - Bounded: `max_age: 5m`, `max_bytes: 4 MiB`, `max_msgs: 256`, `max_msg_size: 512 KiB`, `discard: "old"`
 * - Deletable: `deny_delete: false`, `deny_purge: false`; `clip ack` securely erases (`deleteMessage(..., true)`)
 *   the clipboard message immediately after recording the tiny ack receipt (which holds no clipboard text).
 * - Zero local `coord.sqlite` outbox writes and zero `sudo-secretspec` fallbacks on runtime commands.
 */
import { JetStreamApiCodes } from "@nats-io/jetstream";
import { CoordError, safeToken } from "./index.js";
import {
  hasForbiddenClipControlChar,
  hasForbiddenClipFormatChar,
  isForbiddenClipControlCodeUnit,
  isForbiddenClipFormatCodePoint,
  isForbiddenClipFormatCodeUnit,
  refusedClipCodePoints,
  refusedClipCodeUnits,
} from "./clip-text-policy.js";

export const CLIP_STREAM = "ADE_CLIP_V1";
export const CLIP_PREFIX = "ade.clip.v1.";
export const CLIP_MAX_AGE_NS = 300_000_000_000; // 5 minutes
export const CLIP_MAX_BYTES = 4 * 1024 * 1024; // 4 MiB stream cap
export const CLIP_MAX_MSGS = 256;
export const CLIP_MAX_MSG_BYTES = 512 * 1024; // 512 KiB envelope cap
export const CLIP_MAX_ACK_BYTES = 4 * 1024;
export const CLIP_DISPOSITIONS = new Set([
  "processed",
  "applied_verify_warned",
  "failed",
  "rejected",
]);

// Text policy lives in the dependency-free `clip-text-policy.js` (so Python tests can load it with plain node).
export {
  hasForbiddenClipControlChar,
  hasForbiddenClipFormatChar,
  isForbiddenClipControlCodeUnit,
  isForbiddenClipFormatCodePoint,
  isForbiddenClipFormatCodeUnit,
  refusedClipCodePoints,
  refusedClipCodeUnits,
};

export function assertSafeClipText(text) {
  if (typeof text !== "string") {
    throw new CoordError("INVALID", "Clipboard payload text must be a string");
  }
  if (hasForbiddenClipControlChar(text)) {
    throw new CoordError("INVALID", "Clipboard payload contains forbidden control bytes");
  }
  if (hasForbiddenClipFormatChar(text)) {
    throw new CoordError("INVALID", "Clipboard payload contains bidi control, zero-width, or Unicode tag characters");
  }
}

export const clipRuntimeCommands = new Set([
  "clip publish",
  "clip pull",
  "clip ack",
  "clip status",
]);

export function clipStreamConfig() {
  return {
    name: CLIP_STREAM,
    subjects: [CLIP_PREFIX + ">"],
    storage: "file",
    retention: "limits",
    discard: "old",
    max_age: CLIP_MAX_AGE_NS,
    max_bytes: CLIP_MAX_BYTES,
    max_msgs: CLIP_MAX_MSGS,
    max_msg_size: CLIP_MAX_MSG_BYTES,
    max_msgs_per_subject: 1,
    allow_rollup_hdrs: false,
    deny_delete: false,
    deny_purge: false,
  };
}

function apiCode(error) {
  return error?.api_error?.err_code ?? error?.code;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function checkClipStream(actual, expected = clipStreamConfig()) {
  if (!isPlainObject(actual)) {
    throw new CoordError("UNSUPPORTED", "Unsafe clipboard stream configuration");
  }
  for (const [key, value] of Object.entries(expected)) {
    if (key === "subjects") {
      if (
        Array.isArray(actual.subjects) &&
        actual.subjects.length === value.length &&
        value.every(s => actual.subjects.includes(s))
      ) {
        continue;
      }
    } else if (actual[key] === value || (value === false && actual[key] === undefined)) {
      continue;
    }
    throw new CoordError("UNSUPPORTED", "Unsafe clipboard stream configuration");
  }
  if (actual.sealed) {
    throw new CoordError("UNSUPPORTED", "Clipboard stream must not be sealed");
  }
  if (actual.mirror || actual.sources?.length || actual.republish || actual.subject_transform) {
    throw new CoordError("UNSUPPORTED", "Unsafe clipboard stream routing");
  }
}

export function requireClipConfirmation(input) {
  if (input?.confirm !== CLIP_STREAM) {
    throw new CoordError("INVALID", "Explicit clip stream provisioning confirmation required");
  }
}

export async function provisionClip(streams, input) {
  requireClipConfirmation(input);
  const spec = clipStreamConfig();
  try {
    checkClipStream((await streams.info(CLIP_STREAM)).config, spec);
  } catch (error) {
    if (apiCode(error) !== JetStreamApiCodes.StreamNotFound) throw error;
    await streams.add(spec);
  }
  return { ...(await clipDoctor(streams)), implicit: false };
}

export async function clipDoctor(streams) {
  const spec = clipStreamConfig();
  try {
    checkClipStream((await streams.info(CLIP_STREAM)).config, spec);
  } catch (error) {
    if (apiCode(error) === JetStreamApiCodes.StreamNotFound) {
      throw new CoordError("CLIP_NOT_PROVISIONED", "Clipboard stream missing");
    }
    throw error;
  }
  return {
    stream: CLIP_STREAM,
    max_age_ns: spec.max_age,
    max_bytes: spec.max_bytes,
    max_msgs: spec.max_msgs,
    max_msg_size: spec.max_msg_size,
  };
}

export function clipMsgSubject(roleId, messageId) {
  return `${CLIP_PREFIX}msg.${safeToken(roleId)}.${safeToken(messageId)}`;
}

export function clipAckSubject(roleId, messageId) {
  return `${CLIP_PREFIX}ack.${safeToken(roleId)}.${safeToken(messageId)}`;
}

export async function authorizeClipRoleOwner(core, roleId, identity, clipConfig) {
  if (
    !isPlainObject(identity) ||
    typeof identity.host !== "string" ||
    !identity.host.trim() ||
    typeof identity.server !== "string" ||
    !identity.server.trim()
  ) {
    throw new CoordError("CURRENT_OWNER_REQUIRED", "Local host identity required for clipboard role access");
  }
  const receiveRoles = isPlainObject(clipConfig) ? clipConfig.receive_roles : null;
  if (!isPlainObject(receiveRoles) || !Object.hasOwn(receiveRoles, roleId)) {
    throw new CoordError("CURRENT_OWNER_REQUIRED", "Clipboard role is not pinned in local daemon config");
  }
  const pinned = receiveRoles[roleId];
  if (
    !isPlainObject(pinned) ||
    typeof pinned.host !== "string" ||
    !pinned.host.trim() ||
    typeof pinned.server !== "string" ||
    !pinned.server.trim()
  ) {
    throw new CoordError("INVALID", "Invalid static clip.receive_roles owner pin");
  }
  if (identity.host !== pinned.host || identity.server !== pinned.server) {
    throw new CoordError("CURRENT_OWNER_REQUIRED", "Local daemon identity does not match pinned clipboard owner");
  }
  if (typeof core?.getRole !== "function") {
    throw new CoordError("UNSUPPORTED", "Coordination core cannot verify clipboard role ownership");
  }
  const snap = await core.getRole(roleId);
  if (!snap?.record) {
    throw new CoordError("ROLE_NOT_ENROLLED", "Clipboard role is not enrolled");
  }
  if (core.generation && snap.record.generation !== core.generation) {
    throw new CoordError("GENERATION", "Clipboard role generation mismatch");
  }
  if (snap.record.state !== "active") {
    throw new CoordError("ROLE_NOT_ACTIVE", "Clipboard role is not active");
  }
  const owner = snap.record.owner;
  if (!isPlainObject(owner) || owner.host !== pinned.host || owner.server !== pinned.server) {
    throw new CoordError("CURRENT_OWNER_REQUIRED", "Broker clipboard role owner does not match pinned owner");
  }
  return snap;
}

export class ClipCarrier {
  async _ensureStreamPresent(streams, opts = undefined) {
    let info;
    try {
      info = opts ? await streams.info(CLIP_STREAM, opts) : await streams.info(CLIP_STREAM);
    } catch (error) {
      if (apiCode(error) === JetStreamApiCodes.StreamNotFound) {
        throw new CoordError("CLIP_NOT_PROVISIONED", "Clipboard stream missing");
      }
      throw error;
    }
    checkClipStream(info?.config, clipStreamConfig());
    return info;
  }

  async publish(core, input) {
    const roleId = safeToken(input?.role_id);
    const messageId = safeToken(input?.message_id);
    if (!isPlainObject(input?.envelope)) {
      throw new CoordError("INVALID", "Expected clipboard envelope object");
    }
    if (isPlainObject(input.envelope.payload) && Object.hasOwn(input.envelope.payload, "text")) {
      assertSafeClipText(input.envelope.payload.text);
    }
    const bytes = Buffer.from(JSON.stringify(input.envelope), "utf8");
    if (bytes.length > CLIP_MAX_MSG_BYTES) {
      throw new CoordError("INVALID", "Clipboard envelope exceeds maximum size");
    }
    await this._ensureStreamPresent(core.manager.streams);
    const subj = clipMsgSubject(roleId, messageId);
    try {
      const ack = await core.js.publish(subj, bytes, {
        expect: { streamName: CLIP_STREAM, lastSubjectSequence: 0 },
      });
      return { ok: true, role_id: roleId, message_id: messageId, seq: ack.seq };
    } catch (error) {
      if (apiCode(error) === 10071) {
        throw new CoordError("IMMUTABLE", "Clipboard message_id already published");
      }
      if (apiCode(error) === JetStreamApiCodes.StreamNotFound) {
        throw new CoordError("CLIP_NOT_PROVISIONED", "Clipboard stream missing");
      }
      throw error;
    }
  }

  async pull(core, input, { identity, clipConfig } = {}) {
    const roleId = safeToken(input?.role_id);
    const rawLimit = input?.limit;
    let limit = 10;
    if (rawLimit !== undefined && rawLimit !== null) {
      if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 100) {
        throw new CoordError("INVALID", "Invalid clip pull limit");
      }
      limit = rawLimit;
    }
    await authorizeClipRoleOwner(core, roleId, identity, clipConfig);
    const streams = core.manager.streams;
    const msgPrefix = `${CLIP_PREFIX}msg.${roleId}.`;
    const ackPrefix = `${CLIP_PREFIX}ack.${roleId}.`;
    const msgInfo = await this._ensureStreamPresent(streams, { subjects_filter: msgPrefix + ">" });
    const msgSubjects = Object.keys(msgInfo?.state?.subjects ?? {}).filter(s => s.startsWith(msgPrefix));
    if (msgSubjects.length === 0) {
      return { role_id: roleId, count: 0, messages: [] };
    }
    const ackInfo = await streams.info(CLIP_STREAM, { subjects_filter: ackPrefix + ">" });
    const ackSubjects = ackInfo?.state?.subjects ?? {};

    const messages = [];
    for (const subj of msgSubjects) {
      const messageId = subj.slice(msgPrefix.length);
      if (!messageId || messageId.includes(".")) continue;
      try {
        safeToken(messageId);
      } catch {
        continue;
      }
      if (Object.hasOwn(ackSubjects, ackPrefix + messageId)) continue;
      let rawMsg;
      try {
        rawMsg = await streams.getMessage(CLIP_STREAM, { last_by_subj: subj });
      } catch (error) {
        if (apiCode(error) === 10037) continue;
        throw error;
      }
      if (!rawMsg) continue;
      let envelope = null;
      let parseError = null;
      try {
        const parsed = JSON.parse(Buffer.from(rawMsg.data).toString("utf8"));
        if (isPlainObject(parsed)) {
          envelope = parsed;
        } else {
          parseError = "NON_OBJECT_ENVELOPE";
        }
      } catch {
        parseError = "INVALID_JSON";
      }
      messages.push({
        message_id: messageId,
        seq: rawMsg.seq,
        envelope,
        ...(parseError ? { parse_error: parseError } : {}),
      });
    }
    messages.sort((a, b) => a.seq - b.seq);
    const sliced = messages.slice(0, limit);
    return { role_id: roleId, count: sliced.length, messages: sliced };
  }

  async ack(core, input, { identity, clipConfig } = {}) {
    const roleId = safeToken(input?.role_id);
    const messageId = safeToken(input?.message_id);
    const disposition = input?.disposition;
    if (typeof disposition !== "string" || !CLIP_DISPOSITIONS.has(disposition)) {
      throw new CoordError("INVALID", "Invalid clip ack disposition");
    }
    const applied = Boolean(input?.applied);
    await authorizeClipRoleOwner(core, roleId, identity, clipConfig);
    const streams = core.manager.streams;
    await this._ensureStreamPresent(streams);

    const ackSubj = clipAckSubject(roleId, messageId);
    const ackRecord = {
      role_id: roleId,
      message_id: messageId,
      disposition,
      applied,
      recorded_at_ms: Date.now(),
    };
    const ackBytes = Buffer.from(JSON.stringify(ackRecord), "utf8");
    if (ackBytes.length > CLIP_MAX_ACK_BYTES) {
      throw new CoordError("INVALID", "Clipboard ack record too large");
    }

    let ackSeq = 0;
    try {
      const pub = await core.js.publish(ackSubj, ackBytes, {
        expect: { streamName: CLIP_STREAM, lastSubjectSequence: 0 },
      });
      ackSeq = pub.seq;
    } catch (error) {
      if (apiCode(error) !== 10071) throw error;
      const existing = await this.status(core, { role_id: roleId, message_id: messageId });
      if (!existing?.record || existing.record.disposition !== disposition || Boolean(existing.record.applied) !== applied) {
        throw new CoordError("IMMUTABLE", "Clipboard ack already committed differently");
      }
      ackSeq = existing.seq;
    }

    // Immediately erase the clipboard payload message from ADE_CLIP_V1 using ONLY
    // the broker-resolved sequence for this role/message_id (never trust caller-supplied seq).
    let deletedMsg = false;
    let targetSeq = null;
    try {
      const msgSubj = clipMsgSubject(roleId, messageId);
      const found = await streams.getMessage(CLIP_STREAM, { last_by_subj: msgSubj });
      if (Number.isSafeInteger(found?.seq) && found.seq > 0) {
        targetSeq = found.seq;
      }
    } catch (error) {
      if (apiCode(error) !== 10037) throw error;
    }
    if (targetSeq !== null) {
      try {
        deletedMsg = Boolean(await streams.deleteMessage(CLIP_STREAM, targetSeq, true));
      } catch (error) {
        if (apiCode(error) !== 10037) throw error;
      }
    }

    return {
      status: "acked",
      role_id: roleId,
      message_id: messageId,
      disposition,
      applied,
      deleted_msg: deletedMsg,
      seq: ackSeq,
    };
  }

  async status(core, input) {
    const roleId = safeToken(input?.role_id);
    const messageId = safeToken(input?.message_id);
    const streams = core.manager.streams;
    await this._ensureStreamPresent(streams);
    const ackSubj = clipAckSubject(roleId, messageId);
    let msg;
    try {
      msg = await streams.getMessage(CLIP_STREAM, { last_by_subj: ackSubj });
    } catch (error) {
      if (apiCode(error) === 10037) return null;
      throw error;
    }
    if (!msg) return null;
    const record = JSON.parse(Buffer.from(msg.data).toString("utf8"));
    return { seq: msg.seq, record };
  }
}
