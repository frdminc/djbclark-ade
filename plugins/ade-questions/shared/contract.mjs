// Shared contract for ade-questions Phase 1a (docs/central-questions-plan.md C3, C4, C9, C13, D3).
// Pure functions only: no I/O, no clocks, no randomness, so the server, the client and the tests all read one definition.
import { jcsSha256 } from "./jcs.mjs";

export const SCHEMA_VERSION = 1;
export const SUBMIT_DOMAIN = "ADE-QUESTION-SUBMIT-V1\u0000";

// Limits (C13 "maximum item count and bytes per batch and per producer"). Over-limit input is rejected whole, never truncated.
export const LIMITS = Object.freeze({
  MAX_BATCH_ITEMS: 12,
  MAX_BATCH_BYTES: 32_768,
  MAX_OPEN_PER_PRODUCER: 50,
  MAX_KEYS_PER_ITEM: 6,
  MAX_OPTIONS_PER_KEY: 12,
  MAX_HOLD_IDS_PER_ITEM: 8,
  MAX_ID: 96,
  MAX_TITLE: 140,
  MAX_PROMPT: 500,
  MAX_LABEL: 160,
  MAX_CONSEQUENCE: 240,
  MAX_BACKGROUND: 4000,
  MAX_ORIGIN: 120,
  MAX_REFS: 8,
  MAX_REF: 240,
  MAX_ANSWER_TEXT: 2000,
  MAX_GUIDANCE: 1000,
  READ_PAGE: 50,
  WAKE_HISTORY: 50,
  CHALLENGE_TTL_MS: 15 * 60 * 1000,
});

export const QUESTION_KINDS = Object.freeze(["decision", "informational", "clarification"]);
export const KEY_KINDS = Object.freeze(["single_select", "multi_select", "free_text"]);
export const SETTLED_STATUSES = Object.freeze(["answered", "cancelled", "withdrawn", "stale", "quarantined"]);

/** Stable machine codes. A rejection quotes a code and never any item content (C13 compact receipt). */
export const CODES = Object.freeze({
  INVALID_ENVELOPE: "INVALID_ENVELOPE",
  BATCH_TOO_LARGE: "BATCH_TOO_LARGE",
  BATCH_TOO_MANY_ITEMS: "BATCH_TOO_MANY_ITEMS",
  ACTION_ID_REUSED_IN_BATCH: "ACTION_ID_REUSED_IN_BATCH",
  DUPLICATE_PRODUCER_KEY_IN_BATCH: "DUPLICATE_PRODUCER_KEY_IN_BATCH",
  PRODUCER_OPEN_LIMIT: "PRODUCER_OPEN_LIMIT",
  INVALID_ITEM: "INVALID_ITEM",
  UNKNOWN_FIELD: "UNKNOWN_FIELD",
  ACTION_BEARING_REJECTED: "ACTION_BEARING_REJECTED",
  ACTION_ID_ALREADY_BOUND: "ACTION_ID_ALREADY_BOUND",
  CONTEXT_REF_UNKNOWN: "CONTEXT_REF_UNKNOWN",
  CONTEXT_KEY_CONFLICT: "CONTEXT_KEY_CONFLICT",
  PAYLOAD_MISMATCH: "PAYLOAD_MISMATCH",
  ANSWER_INVALID: "ANSWER_INVALID",
  ATTESTATION_UNAVAILABLE: "ATTESTATION_UNAVAILABLE",
  ATTESTATION_REJECTED: "ATTESTATION_REJECTED",
  CHALLENGE_INVALID: "CHALLENGE_INVALID",
  NOT_FOUND: "NOT_FOUND",
  NOT_OPEN: "NOT_OPEN",
  NOT_OWNER: "NOT_OWNER",
  REVISION_CONFLICT: "REVISION_CONFLICT",
  VERSION_CONFLICT: "VERSION_CONFLICT",
  STALE_INCARNATION: "STALE_INCARNATION",
  STALE_EPOCH: "STALE_EPOCH",
  ACK_BEYOND_ISSUED: "ACK_BEYOND_ISSUED",
  NOT_REVISABLE: "NOT_REVISABLE",
  TRANSFER_UNAUTHORIZED: "TRANSFER_UNAUTHORIZED",
  TRANSFER_BLOCKED: "TRANSFER_BLOCKED",
  FENCED: "FENCED",
  READ_ONLY: "READ_ONLY",
});

export class QuestionsError extends Error {
  constructor(code, detail) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "QuestionsError";
    this.code = code;
  }
}

// ---- inert text (C3) ----

// C0 (bar \n and \t), DEL, C1, bidi controls, zero-width characters and BOM.
function isForbiddenControl(c) {
  return (
    c <= 0x08 ||
    (c >= 0x0b && c <= 0x1f) ||
    (c >= 0x7f && c <= 0x9f) ||
    c === 0x061c ||
    (c >= 0x200b && c <= 0x200f) ||
    (c >= 0x202a && c <= 0x202e) ||
    (c >= 0x2060 && c <= 0x2064) ||
    (c >= 0x2066 && c <= 0x2069) ||
    c === 0xfeff
  );
}

function stripControls(s) {
  let out = "";
  for (let i = 0; i < s.length; i += 1) {
    if (!isForbiddenControl(s.charCodeAt(i))) out += s[i];
  }
  return out;
}

function replaceLoneSurrogates(s) {
  let out = "";
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const n = s.charCodeAt(i + 1);
      if (n >= 0xdc00 && n <= 0xdfff) {
        out += s[i] + s[i + 1];
        i += 1;
      } else out += "\ufffd";
    } else if (c >= 0xdc00 && c <= 0xdfff) out += "\ufffd";
    else out += s[i];
  }
  return out;
}

/** Strip control and bidi characters. Result is plain data: nothing in the contract ever renders it as HTML or Markdown. */
export function sanitizeBlock(value) {
  // Line breaks first: CR, CRLF, LS and PS become \n BEFORE control stripping, so a lone CR never glues two words together.
  return stripControls(replaceLoneSurrogates(String(value)).replace(/\r\n?|\u2028|\u2029/g, "\n")).trim();
}

export function sanitizeLine(value) {
  return sanitizeBlock(value).replace(/\s*\n\s*/g, " ");
}

// ---- field-level validation ----

const ID_RE = /^[A-Za-z0-9_.:-]+$/;
// Names that would reach Object.prototype through a plain-object write (`out["__proto__"] = v`). Never valid as an ID or key.
const RESERVED_IDS = new Set(["__proto__", "constructor", "prototype"]);

function reject(code, reason) {
  return { ok: false, code, reason };
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function hasOnly(obj, allowed) {
  return Object.keys(obj).filter((k) => !allowed.includes(k));
}

// Agent-supplied UI defaults, selections, handlers and layout: dropped, never stored (A2, C3, C13).
const STRIP_KEYS = new Set([
  "default", "defaultValue", "default_value", "initial", "initialValue", "initial_value", "selected", "preselected",
  "checked", "value", "onSubmit", "on_submit", "onClick", "on_click", "onChange", "on_change", "handler", "submit",
  "html", "markdown", "component", "components", "layout", "style", "ui", "a2ui", "autoSubmit", "auto_submit",
]);
// Anything that would carry or imply a releasable action: whole item rejected in Phase 1a (D3, `authorizes: []`).
const ACTION_KEYS = new Set([
  "actions", "action", "dependent_actions", "dependentActions", "bound_actions", "argv", "command", "release_rule",
  "action_digest", "action_type", "authorizes", "required_tier",
]);

function stripKnown(obj, counter) {
  const out = nullMap();
  for (const [k, v] of Object.entries(obj)) {
    if (STRIP_KEYS.has(k)) {
      counter.dropped += 1;
      continue;
    }
    out[k] = v;
  }
  return out;
}

function str(v, max, { line = true, optional = false } = {}) {
  if (v === undefined || v === null) return optional ? { ok: true, value: undefined } : { ok: false };
  if (typeof v !== "string") return { ok: false };
  const s = line ? sanitizeLine(v) : sanitizeBlock(v);
  if (s.length === 0) return optional ? { ok: true, value: undefined } : { ok: false };
  if (s.length > max) return { ok: false };
  return { ok: true, value: s };
}

function idField(v, max = LIMITS.MAX_ID) {
  if (typeof v !== "string" || v.length === 0 || v.length > max || !ID_RE.test(v) || RESERVED_IDS.has(v)) return { ok: false };
  return { ok: true, value: v };
}

/** True only for a producer-supplied ID the store would accept; rejected receipts echo nothing else (never raw input). */
export function isSafeId(v, max = LIMITS.MAX_ID) {
  return idField(v, max).ok;
}

/** A map with no prototype: assigning any key, including `__proto__`, creates an own property instead of mutating a prototype. */
export function nullMap() {
  return Object.create(null);
}

/** Normalize one shared context block. The store computes the hash over the canonical content; block_key is a producer-scoped name only. */
export function normalizeContextBlock(raw) {
  if (!isPlainObject(raw)) return reject(CODES.INVALID_ENVELOPE, "shared_context");
  const counter = { dropped: 0 };
  const b = stripKnown(raw, counter);
  const unknown = hasOnly(b, ["block_key", "origin", "background", "refs"]);
  if (unknown.length) return reject(CODES.UNKNOWN_FIELD, "shared_context");
  const key = idField(b.block_key, 64);
  const origin = str(b.origin, LIMITS.MAX_ORIGIN);
  const background = str(b.background, LIMITS.MAX_BACKGROUND, { line: false, optional: true });
  if (!key.ok || !origin.ok || !background.ok) return reject(CODES.INVALID_ENVELOPE, "shared_context");
  let refs = [];
  if (b.refs !== undefined) {
    if (!Array.isArray(b.refs) || b.refs.length > LIMITS.MAX_REFS) return reject(CODES.INVALID_ENVELOPE, "shared_context.refs");
    for (const r of b.refs) {
      const s = str(r, LIMITS.MAX_REF);
      if (!s.ok) return reject(CODES.INVALID_ENVELOPE, "shared_context.refs");
      refs.push(s.value);
    }
  }
  const content = { origin: origin.value, background: background.value ?? "", refs };
  return { ok: true, block_key: key.value, content, context_hash: `sha256:${jcsSha256(content)}`, dropped: counter.dropped };
}

function normalizeKey(raw, counter) {
  if (!isPlainObject(raw)) return null;
  const k = stripKnown(raw, counter);
  if (hasOnly(k, ["key", "prompt", "kind", "options", "recommended_option_id", "allow_free_text"]).length) return "UNKNOWN";
  const key = idField(k.key, 64);
  const prompt = str(k.prompt, LIMITS.MAX_PROMPT);
  if (!key.ok || !prompt.ok || !KEY_KINDS.includes(k.kind)) return null;
  const out = { key: key.value, prompt: prompt.value, kind: k.kind, allow_free_text: k.allow_free_text === true };
  if (k.allow_free_text !== undefined && typeof k.allow_free_text !== "boolean") return null;
  if (k.kind === "free_text") {
    if (k.options !== undefined && !(Array.isArray(k.options) && k.options.length === 0)) return null;
    out.options = [];
    out.allow_free_text = true;
  } else {
    if (!Array.isArray(k.options) || k.options.length < 2 || k.options.length > LIMITS.MAX_OPTIONS_PER_KEY) return null;
    const seen = new Set();
    out.options = [];
    for (const rawOpt of k.options) {
      if (!isPlainObject(rawOpt)) return null;
      const o = stripKnown(rawOpt, counter);
      if (hasOnly(o, ["id", "label", "consequence"]).length) return "UNKNOWN";
      const id = idField(o.id, 48);
      const label = str(o.label, LIMITS.MAX_LABEL);
      const cons = str(o.consequence, LIMITS.MAX_CONSEQUENCE, { optional: true });
      if (!id.ok || !label.ok || !cons.ok || seen.has(id.value)) return null;
      seen.add(id.value);
      const opt = { id: id.value, label: label.value };
      if (cons.value !== undefined) opt.consequence = cons.value;
      out.options.push(opt);
    }
  }
  if (k.recommended_option_id !== undefined) {
    // A display hint only: never preselected, never an answer (A2, C13).
    if (typeof k.recommended_option_id !== "string" || !out.options.some((o) => o.id === k.recommended_option_id)) return null;
    out.recommended_option_id = k.recommended_option_id;
  }
  return out;
}

/**
 * Validate and normalize one batch item. `resolveContext(ref)` returns a context_hash or null.
 * Result is per item: a bad item never drops its valid siblings (C13).
 */
export function normalizeItem(raw, resolveContext) {
  if (!isPlainObject(raw)) return reject(CODES.INVALID_ITEM, "item");
  for (const k of Object.keys(raw)) if (ACTION_KEYS.has(k)) return reject(CODES.ACTION_BEARING_REJECTED, "action-bearing item");
  const counter = { dropped: 0 };
  const item = stripKnown(raw, counter);
  if (hasOnly(item, ["producer_key", "kind", "title", "context_ref", "keys", "dependent_action_ids"]).length) {
    return reject(CODES.UNKNOWN_FIELD, "item");
  }
  const producerKey = idField(item.producer_key);
  const title = str(item.title, LIMITS.MAX_TITLE);
  if (!producerKey.ok || !title.ok || !QUESTION_KINDS.includes(item.kind)) return reject(CODES.INVALID_ITEM, "item");
  if (!Array.isArray(item.keys) || item.keys.length < 1 || item.keys.length > LIMITS.MAX_KEYS_PER_ITEM) return reject(CODES.INVALID_ITEM, "keys");
  const keys = [];
  const seenKeys = new Set();
  for (const rawKey of item.keys) {
    const nk = normalizeKey(rawKey, counter);
    if (nk === "UNKNOWN") return reject(CODES.UNKNOWN_FIELD, "keys");
    if (!nk || seenKeys.has(nk.key)) return reject(CODES.INVALID_ITEM, "keys");
    seenKeys.add(nk.key);
    keys.push(nk);
  }
  let contextHash = null;
  if (item.context_ref !== undefined) {
    const ref = idField(item.context_ref, 64);
    if (!ref.ok) return reject(CODES.INVALID_ITEM, "context_ref");
    contextHash = resolveContext(ref.value);
    if (!contextHash) return reject(CODES.CONTEXT_REF_UNKNOWN, "context_ref");
  }
  let holds = [];
  if (item.dependent_action_ids !== undefined) {
    if (!Array.isArray(item.dependent_action_ids) || item.dependent_action_ids.length > LIMITS.MAX_HOLD_IDS_PER_ITEM) {
      return reject(CODES.INVALID_ITEM, "dependent_action_ids");
    }
    for (const h of item.dependent_action_ids) {
      const id = idField(h);
      if (!id.ok) return reject(CODES.INVALID_ITEM, "dependent_action_ids");
      holds.push(id.value);
    }
    if (new Set(holds).size !== holds.length) return reject(CODES.INVALID_ITEM, "dependent_action_ids");
    holds = holds.slice().sort();
  }
  const value = {
    producer_key: producerKey.value,
    kind: item.kind,
    title: title.value,
    context_hash: contextHash,
    keys,
    dependent_action_ids: holds,
  };
  return { ok: true, value, payload_hash: `sha256:${jcsSha256(value)}`, dropped: counter.dropped };
}

/**
 * The digest every decision binds to (C4): kind, text, options, required keys, producer identity, context hash and the
 * bound hold IDs (Phase 1a binds no action record). The decision_revision rides separately in the envelope.
 */
export function computeQuestionDigest({ producer_lineage, producer_key, kind, title, keys, context_hash, dependent_action_ids }) {
  return `sha256:${jcsSha256({
    kind,
    text: title,
    options_json: keys.map((k) => ({ key: k.key, options: k.options, recommended_option_id: k.recommended_option_id ?? null })),
    required_keys_json: keys.map((k) => ({ key: k.key, kind: k.kind, allow_free_text: k.allow_free_text, prompt: k.prompt })),
    producer_lineage,
    producer_key,
    context_hash: context_hash ?? null,
    bound_actions: (dependent_action_ids ?? []).map((id) => ({ dependent_action_id: id, authorizes: false })),
  })}`;
}

/** Validate an operator answer against the item's keys. Every required key must be explicit: no defaults, no partial Submit (C9, F6). */
export function validateAnswers(keys, answers, guidanceText) {
  if (!isPlainObject(answers)) return reject(CODES.ANSWER_INVALID, "answers shape");
  const have = Object.keys(answers);
  if (have.length !== keys.length || have.some((k) => !keys.some((d) => d.key === k))) {
    return reject(CODES.ANSWER_INVALID, "missing or unknown key");
  }
  const out = nullMap();
  for (const def of keys) {
    if (!Object.hasOwn(answers, def.key)) return reject(CODES.ANSWER_INVALID, "missing key");
    const a = answers[def.key];
    if (!isPlainObject(a) || hasOnly(a, ["selected", "text"]).length) return reject(CODES.ANSWER_INVALID, "answer shape");
    const entry = nullMap();
    if (def.kind === "free_text") {
      if (a.selected !== undefined && !(Array.isArray(a.selected) && a.selected.length === 0)) return reject(CODES.ANSWER_INVALID, "selection on free text");
    } else {
      if (!Array.isArray(a.selected) || a.selected.some((s) => typeof s !== "string")) return reject(CODES.ANSWER_INVALID, "selection missing");
      const sel = [...new Set(a.selected)];
      if (sel.length !== a.selected.length) return reject(CODES.ANSWER_INVALID, "duplicate selection");
      if (sel.some((s) => !def.options.some((o) => o.id === s))) return reject(CODES.ANSWER_INVALID, "unknown option");
      if (def.kind === "single_select" && sel.length !== 1) return reject(CODES.ANSWER_INVALID, "single select needs one");
      if (def.kind === "multi_select" && sel.length < 1) return reject(CODES.ANSWER_INVALID, "multi select needs one");
      entry.selected = sel.slice().sort();
    }
    if (a.text !== undefined) {
      if (typeof a.text !== "string") return reject(CODES.ANSWER_INVALID, "text");
      const t = sanitizeBlock(a.text);
      if (t.length > LIMITS.MAX_ANSWER_TEXT) return reject(CODES.ANSWER_INVALID, "text too long");
      if (t.length > 0) {
        if (!def.allow_free_text && def.kind !== "free_text") return reject(CODES.ANSWER_INVALID, "free text not allowed");
        entry.text = t;
      }
    }
    if (def.kind === "free_text" && !entry.text) return reject(CODES.ANSWER_INVALID, "free text required");
    out[def.key] = entry;
  }
  if (Object.keys(out).length !== keys.length) return reject(CODES.ANSWER_INVALID, "answer erased");
  const answersMap = { keys: out };
  if (guidanceText !== undefined && guidanceText !== null) {
    if (typeof guidanceText !== "string") return reject(CODES.ANSWER_INVALID, "guidance");
    const g = sanitizeBlock(guidanceText);
    if (g.length > LIMITS.MAX_GUIDANCE) return reject(CODES.ANSWER_INVALID, "guidance too long");
    if (g.length > 0) answersMap.guidance_text = g;
  }
  return { ok: true, answers_map: answersMap };
}

/** The envelope the operator's Submit signs (Tier A) and the server rebuilds from stored state at commit (C4). */
export function buildSubmitEnvelope({
  store_id, authority_generation, host_server_id, question_id, decision_revision, question_digest, challenge_id, producer_lineage,
  producer_key, source_incarnation, owner_lineage, owner_epoch, context_hash, decision, answers_map,
}) {
  // Every C4 binding that exists in Phase 1a is signed now, so Phase 1b never needs a breaking envelope change. Phase 1a releases
  // nothing (`authorizes: []`) and every settlement needs Tier A at minimum.
  return {
    type: "ade-question-submit",
    version: SCHEMA_VERSION,
    store_id,
    authority_generation,
    host_server_id,
    question_id,
    decision_revision,
    question_digest,
    challenge_id,
    producer_lineage,
    producer_key,
    source_incarnation,
    owner_lineage,
    owner_epoch,
    context_hash: context_hash ?? null,
    decision,
    answers_map: answers_map ?? null,
    authorizes: [],
    required_tier: "A",
  };
}
