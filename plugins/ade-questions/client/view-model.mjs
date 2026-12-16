// Plain-JS view model for the central screen (docs/central-questions-plan.md A1, A2, C3, C13, F7). No React, no I/O, so the rules
// that matter (inert text, explicit Submit, no preselection, stable focus, "unavailable" not 0) are unit-testable and survive
// subscription churn: a draft or a focus lives in these objects, never in a component that remounts.
import { sanitizeBlock, sanitizeLine } from "../shared/contract.mjs";

export const UNAVAILABLE = "unavailable";
export const NEEDS_VERIFIED_DEVICE = "Needs verified device";

/** Inert text: control and bidi characters stripped; the screen renders it as a plain <Text>, never HTML or Markdown. */
export const inert = sanitizeBlock;
export const inertLine = sanitizeLine;

/** Preview-only clamping (roster/queue rows). Never used on a decision-critical value: Submit shows those complete. */
export function clampPreview(text, max = 80) {
  const s = inertLine(text);
  return s.length <= max ? s : `${s.slice(0, Math.max(0, max - 1))}\u2026`;
}

/** Stable identity of a decision as the operator sees it. A new revision is a new key: drafts for the old one are dropped. */
export function cardKey(card) {
  return `${card.store_id}:${card.question_id}:${card.decision_revision}`;
}

// ---- Action view ----

const GROUPERS = {
  none: () => ["all", "All questions"],
  batch: (c) => [`batch:${c.batch_key ?? "-"}`, c.batch_key ? `Batch ${clampPreview(c.batch_key, 40)}` : "No batch"],
  origin: (c) => [`origin:${c.origin_agent_id}`, `Origin ${clampPreview(c.origin_agent_id, 40)}`],
  owner: (c) => [`owner:${c.owner_agent_id}`, `Owner ${clampPreview(c.owner_agent_id ?? "unknown", 40)}`],
  kind: (c) => [`kind:${c.kind}`, c.kind],
};

/**
 * Grouping and filtering are a VIEW only: they never merge cards, never grant cluster consent, and never de-duplicate by text (C13).
 * Open cards come first, oldest first; settled follow, newest first.
 */
export function buildActionView(cards, { groupBy = "none", filter = {}, unreadKeys = new Set() } = {}) {
  const pick = GROUPERS[groupBy] ?? GROUPERS.none;
  const visible = cards.filter(
    (c) =>
      (!filter.status || c.status === filter.status) &&
      (!filter.kind || c.kind === filter.kind) &&
      (!filter.owner || c.owner_agent_id === filter.owner) &&
      (!filter.origin || c.origin_agent_id === filter.origin) &&
      (!filter.batch || c.batch_key === filter.batch),
  );
  const order = (a, b) => {
    const ao = a.status === "open" ? 0 : 1;
    const bo = b.status === "open" ? 0 : 1;
    if (ao !== bo) return ao - bo;
    return ao === 0 ? a.created_at.localeCompare(b.created_at) : b.updated_at.localeCompare(a.updated_at);
  };
  const groups = new Map();
  for (const c of [...visible].sort(order)) {
    const [id, label] = pick(c);
    if (!groups.has(id)) groups.set(id, { id, label, cards: [] });
    groups.get(id).cards.push(cardView(c, unreadKeys));
  }
  return {
    groups: [...groups.values()],
    counts: { open: visible.filter((c) => c.status === "open").length, settled: visible.filter((c) => c.status !== "open").length },
  };
}

export function cardView(card, unreadKeys = new Set()) {
  return {
    key: cardKey(card),
    question_id: card.question_id,
    decision_revision: card.decision_revision,
    record_version: card.record_version,
    status: card.status,
    kind: card.kind,
    unread: unreadKeys.has(cardKey(card)),
    // Full, escaped values: Submit is never enabled over a clamped decision-critical string.
    title: inert(card.title),
    titlePreview: clampPreview(card.title, 80),
    context: card.context ? { origin: inert(card.context.origin), background: inert(card.context.background), refs: (card.context.refs ?? []).map(inert) } : null,
    keys: card.keys.map((k) => ({
      key: k.key,
      kind: k.kind,
      prompt: inert(k.prompt),
      allow_free_text: k.allow_free_text,
      recommended_option_id: k.recommended_option_id ?? null, // a badge only: nothing is ever selected for the operator
      options: k.options.map((o) => ({ id: o.id, label: inert(o.label), consequence: o.consequence ? inert(o.consequence) : null })),
    })),
    // Bound Action Box drawn from the store's record, above producer text. Phase 1a binds no action.
    banner: card.held_ids?.length ? `Holds ${card.held_ids.length} pending item(s). This answer releases no action.` : card.bound_action_banner,
    digest: card.question_digest,
    origin: card.origin_agent_id,
    owner: card.owner_agent_id,
    host: card.host_server_id,
    created_at: card.created_at,
    answer: card.answer,
  };
}

// ---- drafts: explicit per-item Submit, no preselection, no bulk accept (A2, C3, C13) ----

export class DraftStore {
  #drafts = new Map();

  #ensure(card) {
    const k = cardKey(card);
    if (!this.#drafts.has(k)) this.#drafts.set(k, { keys: {}, guidance: "" });
    return this.#drafts.get(k);
  }

  /** A draft always starts empty, whatever the producer recommended. */
  get(card) {
    return this.#drafts.get(cardKey(card)) ?? { keys: {}, guidance: "" };
  }

  choose(card, keyId, optionId) {
    const def = card.keys.find((k) => k.key === keyId);
    if (!def || !def.options.some((o) => o.id === optionId)) return false;
    const d = this.#ensure(card);
    const cur = d.keys[keyId] ?? { selected: [] };
    if (def.kind === "multi_select") {
      cur.selected = cur.selected.includes(optionId) ? cur.selected.filter((x) => x !== optionId) : [...cur.selected, optionId];
    } else cur.selected = [optionId];
    d.keys[keyId] = cur;
    return true;
  }

  setText(card, keyId, text) {
    const def = card.keys.find((k) => k.key === keyId);
    if (!def || !(def.allow_free_text || def.kind === "free_text")) return false;
    const d = this.#ensure(card);
    d.keys[keyId] = { ...(d.keys[keyId] ?? { selected: [] }), text };
    return true;
  }

  setGuidance(card, text) {
    this.#ensure(card).guidance = text;
  }

  /** Wire shape for the submit RPC: only keys the operator explicitly answered. */
  answersFor(card) {
    const d = this.get(card);
    const out = {};
    for (const [k, v] of Object.entries(d.keys)) {
      const entry = {};
      if (v.selected?.length) entry.selected = v.selected;
      if (v.text && v.text.trim()) entry.text = v.text;
      if (Object.keys(entry).length || v.selected) out[k] = entry.selected ? entry : { ...entry, selected: [] };
    }
    return { answers: out, guidance_text: d.guidance.trim() || undefined };
  }

  isComplete(card) {
    const d = this.get(card);
    return card.keys.every((def) => {
      const v = d.keys[def.key];
      if (!v) return false;
      if (def.kind === "free_text") return Boolean(v.text && v.text.trim());
      if (def.kind === "single_select") return v.selected?.length === 1;
      return (v.selected?.length ?? 0) >= 1;
    });
  }

  /** Drop drafts whose decision is gone or revised (stale answers and drafts are invalidated, never carried over, C13). */
  prune(cards) {
    const live = new Set(cards.filter((c) => c.status === "open").map(cardKey));
    let dropped = 0;
    for (const k of [...this.#drafts.keys()]) {
      if (!live.has(k)) {
        this.#drafts.delete(k);
        dropped += 1;
      }
    }
    return dropped;
  }

  has(card) {
    return this.#drafts.has(cardKey(card));
  }
}

/** Selection alone never submits. Submit needs every key explicitly answered AND a verified attestation path (Tier A minimum). */
export function submitState(card, drafts, { attestationAvailable }) {
  if (card.status !== "open") return { enabled: false, reason: "Already settled" };
  if (!attestationAvailable) return { enabled: false, reason: NEEDS_VERIFIED_DEVICE };
  if (!drafts.isComplete(card)) return { enabled: false, reason: "Answer every key" };
  return { enabled: true, reason: null };
}

// ---- focus and keys: zero focus jump (C3, F7) ----

/**
 * Focus belongs to a card identity. When that card withdraws or settles the focus becomes none: it never moves to the successor,
 * so a held or late key cannot land on a different decision. J/K/1-9/R/L only move, select, mark or snooze; none of them submits.
 */
export class FocusModel {
  #focused = null;
  #order = [];
  vanished = null;

  get focused() {
    return this.#focused;
  }

  focus(key) {
    if (this.#order.includes(key)) {
      this.#focused = key;
      this.vanished = null;
    }
  }

  /** Called on every snapshot/arrival. Never changes focus except to clear a vanished one. */
  reconcile(orderedKeys) {
    this.#order = [...orderedKeys];
    if (this.#focused !== null && !this.#order.includes(this.#focused)) {
      this.vanished = this.#focused;
      this.#focused = null;
    }
  }

  /**
   * @param {{key: string, repeat?: boolean, targetKey?: string|null}} evt targetKey is the card the key was aimed at when pressed
   * @param {{inInput?: boolean, composing?: boolean, dialogOpen?: boolean}} ctx
   */
  handleKey(evt, ctx = {}) {
    if (ctx.inInput || ctx.composing || ctx.dialogOpen) return null;
    if (evt.repeat) return null;
    const k = evt.key;
    if (k === "j" || k === "k") {
      const i = this.#order.indexOf(this.#focused);
      if (this.#order.length === 0) return null;
      const next = k === "j" ? Math.min(this.#order.length - 1, i + 1) : Math.max(0, i === -1 ? 0 : i - 1);
      this.#focused = this.#order[i === -1 ? 0 : next];
      this.vanished = null;
      return { type: "move", key: this.#focused };
    }
    // Anything else acts on the focused card only, and only if it is still the card the key was aimed at.
    if (this.#focused === null) return null;
    if (evt.targetKey !== undefined && evt.targetKey !== this.#focused) return null;
    if (/^[1-9]$/.test(k)) return { type: "select-option", key: this.#focused, index: Number(k) - 1 };
    if (k === "r") return { type: "toggle-read", key: this.#focused };
    if (k === "l") return { type: "snooze", key: this.#focused };
    return null;
  }
}

// ---- Fleet view: read-only roster, one primary bucket + independent Unread (C3, F7) ----

const agentKey = (a) => `${a.host_server_id}:${a.agent_id}`;

/**
 * @param {{agents: object[], feeds: Record<string, {status: 'ok'|'unavailable'}>, unread?: Set<string>, now: number, stallMaxAgeMs?: number, openQuestions?: number}} input
 * `feeds.agents|stalls|questions`: a missing or unavailable feed renders "unavailable", never 0, and never empties the roster.
 * Native pending permission cards are omitted until the #16 peer-isolation gate passes (C2).
 */
export function buildFleetView({ agents, feeds, unread = new Set(), now, stallMaxAgeMs = 6 * 3600 * 1000, openQuestions = 0 }) {
  const ok = (name) => feeds?.[name]?.status === "ok";
  const seen = new Map();
  for (const a of agents ?? []) {
    const k = agentKey(a);
    const prior = seen.get(k);
    seen.set(k, prior ? { ...prior, ...a, waiting_on: a.waiting_on ?? prior.waiting_on, error: a.error ?? prior.error, stall: a.stall ?? prior.stall } : a);
  }
  const buckets = { needs_action: { operator_blockers: [], machine_errors: [] }, in_progress_waiting: [], idle_closed: [] };
  const causes = new Map();
  let unsourcedStalls = 0;
  for (const a of seen.values()) {
    let stall = a.stall ?? null;
    if (stall && !stall.source) {
      unsourcedStalls += 1; // never show a stall nobody can trace
      stall = null;
    }
    const stale = Boolean(stall && now - Date.parse(stall.since) > stallMaxAgeMs);
    const row = { key: agentKey(a), agent_id: a.agent_id, host_server_id: a.host_server_id, title: clampPreview(a.title ?? a.agent_id, 60), unread: unread.has(agentKey(a)), stall_stale: stale };
    const wait = a.waiting_on ?? null;
    if (wait?.cause_key) causes.set(wait.cause_key, (causes.get(wait.cause_key) ?? 0) + 1);
    if (wait?.kind === "operator" && wait.verified === true) buckets.needs_action.operator_blockers.push({ ...row, reason: "operator" });
    else if (a.error?.source) buckets.needs_action.machine_errors.push({ ...row, reason: "error" });
    else if (stall && !stale) buckets.needs_action.machine_errors.push({ ...row, reason: "stall" });
    else if (wait || a.status === "running" || stale) buckets.in_progress_waiting.push({ ...row, waiting_on: wait?.kind ?? null, cause_key: wait?.cause_key ?? null });
    else buckets.idle_closed.push(row);
  }
  const rows = Object.values(buckets.needs_action).flat().concat(buckets.in_progress_waiting, buckets.idle_closed);
  const count = (feed, n) => (ok(feed) ? n : UNAVAILABLE);
  return {
    buckets,
    causes: [...causes.entries()].filter(([, n]) => n > 1).map(([cause_key, n]) => ({ cause_key, count: n })),
    counts: {
      needs_action: count("agents", buckets.needs_action.operator_blockers.length + buckets.needs_action.machine_errors.length),
      operator_blockers: count("agents", buckets.needs_action.operator_blockers.length),
      machine_errors: ok("agents") && ok("stalls") ? buckets.needs_action.machine_errors.length : UNAVAILABLE,
      in_progress_waiting: count("agents", buckets.in_progress_waiting.length),
      idle_closed: count("agents", buckets.idle_closed.length),
      unread: count("agents", rows.filter((r) => r.unread).length),
      open_questions: count("questions", openQuestions),
      agents: count("agents", rows.length),
    },
    omitted: { native_cards: true, unsourced_stalls: unsourcedStalls },
    rows,
  };
}
