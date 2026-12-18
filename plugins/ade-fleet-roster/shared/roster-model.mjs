/**
 * Fleet roster model: pure functions, no React, no Node APIs, no I/O, so a future single dashboard plugin
 * can reuse it unchanged and node --test can run it.
 *
 * Rules (operator scope ruling, 2026-12-13):
 * - Each agent is counted exactly once, in one primary bucket: needs_action > in_progress > idle_closed.
 * - Unread is a flag independent of the bucket. It stays set when the action clears, until the viewer looks.
 *   A completed turn is never a deliverable.
 * - A missing data source is "unavailable", never zero. Native permission cards are not read at all
 *   (they stay gated behind the Phase 0 central-questions work). Operator blockers have no verified source
 *   yet, so they are "unavailable". Stalls count only from a fresh, host-qualified feed.
 * - Every string from an agent or a label is sanitized and clamped (see sanitize.mjs).
 */

import { MAX_LABEL, MAX_TITLE, sanitizeId, sanitizeText, uniqueLabels } from "./sanitize.mjs";

export const BUCKETS = Object.freeze(["needs_action", "in_progress", "idle_closed"]);

export const BUCKET_TITLES = Object.freeze({
  needs_action: "Needs Action",
  in_progress: "In Progress / Waiting",
  idle_closed: "Idle / Closed",
});

/** The closed set of wait kinds (docs/wait-kinds.md). Anything else displays as `unknown`. */
export const WAIT_KINDS = Object.freeze([
  "ci",
  "review-bot",
  "lead",
  "operator",
  "peer-ack",
  "quota",
  "load-admit",
  "tool",
  "backoff",
  "infra",
]);

export const PARENT_LABEL = "paseo.parent-agent-id";
export const WAIT_LABEL = "ade.wait";
/** Labels an agent sets when it produces a deliverable. The value is an opaque fingerprint (a path, PR or revision). */
export const DELIVERABLE_LABELS = Object.freeze(["ade.deliverable", "ade.report", "ade.pr"]);

export const STALL_MAX_AGE_MS = 5 * 60 * 1000;
const FUTURE_SKEW_MS = 60 * 1000;
const MAX_AGENTS = 2000;
const MAX_DEPTH = 5;

const RETIRED_POSITIVE = new Set(["1", "true", "yes"]);

/**
 * True only for an explicit positive `ade.retired` value ("1", "true", "yes", trimmed, case-insensitive; or
 * boolean true / number 1). A cleared label ("0", "false", "") is not retired. Same rule as
 * plugins/ade-retired-guard/server/retired-lib.mjs `isPositiveRetiredLabel`, inlined so this model stays
 * dependency free.
 */
function isRetired(labels) {
  if (!labels || typeof labels !== "object" || !Object.hasOwn(labels, "ade.retired")) return false;
  const raw = labels["ade.retired"];
  if (raw === true || raw === 1) return true;
  return typeof raw === "string" && RETIRED_POSITIVE.has(raw.trim().toLowerCase());
}

function label(labels, key, max = MAX_LABEL) {
  if (!labels || typeof labels !== "object") return "";
  const value = Object.hasOwn(labels, key) ? labels[key] : undefined;
  return sanitizeText(value, max);
}

/**
 * Normalize one raw Paseo agent snapshot into an inert record. Returns null when the id is not a plain id.
 * Only fields the roster needs are copied; pending permission cards are deliberately not read.
 */
export function normalizeAgent(raw, workspaceTitles = new Map()) {
  if (!raw || typeof raw !== "object") return null;
  const id = sanitizeId(raw.id);
  if (!id) return null;
  const labels = raw.labels && typeof raw.labels === "object" ? raw.labels : {};
  const status = typeof raw.status === "string" ? raw.status : "";
  const wait = label(labels, WAIT_LABEL);
  const fingerprint = DELIVERABLE_LABELS.map((key) => label(labels, key, 120))
    .filter(Boolean)
    .join("|");
  const workspaceId = sanitizeId(raw.workspaceId);
  const attentionReason = typeof raw.attentionReason === "string" ? raw.attentionReason : "";
  return {
    id,
    title: sanitizeText(raw.title, 400) || "",
    status: ["initializing", "idle", "running", "error", "closed"].includes(status) ? status : "unknown",
    provider: sanitizeText(typeof raw.provider === "string" ? raw.provider : "", MAX_LABEL),
    workspaceId,
    workspace: workspaceId ? sanitizeText(workspaceTitles.get(workspaceId), MAX_LABEL) : "",
    parentId: sanitizeId(labels[PARENT_LABEL]) || "",
    archived: typeof raw.archivedAt === "string" && raw.archivedAt !== "",
    retired: isRetired(labels),
    box: label(labels, "ade.box"),
    repo: label(labels, "ade.repo"),
    kind: label(labels, "ade.kind"),
    wait,
    errored: status === "error" || attentionReason === "error",
    fingerprint,
    createdAt: typeof raw.createdAt === "string" ? raw.createdAt : "",
  };
}

/**
 * Decide whether a stall record is evidence now. A stall counts only when it is host-qualified for this
 * host, parses, and was observed recently. Anything else is ignored and counted as `stale`.
 */
export function acceptStall(entry, { hostId, now = Date.now(), maxAgeMs = STALL_MAX_AGE_MS } = {}) {
  if (!entry || typeof entry !== "object") return { fresh: false, reason: "malformed" };
  const agentId = sanitizeId(entry.agentId);
  if (!agentId) return { fresh: false, reason: "malformed" };
  if (typeof hostId !== "string" || hostId === "" || entry.hostId !== hostId) {
    return { fresh: false, reason: "not-host-qualified" };
  }
  const observed = typeof entry.observedAt === "string" ? Date.parse(entry.observedAt) : Number.NaN;
  if (!Number.isFinite(observed)) return { fresh: false, reason: "no-timestamp" };
  const age = now - observed;
  if (age > maxAgeMs) return { fresh: false, reason: "stale" };
  if (age < -FUTURE_SKEW_MS) return { fresh: false, reason: "future" };
  return { fresh: true, agentId };
}

/** `feed` is null when no stall source exists: coverage is then "unavailable", not zero. */
export function summarizeStalls(feed, context) {
  if (!Array.isArray(feed)) return { coverage: "unavailable", freshIds: new Set(), staleIgnored: 0 };
  const freshIds = new Set();
  let staleIgnored = 0;
  for (const entry of feed) {
    const verdict = acceptStall(entry, context);
    if (verdict.fresh) freshIds.add(verdict.agentId);
    else staleIgnored += 1;
  }
  return { coverage: "available", freshIds, staleIgnored };
}

function waitReason(wait) {
  return WAIT_KINDS.includes(wait) ? wait : "unknown";
}

function byStableOrder(a, b) {
  if (a.createdAt !== b.createdAt) return a.createdAt < b.createdAt ? 1 : -1;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/**
 * Build the roster. `rawAgents` is null/undefined when the agent feed itself is missing; every count is
 * then null ("unavailable"), never 0. `seen` is the viewer's unread state (see createSeenStore).
 */
export function buildRoster(rawAgents, { workspaceTitles, seen, stalls = null, hostId } = {}) {
  const coverage = {
    agents: Array.isArray(rawAgents) ? "available" : "unavailable",
    stalls: "unavailable",
    operatorBlockers: "unavailable",
  };
  const empty = {
    coverage,
    counts: {
      total: null,
      needs_action: null,
      in_progress: null,
      idle_closed: null,
      unread: null,
      errors: null,
      stalls: null,
    },
    buckets: { needs_action: [], in_progress: [], idle_closed: [] },
    records: new Map(),
    bucketOf: new Map(),
    unreadIds: new Set(),
    stalls: { coverage: "unavailable", freshIds: new Set(), staleIgnored: 0 },
    dropped: 0,
    truncated: 0,
  };
  if (!Array.isArray(rawAgents)) return empty;

  const titles = workspaceTitles instanceof Map ? workspaceTitles : new Map();
  const records = new Map();
  let dropped = 0;
  const truncated = Math.max(0, rawAgents.length - MAX_AGENTS);
  for (const raw of rawAgents.slice(0, MAX_AGENTS)) {
    const record = normalizeAgent(raw, titles);
    if (record) records.set(record.id, record);
    else dropped += 1;
  }

  const stallSummary = summarizeStalls(stalls, { hostId });
  coverage.stalls = stallSummary.coverage;

  const runningDescendant = new Set();
  const live = (record) => record.status === "running" || record.status === "initializing";
  for (const record of records.values()) {
    if (!live(record) || record.archived) continue;
    const visited = new Set([record.id]);
    let parentId = record.parentId;
    while (parentId && records.has(parentId) && !visited.has(parentId)) {
      visited.add(parentId);
      runningDescendant.add(parentId);
      parentId = records.get(parentId).parentId;
    }
  }

  const buckets = { needs_action: [], in_progress: [], idle_closed: [] };
  const bucketOf = new Map();
  const unreadIds = new Set();
  let errors = 0;
  let stallCount = 0;
  for (const record of [...records.values()].sort(byStableOrder)) {
    const view = { ...record, actionKind: null, waiting: false, waitReason: null };
    let bucket;
    if (record.archived || record.retired || record.status === "closed") {
      bucket = "idle_closed";
    } else if (stallSummary.freshIds.has(record.id)) {
      bucket = "needs_action";
      view.actionKind = "stalled";
      stallCount += 1;
    } else if (record.errored) {
      bucket = "needs_action";
      view.actionKind = "error";
      errors += 1;
    } else if (live(record)) {
      bucket = "in_progress";
      view.waiting = record.wait !== "";
    } else if (record.wait !== "" || runningDescendant.has(record.id)) {
      bucket = "in_progress";
      view.waiting = true;
    } else {
      bucket = "idle_closed";
    }
    if (view.waiting) view.waitReason = waitReason(record.wait);
    buckets[bucket].push(view);
    bucketOf.set(record.id, bucket);
    if (seen && seen.isUnread(record)) unreadIds.add(record.id);
  }

  return {
    coverage,
    counts: {
      total: records.size,
      needs_action: buckets.needs_action.length,
      in_progress: buckets.in_progress.length,
      idle_closed: buckets.idle_closed.length,
      unread: unreadIds.size,
      errors,
      stalls: stallSummary.coverage === "available" ? stallCount : null,
    },
    buckets,
    records,
    bucketOf,
    unreadIds,
    stalls: stallSummary,
    dropped,
    truncated,
  };
}

/** Human text for a count that may be unavailable. Never renders null as 0. */
export function countText(value) {
  return value === null || value === undefined ? "unavailable" : String(value);
}

function isActionable(roster, id) {
  return roster.bucketOf.get(id) === "needs_action" || roster.unreadIds.has(id);
}

function describe(view, label, roster, extra = {}) {
  const parts = [view.status];
  if (view.waiting) parts.push(`waiting: ${view.waitReason}`);
  if (view.actionKind === "error") parts.push("error");
  if (view.actionKind === "stalled") parts.push("stalled");
  if (view.box) parts.push(view.box);
  if (view.repo) parts.push(view.repo);
  if (view.workspace) parts.push(view.workspace);
  return {
    id: view.id,
    label,
    detail: parts.join(" · "),
    unread: roster.unreadIds.has(view.id),
    bucket: roster.bucketOf.get(view.id),
    actionKind: view.actionKind,
    depth: 0,
    glimpse: false,
    ...extra,
  };
}

/**
 * Turn a roster into display sections with stable keys.
 * `ui.collapsedBuckets` / `ui.collapsedParents` are Sets of bucket names / agent ids.
 * An actionable descendant (needs action or unread) of a collapsed parent, or of a parent in a collapsed
 * section, stays visible as a glimpse row under that parent. Glimpses are not counted: counts come from
 * the one primary bucket only.
 */
export function buildSections(roster, ui = {}) {
  const collapsedBuckets = ui.collapsedBuckets ?? new Set(["idle_closed"]);
  const collapsedParents = ui.collapsedParents ?? new Set();
  const labels = uniqueLabels(
    [...roster.records.values()].map((record) => ({ id: record.id, text: record.title })),
    MAX_TITLE,
  );

  const children = new Map();
  for (const record of roster.records.values()) {
    if (record.parentId && roster.records.has(record.parentId) && record.parentId !== record.id) {
      if (!children.has(record.parentId)) children.set(record.parentId, []);
      children.get(record.parentId).push(record.id);
    }
  }
  const viewOf = (id) => roster.buckets[roster.bucketOf.get(id)].find((view) => view.id === id);

  return BUCKETS.map((bucket) => {
    const collapsed = collapsedBuckets.has(bucket);
    const members = roster.buckets[bucket];
    const memberIds = new Set(members.map((view) => view.id));
    const roots = members.filter(
      (view) => !(view.parentId && memberIds.has(view.parentId) && view.parentId !== view.id),
    );
    // A parent cycle has no root, so its members are never reached from one: show them rather than lose agents.
    const inCycle = (start) => {
      const trail = new Set([start.id]);
      let next = start.parentId;
      while (next && memberIds.has(next)) {
        if (trail.has(next)) return true;
        trail.add(next);
        next = roster.records.get(next)?.parentId;
      }
      return false;
    };

    // One render pass. `placed` is the set of members rendered in place; a glimpse is only for an actionable
    // descendant that is NOT rendered in place, so nothing shows twice in a section. Nesting deeper than
    // MAX_DEPTH keeps its rows and stops indenting.
    const pass = (placed, withGlimpses) => {
      const rows = [];
      const visited = new Set();

      const glimpses = (parentId, depth, seenHere) => {
        const found = [];
        for (const childId of children.get(parentId) ?? []) {
          if (seenHere.has(childId)) continue;
          seenHere.add(childId);
          if (placed.has(childId)) continue; // its own walk shows it and its glimpses
          if (isActionable(roster, childId)) {
            const view = viewOf(childId);
            if (view) {
              found.push(
                describe(view, labels.get(childId) ?? "", roster, {
                  depth,
                  glimpse: true,
                  key: `glimpse:${parentId}:${childId}`,
                }),
              );
            }
          }
          found.push(...glimpses(childId, depth, seenHere));
        }
        return found;
      };

      const walk = (id, depth) => {
        if (visited.has(id)) return;
        visited.add(id);
        const view = viewOf(id);
        const parentCollapsed = collapsedParents.has(id);
        const kids = (children.get(id) ?? []).filter((childId) => memberIds.has(childId));
        rows.push(
          describe(view, labels.get(id) ?? "", roster, {
            depth: Math.min(depth, MAX_DEPTH),
            key: `${bucket}:${id}`,
            childCount: kids.length,
            collapsedParent: parentCollapsed,
          }),
        );
        if (!parentCollapsed) for (const childId of kids) walk(childId, depth + 1);
        if (withGlimpses) rows.push(...glimpses(id, Math.min(depth + 1, MAX_DEPTH), new Set([id])));
      };

      if (collapsed) {
        for (const root of roots) {
          const hidden = glimpses(root.id, 1, new Set([root.id]));
          if (hidden.length > 0 || roster.unreadIds.has(root.id)) {
            rows.push(
              describe(root, labels.get(root.id) ?? "", roster, {
                depth: 0,
                key: `${bucket}:${root.id}`,
                childCount: 0,
              }),
            );
            rows.push(...hidden);
          }
        }
        return { rows, visited };
      }
      for (const root of roots) walk(root.id, 0);
      for (const view of members) {
        if (!visited.has(view.id) && inCycle(view)) walk(view.id, 0);
      }
      return { rows, visited };
    };

    const placed = collapsed ? new Set() : pass(new Set(), false).visited;
    const { rows } = pass(placed, true);

    return {
      bucket,
      title: BUCKET_TITLES[bucket],
      count: roster.counts[bucket],
      collapsed,
      rows,
    };
  });
}

/**
 * Viewer-local unread state. `storage` is { getItem, setItem } (localStorage-like) or null for memory only.
 * First observation baselines every agent as seen, so nothing floods unread on first load; after that a
 * changed deliverable fingerprint, or a new agent that already has one, is unread until `markSeen`.
 */
const DEFAULT_SEEN_STORAGE_KEY = "ade-fleet-roster.seen.v1"; // gitleaks:allow (localStorage key name, not a credential)
export function createSeenStore(storage = null, storageKey = DEFAULT_SEEN_STORAGE_KEY) {
  let seen = new Map();
  let baselined = false;
  try {
    const stored = storage?.getItem?.(storageKey);
    if (typeof stored === "string") {
      const parsed = JSON.parse(stored);
      if (parsed && parsed.v === 1 && parsed.seen && typeof parsed.seen === "object") {
        for (const [id, fingerprint] of Object.entries(parsed.seen)) {
          if (sanitizeId(id) && typeof fingerprint === "string") seen.set(id, fingerprint);
        }
        baselined = true;
      }
    }
  } catch {
    seen = new Map();
    baselined = false;
  }

  function persist() {
    try {
      storage?.setItem?.(storageKey, JSON.stringify({ v: 1, seen: Object.fromEntries(seen) }));
    } catch {
      // Storage full or unavailable: unread state stays in memory for this session.
    }
  }

  return {
    /** Record agents the viewer has not been tracked for. Call with normalized records on each snapshot. */
    observe(records) {
      let changed = false;
      for (const record of records) {
        if (seen.has(record.id)) continue;
        seen.set(record.id, baselined ? "" : record.fingerprint);
        changed = true;
      }
      if (!baselined) {
        baselined = true;
        changed = true;
      }
      if (changed) persist();
    },
    isUnread(record) {
      return record.fingerprint !== "" && seen.get(record.id) !== record.fingerprint;
    },
    markSeen(record) {
      if (!record || seen.get(record.id) === record.fingerprint) return;
      seen.set(record.id, record.fingerprint);
      persist();
    },
    markAllSeen(records) {
      for (const record of records) seen.set(record.id, record.fingerprint);
      persist();
    },
    snapshot() {
      return new Map(seen);
    },
  };
}
