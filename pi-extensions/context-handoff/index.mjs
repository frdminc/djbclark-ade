/** Ask Pi sessions to hand off before repeated compaction hides an oversized context. */
import { spawn } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export const BOUNDARY_FRACTION = 0.75;
export const HARD_FRACTION = 0.9;
const STATE_TYPE = "ade-context-handoff";

const finite = value => typeof value === "number" && Number.isFinite(value) && value >= 0;

export function tierFor(tokens, window) {
  if (!finite(tokens) || !finite(window) || window === 0) return 0;
  const fraction = tokens / window;
  if (fraction >= HARD_FRACTION) return 2;
  if (fraction >= BOUNDARY_FRACTION) return 1;
  return 0;
}

export function compactionNeedsHandoff({ reason, count, tokensBefore, window }) {
  if (reason === "overflow") return true;
  if (finite(count) && count > 1) return true;
  return finite(tokensBefore) && finite(window) && window > 0 && tokensBefore > window;
}

export function readState(entries) {
  let state = { level: 0, handoffDue: false, pinged: false, compactions: 0, tokensBefore: null };
  for (const entry of entries || []) {
    if (entry?.type === "custom" && entry.customType === STATE_TYPE && entry.data && typeof entry.data === "object") {
      state = { ...state, ...entry.data };
    }
  }
  return state;
}

export function compactionStats(entries) {
  let count = 0;
  let tokensBefore = null;
  for (const entry of entries || []) {
    if (entry?.type === "compaction") {
      count += 1;
      tokensBefore = finite(entry.tokensBefore) ? entry.tokensBefore : null;
    }
  }
  return { count, tokensBefore };
}

function branch(ctx) {
  try {
    return ctx.sessionManager?.getBranch?.() ?? [];
  } catch {
    return [];
  }
}

function usageOf(ctx) {
  try {
    const usage = ctx.getContextUsage?.();
    const window = finite(usage?.contextWindow) && usage.contextWindow > 0
      ? usage.contextWindow
      : (finite(ctx.model?.contextWindow) && ctx.model.contextWindow > 0 ? ctx.model.contextWindow : null);
    return { tokens: finite(usage?.tokens) ? usage.tokens : null, window };
  } catch {
    return { tokens: null, window: null };
  }
}

export function agentLabels(agentId, paseoHome = process.env.PASEO_HOME || join(homedir(), ".paseo")) {
  if (!agentId || !/^[0-9a-f-]{36}$/i.test(agentId)) return {};
  try {
    for (const dir of readdirSync(join(paseoHome, "agents"), { withFileTypes: true })) {
      if (!dir.isDirectory()) continue;
      try {
        const labels = JSON.parse(readFileSync(join(paseoHome, "agents", dir.name, `${agentId}.json`), "utf8"))?.labels;
        if (labels && typeof labels === "object") return labels;
      } catch {
        // Continue to the next directory.
      }
    }
  } catch {
    // Unknown labels.
  }
  return {};
}

function actionText(labels) {
  if (typeof labels["ade.lead"] === "string" && labels["ade.lead"]) {
    return `This is a dispatched worker. Tell lead ${labels["ade.lead"]} that this session needs a context handoff; do not hand off the parent session yourself.`;
  }
  const role = typeof labels["ade.role"] === "string" && labels["ade.role"] ? ` The successor must keep the standing role ${labels["ade.role"]}.` : "";
  return `Run /self-handoff (bin/ade-self-session handoff) at the next completed task.${role}`;
}

export function instruction({ kind, tokens, window, count, tokensBefore, labels }) {
  const size = finite(tokens) && finite(window) && window > 0
    ? ` Context is about ${Math.round(tokens)} of ${Math.round(window)} tokens (${Math.round(100 * tokens / window)}%).`
    : "";
  const before = finite(tokensBefore) ? ` The latest compaction recorded ${Math.round(tokensBefore)} tokens before compaction.` : "";
  const repeated = finite(count) && count > 1 ? ` This session has compacted ${count} times.` : "";
  const lead = kind === "due"
    ? "ADE context handoff is overdue after Pi compaction."
    : kind === "hard"
      ? "ADE context handoff: hard tier."
      : "ADE context handoff: boundary tier.";
  return `${lead}${size}${before}${repeated} ${actionText(labels)} Compaction does not replace this handoff.`;
}

function ping(text, runner = spawn) {
  const bin = process.env.ADE_HERMES_PING || join(homedir(), ".local", "bin", "hermes-ping");
  try {
    const child = runner(bin, [text], { stdio: "ignore", detached: true });
    child.on?.("error", () => {});
    child.unref?.();
  } catch {
    // A missing notifier must not break the session.
  }
}

export function createContextHandoff(pi, options = {}) {
  const pingFn = options.ping || ping;
  const labelsFn = options.labels || (() => agentLabels(process.env.PASEO_AGENT_ID));
  let memory = null;
  let pending = null;

  const state = ctx => {
    const saved = readState(branch(ctx));
    if (memory && memory.session === ctx.sessionManager?.getSessionId?.()) return { ...saved, ...memory.data };
    return saved;
  };
  const save = (ctx, data) => {
    memory = { session: ctx.sessionManager?.getSessionId?.(), data };
    try {
      pi.appendEntry(STATE_TYPE, data);
    } catch {
      // Keep the in-memory copy if the entry cannot be stored.
    }
  };

  const overduePing = (ctx, current, stats) => {
    if (current.pinged) return current;
    const labels = labelsFn();
    const who = process.env.PASEO_AGENT_ID || ctx.sessionManager?.getSessionId?.() || "unknown";
    const role = labels["ade.role"] ? ` role ${labels["ade.role"]}` : "";
    pingFn(`pi context handoff overdue: ${who}${role}; ${stats.count} compactions; tokensBefore ${stats.tokensBefore ?? "unknown"}. Run /self-handoff.`);
    return { ...current, pinged: true };
  };

  pi.on("session_before_compact", async (event, ctx) => {
    const { window } = usageOf(ctx);
    const stats = compactionStats(branch(ctx));
    const tokensBefore = finite(event?.preparation?.tokensBefore) ? event.preparation.tokensBefore : stats.tokensBefore;
    if (compactionNeedsHandoff({ reason: event?.reason, count: stats.count + 1, tokensBefore, window })) {
      // Record the attempt without marking the handoff due. The compaction can still
      // be cancelled or fail, and only session_compact confirms that it happened.
      save(ctx, {
        ...state(ctx),
        pendingCompaction: true,
        pendingTokensBefore: tokensBefore,
        pendingCompactions: stats.count + 1,
      });
    }
    // Never cancel Pi's compaction.
  });

  pi.on("session_compact_failed", async (_event, ctx) => {
    const current = state(ctx);
    if (!current.pendingCompaction) return;
    save(ctx, { ...current, pendingCompaction: false, pendingTokensBefore: null, pendingCompactions: 0 });
  });

  pi.on("session_compact", async (event, ctx) => {
    const { window } = usageOf(ctx);
    const stats = compactionStats(branch(ctx));
    const entryTokens = event?.compactionEntry?.tokensBefore;
    const tokensBefore = finite(entryTokens) ? entryTokens : stats.tokensBefore;
    const count = Math.max(stats.count, 1);
    const before = state(ctx);
    if (compactionNeedsHandoff({ reason: event?.reason, count, tokensBefore, window }) || before.handoffDue || before.pendingCompaction) {
      const current = {
        ...before,
        handoffDue: true,
        tokensBefore: tokensBefore ?? before.pendingTokensBefore ?? null,
        compactions: Math.max(count, before.pendingCompactions || 0),
        pendingCompaction: false,
        pendingTokensBefore: null,
        pendingCompactions: 0,
      };
      save(ctx, overduePing(ctx, current, { count, tokensBefore }));
      pending = instruction({ kind: "due", tokens: null, window, count, tokensBefore, labels: labelsFn() });
    }
  });

  pi.on("before_agent_start", async (_event, ctx) => {
    const current = state(ctx);
    const { tokens, window } = usageOf(ctx);
    const stats = compactionStats(branch(ctx));
    const tier = tierFor(tokens, window);
    let next = { ...current };
    if (tier === 0 && tokens !== null && !current.handoffDue) {
      next = { ...next, level: 0, pinged: false };
    }
    let kind = null;
    if (current.handoffDue || pending) kind = "due";
    else if (tier === 2) kind = "hard";
    else if (tier === 1 && current.level < 1) kind = "boundary";

    if (tier > (next.level || 0)) next.level = tier;
    if (tier === 0 && tokens !== null && current.handoffDue === false) next.pinged = false;
    pending = null;
    if (next.level !== current.level || next.pinged !== current.pinged || next.handoffDue !== current.handoffDue) save(ctx, next);
    if (!kind) return;
    const content = instruction({
      kind,
      tokens,
      window,
      count: Math.max(stats.count, current.compactions || 0),
      tokensBefore: current.tokensBefore ?? stats.tokensBefore,
      labels: labelsFn(),
    });
    return { message: { customType: STATE_TYPE, content, display: true } };
  });

  pi.on("turn_end", async (event, ctx) => {
    if (!event?.toolResults?.length) return;
    const { tokens, window } = usageOf(ctx);
    const tier = tierFor(tokens, window);
    const current = state(ctx);
    if (tier !== 2 && !current.handoffDue) return;
    if (current.midTurnNotified && current.midTurnTier === tier && current.midTurnDue === current.handoffDue) return;
    save(ctx, { ...current, midTurnNotified: true, midTurnTier: tier, midTurnDue: current.handoffDue, level: Math.max(current.level || 0, tier) });
    const kind = current.handoffDue ? "due" : "hard";
    const stats = compactionStats(branch(ctx));
    try {
      pi.sendMessage({
        customType: STATE_TYPE,
        content: instruction({ kind, tokens, window, count: stats.count, tokensBefore: current.tokensBefore ?? stats.tokensBefore, labels: labelsFn() }),
        display: true,
      }, { deliverAs: "steer" });
    } catch {
      // The next before_agent_start repeats the instruction.
    }
  });
}

export default function contextHandoff(pi) {
  if (process.env.ADE_PI_CONTEXT_HANDOFF === "0") return;
  createContextHandoff(pi);
}
