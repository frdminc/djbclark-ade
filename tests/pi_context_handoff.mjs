import assert from "node:assert/strict";
import test from "node:test";
import {
  compactionNeedsHandoff,
  createContextHandoff,
  instruction,
  tierFor,
} from "../pi-extensions/context-handoff/index.mjs";

function harness({ tokens = 10_000, window = 200_000, entries = [], labels = {} } = {}) {
  const handlers = new Map();
  const appended = [];
  const sent = [];
  const pings = [];
  const pi = {
    on(name, fn) { handlers.set(name, fn); },
    appendEntry(type, data) { appended.push({ type: "custom", customType: type, data }); },
    sendMessage(message, options) { sent.push({ message, options }); },
  };
  const state = { tokens, window, entries };
  const ctx = {
    getContextUsage: () => ({ tokens: state.tokens, contextWindow: state.window, percent: null }),
    model: { contextWindow: state.window },
    sessionManager: {
      getSessionId: () => "session-1",
      getBranch: () => [...state.entries, ...appended],
    },
  };
  createContextHandoff(pi, { ping: text => pings.push(text), labels: () => labels });
  return { handlers, appended, sent, pings, state, ctx };
}

test("tiers follow the active model window", () => {
  assert.equal(tierFor(149_999, 200_000), 0);
  assert.equal(tierFor(150_000, 200_000), 1);
  assert.equal(tierFor(180_000, 200_000), 2);
  assert.equal(tierFor(null, 200_000), 0);
});

test("overflow, repeated compaction, and oversized tokensBefore require a handoff", () => {
  assert.equal(compactionNeedsHandoff({ reason: "overflow", count: 1, tokensBefore: 10, window: 200_000 }), true);
  assert.equal(compactionNeedsHandoff({ reason: "threshold", count: 2, tokensBefore: 10, window: 200_000 }), true);
  assert.equal(compactionNeedsHandoff({ reason: "threshold", count: 1, tokensBefore: 463_138, window: 200_000 }), true);
  assert.equal(compactionNeedsHandoff({ reason: "threshold", count: 1, tokensBefore: 150_000, window: 200_000 }), false);
});

test("boundary tier asks for a handoff once and hard tier repeats it", async () => {
  const h = harness({ tokens: 160_000 });
  const first = await h.handlers.get("before_agent_start")({}, h.ctx);
  assert.match(first.message.content, /boundary tier/);
  assert.match(first.message.content, /\/self-handoff/);
  const second = await h.handlers.get("before_agent_start")({}, h.ctx);
  assert.equal(second, undefined);
  h.state.tokens = 190_000;
  const hard = await h.handlers.get("before_agent_start")({}, h.ctx);
  assert.match(hard.message.content, /hard tier/);
  const again = await h.handlers.get("before_agent_start")({}, h.ctx);
  assert.match(again.message.content, /hard tier/);
});

test("overflow compaction records handoff_due, pings once, and injects on the next turn", async () => {
  const h = harness({ tokens: null, labels: { "ade.role": "load-watch-mac" } });
  const result = await h.handlers.get("session_before_compact")(
    { reason: "overflow", preparation: { tokensBefore: 912_097 } }, h.ctx,
  );
  assert.equal(result, undefined);
  await h.handlers.get("session_compact")(
    { reason: "overflow", compactionEntry: { tokensBefore: 912_097 } }, h.ctx,
  );
  assert.equal(h.pings.length, 1);
  assert.match(h.pings[0], /load-watch-mac/);
  assert.ok(h.appended.some(entry => entry.data.handoffDue === true));
  const next = await h.handlers.get("before_agent_start")({}, h.ctx);
  assert.match(next.message.content, /overdue after Pi compaction/);
  assert.match(next.message.content, /standing role load-watch-mac/);
  assert.match(next.message.content, /912097 tokens before compaction/);
});

test("a second compaction marks the handoff due even without overflow", async () => {
  const h = harness({
    entries: [
      { type: "compaction", id: "a", tokensBefore: 120_000 },
      { type: "compaction", id: "b", parentId: "a", tokensBefore: 130_000 },
    ],
  });
  await h.handlers.get("session_compact")(
    { reason: "threshold", compactionEntry: { tokensBefore: 130_000 } }, h.ctx,
  );
  const next = await h.handlers.get("before_agent_start")({}, h.ctx);
  assert.match(next.message.content, /compacted 2 times/);
  assert.equal(h.pings.length, 1);
});

test("a cancelled or failed compaction does not leave an overdue handoff", async () => {
  const h = harness({ tokens: 10_000 });
  await h.handlers.get("session_before_compact")(
    { reason: "overflow", preparation: { tokensBefore: 912_097 } }, h.ctx,
  );
  assert.equal(h.pings.length, 0);
  assert.ok(h.appended.every(entry => entry.data.handoffDue !== true));
  await h.handlers.get("session_compact_failed")({ reason: "overflow", aborted: true }, h.ctx);
  const next = await h.handlers.get("before_agent_start")({}, h.ctx);
  assert.equal(next, undefined);
  assert.equal(h.pings.length, 0);
  assert.equal(h.appended.at(-1).data.pendingCompaction, false);
});

test("a successful compaction after the attempt still marks the handoff due", async () => {
  const h = harness({ tokens: 10_000 });
  await h.handlers.get("session_before_compact")(
    { reason: "overflow", preparation: { tokensBefore: 912_097 } }, h.ctx,
  );
  h.state.entries.push({ type: "compaction", id: "c1", tokensBefore: 912_097 });
  await h.handlers.get("session_compact")(
    { reason: "overflow", compactionEntry: { tokensBefore: 912_097 } }, h.ctx,
  );
  assert.equal(h.pings.length, 1);
  const next = await h.handlers.get("before_agent_start")({}, h.ctx);
  assert.match(next.message.content, /overdue after Pi compaction/);
});

test("a dispatched worker is told to notify its lead", () => {
  const text = instruction({
    kind: "hard", tokens: 190_000, window: 200_000, count: 0, tokensBefore: null,
    labels: { "ade.lead": "62c08694-cea9-41ca-b694-e4ef8cff0eb9" },
  });
  assert.match(text, /Tell lead 62c08694-cea9-41ca-b694-e4ef8cff0eb9/);
});

test("hard tier during tool use steers one reminder", async () => {
  const h = harness({ tokens: 195_000 });
  await h.handlers.get("turn_end")({ toolResults: [{}] }, h.ctx);
  await h.handlers.get("turn_end")({ toolResults: [{}] }, h.ctx);
  assert.equal(h.sent.length, 1);
  assert.equal(h.sent[0].options.deliverAs, "steer");
});
