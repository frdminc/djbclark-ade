import assert from "node:assert/strict";
import { test } from "node:test";
import { DraftStore, FocusModel, NEEDS_VERIFIED_DEVICE, UNAVAILABLE, buildActionView, buildFleetView, cardKey, cardView, clampPreview, submitState } from "./view-model.mjs";

const card = (id, extra = {}) => ({
  store_id: "s1", question_id: id, host_server_id: "srv_bigmac", batch_key: "B1", kind: "decision", title: `Title ${id}`,
  keys: [{ key: "go", kind: "single_select", prompt: "Proceed?", allow_free_text: false, recommended_option_id: "yes", options: [{ id: "yes", label: "Yes" }, { id: "no", label: "No" }] }],
  context: null, context_hash: null, decision_revision: 1, record_version: 1, question_digest: "sha256:x", status: "open",
  origin_agent_id: "agent-a", owner_agent_id: "agent-a", owner_epoch: 1, held_ids: [], bound_action_banner: "This answer releases no action", authorizes: [],
  created_at: `2026-12-16T12:00:${id.slice(1).padStart(2, "0")}Z`, updated_at: "2026-12-16T12:10:00Z", answer: null, ...extra,
});

test("inert rendering: control and bidi characters are stripped from every producer string; clamping is preview-only", () => {
  const v = cardView(card("q1", { title: "Pay\u202e 0001 <script>alert(1)</script>\u0007", keys: [{ key: "go", kind: "single_select", prompt: "p\u200b", allow_free_text: false, options: [{ id: "a", label: "Yes\u202d", consequence: "c" }, { id: "b", label: "No" }] }] }));
  const serialized = JSON.stringify(v);
  const rendered = [v.title, v.keys[0].prompt, ...v.keys[0].options.map((o) => o.label)].join("\n");
  for (const ch of ["\u202e", "\u202d", "\u0007", "\u200b"]) {
    assert.ok(!rendered.includes(ch));
    assert.ok(!serialized.includes(ch));
  }
  assert.equal(v.title.includes("<script>"), true, "markup stays literal text: the screen renders plain <Text>, never HTML");
  const long = `${"x".repeat(200)}-TAIL-DIFFERS`;
  assert.ok(clampPreview(long).length <= 80);
  assert.equal(cardView(card("q2", { title: long })).title, long, "the decision-critical value is complete, only the preview is clamped");
});

test("no preselection: the recommendation is a badge, a draft starts empty, selection alone never submits", () => {
  const c = card("q1");
  const d = new DraftStore();
  assert.deepEqual(d.get(c).keys, {});
  assert.equal(cardView(c).keys[0].recommended_option_id, "yes");
  assert.equal(d.isComplete(c), false);
  assert.deepEqual(submitState(c, d, { attestationAvailable: true }), { enabled: false, reason: "Answer every key" });
  d.choose(c, "go", "yes");
  assert.equal(d.isComplete(c), true);
  assert.equal(submitState(c, d, { attestationAvailable: true }).enabled, true, "enabled only after an explicit choice; the click is still a separate Submit");
  assert.equal(submitState(c, d, { attestationAvailable: false }).reason, NEEDS_VERIFIED_DEVICE, "unattested clients are read-only");
  assert.equal(d.choose(c, "go", "bogus"), false);
});

test("multi-key: Submit stays disabled until every key is explicit; free text only where allowed", () => {
  const c = card("q1", { keys: [card("x").keys[0], { key: "why", kind: "free_text", prompt: "Why", allow_free_text: true, options: [] }, { key: "pick", kind: "multi_select", prompt: "m", allow_free_text: false, options: [{ id: "a", label: "A" }, { id: "b", label: "B" }] }] });
  const d = new DraftStore();
  d.choose(c, "go", "no");
  assert.equal(d.isComplete(c), false);
  d.setText(c, "why", "because");
  assert.equal(d.isComplete(c), false);
  d.choose(c, "pick", "a");
  d.choose(c, "pick", "b");
  assert.equal(d.isComplete(c), true);
  assert.equal(d.setText(c, "go", "nope"), false, "free text refused where the key does not allow it");
  assert.deepEqual(d.answersFor(c).answers.pick.selected, ["a", "b"]);
});

test("a revised context invalidates drafts: the new revision is a new key and the old draft is pruned", () => {
  const c1 = card("q1");
  const d = new DraftStore();
  d.choose(c1, "go", "yes");
  const c2 = { ...c1, decision_revision: 2 };
  assert.notEqual(cardKey(c1), cardKey(c2));
  assert.equal(d.prune([c2]), 1);
  assert.equal(d.isComplete(c2), false, "never carried over");
});

test("grouping and filtering are a view: every item stays its own card, nothing merges or de-duplicates by text", () => {
  const cards = [card("q1"), card("q2", { title: "Title q1" }), card("q3", { batch_key: "B2", kind: "informational" }), card("q4", { status: "answered", batch_key: null })];
  const flat = buildActionView(cards);
  assert.equal(flat.groups[0].cards.length, 4);
  assert.deepEqual(flat.groups[0].cards.map((c) => c.status), ["open", "open", "open", "answered"], "open first");
  const byBatch = buildActionView(cards, { groupBy: "batch" });
  assert.deepEqual(byBatch.groups.map((g) => g.cards.length).sort(), [1, 1, 2]);
  assert.equal(buildActionView(cards, { filter: { kind: "informational" } }).counts.open, 1);
});

test("focus is identity-bound: a withdrawn focused card clears focus, a successor never inherits it, a held key lands nowhere", () => {
  const f = new FocusModel();
  f.reconcile(["a", "b", "c"]);
  f.focus("b");
  assert.deepEqual(f.handleKey({ key: "1", targetKey: "b" }), { type: "select-option", key: "b", index: 0 });
  // the focused card withdraws; two new cards arrive at the same moment, one in its slot
  f.reconcile(["a", "n1", "n2", "c"]);
  assert.equal(f.focused, null);
  assert.equal(f.vanished, "b");
  assert.equal(f.handleKey({ key: "1", targetKey: "b" }), null, "the late key aimed at the old card does nothing");
  assert.equal(f.handleKey({ key: "1" }), null, "and nothing was focused for it to land on");
  f.focus("c");
  assert.equal(f.handleKey({ key: "1", targetKey: "b" }), null, "a stale target never acts on a different focused card");
  assert.equal(f.handleKey({ key: "2", repeat: true }), null, "key repeat is ignored");
});

test("keys are suppressed inside inputs, composition and dialogs, and no key ever submits", () => {
  const f = new FocusModel();
  f.reconcile(["a", "b"]);
  f.focus("a");
  for (const ctx of [{ inInput: true }, { composing: true }, { dialogOpen: true }]) assert.equal(f.handleKey({ key: "1" }, ctx), null);
  for (const key of ["Enter", " ", "s", "y", "1", "9", "r", "l", "j", "k"]) {
    const a = f.handleKey({ key });
    assert.ok(a === null || ["move", "select-option", "toggle-read", "snooze"].includes(a.type));
  }
});

// ---- F7: roster and queue stability fixture ----

const NOW = Date.parse("2026-12-16T12:00:00Z");
function fixtureAgents() {
  const agents = [];
  let n = 0;
  const mk = (extra = {}) => ({ host_server_id: "srv_bigmac", agent_id: `ag${String(++n).padStart(2, "0")}`, title: `agent ${n}`, status: "idle", ...extra });
  for (let i = 0; i < 4; i += 1) agents.push(mk({ status: "running", waiting_on: { kind: "operator", verified: true } })); // 1-4 operator blockers
  for (let i = 0; i < 10; i += 1) agents.push(mk({ status: "running", waiting_on: { kind: "ci", cause_key: "ci:pr-1234" } })); // 5-14 correlated waits
  for (let i = 0; i < 3; i += 1) agents.push(mk({ error: { source: "paseo:agent-error" } })); // 15-17 machine errors
  for (let i = 0; i < 4; i += 1) agents.push(mk({ stall: { source: "ade-subagent-stalls", since: "2026-12-16T11:00:00Z" } })); // 18-21 fresh stalls
  for (let i = 0; i < 2; i += 1) agents.push(mk({ stall: { since: "2026-12-16T11:00:00Z" } })); // 22-23 unsourced stalls: omitted
  for (let i = 0; i < 2; i += 1) agents.push(mk({ stall: { source: "ade-subagent-stalls", since: "2026-12-15T01:00:00Z" } })); // 24-25 stale stalls
  while (n < 30) agents.push(mk({ status: n % 2 ? "closed" : "idle" })); // 26-30 idle/closed
  agents.push({ host_server_id: "srv_bigmac", agent_id: "ag01", title: "agent 1", status: "running" }); // same agent from a second feed
  return agents;
}

test("F7: 30 agents, one primary bucket, independent Unread, each agent once, blockers apart from machine errors, unavailable not 0", () => {
  const unread = new Set(["srv_bigmac:ag01", "srv_bigmac:ag02", "srv_bigmac:ag05", "srv_bigmac:ag06", "srv_bigmac:ag15", "srv_bigmac:ag30"]);
  const v = buildFleetView({ agents: fixtureAgents(), feeds: { agents: { status: "ok" }, stalls: { status: "ok" }, questions: { status: "unavailable" } }, unread, now: NOW });
  assert.equal(v.counts.agents, 30, "31 rows from two feeds, each distinct agent counted once");
  assert.equal(v.buckets.needs_action.operator_blockers.length, 4);
  assert.equal(v.buckets.needs_action.machine_errors.length, 3 + 4, "errors and fresh sourced stalls, kept apart from operator blockers");
  assert.equal(v.counts.needs_action, 11);
  assert.deepEqual(v.causes, [{ cause_key: "ci:pr-1234", count: 10 }], "10 correlated waits collapse to one cause in the view");
  assert.equal(v.buckets.in_progress_waiting.length, 10 + 2, "10 CI waits + 2 stale stalls (flagged, not counted as Needs Action)");
  assert.ok(v.buckets.in_progress_waiting.filter((r) => r.stall_stale === true).length === 2);
  assert.equal(v.omitted.unsourced_stalls, 2);
  assert.equal(v.omitted.native_cards, true);
  assert.equal(v.counts.open_questions, UNAVAILABLE, "a missing feed is 'unavailable', never 0");
  const total = v.counts.operator_blockers + v.counts.machine_errors + v.counts.in_progress_waiting + v.counts.idle_closed;
  assert.equal(total, 30, "every agent is in exactly one primary bucket");
  // overlapping Needs Action + Unread: Unread is a separate flag
  const both = v.rows.filter((r) => r.unread && v.buckets.needs_action.operator_blockers.some((x) => x.key === r.key));
  assert.equal(both.length, 2);
  assert.equal(v.counts.unread, 6);
  // Action clears but Unread is retained
  const cleared = fixtureAgents().map((a) => (a.agent_id === "ag01" ? { ...a, waiting_on: null, status: "idle" } : a));
  const after = buildFleetView({ agents: cleared, feeds: { agents: { status: "ok" }, stalls: { status: "ok" }, questions: { status: "ok" } }, unread, now: NOW, openQuestions: 3 });
  assert.equal(after.counts.operator_blockers, 3);
  assert.equal(after.counts.unread, 6, "Unread survives Needs Action clearing");
  assert.equal(after.rows.find((r) => r.agent_id === "ag01").unread, true);
  assert.equal(after.counts.open_questions, 3);
});

test("F7: missing feeds never empty the roster and read 'unavailable', not zero", () => {
  const v = buildFleetView({ agents: fixtureAgents(), feeds: { agents: { status: "ok" } }, now: NOW });
  assert.equal(v.rows.length, 30);
  assert.equal(v.counts.machine_errors, UNAVAILABLE);
  assert.equal(v.counts.open_questions, UNAVAILABLE);
  const none = buildFleetView({ agents: [], feeds: {}, now: NOW });
  assert.equal(none.counts.agents, UNAVAILABLE);
  assert.equal(none.counts.needs_action, UNAVAILABLE);
  assert.equal(none.counts.unread, UNAVAILABLE);
});

test("F7: queue stability under simultaneous arrivals, a withdrawn focused card, an open draft and a held key", () => {
  const cards = Array.from({ length: 5 }, (_, i) => card(`q${i + 1}`));
  const drafts = new DraftStore();
  const focus = new FocusModel();
  const order = (cs) => buildActionView(cs).groups[0].cards.map((c) => c.key);
  focus.reconcile(order(cards));
  focus.focus(cardKey(cards[2]));
  drafts.choose(cards[3], "go", "no"); // an open draft on another card
  drafts.setGuidance(cards[3], "half-typed note");
  // q3 (focused) is withdrawn while 3 new cards and an unrelated settlement arrive in the same snapshot
  const next = [...cards.filter((c) => c.question_id !== "q3").map((c) => (c.question_id === "q1" ? { ...c, status: "answered" } : c)), card("q6"), card("q7"), card("q8")];
  const held = focus.handleKey({ key: "1", targetKey: cardKey(cards[2]) });
  assert.ok(held, "the key was valid when pressed");
  focus.reconcile(order(next));
  drafts.prune(next);
  assert.equal(focus.focused, null, "no focus jump to the successor");
  assert.equal(focus.handleKey({ key: "1", targetKey: cardKey(cards[2]), repeat: true }), null, "the held key's repeats land nowhere");
  assert.equal(focus.handleKey({ key: "2" }), null);
  assert.equal(drafts.get(cards[3]).keys.go.selected[0], "no", "the open draft on a surviving card is untouched by churn");
  assert.equal(drafts.get(cards[3]).guidance, "half-typed note");
  assert.equal(next.length, 7);
});
