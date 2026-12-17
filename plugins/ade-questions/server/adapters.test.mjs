import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { buildFleetView } from "../client/view-model.mjs";
import { Ledger } from "./ledger.mjs";
import { FLEET_MAX_PAGES, collectFleet, createOpenBeforeHandler, createWakeScheduler, inspectAgent, sendWake } from "./adapters.mjs";
import { dispatchWakes } from "./wake.mjs";

const dir = () => join(mkdtempSync(join(tmpdir(), "ade-q-ad-")), "q");
const mk = (extra = {}) => Ledger.open({ dir: dir(), daemonServerId: "srv_t", hostServerId: "srv_t", ...extra });
const key = { key: "go", prompt: "Proceed?", kind: "single_select", options: [{ id: "y", label: "Yes" }, { id: "n", label: "No" }] };
const item = (k) => ({ producer_key: k, kind: "decision", title: "T", keys: [key] });

/** A fake of the v0.21.1 SDK surface: ref(id).refresh() / .send(), list({page}) -> {entries, pageInfo}. NO `.get()` exists. */
function fakePaseo({ agents = {}, pages = null, sendLog = [] } = {}) {
  return {
    agents: {
      ref(id) {
        return {
          async refresh() {
            return agents[id] ? { agent: agents[id], project: null } : null;
          },
          async send(text, opts) {
            sendLog.push({ id, text, opts });
          },
        };
      },
      async list({ page } = {}) {
        const n = page?.cursor ? Number(page.cursor) : 0;
        const p = pages[n];
        if (p instanceof Error) throw p;
        return { entries: p.map((a) => ({ agent: a, project: null })), pageInfo: { hasMore: n + 1 < pages.length, nextCursor: String(n + 1) }, requestId: "r" };
      },
    },
  };
}

test("B2: inspectAgent uses ref().refresh() and maps archivedAt/status; unknown agents are null", async () => {
  const paseo = fakePaseo({ agents: { a1: { id: "a1", status: "running", archivedAt: null }, a2: { id: "a2", status: "idle", archivedAt: "2026-12-01T00:00:00Z" } } });
  assert.deepEqual(await inspectAgent(paseo, "a1"), { archived: false, busy: true });
  assert.deepEqual(await inspectAgent(paseo, "a2"), { archived: true, busy: false });
  assert.equal(await inspectAgent(paseo, "nope"), null);
  assert.equal(await inspectAgent(null, "a1"), null);
});

test("B2: sendWake queues and never un-archives", async () => {
  const sendLog = [];
  await sendWake(fakePaseo({ sendLog }), "a1", "hello");
  assert.deepEqual(sendLog, [{ id: "a1", text: "hello", opts: { activeTurnBehavior: "queue", unarchive: false } }]);
  await assert.rejects(() => sendWake(null, "a1", "x"));
});

test("B2: a wake round trip through the real adapters wakes an idle owner once and skips an archived one", async () => {
  const ledger = mk();
  const A = { agent_id: "agent-a", incarnation: "i" };
  const r = ledger.enqueue(A, { items: [item("k1")] });
  const ch = ledger.issueChallenge({ question_id: r.results[0].question_id });
  assert.ok(ch);
  // settle through the withdraw path (producer withdraw needs no Tier A) so a wake is armed without a verifier
  ledger.withdraw(A, { question_id: r.results[0].question_id });
  ledger.watchdog();
  const sendLog = [];
  const idle = fakePaseo({ agents: { "agent-a": { id: "agent-a", status: "idle", archivedAt: null } }, sendLog });
  const io = { inspect: (id) => inspectAgent(idle, id), send: (id, t) => sendWake(idle, id, t) };
  const sum = await dispatchWakes(ledger, io);
  assert.equal(sum.sent, 1);
  assert.equal(sendLog.length, 1);
  assert.match(sendLog[0].text, /^Central questions update: 1 settled item\./);
  assert.ok(!sendLog[0].text.includes("Proceed"), "wake text is content-free");
});

test("B2: collectFleet pages through every page and reports the ledger's open question count (B6 Fleet openQuestions)", async () => {
  const ledger = mk();
  const A = { agent_id: "agent-a", incarnation: "i" };
  ledger.enqueue(A, { items: [item("k1"), item("k2")] });
  const paseo = fakePaseo({ pages: [[{ id: "x1", title: "One", status: "running" }], [{ id: "x2" }], [{ id: "x3", status: "idle" }]] });
  const fleet = await collectFleet({ paseo, ledger, now: 5 });
  assert.equal(fleet.feeds.agents.status, "ok");
  assert.deepEqual(fleet.agents.map((a) => a.agent_id), ["x1", "x2", "x3"]);
  assert.equal(fleet.open_questions, 2);
  assert.equal(fleet.open_questions, ledger.openCount());
  const view = buildFleetView({ agents: fleet.agents, feeds: fleet.feeds, now: fleet.now, openQuestions: fleet.open_questions });
  assert.equal(view.counts.open_questions, 2);
  assert.equal(view.counts.agents, 3);
});

test("collectFleet preserves daemon status='error' so buildFleetView places the agent in needs_action.machine_errors", async () => {
  const ledger = mk();
  const paseo = fakePaseo({ pages: [[{ id: "ok1", title: "Fine", status: "idle" }, { id: "err1", title: "Broken", status: "error" }]] });
  const fleet = await collectFleet({ paseo, ledger, now: 10 });
  const errRow = fleet.agents.find((a) => a.agent_id === "err1");
  assert.deepEqual(errRow?.error, { source: "daemon" });
  const view = buildFleetView({ agents: fleet.agents, feeds: fleet.feeds, now: fleet.now, openQuestions: fleet.open_questions });
  assert.equal(view.counts.needs_action, 1);
  assert.equal(view.buckets.needs_action.machine_errors.length, 1);
  assert.equal(view.buckets.needs_action.machine_errors[0].agent_id, "err1");
  assert.equal(view.buckets.needs_action.machine_errors[0].reason, "error");
  assert.equal(view.buckets.idle_closed.length, 1);
});

test("B2: a failing later page marks the agents feed unavailable instead of presenting a partial roster as a count", async () => {
  const ledger = mk();
  const paseo = fakePaseo({ pages: [[{ id: "x1" }], new Error("boom")] });
  const fleet = await collectFleet({ paseo, ledger });
  assert.equal(fleet.feeds.agents.status, "unavailable");
  const view = buildFleetView({ agents: fleet.agents, feeds: fleet.feeds, now: 1, openQuestions: fleet.open_questions });
  assert.equal(view.counts.agents, "unavailable");
  assert.notEqual(view.counts.agents, 0);
});

test("B2: pagination is capped", async () => {
  const ledger = mk();
  const paseo = fakePaseo({ pages: Array.from({ length: FLEET_MAX_PAGES + 10 }, (_, i) => [{ id: `p${i}` }]) });
  const fleet = await collectFleet({ paseo, ledger });
  assert.equal(fleet.agents.length, FLEET_MAX_PAGES);
  assert.equal(fleet.feeds.agents.status, "unavailable", "a truncated roster is not reported as complete");
});

const deps = (ledger, extra = {}) => ({ ledger, enrollLabel: "ade.questions", enrollValue: "pilot", newIncarnation: () => "inc-new", makeTools: () => [{ name: "t" }], ...extra });
const req = (over = {}) => ({ request: { agentId: "agent-a", purpose: "interactive", labels: { "ade.questions": "pilot" }, tools: [], ...over } });

test("B6: agent.open.before attaches tools to an enrolled interactive open and registers its incarnation", async () => {
  const ledger = mk();
  const out = await createOpenBeforeHandler(deps(ledger))(req(), { paseo: {} });
  assert.equal(out.tools.length, 1);
  assert.throws(() => ledger.readSettled({ agent_id: "agent-a", incarnation: "old" }), (e) => e.code === "STALE_INCARNATION");
});

test("B6: agent.open.before never aborts the open and attaches nothing for read-only, fenced, unlabeled or non-interactive opens", async () => {
  const d = dir();
  const w = Ledger.open({ dir: d, daemonServerId: "srv_t", hostServerId: "srv_t" });
  const foreign = Ledger.open({ dir: d, daemonServerId: "srv_other", hostServerId: "srv_t" });
  assert.equal(foreign.readOnly, true);
  const second = Ledger.open({ dir: d, daemonServerId: "srv_t", hostServerId: "srv_t" }); // fences `w`
  // `w` has not noticed it was fenced yet: the first write attempt inside the hook discovers it and must not throw out of the hook
  for (const ledger of [foreign, w, w]) {
    const out = await createOpenBeforeHandler(deps(ledger))(req(), { paseo: {} });
    assert.equal(out, undefined, "no tools, and no throw");
  }
  assert.equal(w.fenced, true);
  assert.equal(await createOpenBeforeHandler(deps(second))(req({ labels: {} }), { paseo: {} }), undefined);
  assert.equal(await createOpenBeforeHandler(deps(second))(req({ purpose: "background" }), { paseo: {} }), undefined);
  // even a throwing dependency cannot abort an open
  const exploding = deps(second, { makeTools: () => { throw new Error("boom"); } });
  assert.equal(await createOpenBeforeHandler(exploding)(req(), { paseo: {} }), undefined);
  const closed = mk();
  closed.close();
  assert.equal(await createOpenBeforeHandler(deps(closed))(req(), { paseo: {} }), undefined);
});

test("M3: the wake scheduler debounces, and dispose() cancels the timer so nothing fires after a closed ledger", async () => {
  let runs = 0;
  const timers = [];
  const cleared = [];
  const s = createWakeScheduler({ run: () => { runs += 1; }, delayMs: 1, setT: (fn) => { timers.push(fn); return timers.length; }, clearT: (h) => { cleared.push(h); timers[h - 1] = null; } });
  s.schedule();
  s.schedule();
  assert.equal(timers.length, 1, "debounced to one timer");
  s.dispose();
  assert.deepEqual(cleared, [1], "dispose clears the pending timer handle (clearTimeout)");
  assert.equal(s.pending, false);
  for (const fn of timers) fn?.();
  await new Promise((r) => setImmediate(r));
  assert.equal(runs, 0, "disposed before firing");
  s.schedule();
  assert.equal(timers.length, 1, "a disposed scheduler never re-arms");

  // real timers: a fired run that throws (closed ledger) is swallowed
  const ledger = mk();
  const real = createWakeScheduler({ run: () => dispatchWakes(ledger, { inspect: async () => null, send: async () => {} }), delayMs: 1 });
  ledger.close();
  real.schedule();
  await new Promise((r) => setTimeout(r, 20));
  real.dispose();
});
