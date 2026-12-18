import assert from "node:assert/strict";
import test from "node:test";
import { startFleetFeed } from "./feed-core.mjs";

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const agent = (id) => ({ id, labels: {}, status: "idle" });
const entry = (id) => ({ agent: agent(id), project: null });

/** A fake `paseo` that records subscription lifecycle. Timers run only when `flush()` is called. */
function fakePaseo({ firstList, laterPages = [], workspaces = { entries: [] } }) {
  const calls = { released: 0, unsubscribed: 0, lists: [] };
  let handler = null;
  const paseo = {
    agents: {
      subscribe(fn) {
        handler = fn;
        return () => {
          calls.unsubscribed += 1;
        };
      },
      async list(options) {
        calls.lists.push(options);
        if (options.subscribe) return firstList();
        const next = laterPages.shift();
        if (!next) throw new Error("no more pages");
        if (next instanceof Error) throw next;
        return next;
      },
    },
    workspaces: { list: async () => workspaces },
  };
  return { paseo, calls, emit: (update) => handler?.(update) };
}

function harness() {
  const states = [];
  const timers = [];
  return {
    states,
    options: {
      onState: (state) => states.push(state),
      setTimer: (fn) => {
        timers.push(fn);
        return timers.length;
      },
      clearTimer: () => {},
    },
    flush() {
      while (timers.length) timers.shift()();
    },
    pendingTimers: () => timers.length,
  };
}

const tick = () => new Promise((resolve) => setImmediate(resolve));

function firstPage(ids, { hasMore = false, nextCursor = null } = {}, released = { count: 0 }) {
  return {
    entries: ids.map(entry),
    pageInfo: { hasMore, nextCursor, prevCursor: null },
    subscription: {
      release: async () => {
        released.count += 1;
      },
    },
  };
}

test("a live update during paging does not publish a partial list as ready", async () => {
  const gate = deferred();
  const released = { count: 0 };
  const { paseo, emit } = fakePaseo({
    firstList: async () => firstPage(["a1"], { hasMore: true, nextCursor: "c1" }, released),
    laterPages: [gate.promise],
  });
  const h = harness();
  const stop = startFleetFeed(paseo, h.options);
  await tick();
  emit({ kind: "upsert", agent: agent("live-1") }); // lands after page 1, before page 2
  await tick();
  assert.equal(h.pendingTimers(), 0, "nothing scheduled until the initial load finishes");
  h.flush();
  assert.deepEqual(h.states, [], "no ready state yet");

  gate.resolve({ entries: [entry("a2")], pageInfo: { hasMore: false, nextCursor: null, prevCursor: null } });
  await tick();
  await tick();
  h.flush();
  const last = h.states.at(-1);
  assert.equal(last.status, "ready");
  assert.deepEqual(last.agents.map((a) => a.id).sort(), ["a1", "a2", "live-1"]);
  assert.equal(last.partial, false);
  stop();
});

test("stopping while the first list call is pending releases the subscription once it resolves", async () => {
  const gate = deferred();
  const released = { count: 0 };
  const { paseo, calls } = fakePaseo({ firstList: () => gate.promise });
  const h = harness();
  const stop = startFleetFeed(paseo, h.options);
  await tick();
  stop();
  assert.equal(calls.unsubscribed, 1, "the live listener is removed immediately");
  gate.resolve(firstPage(["a1"], {}, released));
  await tick();
  await tick();
  assert.equal(released.count, 1, "the daemon-side subscription is released, not leaked");
  assert.deepEqual(h.states, []);
  stop(); // idempotent
  assert.equal(calls.unsubscribed, 1);
});

test("stopping after a normal load releases exactly once", async () => {
  const released = { count: 0 };
  const { paseo, calls } = fakePaseo({ firstList: async () => firstPage(["a1"], {}, released) });
  const h = harness();
  const stop = startFleetFeed(paseo, h.options);
  await tick();
  await tick();
  h.flush();
  assert.equal(h.states.at(-1).status, "ready");
  stop();
  stop();
  await tick();
  assert.equal(released.count, 1);
  assert.equal(calls.unsubscribed, 1);
});

test("a failed later page keeps what loaded and says partial", async () => {
  const { paseo } = fakePaseo({
    firstList: async () => firstPage(["a1"], { hasMore: true, nextCursor: "c1" }),
    laterPages: [new Error("page 2 failed")],
  });
  const h = harness();
  const stop = startFleetFeed(paseo, h.options);
  await tick();
  await tick();
  h.flush();
  const last = h.states.at(-1);
  assert.equal(last.status, "ready");
  assert.equal(last.partial, true);
  assert.deepEqual(last.agents.map((a) => a.id), ["a1"]);
  stop();
});

test("a failed feed is an error state with null agents, never an empty roster", async () => {
  const { paseo, calls } = fakePaseo({
    firstList: async () => {
      throw new Error("daemon unreachable");
    },
  });
  const h = harness();
  const stop = startFleetFeed(paseo, h.options);
  await tick();
  await tick();
  const last = h.states.at(-1);
  assert.equal(last.status, "error");
  assert.equal(last.agents, null);
  assert.match(last.error, /unreachable/);
  stop();
  assert.equal(calls.unsubscribed, 1);
});

test("removals and upserts coalesce into one published state", async () => {
  const { paseo, emit } = fakePaseo({ firstList: async () => firstPage(["a1", "a2"]) });
  const h = harness();
  const stop = startFleetFeed(paseo, h.options);
  await tick();
  await tick();
  h.flush();
  const before = h.states.length;
  emit({ kind: "remove", agentId: "a1" });
  emit({ kind: "upsert", agent: agent("a3") });
  assert.equal(h.pendingTimers(), 1, "one coalesced publish for two updates");
  h.flush();
  assert.equal(h.states.length, before + 1);
  assert.deepEqual(h.states.at(-1).agents.map((a) => a.id).sort(), ["a2", "a3"]);
  stop();
});

test("a snapshot page does not overwrite a newer live update or resurrect a live removal", async () => {
  const gate = deferred();
  const { paseo, emit } = fakePaseo({
    firstList: async () => firstPage(["a1"], { hasMore: true, nextCursor: "c1" }),
    laterPages: [gate.promise],
  });
  const h = harness();
  const stop = startFleetFeed(paseo, h.options);
  await tick();
  emit({ kind: "upsert", agent: { id: "a2", labels: {}, status: "running" } }); // newer than the pending page
  emit({ kind: "remove", agentId: "a3" }); // removed while the page that lists it is in flight
  await tick();
  gate.resolve({
    entries: [
      { agent: { id: "a2", labels: {}, status: "idle" }, project: null }, // stale snapshot of a2
      entry("a3"), // stale snapshot of the removed agent
    ],
    pageInfo: { hasMore: false, nextCursor: null, prevCursor: null },
  });
  await tick();
  await tick();
  h.flush();
  const last = h.states.at(-1);
  assert.equal(last.status, "ready");
  assert.deepEqual(last.agents.map((a) => a.id).sort(), ["a1", "a2"], "a3 stays removed");
  assert.equal(last.agents.find((a) => a.id === "a2").status, "running", "the live state wins");
  stop();
});
