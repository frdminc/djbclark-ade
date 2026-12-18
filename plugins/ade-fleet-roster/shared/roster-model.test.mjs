import assert from "node:assert/strict";
import test from "node:test";
import {
  BUCKETS,
  acceptStall,
  buildRoster,
  buildSections,
  countText,
  createSeenStore,
  normalizeAgent,
} from "./roster-model.mjs";

const NOW = Date.parse("2026-12-13T12:00:00Z");
const HOST = "srv_local";

function agent(id, overrides = {}) {
  return {
    id,
    provider: "claude",
    cwd: "/tmp/x",
    workspaceId: "wks_1",
    status: "idle",
    createdAt: "2026-12-13T10:00:00Z",
    updatedAt: "2026-12-13T10:00:00Z",
    title: `agent ${id}`,
    labels: {},
    archivedAt: null,
    pendingPermissions: [],
    ...overrides,
  };
}

function memorySeen(records) {
  const seen = createSeenStore(null);
  seen.observe(records.map((raw) => normalizeAgent(raw)));
  return seen;
}

function idsIn(roster, bucket) {
  return roster.buckets[bucket].map((view) => view.id).sort();
}

test("every agent is counted once, in exactly one primary bucket", () => {
  const raws = [
    agent("a-error", { status: "error" }),
    agent("b-running", { status: "running" }),
    agent("c-idle"),
    agent("d-closed", { status: "closed" }),
    agent("e-archived", { archivedAt: "2026-12-13T11:00:00Z", status: "error" }),
  ];
  const roster = buildRoster(raws, { seen: memorySeen(raws) });
  const all = BUCKETS.flatMap((bucket) => idsIn(roster, bucket));
  assert.equal(new Set(all).size, all.length, "no agent appears in two buckets");
  assert.equal(all.length, raws.length);
  assert.equal(roster.counts.total, 5);
  assert.equal(
    roster.counts.needs_action + roster.counts.in_progress + roster.counts.idle_closed,
    roster.counts.total,
  );
  assert.deepEqual(idsIn(roster, "needs_action"), ["a-error"]);
  assert.deepEqual(idsIn(roster, "in_progress"), ["b-running"]);
  assert.deepEqual(idsIn(roster, "idle_closed"), ["c-idle", "d-closed", "e-archived"]);
});

test("overlap fixture: Unread is a flag independent of the bucket and survives the action clearing", () => {
  const first = [
    agent("w1", { status: "running", labels: { "ade.report": "rev-1" } }),
    agent("w2", { labels: { "ade.report": "rev-1" } }),
  ];
  const seen = memorySeen(first); // baseline: nothing unread yet
  assert.equal(buildRoster(first, { seen }).counts.unread, 0);

  // w1 produces a new deliverable and errors; w2 produces one and stays idle.
  const second = [
    agent("w1", { status: "error", labels: { "ade.report": "rev-2" } }),
    agent("w2", { labels: { "ade.report": "rev-2" } }),
  ];
  seen.observe(second.map((raw) => normalizeAgent(raw)));
  const roster = buildRoster(second, { seen });
  assert.deepEqual(idsIn(roster, "needs_action"), ["w1"]);
  assert.deepEqual(idsIn(roster, "idle_closed"), ["w2"]);
  assert.deepEqual([...roster.unreadIds].sort(), ["w1", "w2"]);
  assert.equal(roster.counts.unread, 2);
  assert.equal(roster.counts.total, 2, "unread does not add a second count for the same agent");

  // The error clears: w1 moves bucket but is still unread until the viewer looks.
  const third = [agent("w1", { status: "idle", labels: { "ade.report": "rev-2" } }), second[1]];
  const afterClear = buildRoster(third, { seen });
  assert.deepEqual(idsIn(afterClear, "needs_action"), []);
  assert.ok(afterClear.unreadIds.has("w1"), "unread flag stays set when the action clears");

  seen.markSeen(normalizeAgent(third[0]));
  assert.ok(!buildRoster(third, { seen }).unreadIds.has("w1"));
});

test("a completed turn is not a deliverable", () => {
  const before = [agent("t1", { status: "running" })];
  const seen = memorySeen(before);
  const after = [
    agent("t1", {
      status: "idle",
      updatedAt: "2026-12-13T11:59:00Z",
      attentionReason: "finished",
      requiresAttention: true,
    }),
  ];
  seen.observe(after.map((raw) => normalizeAgent(raw)));
  const roster = buildRoster(after, { seen });
  assert.equal(roster.counts.unread, 0);
  assert.deepEqual(idsIn(roster, "idle_closed"), ["t1"]);
});

test("a new agent that already has a deliverable is unread; the first snapshot only baselines", () => {
  const storage = new Map();
  const fakeStorage = {
    getItem: (key) => storage.get(key) ?? null,
    setItem: (key, value) => storage.set(key, value),
  };
  const initial = [agent("old", { labels: { "ade.pr": "https://example.test/pr/1" } })];
  const seen = createSeenStore(fakeStorage);
  seen.observe(initial.map((raw) => normalizeAgent(raw)));
  assert.equal(buildRoster(initial, { seen }).counts.unread, 0);

  const next = [...initial, agent("new", { labels: { "ade.pr": "https://example.test/pr/2" } })];
  seen.observe(next.map((raw) => normalizeAgent(raw)));
  assert.deepEqual([...buildRoster(next, { seen }).unreadIds], ["new"]);

  // Persisted state survives a reload of the viewer.
  const reloaded = createSeenStore(fakeStorage);
  reloaded.observe(next.map((raw) => normalizeAgent(raw)));
  assert.deepEqual([...buildRoster(next, { seen: reloaded }).unreadIds], ["new"]);
});

test("native permission cards are not read: they never create Needs Action or a count", () => {
  const raws = [
    agent("p1", {
      pendingPermissions: [{ id: "perm-1", kind: "tool", name: "Bash", title: "run rm" }],
      attentionReason: "permission",
      requiresAttention: true,
    }),
  ];
  const roster = buildRoster(raws, { seen: memorySeen(raws) });
  assert.deepEqual(idsIn(roster, "needs_action"), []);
  assert.deepEqual(idsIn(roster, "idle_closed"), ["p1"]);
  assert.equal(roster.coverage.operatorBlockers, "unavailable");
  const serialized = JSON.stringify([...roster.records.values()]);
  assert.ok(!serialized.includes("perm-1") && !serialized.includes("run rm"));
});

test("stale stall fixture: stale, wrong-host and malformed stalls are not evidence", () => {
  const raws = [agent("s1", { status: "running" }), agent("s2"), agent("s3"), agent("s4")];
  const seen = memorySeen(raws);
  const feed = [
    { agentId: "s1", hostId: HOST, observedAt: "2026-12-13T11:30:00Z" }, // 30 min old
    { agentId: "s2", hostId: "srv_other", observedAt: "2026-12-13T11:59:30Z" }, // other host
    { agentId: "s3", observedAt: "2026-12-13T11:59:30Z" }, // not host-qualified
    { agentId: "../bad", hostId: HOST, observedAt: "2026-12-13T11:59:30Z" }, // malformed id
    null,
  ];
  const roster = buildRoster(raws, { seen, stalls: feed, hostId: HOST });
  assert.equal(roster.coverage.stalls, "available");
  assert.equal(roster.counts.stalls, 0);
  assert.equal(roster.stalls.staleIgnored, 5);
  assert.deepEqual(idsIn(roster, "needs_action"), []);

  const fresh = [{ agentId: "s4", hostId: HOST, observedAt: new Date(Date.now() - 1000).toISOString() }];
  const withFresh = buildRoster(raws, { seen, stalls: fresh, hostId: HOST });
  assert.deepEqual(idsIn(withFresh, "needs_action"), ["s4"]);
  assert.equal(withFresh.counts.stalls, 1);

  assert.equal(acceptStall(feed[0], { hostId: HOST, now: NOW }).reason, "stale");
  assert.equal(
    acceptStall({ agentId: "s1", hostId: HOST, observedAt: "2026-12-13T13:00:00Z" }, { hostId: HOST, now: NOW }).reason,
    "future",
  );
});

test("no stall feed means stalls are unavailable, not zero", () => {
  const raws = [agent("n1")];
  const roster = buildRoster(raws, { seen: memorySeen(raws) });
  assert.equal(roster.coverage.stalls, "unavailable");
  assert.equal(roster.counts.stalls, null);
  assert.equal(countText(roster.counts.stalls), "unavailable");
});

test("missing agent feed fixture: every count is unavailable, never zero or an empty roster", () => {
  for (const missing of [null, undefined]) {
    const roster = buildRoster(missing, {});
    assert.equal(roster.coverage.agents, "unavailable");
    for (const value of Object.values(roster.counts)) assert.equal(value, null);
    const sections = buildSections(roster);
    for (const section of sections) {
      assert.equal(section.count, null);
      assert.equal(countText(section.count), "unavailable");
    }
  }
  const empty = buildRoster([], { seen: memorySeen([]) });
  assert.equal(empty.coverage.agents, "available");
  assert.equal(empty.counts.total, 0, "an empty available feed is a real zero");
});

test("waiting: unknown wait reasons render literally as `unknown`", () => {
  const raws = [
    agent("w-label-ci", { labels: { "ade.wait": "ci" } }),
    agent("w-label-weird", { labels: { "ade.wait": "because reasons" } }),
    agent("parent"),
    agent("child", { status: "running", labels: { "paseo.parent-agent-id": "parent" } }),
  ];
  const roster = buildRoster(raws, { seen: memorySeen(raws) });
  const byId = new Map(roster.buckets.in_progress.map((view) => [view.id, view]));
  assert.equal(byId.get("w-label-ci").waitReason, "ci");
  assert.equal(byId.get("w-label-weird").waitReason, "unknown");
  assert.equal(byId.get("parent").waitReason, "unknown", "waiting on a child with no stated reason");
  assert.equal(byId.get("child").waiting, false);
});

test("an actionable child stays visible under a collapsed parent and is not double counted", () => {
  const raws = [
    agent("boss"),
    agent("kid-error", { status: "error", labels: { "paseo.parent-agent-id": "boss" } }),
    agent("kid-quiet", { labels: { "paseo.parent-agent-id": "boss" } }),
  ];
  const roster = buildRoster(raws, { seen: memorySeen(raws) });
  assert.equal(roster.counts.total, 3);
  const sections = buildSections(roster, { collapsedBuckets: new Set(["idle_closed"]) });
  const idle = sections.find((s) => s.bucket === "idle_closed");
  assert.equal(idle.collapsed, true);
  const rowIds = idle.rows.map((row) => `${row.glimpse ? "g:" : ""}${row.id}`);
  assert.ok(rowIds.includes("boss"), "parent row present");
  assert.ok(rowIds.includes("g:kid-error"), "actionable child glimpsed under the collapsed parent");
  assert.ok(!rowIds.some((id) => id.includes("kid-quiet")), "quiet child stays hidden");
  const action = sections.find((s) => s.bucket === "needs_action");
  assert.deepEqual(action.rows.map((row) => row.id), ["kid-error"]);
  assert.equal(action.count, 1);

  // Collapsing a parent (not the section) behaves the same.
  const expanded = buildSections(roster, {
    collapsedBuckets: new Set(),
    collapsedParents: new Set(["boss"]),
  }).find((s) => s.bucket === "idle_closed");
  const expandedIds = expanded.rows.map((row) => `${row.glimpse ? "g:" : ""}${row.id}`);
  assert.ok(expandedIds.includes("g:kid-error"));
  assert.ok(!expandedIds.includes("kid-quiet"));
});

test("long common prefix fixture: previews stay distinguishable instead of clamping identical", () => {
  const prefix = "ADE fleet roster implementation slice for the dashboard track ".repeat(5);
  const raws = [
    agent("11111111-aaaa", { title: `${prefix} alpha` }),
    agent("22222222-bbbb", { title: `${prefix} beta` }),
    agent("33333333-cccc", { title: `${prefix} gamma` }),
    agent("44444444-dddd", { title: `${prefix}` }),
    agent("55555555-eeee", { title: `${prefix}` }),
  ];
  const roster = buildRoster(raws, { seen: memorySeen(raws) });
  const rows = buildSections(roster, { collapsedBuckets: new Set() }).flatMap((section) => section.rows);
  const labels = rows.map((row) => row.label);
  assert.equal(new Set(labels).size, labels.length, "all displayed labels are unique");
  for (const text of labels) assert.ok(Array.from(text).length <= 100);
  const alpha = rows.find((row) => row.id === "11111111-aaaa");
  assert.ok(alpha.label.includes("alpha"), "the distinguishing tail survives the clamp");
  const dupes = rows.filter((row) => row.id.startsWith("44444444") || row.id.startsWith("55555555"));
  assert.ok(dupes[0].label.includes("[4444444") || dupes[0].label.includes("[5555555"), "identical titles get an id suffix");
});

test("jump targets are full sanitized ids, never preview text", () => {
  const raws = [agent("abc-123", { title: "x".repeat(500) })];
  const roster = buildRoster(raws, { seen: memorySeen(raws) });
  const row = buildSections(roster, { collapsedBuckets: new Set() })[2].rows[0];
  assert.equal(row.id, "abc-123");
  assert.ok(row.label.length < 200);
});

test("agents with unsafe ids are dropped and counted, hostile labels are inert", () => {
  const bidi = String.fromCodePoint(0x202e);
  const raws = [
    agent("../../etc/passwd"),
    agent("ok-1", {
      title: `evil${bidi}gnp.exe\nsecond line`,
      labels: { "ade.box": `LEAD${String.fromCodePoint(0)}${"y".repeat(500)}` },
    }),
    { id: 42 },
    null,
  ];
  const roster = buildRoster(raws, { seen: memorySeen([raws[1]]) });
  assert.equal(roster.dropped, 3);
  assert.equal(roster.counts.total, 1);
  const record = roster.records.get("ok-1");
  assert.ok(!record.title.includes(bidi) && !record.title.includes("\n"));
  assert.ok(record.box.length <= 48);
  assert.ok(!record.box.includes(String.fromCodePoint(0)));
});

test("refresh keeps order and keys stable when only volatile fields change", () => {
  const base = [agent("r1", { createdAt: "2026-12-13T09:00:00Z" }), agent("r2", { createdAt: "2026-12-13T09:30:00Z" })];
  const seen = memorySeen(base);
  const keysOf = (raws) =>
    buildSections(buildRoster(raws, { seen }), { collapsedBuckets: new Set() }).flatMap((s) => s.rows.map((r) => r.key));
  const before = keysOf(base);
  const touched = base.map((raw, index) => ({ ...raw, updatedAt: `2026-12-13T11:5${index}:00Z`, lastUserMessageAt: "x" }));
  assert.deepEqual(keysOf(touched), before);
});

test("a parent cycle does not lose agents", () => {
  const raws = [
    agent("cy-a", { labels: { "paseo.parent-agent-id": "cy-b" } }),
    agent("cy-b", { labels: { "paseo.parent-agent-id": "cy-a" } }),
  ];
  const roster = buildRoster(raws, { seen: memorySeen(raws) });
  const idle = buildSections(roster, { collapsedBuckets: new Set() }).find((s) => s.bucket === "idle_closed");
  assert.deepEqual(idle.rows.map((row) => row.id).sort(), ["cy-a", "cy-b"]);
});

test("glimpse rows never duplicate an agent already rendered in its section", () => {
  // G (running) > C (closed) > K (running, unread): K is a root of In Progress and must not also be a glimpse.
  const base = [
    agent("g", { status: "running" }),
    agent("c", { status: "closed", labels: { "paseo.parent-agent-id": "g" } }),
    agent("k", { status: "running", labels: { "paseo.parent-agent-id": "c", "ade.report": "r1" } }),
  ];
  const seen = memorySeen(base);
  const changed = base.map((raw) => (raw.id === "k" ? { ...raw, labels: { ...raw.labels, "ade.report": "r2" } } : raw));
  seen.observe(changed.map((raw) => normalizeAgent(raw)));
  const roster = buildRoster(changed, { seen });
  assert.ok(roster.unreadIds.has("k"));
  const inProgress = buildSections(roster, { collapsedBuckets: new Set() }).find((s) => s.bucket === "in_progress");
  const occurrences = inProgress.rows.filter((row) => row.id === "k");
  assert.equal(occurrences.length, 1, "k appears once in its own section");
  assert.equal(occurrences[0].glimpse, false);
});

test("a collapsed section still shows an unread root, and nesting deeper than the indent cap keeps its rows", () => {
  const base = [agent("u1", { labels: { "ade.report": "r1" } })];
  const seen = memorySeen(base);
  const changed = [agent("u1", { labels: { "ade.report": "r2" } })];
  seen.observe(changed.map((raw) => normalizeAgent(raw)));
  const roster = buildRoster(changed, { seen });
  const idle = buildSections(roster, { collapsedBuckets: new Set(["idle_closed"]) }).find((s) => s.bucket === "idle_closed");
  assert.deepEqual(idle.rows.map((row) => row.id), ["u1"]);

  const chain = Array.from({ length: 9 }, (_, i) =>
    agent(`d${i}`, i === 0 ? {} : { labels: { "paseo.parent-agent-id": `d${i - 1}` } }),
  );
  const deep = buildRoster(chain, { seen: memorySeen(chain) });
  const rows = buildSections(deep, { collapsedBuckets: new Set() }).find((s) => s.bucket === "idle_closed").rows;
  assert.equal(rows.length, 9, "no agent is lost to nesting depth");
  assert.ok(Math.max(...rows.map((row) => row.depth)) <= 5, "indent is capped");
});

test("agents beyond the display cap are reported, not silently dropped", () => {
  const many = Array.from({ length: 2005 }, (_, i) => agent(`m${i}`));
  const roster = buildRoster(many, { seen: memorySeen(many.slice(0, 5)) });
  assert.equal(roster.counts.total, 2000);
  assert.equal(roster.truncated, 5);
});

test("invisible and blank characters cannot make two titles look identical without an id suffix", () => {
  const soft = String.fromCodePoint(0x00ad);
  const filler = String.fromCodePoint(0x3164);
  const lone = String.fromCharCode(0xd800);
  const raws = [agent("v1-aaaa", { title: `same${soft}` }), agent("v2-bbbb", { title: `same${filler}${lone}` })];
  const roster = buildRoster(raws, { seen: memorySeen(raws) });
  assert.equal(roster.records.get("v1-aaaa").title, "same");
  assert.equal(roster.records.get("v2-bbbb").title, "same");
  const labels = buildSections(roster, { collapsedBuckets: new Set() }).flatMap((s) => s.rows.map((r) => r.label));
  assert.equal(new Set(labels).size, 2, "identical after stripping, so the id suffix tells them apart");
});

test("rows carry actionKind so styling never depends on label text", () => {
  const raws = [agent("e1", { status: "error" }), agent("healthy", { labels: { "ade.box": "error-triage" } })];
  const roster = buildRoster(raws, { seen: memorySeen(raws) });
  const rows = buildSections(roster, { collapsedBuckets: new Set() }).flatMap((s) => s.rows);
  assert.equal(rows.find((r) => r.id === "e1").actionKind, "error");
  assert.equal(rows.find((r) => r.id === "healthy").actionKind, null);
});

test("only an explicit positive ade.retired label marks an agent retired", () => {
  for (const value of ["1", "true", "yes", " TRUE ", true, 1]) {
    assert.equal(normalizeAgent(agent("r", { labels: { "ade.retired": value } })).retired, true, String(value));
  }
  for (const value of ["0", "false", "no", "", "retired-to-x"]) {
    assert.equal(normalizeAgent(agent("r", { labels: { "ade.retired": value } })).retired, false, String(value));
  }
  assert.equal(normalizeAgent(agent("r", { labels: { "ade.retired_to": "x" } })).retired, false);
  // A cleared retirement does not hide a running agent in Idle / Closed.
  const raws = [agent("run", { status: "running", labels: { "ade.retired": "0" } })];
  assert.deepEqual(idsIn(buildRoster(raws, { seen: memorySeen(raws) }), "in_progress"), ["run"]);
});
