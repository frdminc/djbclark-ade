import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { Ledger } from "./ledger.mjs";
import { TOOL_NAMES, enqueueExecutor, readSettledExecutor } from "./tools.mjs";

const mk = () => Ledger.open({ dir: join(mkdtempSync(join(tmpdir(), "ade-q-t-")), "q"), daemonServerId: "srv_t" });
const key = { key: "go", prompt: "Proceed?", kind: "single_select", options: [{ id: "y", label: "Yes" }, { id: "n", label: "No" }] };
const item = (k) => ({ producer_key: k, kind: "decision", title: "T", keys: [key] });

test("tool names satisfy the SDK name rule and the plan's C8 names", () => {
  for (const n of Object.values(TOOL_NAMES)) assert.match(n, /^[a-z][a-z0-9_]*$/);
  assert.equal(TOOL_NAMES.read, "ade_questions_read_settled");
  assert.equal(TOOL_NAMES.ack, "ade_questions_ack_settled");
});

test("producer identity comes from trusted tool context; an agent_id in the payload is ignored", () => {
  const ledger = mk();
  const ctx = { agent: { id: "agent-real" } };
  const producerOf = (c) => ({ agent_id: c.agent.id, incarnation: "i1" });
  const enqueue = enqueueExecutor(ledger, producerOf);
  const res = enqueue({ items: [{ ...item("k1"), agent_id: "agent-victim", producer_lineage: "agent-victim" }] }, ctx);
  assert.equal(res.structuredContent.results[0].status, "rejected", "an unknown identity field is refused, never trusted");
  const ok = enqueue({ items: [item("k1")] }, ctx);
  assert.equal(ok.structuredContent.results[0].status, "created");
  assert.equal(ledger.rows("select source_agent_id, owner_lineage from questions")[0].source_agent_id, "agent-real");
  assert.match(ok.text, /^queued 1 of 1/);
  assert.ok(!ok.text.includes("Proceed"));
});

test("errors come back as compact codes, never as stack traces or content", () => {
  const ledger = mk();
  const ctx = { agent: { id: "agent-x" } };
  const read = readSettledExecutor(ledger, (c) => ({ agent_id: c.agent.id, incarnation: "i1" }));
  assert.deepEqual(read({}, ctx), { isError: true, text: "NOT_OWNER", structuredContent: { ok: false, code: "NOT_OWNER" } });
  const bad = enqueueExecutor(ledger, (c) => ({ agent_id: c.agent.id, incarnation: "i1" }))({ items: [] }, ctx);
  assert.equal(bad.isError, true);
  assert.equal(bad.structuredContent.code, "INVALID_ENVELOPE");
});
