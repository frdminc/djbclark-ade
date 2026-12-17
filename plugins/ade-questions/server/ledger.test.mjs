import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { CODES, QuestionsError } from "../shared/contract.mjs";
import { createEd25519Verifier, signSubmitEnvelope, failClosedVerifier } from "./attestation.mjs";
import { Ledger } from "./ledger.mjs";
import { dispatchWakes } from "./wake.mjs";

const HOST = "srv_bigmac";
const DAEMON = "srv_bigmac";

function tmp() {
  return join(mkdtempSync(join(tmpdir(), "ade-q-")), "ade-questions");
}
let tick = 0;
const clock = () => new Date(Date.UTC(2026, 11, 16, 12, 0, tick++)).toISOString();
function open(dir = tmp(), extra = {}) {
  return { dir, ledger: Ledger.open({ dir, daemonServerId: DAEMON, hostServerId: HOST, now: clock, ...extra }) };
}
const A = { agent_id: "agent-aaaa", incarnation: "inc-a1" };
const B = { agent_id: "agent-bbbb", incarnation: "inc-b1" };

const yesNo = (key) => ({ key, prompt: "Proceed?", kind: "single_select", options: [{ id: "yes", label: "Yes" }, { id: "no", label: "No" }], recommended_option_id: "yes" });
const item = (k, extra = {}) => ({ producer_key: k, kind: "decision", title: `Question ${k}`, keys: [yesNo("go")], ...extra });

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const PUB = publicKey.export({ type: "spki", format: "pem" });
const PRIV = privateKey.export({ type: "pkcs8", format: "pem" });
const verifier = createEd25519Verifier({ keys: { dev1: PUB } });

/** Operator Submit through the real Tier A path: challenge, rebuilt envelope, signature. */
function operatorSubmit(ledger, q, decision = "answer", answers = { go: { selected: ["yes"] } }, extra = {}) {
  const ch = ledger.issueChallenge({ question_id: q.question_id });
  // The ledger rebuilds the envelope; capture it with a signing verifier so the test signs exactly what the server rebuilt.
  const signing = {
    verify(env) {
      return verifier.verify(env, { key_id: "dev1", signature: signSubmitEnvelope(PRIV, env) });
    },
  };
  return ledger.settle({ question_id: q.question_id, decision, decision_revision: q.decision_revision ?? 1, challenge_id: ch.challenge_id, answers, ...extra }, signing);
}
const counts = (l) => ({ answers: l.count("answers"), settlements: l.count("settlements"), deliveries: l.count("settlement_deliveries"), tombs: l.rows("select * from action_tombstones where tombstoned_at is not null").length });

test("ledger is private: 0700 dir, 0600 db, WAL, FULL sync, fullfsync, foreign keys", () => {
  const { ledger } = open();
  assert.deepEqual(ledger.fileMode(), { dir: 0o700, db: 0o600 });
  assert.equal(String(ledger.pragma("journal_mode")).toLowerCase(), "wal");
  assert.equal(ledger.pragma("synchronous"), 2);
  assert.equal(ledger.pragma("fullfsync"), 1);
  assert.equal(ledger.pragma("foreign_keys"), 1);
});

test("enqueue returns immediately with a compact receipt that echoes no question text", () => {
  const { ledger } = open();
  const r = ledger.enqueue(A, { batch_key: "b1", shared_context: { block_key: "ctx1", origin: "repo X PR 7", background: "SECRET-BACKGROUND" }, items: [item("k1", { context_ref: "ctx1" })] });
  assert.equal(r.results[0].status, "created");
  assert.equal(r.results[0].decision_revision, 1);
  assert.match(r.context_hash, /^sha256:[0-9a-f]{64}$/);
  const wire = JSON.stringify(r);
  for (const leak of ["Question k1", "Proceed?", "SECRET-BACKGROUND", "repo X", "Yes"]) assert.ok(!wire.includes(leak), leak);
});

test("persists across reopen and same key + same payload is idempotent after a lost response", () => {
  const dir = tmp();
  const first = Ledger.open({ dir, daemonServerId: DAEMON, hostServerId: HOST, now: clock });
  const r1 = first.enqueue(A, { items: [item("k1")] });
  const storeId = first.storeId;
  first.close();
  const second = Ledger.open({ dir, daemonServerId: DAEMON, hostServerId: HOST, now: clock });
  assert.equal(second.storeId, storeId);
  const r2 = second.enqueue(A, { items: [item("k1")] });
  assert.equal(r2.results[0].status, "existing");
  assert.equal(r2.results[0].question_id, r1.results[0].question_id);
  assert.equal(second.count("questions"), 1);
});

test("same key + different payload is rejected (409-style) and stores nothing new", () => {
  const { ledger } = open();
  ledger.enqueue(A, { items: [item("k1")] });
  const r = ledger.enqueue(A, { items: [item("k1", { title: "A different question" })] });
  assert.equal(r.results[0].status, "rejected");
  assert.equal(r.results[0].code, CODES.PAYLOAD_MISMATCH);
  assert.equal(ledger.count("questions"), 1);
});

test("idempotency keys are scoped to the trusted producer lineage, not payload scope", () => {
  const { ledger } = open();
  const a = ledger.enqueue(A, { items: [item("k1")] });
  const b = ledger.enqueue(B, { items: [item("k1")] });
  assert.equal(b.results[0].status, "created");
  assert.notEqual(a.results[0].question_id, b.results[0].question_id);
});

test("agent-supplied defaults, selections and handlers are dropped; action-bearing items are rejected whole at item level", () => {
  const { ledger } = open();
  const dirty = item("k1");
  dirty.keys[0].default = "yes";
  dirty.keys[0].options[0].selected = true;
  dirty.keys[0].onSubmit = "fetch('http://evil')";
  dirty.html = "<img onerror=x>";
  const r = ledger.enqueue(A, { items: [dirty, item("k2", { actions: [{ action_type: "merge_pr", argv: ["gh", "pr", "merge"] }] }), item("k3")] });
  assert.equal(r.results[0].status, "created");
  assert.ok(r.results[0].dropped_fields >= 3);
  assert.equal(r.results[1].status, "rejected");
  assert.equal(r.results[1].code, CODES.ACTION_BEARING_REJECTED);
  assert.equal(r.results[2].status, "created", "one bad item never drops the valid items");
  const stored = ledger.snapshot().cards.find((c) => c.question_id === r.results[0].question_id);
  assert.equal(JSON.stringify(stored).includes("evil"), false);
  assert.equal(JSON.stringify(stored).includes("img"), false);
  assert.equal(stored.keys[0].default, undefined);
  assert.equal(stored.authorizes.length, 0);
  assert.equal(ledger.count("questions"), 2, "a rejected item persists no hold or row");
});

test("over-limit batches are rejected whole (items, bytes, producer open cap) and unknown envelope fields too", () => {
  const { ledger } = open();
  const many = Array.from({ length: 13 }, (_, i) => item(`k${i}`));
  assert.throws(() => ledger.enqueue(A, { items: many }), (e) => e.code === CODES.BATCH_TOO_MANY_ITEMS);
  assert.throws(() => ledger.enqueue(A, { items: [item("big", { title: "x".repeat(100), keys: [{ ...yesNo("go"), prompt: "p".repeat(400) }], context_ref: undefined })], shared_context: { block_key: "c", origin: "o", background: "b".repeat(3999), refs: Array.from({ length: 8 }, () => "r".repeat(240)) }, pad: 1 }), (e) => e.code === CODES.INVALID_ENVELOPE);
  const fat = Array.from({ length: 12 }, (_, i) => item(`f${i}`, { keys: Array.from({ length: 6 }, (_, j) => ({ ...yesNo(`k${j}`), prompt: "p".repeat(480), options: Array.from({ length: 12 }, (_, o) => ({ id: `o${o}`, label: "l".repeat(150), consequence: "c".repeat(230) })) })) }));
  assert.throws(() => ledger.enqueue(A, { items: fat }), (e) => e.code === CODES.BATCH_TOO_LARGE);
  assert.equal(ledger.count("questions"), 0);
  for (let i = 0; i < 5; i += 1) ledger.enqueue(A, { items: Array.from({ length: 10 }, (_, j) => item(`c${i}-${j}`)) });
  assert.throws(() => ledger.enqueue(A, { items: [item("overflow")] }), (e) => e.code === CODES.PRODUCER_OPEN_LIMIT);
  assert.equal(ledger.count("questions"), 50);
});

test("dependent_action_id binds once store-wide: rejected for another item even after the first settles, rejected whole inside a batch", () => {
  const { ledger } = open();
  const first = ledger.enqueue(A, { items: [item("k1", { dependent_action_ids: ["act-1"] })] });
  assert.deepEqual(first.results[0].held_ids, ["act-1"]);
  assert.throws(() => ledger.enqueue(A, { items: [item("x", { dependent_action_ids: ["act-9"] }), item("y", { dependent_action_ids: ["act-9"] })] }), (e) => e.code === CODES.ACTION_ID_REUSED_IN_BATCH);
  assert.equal(ledger.count("questions"), 1, "the batch reuse rejected every item");
  ledger.withdraw(A, { question_id: first.results[0].question_id });
  const again = ledger.enqueue(B, { items: [item("k2", { dependent_action_ids: ["act-1"] })] });
  assert.equal(again.results[0].code, CODES.ACTION_ID_ALREADY_BOUND, "tombstoned ID stays rejected for any producer");
  const retry = ledger.enqueue(A, { items: [item("k1", { dependent_action_ids: ["act-1"] })] });
  assert.equal(retry.results[0].status, "existing", "same-key same-payload retry is not a new bind");
});

test("3-item batch: 1 answered, 1 cancelled, 1 open; independent settlement, tombstones, one batched owner read, one wake (E2/F6)", () => {
  const { ledger } = open();
  const r = ledger.enqueue(A, { batch_key: "B1", items: [item("k1", { dependent_action_ids: ["h1"] }), item("k2", { dependent_action_ids: ["h2"] }), item("k3", { dependent_action_ids: ["h3"] })] });
  const [q1, q2, q3] = r.results;
  assert.deepEqual(r.results.map((x) => x.status), ["created", "created", "created"]);
  operatorSubmit(ledger, q1, "answer");
  operatorSubmit(ledger, q2, "cancel", undefined);
  const cards = Object.fromEntries(ledger.snapshot().cards.map((c) => [c.question_id, c]));
  assert.equal(cards[q1.question_id].status, "answered");
  assert.equal(cards[q2.question_id].status, "cancelled");
  assert.equal(cards[q3.question_id].status, "open", "siblings are untouched");
  assert.deepEqual(ledger.rows("select dependent_action_id from action_tombstones where tombstoned_at is not null order by 1").map((x) => x.dependent_action_id), ["h1", "h2"]);
  const live = ledger.rows("select state from wake_outbox where state in ('pending','accepted')");
  assert.equal(live.length, 1, "two settlements, one wake intent");
  const read = ledger.readSettled(A);
  assert.deepEqual(read.items.map((i) => i.status), ["answered", "cancelled"]);
  assert.ok(read.items.every((i) => Array.isArray(i.authorizes) && i.authorizes.length === 0));
  assert.deepEqual(read.items[0].answers_map, { keys: { go: { selected: ["yes"] } } });
  const again = ledger.readSettled(A);
  assert.deepEqual(again.items.map((i) => i.seq), read.items.map((i) => i.seq), "owner read is repeatable and does not consume");
  assert.deepEqual(ledger.ackSettled(A, { through_seq: read.through_seq }).remaining, 0);
  assert.equal(ledger.readSettled(A).items.length, 0);
});

test("ACK only an issued range; late or arbitrary jumps are refused; H+1 during read keeps one wake", () => {
  const { ledger } = open();
  const r = ledger.enqueue(A, { items: [item("k1"), item("k2")] });
  operatorSubmit(ledger, r.results[0]);
  const read = ledger.readSettled(A);
  assert.throws(() => ledger.ackSettled(A, { through_seq: read.through_seq + 5 }), (e) => e.code === CODES.ACK_BEYOND_ISSUED);
  operatorSubmit(ledger, r.results[1]); // arrives after the read: H+1
  const ack = ledger.ackSettled(A, { through_seq: read.through_seq });
  assert.equal(ack.remaining, 1);
  assert.equal(ledger.rows("select * from wake_outbox where state in ('pending','accepted')").length, 1, "wake for H+1 is preserved");
  const next = ledger.readSettled(A, { ack_through: read.through_seq });
  assert.equal(next.items.length, 1);
});

test("stale session incarnation cannot read, ack or enqueue (E1.2)", () => {
  const { ledger } = open();
  const r = ledger.enqueue(A, { items: [item("k1")] });
  operatorSubmit(ledger, r.results[0]);
  ledger.registerSession({ agent_id: A.agent_id, incarnation: "inc-a2" });
  for (const fn of [() => ledger.readSettled(A), () => ledger.ackSettled(A, { through_seq: 1 }), () => ledger.enqueue(A, { items: [item("z")] }), () => ledger.withdraw(A, { question_id: r.results[0].question_id })]) {
    assert.throws(fn, (e) => e.code === CODES.STALE_INCARNATION);
  }
  assert.equal(ledger.readSettled({ agent_id: A.agent_id, incarnation: "inc-a2" }).items.length, 1);
  assert.throws(() => ledger.readSettled({ agent_id: "nobody", incarnation: "x" }), (e) => e.code === CODES.NOT_OWNER);
});

test("shared context: server-computed hash, immutable, revise bumps every same-producer item atomically and stales old answers", () => {
  const { ledger } = open();
  const ctx = { block_key: "ctx1", origin: "repo X", background: "old background" };
  const r = ledger.enqueue(A, { shared_context: ctx, items: [item("k1", { context_ref: "ctx1" }), item("k2", { context_ref: "ctx1" })] });
  const other = ledger.enqueue(B, { shared_context: ctx, items: [item("k1", { context_ref: "ctx1" })] });
  assert.equal(other.context_hash, r.context_hash, "identical content hashes alike");
  assert.equal(ledger.count("context_blocks"), 2, "...but each producer keeps its own composite-keyed block");
  assert.throws(() => ledger.enqueue(A, { shared_context: { ...ctx, background: "tampered" }, items: [item("k3", { context_ref: "ctx1" })] }), (e) => e.code === CODES.CONTEXT_KEY_CONFLICT);
  operatorSubmit(ledger, r.results[0]);
  const rev = ledger.reviseContext(A, { from_block_key: "ctx1", new_context: { block_key: "ctx2", origin: "repo X", background: "new background" } });
  assert.equal(rev.revised.length, 2);
  assert.ok(rev.revised.every((x) => x.decision_revision === 2));
  const cards = Object.fromEntries(ledger.snapshot().cards.map((c) => [c.question_id, c]));
  assert.equal(cards[r.results[0].question_id].status, "open", "answered item reopens for a new central decision");
  assert.equal(cards[r.results[0].question_id].answer, null);
  assert.equal(cards[other.results[0].question_id].decision_revision, 1, "another producer's item is never touched");
  assert.equal(ledger.count("question_revisions"), 5, "immutable revision history retained");
  const read = ledger.readSettled(A);
  assert.deepEqual(read.items.map((i) => i.status), ["answered", "stale"]);
  assert.equal(ledger.rows("select status from answers")[0].status, "stale");
  // a reordered retry after revise matches by item key
  const retry = ledger.enqueue(A, { shared_context: { block_key: "ctx2", origin: "repo X", background: "new background" }, items: [item("k2", { context_ref: "ctx2" }), item("k1", { context_ref: "ctx2" })] });
  assert.deepEqual(retry.results.map((x) => x.status), ["existing", "existing"]);
  assert.equal(retry.results[0].question_id, r.results[1].question_id);
  // submitting against the old revision fails
  const ch = ledger.issueChallenge({ question_id: r.results[1].question_id });
  assert.throws(() => ledger.settle({ question_id: r.results[1].question_id, decision_revision: 1, challenge_id: ch.challenge_id, answers: { go: { selected: ["yes"] } } }, verifier), (e) => e.code === CODES.REVISION_CONFLICT);
});

test("Tier A fails closed: unattested, forged, wrong-key and replayed submits persist nothing (F6/F9)", () => {
  const { ledger } = open();
  const r = ledger.enqueue(A, { items: [item("k1", { dependent_action_ids: ["h1"] })] });
  const q = r.results[0];
  const ch = ledger.issueChallenge({ question_id: q.question_id });
  const base = counts(ledger);
  const args = { question_id: q.question_id, decision_revision: 1, challenge_id: ch.challenge_id, answers: { go: { selected: ["yes"] } } };
  assert.throws(() => ledger.settle(args), (e) => e.code === CODES.ATTESTATION_UNAVAILABLE, "default verifier is fail-closed");
  assert.throws(() => ledger.settle(args, failClosedVerifier), (e) => e.code === CODES.ATTESTATION_UNAVAILABLE);
  assert.throws(() => ledger.settle({ ...args, attestation: { key_id: "dev1", signature: "AAAA" } }, verifier), (e) => e.code === CODES.ATTESTATION_REJECTED);
  assert.throws(() => ledger.settle({ ...args, attestation: { key_id: "nope", signature: "AAAA" } }, verifier), (e) => e.code === CODES.ATTESTATION_REJECTED);
  assert.throws(() => ledger.settle({ ...args, attestation: undefined, actor: "operator", tier: "A" }, verifier), (e) => e.code === CODES.ATTESTATION_REJECTED, "payload-supplied actor is not authority");
  assert.deepEqual(counts(ledger), base);
  assert.equal(ledger.rows("select consumed_at from challenges")[0].consumed_at, null, "a failed attempt leaves the challenge unconsumed");
  assert.equal(ledger.snapshot().cards[0].status, "open");
  const okAnswer = operatorSubmit(ledger, q);
  assert.equal(okAnswer.status, "answered");
  assert.equal(okAnswer.provenance.tier, "A");
  assert.deepEqual(okAnswer.authorizes, []);
  assert.notEqual(ledger.rows("select consumed_at from challenges")[0].consumed_at, null, "success consumes the single-use challenge");
  assert.throws(() => ledger.settle({ ...args }, verifier), (e) => e.code === CODES.NOT_OPEN, "single settlement only");
});

test("a signature binds the decision actually stored: tampered answer text or digest fails verification", () => {
  const { ledger } = open();
  const r = ledger.enqueue(A, { items: [item("k1", { keys: [yesNo("go"), { key: "why", prompt: "Why?", kind: "free_text" }] })] });
  const q = r.results[0];
  const ch = ledger.issueChallenge({ question_id: q.question_id });
  let captured;
  const capture = { verify(env) { captured = env; throw new QuestionsError(CODES.ATTESTATION_REJECTED, "probe"); } };
  const answers = { go: { selected: ["yes"] }, why: { text: "because" } };
  assert.throws(() => ledger.settle({ question_id: q.question_id, decision_revision: 1, challenge_id: ch.challenge_id, answers, guidance_text: "keep it small" }, capture));
  assert.equal(captured.answers_map.guidance_text, "keep it small", "guidance_text is inside the signed map");
  const sig = signSubmitEnvelope(PRIV, captured);
  const att = { key_id: "dev1", signature: sig };
  const tampered = { ...answers, why: { text: "because (edited)" } };
  assert.throws(() => ledger.settle({ question_id: q.question_id, decision_revision: 1, challenge_id: ch.challenge_id, answers: tampered, guidance_text: "keep it small", attestation: att }, verifier), (e) => e.code === CODES.ATTESTATION_REJECTED);
  assert.throws(() => ledger.settle({ question_id: q.question_id, decision_revision: 1, challenge_id: ch.challenge_id, answers, guidance_text: "other guidance", attestation: att }, verifier), (e) => e.code === CODES.ATTESTATION_REJECTED);
  assert.equal(ledger.settle({ question_id: q.question_id, decision_revision: 1, challenge_id: ch.challenge_id, answers, guidance_text: "keep it small", attestation: att }, verifier).status, "answered");
});

test("multi-key item: partial or invalid submit is rejected with zero answer, tombstone or settlement (C9/F6)", () => {
  const { ledger } = open();
  const r = ledger.enqueue(A, { items: [item("k1", { dependent_action_ids: ["h1"], keys: [yesNo("a"), yesNo("b")] })] });
  const q = r.results[0];
  const ch = ledger.issueChallenge({ question_id: q.question_id });
  const base = counts(ledger);
  const bad = [
    { a: { selected: ["yes"] } },
    { a: { selected: ["yes"] }, b: { selected: [] } },
    { a: { selected: ["yes", "no"] }, b: { selected: ["no"] } },
    { a: { selected: ["maybe"] }, b: { selected: ["no"] } },
    { a: { selected: ["yes"] }, b: { selected: ["no"], text: "free text not allowed" } },
    { a: { selected: ["yes"] }, b: { selected: ["no"] }, c: { selected: ["no"] } },
  ];
  const signing = { verify(env) { return verifier.verify(env, { key_id: "dev1", signature: signSubmitEnvelope(PRIV, env) }); } };
  for (const answers of bad) {
    assert.throws(() => ledger.settle({ question_id: q.question_id, decision_revision: 1, challenge_id: ch.challenge_id, answers }, signing), (e) => e.code === CODES.ANSWER_INVALID);
  }
  assert.deepEqual(counts(ledger), base);
  assert.equal(ledger.snapshot().cards[0].status, "open");
  assert.equal(ledger.settle({ question_id: q.question_id, decision_revision: 1, challenge_id: ch.challenge_id, answers: { a: { selected: ["yes"] }, b: { selected: ["no"] } } }, signing).status, "answered");
});

test("Submit-vs-Withdraw CAS: exactly one wins and the loser changes nothing", () => {
  const { ledger } = open();
  const q = ledger.enqueue(A, { items: [item("k1")] }).results[0];
  const withdrawn = ledger.withdraw(A, { question_id: q.question_id, expected_record_version: 1 });
  assert.equal(withdrawn.status, "withdrawn");
  const base = counts(ledger);
  assert.throws(() => operatorSubmit(ledger, q), (e) => e.code === CODES.NOT_OPEN);
  assert.deepEqual(counts(ledger), base);
  const q2 = ledger.enqueue(A, { items: [item("k2")] }).results[0];
  operatorSubmit(ledger, q2);
  assert.throws(() => ledger.withdraw(A, { question_id: q2.question_id }), (e) => e.code === CODES.NOT_OPEN);
  const q3 = ledger.enqueue(A, { items: [item("k3")] }).results[0];
  assert.throws(() => ledger.withdraw(A, { question_id: q3.question_id, expected_record_version: 9 }), (e) => e.code === CODES.VERSION_CONFLICT);
});

test("record_version is monotonic and decoupled from consent: read/ack/wake traffic never invalidates an open decision", () => {
  const { ledger } = open();
  const r = ledger.enqueue(A, { items: [item("k1"), item("k2")] });
  const before = ledger.snapshot().cards.find((c) => c.question_id === r.results[0].question_id);
  operatorSubmit(ledger, r.results[1]);
  ledger.readSettled(A);
  const after = ledger.snapshot().cards.find((c) => c.question_id === r.results[0].question_id);
  assert.equal(after.decision_revision, before.decision_revision);
  assert.equal(after.question_digest, before.question_digest);
  const ch = ledger.issueChallenge({ question_id: r.results[0].question_id });
  assert.equal(ch.decision_revision, 1);
});

test("single-writer fencing: a second open fences the first permanently; foreign daemon id opens read-only", () => {
  const dir = tmp();
  const one = Ledger.open({ dir, daemonServerId: DAEMON, hostServerId: HOST, now: clock });
  one.enqueue(A, { items: [item("k1")] });
  const two = Ledger.open({ dir, daemonServerId: DAEMON, hostServerId: HOST, now: clock });
  assert.throws(() => one.enqueue(A, { items: [item("k2")] }), (e) => e.code === CODES.FENCED);
  assert.equal(one.fenced, true);
  assert.throws(() => one.enqueue(A, { items: [item("k2")] }), (e) => e.code === CODES.FENCED, "never re-acquires");
  assert.equal(two.enqueue(A, { items: [item("k2")] }).results[0].status, "created");
  assert.equal(one.snapshot().cards.length, 2, "a fenced instance still reads");
  const foreign = Ledger.open({ dir, daemonServerId: "srv_other", hostServerId: HOST, now: clock });
  assert.equal(foreign.readOnly, true);
  assert.throws(() => foreign.enqueue(A, { items: [item("k3")] }), (e) => e.code === CODES.READ_ONLY);
  assert.equal(two.enqueue(A, { items: [item("k4")] }).results[0].status, "created", "the real writer is unaffected");
});

test("epoch transfer N -> N+1: wakes superseded, successor delivery references, late epoch-N ACK rejected, no replayed authority (C10)", () => {
  const { ledger } = open();
  const r = ledger.enqueue(A, { items: [item("k1"), item("k2")] });
  operatorSubmit(ledger, r.results[0]);
  const read = ledger.readSettled(A);
  operatorSubmit(ledger, r.results[1]);
  assert.throws(() => ledger.transferOwner({ owner_lineage: A.agent_id, expected_epoch: 1, successor: B, initiated_by: "someone-else", accepted_by: B.agent_id }), (e) => e.code === CODES.TRANSFER_UNAUTHORIZED);
  assert.throws(() => ledger.transferOwner({ owner_lineage: A.agent_id, expected_epoch: 7, successor: B, initiated_by: A.agent_id, accepted_by: B.agent_id }), (e) => e.code === CODES.STALE_EPOCH);
  const t = ledger.transferOwner({ owner_lineage: A.agent_id, expected_epoch: 1, successor: B, initiated_by: A.agent_id, accepted_by: B.agent_id });
  assert.deepEqual({ epoch: t.owner_epoch, carried: t.carried, armed: t.wake_armed }, { epoch: 2, carried: 2, armed: true });
  assert.equal(ledger.rows("select * from wake_outbox where state in ('pending','accepted')").length, 1);
  assert.equal(ledger.rows("select owner_epoch from wake_outbox where state='pending'")[0].owner_epoch, 2);
  assert.equal(ledger.rows("select * from wake_outbox where state='superseded'").length, 1, "epoch-1 wake superseded");
  assert.throws(() => ledger.ackSettled(A, { through_seq: read.through_seq }), (e) => e.code === CODES.NOT_OWNER, "late epoch-N ACK refused");
  assert.throws(() => ledger.readSettled(A), (e) => e.code === CODES.NOT_OWNER);
  const succ = ledger.readSettled(B);
  assert.equal(succ.owner_epoch, 2);
  assert.equal(succ.items.length, 2, "unacknowledged epoch-1 events are re-delivered by reference");
  assert.ok(succ.items.every((i) => i.authorizes.length === 0));
  assert.equal(ledger.count("settlements"), 2, "immutable settlement history is not mutated");
  assert.equal(ledger.rows("select * from settlement_deliveries where state='superseded'").length, 2);
  // a dead predecessor needs an attested operator action
  assert.throws(() => ledger.transferOwner({ owner_lineage: A.agent_id, expected_epoch: 2, successor: A, initiated_by: "x", accepted_by: A.agent_id }), (e) => e.code === CODES.TRANSFER_UNAUTHORIZED);
});

test("wake dispatch: claim -> send outside -> record; busy defers; archived never woken; failure is uncertain and never blocks the next wake", async () => {
  const { ledger } = open();
  const r = ledger.enqueue(A, { items: [item("k1"), item("k2")] });
  operatorSubmit(ledger, r.results[0]);
  const sent = [];
  const io = (state) => ({ inspect: async () => state, send: async (id, text) => { sent.push([id, text]); } });
  assert.deepEqual(await dispatchWakes(ledger, io({ archived: false, busy: true })), { sent: 0, deferred: 1, archived: 0, uncertain: 0, skipped: 0 });
  assert.equal(sent.length, 0, "a busy owner is never woken or steered");
  assert.equal((await dispatchWakes(ledger, io(null))).skipped, 1, "unknown state: leave pending");
  const ok = await dispatchWakes(ledger, io({ archived: false, busy: false }));
  assert.equal(ok.sent, 1);
  assert.equal(sent[0][0], A.agent_id);
  assert.ok(!/Proceed|repo X|Question k|\byes\b/i.test(sent[0][1]), "wake text is content-free");
  assert.match(sent[0][1], /^Central questions update: 1 settled item\./);
  assert.equal(ledger.rows("select state from wake_outbox")[0].state, "accepted");
  operatorSubmit(ledger, r.results[1]);
  assert.equal(ledger.rows("select * from wake_outbox where state in ('pending','accepted')").length, 1, "still at most one live wake");
  // failed send -> uncertain; the next settlement still arms a wake
  const failing = { inspect: async () => ({ archived: false, busy: false }), send: async () => { throw new Error("Pi busy timeout"); } };
  ledger.readSettled(A);
  ledger.ackSettled(A, { through_seq: ledger.readSettled(A).through_seq });
  const r2 = ledger.enqueue(A, { items: [item("k3"), item("k4")] });
  operatorSubmit(ledger, r2.results[0]);
  assert.equal((await dispatchWakes(ledger, failing)).uncertain, 1);
  assert.equal(ledger.rows("select state from wake_outbox order by created_at desc")[0].state, "uncertain");
  assert.equal(ledger.watchdog(), 1, "zero-token watchdog re-arms one wake for the unacknowledged owner");
  assert.equal(ledger.watchdog(), 0, "...and only one");
  // archived owner is never woken
  assert.equal((await dispatchWakes(ledger, io({ archived: true, busy: false }))).archived, 1);
  assert.equal(sent.length, 1);
});

test("a crash mid-send leaves the wake uncertain at the next writer epoch (no blind resend), then the watchdog re-arms", () => {
  const dir = tmp();
  const one = Ledger.open({ dir, daemonServerId: DAEMON, hostServerId: HOST, now: clock });
  const r = one.enqueue(A, { items: [item("k1")] });
  operatorSubmit(one, r.results[0]);
  const w = one.pendingWakes()[0];
  assert.ok(one.beginWakeSend(w.wake_id), "claimed in TX; process dies before recording the outcome");
  const two = Ledger.open({ dir, daemonServerId: DAEMON, hostServerId: HOST, now: clock });
  assert.equal(two.rows("select state from wake_outbox")[0].state, "uncertain");
  assert.equal(two.pendingWakes().length, 1, "reopen re-armed exactly one fresh wake");
  assert.equal(two.rows("select count(*) as n from wake_outbox").at(0).n, 2);
});

test("snapshot is inert data with an explicit no-action banner and per-card revision/digest", () => {
  const { ledger } = open();
  ledger.enqueue(A, { shared_context: { block_key: "c", origin: "o\u202e<script>", background: "bg" }, items: [item("k1", { context_ref: "c", title: "T\u0000itle\u202e" })] });
  const card = ledger.snapshot().cards[0];
  assert.equal(card.bound_action_banner, "This answer releases no action");
  assert.equal(card.title, "Title");
  assert.ok(!card.context.origin.includes("\u202e"));
  assert.match(card.question_digest, /^sha256:/);
  assert.equal(card.decision_revision, 1);
});

// ---- round 2 regression tests (adversary 8cbe45f4: B3, B4, B5, L1-L6) ----

test("B3: __proto__/constructor ids are rejected and an answer is never silently erased", () => {
  const { ledger } = open();
  const bad = ledger.enqueue(A, { items: [item("p1", { keys: [yesNo("__proto__")] }), item("p2", { keys: [yesNo("go")], dependent_action_ids: ["constructor"] })] });
  assert.ok(bad.results.every((r) => r.status === "rejected"), JSON.stringify(bad.results));
  assert.equal(ledger.count("questions"), 0);
  const r = ledger.enqueue(A, { items: [item("ok1")] });
  const q = r.results[0];
  const ch = ledger.issueChallenge({ question_id: q.question_id });
  const poisoned = JSON.parse('{"__proto__": {"selected": ["yes"]}}');
  assert.throws(() => ledger.settle({ question_id: q.question_id, decision_revision: 1, challenge_id: ch.challenge_id, answers: poisoned }, { verify() {} }), (e) => e instanceof QuestionsError);
  assert.equal(ledger.count("answers"), 0, "no answer row, no settlement");
  assert.equal(ledger.count("settlements"), 0);
  // a plain, well-formed answer still lands exactly once
  assert.equal(operatorSubmit(ledger, q).status, "answered");
  assert.equal(ledger.count("answers"), 1);
});

test("L2: CR, CRLF and unicode line separators normalise to LF before control filtering", () => {
  const { ledger } = open();
  const r = ledger.enqueue(A, { shared_context: { block_key: "c", origin: "o", background: "line1\r\nline2\rline3 line4" }, items: [item("k1", { context_ref: "c" })] });
  assert.equal(r.results[0].status, "created");
  const card = ledger.snapshot().cards[0];
  assert.equal(card.context.background, "line1\nline2\nline3\nline4");
});

test("B4: incarnation inversion - a stale first-seen incarnation can never act after a newer open", () => {
  const { ledger } = open();
  const inc1 = { agent_id: A.agent_id, incarnation: "inc-1" };
  const inc2 = { agent_id: A.agent_id, incarnation: "inc-2" };
  ledger.enqueue(inc1, { items: [item("k1")] }); // first-seen path records inc-1
  ledger.registerSession(inc2); // a newer interactive open
  assert.throws(() => ledger.enqueue(inc1, { items: [item("k2")] }), (e) => e.code === CODES.STALE_INCARNATION);
  assert.throws(() => ledger.readSettled(inc1), (e) => e.code === CODES.STALE_INCARNATION);
  assert.equal(ledger.enqueue(inc2, { items: [item("k2")] }).results[0].status, "created");
  assert.throws(() => ledger.registerSession(inc1) && ledger.enqueue(inc2, { items: [item("k3")] }), (e) => e.code === CODES.STALE_INCARNATION, "re-registering the older value makes the newer one stale, never both valid");
});

test("B4: a late enqueue from a transferred-away agent is a typed NOT_OWNER, never a raw SQLite error", () => {
  const { ledger } = open();
  ledger.enqueue(A, { items: [item("k1")] });
  ledger.transferOwner({ owner_lineage: A.agent_id, expected_epoch: 1, successor: B, initiated_by: A.agent_id, accepted_by: B.agent_id });
  assert.throws(() => ledger.enqueue(A, { items: [item("late")] }), (e) => e instanceof QuestionsError && e.code === CODES.NOT_OWNER);
  assert.equal(ledger.count("questions"), 1);
});

test("B4: a successor that already owns its own lineage reads and acks BOTH lineages", () => {
  const { ledger } = open();
  const ra = ledger.enqueue(A, { items: [item("ka")] });
  const rb = ledger.enqueue(B, { items: [item("kb")] });
  operatorSubmit(ledger, ra.results[0]);
  operatorSubmit(ledger, rb.results[0]);
  ledger.transferOwner({ owner_lineage: A.agent_id, expected_epoch: 1, successor: B, initiated_by: A.agent_id, accepted_by: B.agent_id });
  const read = ledger.readSettled(B);
  assert.equal(read.items.length, 2, "both lineages' settled items, one response");
  assert.deepEqual(new Set(read.lineages.map((l) => l.owner_lineage)), new Set([A.agent_id, B.agent_id]));
  assert.ok(read.items.every((i, n, all) => n === 0 || all[n - 1].seq <= i.seq), "ordered by seq");
  ledger.ackSettled(B, { through_seq: read.through_seq });
  const again = ledger.readSettled(B);
  assert.equal(again.items.length, 0, "everything acknowledged across both lineages");
  assert.equal(ledger.rows("select * from settlement_deliveries where state='pending'").length, 0);
  assert.throws(() => ledger.ackSettled(B, { through_seq: read.through_seq + 50 }), (e) => e instanceof QuestionsError);
});

test("B5: the signed envelope binds authority generation, source incarnation, owner lineage/epoch, no-action and tier", () => {
  const { ledger } = open();
  const r = ledger.enqueue(A, { items: [item("k1")] });
  const q = r.results[0];
  const ch = ledger.issueChallenge({ question_id: q.question_id });
  let env;
  const capture = { verify(e) { env = e; throw new QuestionsError(CODES.ATTESTATION_REJECTED, "probe"); } };
  assert.throws(() => ledger.settle({ question_id: q.question_id, decision_revision: 1, challenge_id: ch.challenge_id, answers: { go: { selected: ["yes"] } } }, capture));
  assert.equal(env.owner_lineage, A.agent_id);
  assert.equal(env.owner_epoch, 1);
  assert.equal(env.source_incarnation, A.incarnation);
  assert.equal(typeof env.authority_generation, "number");
  assert.deepEqual(env.authorizes, []);
  assert.equal(env.required_tier, "A");
  const sig = signSubmitEnvelope(PRIV, env);
  // an owner-epoch transfer between signing and submitting invalidates that signature
  ledger.transferOwner({ owner_lineage: A.agent_id, expected_epoch: 1, successor: B, initiated_by: A.agent_id, accepted_by: B.agent_id });
  assert.throws(() => ledger.settle({ question_id: q.question_id, decision_revision: 1, challenge_id: ch.challenge_id, answers: { go: { selected: ["yes"] } }, attestation: { key_id: "dev1", signature: sig } }, verifier), (e) => e instanceof QuestionsError);
  assert.equal(ledger.count("settlements"), 0);
});

test("L3: the verifier refuses non-ed25519 keys and short or non-canonical signatures", () => {
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "pem" });
  assert.throws(() => createEd25519Verifier({ keys: { bad: rsa } }));
  const env = { a: 1 };
  const good = signSubmitEnvelope(PRIV, env);
  assert.doesNotThrow(() => verifier.verify(env, { key_id: "dev1", signature: good }));
  const raw = Buffer.from(good, "base64");
  for (const sig of [good.slice(0, -4), Buffer.concat([raw, Buffer.from([0])]).toString("base64"), good.replace(/=+$/, ""), "A".repeat(86) + "==", ""]) {
    assert.throws(() => verifier.verify(env, { key_id: "dev1", signature: sig }), (e) => e.code === CODES.ATTESTATION_REJECTED, sig.slice(0, 12));
  }
});

test("L4: a foreign-daemon or readOnly open does not modify the store; an existing loose mode is tightened to 0600", async () => {
  const { chmodSync, readFileSync, statSync } = await import("node:fs");
  const dir = tmp();
  const w = Ledger.open({ dir, daemonServerId: DAEMON, hostServerId: HOST, now: clock });
  w.enqueue(A, { items: [item("k1")] });
  w.close();
  const file = join(dir, "ledger.db");
  chmodSync(file, 0o644);
  const w2 = Ledger.open({ dir, daemonServerId: DAEMON, hostServerId: HOST, now: clock });
  assert.equal(statSync(file).mode & 0o777, 0o600);
  w2.close();
  const before = readFileSync(file);
  const foreign = Ledger.open({ dir, daemonServerId: "srv_other", hostServerId: HOST, now: clock });
  const ro = Ledger.open({ dir, daemonServerId: DAEMON, hostServerId: HOST, now: clock, readOnly: true });
  assert.equal(foreign.readOnly, true);
  assert.equal(ro.readOnly, true);
  assert.equal(foreign.snapshot().cards.length, 1);
  assert.throws(() => ro.enqueue(A, { items: [item("k2")] }), (e) => e.code === CODES.READ_ONLY);
  foreign.close();
  ro.close();
  assert.ok(before.equals(readFileSync(file)), "read-only handles wrote nothing");
  assert.throws(() => Ledger.open({ dir: tmp(), daemonServerId: DAEMON, readOnly: true }), (e) => e.code === CODES.NOT_FOUND);
});

test("L5: an archived owner's wake history stays bounded and a newer settlement re-arms exactly one wake", async () => {
  const { ledger } = open();
  const r = ledger.enqueue(A, { items: [item("k1"), item("k2")] });
  operatorSubmit(ledger, r.results[0]);
  const io = { inspect: async () => ({ archived: true, busy: false }), send: async () => { throw new Error("must not send"); } };
  for (let i = 0; i < 60; i += 1) {
    await dispatchWakes(ledger, io);
    ledger.watchdog();
  }
  assert.ok(ledger.count("wake_outbox") <= 3, `wake_outbox grew to ${ledger.count("wake_outbox")}`);
  operatorSubmit(ledger, r.results[1]);
  ledger.watchdog();
  assert.equal(ledger.rows("select * from wake_outbox where state='pending'").length, 1, "a newer settlement arms one fresh wake");
});

test("L6: a bad producer_key is never echoed in the rejected receipt", () => {
  const { ledger } = open();
  const r = ledger.enqueue(A, { items: [item("x".repeat(500)), item("bad key with spaces\u0007")] });
  for (const res of r.results) {
    assert.equal(res.status, "rejected");
    assert.equal(res.producer_key ?? null, null);
  }
  assert.throws(() => ledger.pragma("journal_mode; DROP TABLE questions"));
});

test("snapshot keeps older open questions visible even when >500 newer settled questions exist", () => {
  const { ledger } = open();
  const kept = ledger.enqueue(A, { items: [item("open-0")] }).results[0].question_id;
  for (let i = 0; i < 505; i += 1) {
    const qid = ledger.enqueue(A, { items: [item(`settled-${i}`)] }).results[0].question_id;
    ledger.withdraw(A, { question_id: qid });
  }
  const snap = ledger.snapshot({ include_settled: true });
  assert.equal(ledger.openCount(), 1);
  assert.ok(snap.cards.some((c) => c.question_id === kept && c.status === "open"), "older open question must remain reachable");
  assert.equal(snap.cards.filter((c) => c.status !== "open").length, 500, "settled history stays bounded at 500");
});
