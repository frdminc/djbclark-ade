// Authoritative private SQLite ledger for ade-questions Phase 1a (docs/central-questions-plan.md C2, C4, C6, C8, C9, C10, C11, C13).
//
// One daemon-hosted writer per store. Every write is `BEGIN IMMEDIATE` and first re-checks (authority_generation, writer_epoch,
// active_instance_token) so an overlapping plugin reload fences the older instance permanently. No network I/O ever happens inside
// a transaction: wake sends are claim-in-TX -> send outside -> record-in-TX (see wake.mjs).
//
// Phase 1a scope: every settlement is informational (`authorizes: []`); an action-bearing item is rejected whole at item level.
// Opaque `dependent_action_ids` are hold labels only: bound once store-wide, tombstoned on settlement, never able to release anything.
import { DatabaseSync } from "node:sqlite";
import { chmodSync, existsSync, mkdirSync, statSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { dirname, join } from "node:path";
import { EventEmitter } from "node:events";
import {
  CODES,
  LIMITS,
  QuestionsError,
  SCHEMA_VERSION,
  buildSubmitEnvelope,
  computeQuestionDigest,
  isSafeId,
  normalizeContextBlock,
  normalizeItem,
  sanitizeBlock,
  validateAnswers,
} from "../shared/contract.mjs";
import { jcsSha256 } from "../shared/jcs.mjs";
import { failClosedVerifier, requireVerifiedProvenance } from "./attestation.mjs";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS owners (
  owner_lineage TEXT PRIMARY KEY, current_agent_id TEXT NOT NULL, host_server_id TEXT NOT NULL,
  session_incarnation TEXT NOT NULL, owner_epoch INTEGER NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  agent_id TEXT PRIMARY KEY, incarnation TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS context_blocks (
  host_server_id TEXT NOT NULL, producer_lineage TEXT NOT NULL, context_hash TEXT NOT NULL, canonical_json TEXT NOT NULL,
  created_at TEXT NOT NULL, PRIMARY KEY (host_server_id, producer_lineage, context_hash)
);
CREATE TABLE IF NOT EXISTS context_refs (
  host_server_id TEXT NOT NULL, producer_lineage TEXT NOT NULL, block_key TEXT NOT NULL, context_hash TEXT NOT NULL,
  created_at TEXT NOT NULL, PRIMARY KEY (host_server_id, producer_lineage, block_key)
);
CREATE TABLE IF NOT EXISTS questions (
  question_id TEXT PRIMARY KEY, store_id TEXT NOT NULL, host_server_id TEXT NOT NULL, producer_lineage TEXT NOT NULL,
  producer_key TEXT NOT NULL, batch_key TEXT, source_agent_id TEXT NOT NULL, source_incarnation TEXT NOT NULL,
  owner_lineage TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, keys_json TEXT NOT NULL,
  dependent_action_ids_json TEXT NOT NULL, context_hash TEXT, question_digest TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('open','answered','cancelled','withdrawn','quarantined')),
  decision_revision INTEGER NOT NULL, record_version INTEGER NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE (host_server_id, producer_lineage, producer_key)
);
CREATE INDEX IF NOT EXISTS questions_by_owner ON questions (owner_lineage, status);
CREATE TABLE IF NOT EXISTS question_revisions (
  question_id TEXT NOT NULL REFERENCES questions(question_id), decision_revision INTEGER NOT NULL, context_hash TEXT,
  question_digest TEXT NOT NULL, payload_hash TEXT NOT NULL, payload_json TEXT NOT NULL, created_at TEXT NOT NULL,
  PRIMARY KEY (question_id, decision_revision)
);
CREATE TABLE IF NOT EXISTS action_tombstones (
  dependent_action_id TEXT PRIMARY KEY, question_id TEXT NOT NULL, host_server_id TEXT NOT NULL, bound_at TEXT NOT NULL,
  tombstoned_at TEXT, reason TEXT
);
CREATE TABLE IF NOT EXISTS challenges (
  challenge_id TEXT PRIMARY KEY, question_id TEXT NOT NULL, decision_revision INTEGER NOT NULL, question_digest TEXT NOT NULL,
  producer_lineage TEXT NOT NULL, producer_key TEXT NOT NULL, issued_at TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT
);
CREATE TABLE IF NOT EXISTS answers (
  answer_id TEXT PRIMARY KEY, question_id TEXT NOT NULL, decision_revision INTEGER NOT NULL, context_hash TEXT,
  question_digest TEXT NOT NULL, decision TEXT NOT NULL CHECK (decision IN ('answer','cancel')), answers_map_json TEXT,
  challenge_id TEXT NOT NULL UNIQUE, provenance_json TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('active','stale')),
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settlements (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, question_id TEXT NOT NULL, decision_revision INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('answered','cancelled','withdrawn','stale','quarantined')), answer_id TEXT,
  reason TEXT, owner_lineage TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settlement_deliveries (
  delivery_id INTEGER PRIMARY KEY AUTOINCREMENT, settlement_seq INTEGER NOT NULL REFERENCES settlements(seq),
  owner_lineage TEXT NOT NULL, owner_epoch INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending','receipt_confirmed','superseded')), created_at TEXT NOT NULL,
  UNIQUE (settlement_seq, owner_lineage, owner_epoch)
);
CREATE INDEX IF NOT EXISTS deliveries_pending ON settlement_deliveries (owner_lineage, owner_epoch, state, settlement_seq);
CREATE TABLE IF NOT EXISTS owner_cursors (
  owner_lineage TEXT NOT NULL, owner_epoch INTEGER NOT NULL, issued_through INTEGER NOT NULL DEFAULT 0,
  acked_through INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (owner_lineage, owner_epoch)
);
CREATE TABLE IF NOT EXISTS wake_outbox (
  wake_id TEXT PRIMARY KEY, owner_lineage TEXT NOT NULL, owner_epoch INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending','accepted','uncertain','receipt_confirmed','superseded')),
  max_seq INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, send_writer_epoch INTEGER, detail TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS wake_one_live ON wake_outbox (owner_lineage) WHERE state IN ('pending','accepted');
CREATE TABLE IF NOT EXISTS action_attempts (
  attempt_id TEXT PRIMARY KEY, dependent_action_id TEXT NOT NULL, owner_lineage TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('claimed','succeeded','failed','uncertain','tombstoned')), created_at TEXT NOT NULL
);
`;

const nowIso = () => new Date().toISOString();

function parse(json) {
  return json == null ? null : JSON.parse(json);
}

export class Ledger {
  #db;
  #identity;
  #fenced = false;
  #readOnly;
  #now;
  #events = new EventEmitter();
  #hostServerId;

  /**
   * @param {{dir: string, daemonServerId: string, hostServerId?: string, now?: () => string, readOnly?: boolean}} opts
   * `dir` is created `0700`; the database `0600`. A backend whose `daemonServerId` differs from the store's opens read-only (C6).
   */
  static open(opts) {
    return new Ledger(opts);
  }

  constructor({ dir, daemonServerId, hostServerId, now = nowIso, readOnly = false }) {
    if (!dir || !daemonServerId) throw new Error("dir and daemonServerId are required");
    this.#now = now;
    this.#hostServerId = hostServerId ?? daemonServerId;
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    chmodSync(dir, 0o700);
    const file = join(dir, "ledger.db");
    const exists = existsSync(file);
    this.path = file;
    let ro = readOnly;
    if (exists && !ro) {
      // Peek read-only first: a foreign daemon's backend must never run DDL, PRAGMA writes or BEGIN IMMEDIATE on this store (C6).
      const peek = new DatabaseSync(file, { readOnly: true });
      try {
        const row = peek.prepare("SELECT value FROM meta WHERE key = 'daemon_server_id'").get();
        if (row && row.value !== daemonServerId) ro = true;
      } catch {
        // no meta table yet: a partial store this daemon will initialize
      } finally {
        peek.close();
      }
    }
    if (ro) {
      if (!exists) throw new QuestionsError(CODES.NOT_FOUND, "no store to open read-only");
      this.#db = new DatabaseSync(file, { readOnly: true });
      this.#db.exec("PRAGMA busy_timeout=5000;");
      this.#readOnly = true;
      this.#identity = null;
      return;
    }
    this.#db = new DatabaseSync(file);
    chmodSync(file, 0o600); // tighten an existing, looser mode too, not only a fresh file
    this.#db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;");
    this.#db.exec(SCHEMA);
    for (const suffix of ["-wal", "-shm"]) {
      const p = file + suffix;
      if (existsSync(p)) chmodSync(p, 0o600);
    }
    this.#readOnly = false;
    this.#acquire(daemonServerId);
  }

  // ---- identity and fencing (C6) ----

  #getMeta(key) {
    const row = this.#db.prepare("SELECT value FROM meta WHERE key = ?").get(key);
    return row ? row.value : null;
  }

  #setMeta(key, value) {
    this.#db.prepare("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(key, String(value));
  }

  #acquire(daemonServerId) {
    this.#db.exec("BEGIN IMMEDIATE");
    try {
      if (this.#getMeta("store_id") === null) {
        this.#setMeta("store_id", `store_${randomUUID()}`);
        this.#setMeta("daemon_server_id", daemonServerId);
        this.#setMeta("authority_generation", 1);
        this.#setMeta("writer_epoch", 0);
        this.#setMeta("schema_version", SCHEMA_VERSION);
      }
      if (this.#getMeta("daemon_server_id") !== daemonServerId) this.#readOnly = true;
      if (this.#readOnly) {
        this.#identity = null;
      } else {
        const epoch = Number(this.#getMeta("writer_epoch")) + 1;
        const token = randomUUID();
        this.#setMeta("writer_epoch", epoch);
        this.#setMeta("active_instance_token", token);
        this.#identity = { epoch, token, generation: Number(this.#getMeta("authority_generation")) };
        // A newer epoch finding an older epoch's mid-send wake marks it uncertain and never resends it blindly (C6).
        this.#db
          .prepare("UPDATE wake_outbox SET state='uncertain', detail='mid-send at epoch change', updated_at=? WHERE state='pending' AND send_writer_epoch IS NOT NULL AND send_writer_epoch < ?")
          .run(this.#now(), epoch);
      }
      this.#db.exec("COMMIT");
    } catch (e) {
      this.#db.exec("ROLLBACK");
      throw e;
    }
    if (this.#identity) this.#rearmAll();
  }

  get storeId() {
    return this.#getMeta("store_id");
  }

  get hostServerId() {
    return this.#hostServerId;
  }

  get writerEpoch() {
    return this.#identity?.epoch ?? null;
  }

  get readOnly() {
    return this.#readOnly || this.#fenced;
  }

  get fenced() {
    return this.#fenced;
  }

  onChange(listener) {
    this.#events.on("change", listener);
    return () => {
      this.#events.off("change", listener);
    };
  }

  close() {
    this.#db.close();
  }

  #write(fn) {
    if (this.#readOnly || !this.#identity) throw new QuestionsError(CODES.READ_ONLY, "ledger opened read-only");
    if (this.#fenced) throw new QuestionsError(CODES.FENCED, "writer instance was fenced");
    this.#db.exec("BEGIN IMMEDIATE");
    let result;
    try {
      const epoch = Number(this.#getMeta("writer_epoch"));
      const token = this.#getMeta("active_instance_token");
      const generation = Number(this.#getMeta("authority_generation"));
      if (epoch !== this.#identity.epoch || token !== this.#identity.token || generation !== this.#identity.generation) {
        this.#fenced = true; // permanent: a fenced instance never re-acquires
        throw new QuestionsError(CODES.FENCED, "writer_epoch superseded");
      }
      result = fn(this.#now());
      this.#db.exec("COMMIT");
    } catch (e) {
      this.#db.exec("ROLLBACK");
      throw e;
    }
    this.#events.emit("change", { store_id: this.storeId });
    return result;
  }

  // ---- ids ----

  static #id(prefix) {
    return `${prefix}_${randomUUID().replaceAll("-", "")}`;
  }

  // ---- owners / sessions (C4, C10) ----

  /** Every lineage this agent currently owns (a successor can hold its own lineage plus a transferred one). */
  #ownersFor(agentId) {
    return this.#db.prepare("SELECT * FROM owners WHERE current_agent_id = ? ORDER BY (owner_lineage = ?) DESC, rowid ASC").all(agentId, agentId);
  }

  /**
   * The newest interactive open per agent wins, tracked in its own table so it holds BEFORE the agent owns anything: an older
   * session can never claim ownership ahead of the live one (a first call from a stale incarnation is refused, not recorded).
   */
  #checkSession(agentId, incarnation, now) {
    const row = this.#db.prepare("SELECT incarnation FROM sessions WHERE agent_id = ?").get(agentId);
    if (row && row.incarnation !== incarnation) throw new QuestionsError(CODES.STALE_INCARNATION, "stale session incarnation");
    if (!row) this.#db.prepare("INSERT INTO sessions (agent_id, incarnation, updated_at) VALUES (?,?,?)").run(agentId, incarnation, now);
  }

  /** Called on each interactive open of an agent: the new open's incarnation supersedes every older one, owner or not. */
  registerSession({ agent_id, incarnation }) {
    return this.#write((now) => {
      this.#db
        .prepare("INSERT INTO sessions (agent_id, incarnation, updated_at) VALUES (?,?,?) ON CONFLICT(agent_id) DO UPDATE SET incarnation=excluded.incarnation, updated_at=excluded.updated_at")
        .run(agent_id, incarnation, now);
      const r = this.#db.prepare("UPDATE owners SET session_incarnation = ?, updated_at = ? WHERE current_agent_id = ?").run(incarnation, now, agent_id);
      return Number(r.changes);
    });
  }

  #requireOwners(caller, now) {
    this.#checkSession(caller.agent_id, caller.incarnation, now);
    const owners = this.#ownersFor(caller.agent_id);
    if (owners.length === 0) throw new QuestionsError(CODES.NOT_OWNER, "caller owns no questions");
    return owners;
  }

  // ---- C13 batch intake ----

  /**
   * Enqueue one item or a batch. `producer` is `{ agent_id, incarnation }` taken from trusted execution context, never from the
   * payload. Returns a compact receipt (ids, revisions, statuses; never question text). Whole-batch rejections throw.
   */
  enqueue(producer, input) {
    const env = Ledger.#toEnvelope(input);
    return this.#write((now) => {
      const host = this.#hostServerId;
      this.#checkSession(producer.agent_id, producer.incarnation, now);
      let owner = this.#ownersFor(producer.agent_id)[0];
      if (!owner) {
        // A lineage this agent started but handed off belongs to its successor: a late call from the predecessor is refused.
        if (this.#db.prepare("SELECT 1 AS ok FROM owners WHERE owner_lineage = ?").get(producer.agent_id)) throw new QuestionsError(CODES.NOT_OWNER, "lineage was transferred");
        owner = { owner_lineage: producer.agent_id, current_agent_id: producer.agent_id, host_server_id: host, session_incarnation: producer.incarnation, owner_epoch: 1 };
        this.#db
          .prepare("INSERT INTO owners (owner_lineage, current_agent_id, host_server_id, session_incarnation, owner_epoch, updated_at) VALUES (?,?,?,?,?,?)")
          .run(owner.owner_lineage, owner.current_agent_id, host, owner.session_incarnation, 1, now);
      }
      const lineage = owner.owner_lineage;

      // Envelope-level rules: only an unparseable envelope, an in-batch reuse or an over-limit batch reject the whole batch.
      const seenKeys = new Set();
      const seenHolds = new Set();
      for (const raw of env.items) {
        if (raw && typeof raw === "object") {
          if (typeof raw.producer_key === "string") {
            if (seenKeys.has(raw.producer_key)) throw new QuestionsError(CODES.DUPLICATE_PRODUCER_KEY_IN_BATCH);
            seenKeys.add(raw.producer_key);
          }
          if (Array.isArray(raw.dependent_action_ids)) {
            for (const h of raw.dependent_action_ids) {
              if (typeof h !== "string") continue;
              if (seenHolds.has(h)) throw new QuestionsError(CODES.ACTION_ID_REUSED_IN_BATCH);
              seenHolds.add(h);
            }
          }
        }
      }

      let sharedHash = null;
      let sharedKey = null;
      if (env.shared_context !== undefined) {
        const block = normalizeContextBlock(env.shared_context);
        if (!block.ok) throw new QuestionsError(block.code, block.reason);
        const existing = this.#db
          .prepare("SELECT context_hash FROM context_refs WHERE host_server_id=? AND producer_lineage=? AND block_key=?")
          .get(host, lineage, block.block_key);
        if (existing && existing.context_hash !== block.context_hash) throw new QuestionsError(CODES.CONTEXT_KEY_CONFLICT, "block_key already names other content");
        this.#putContextBlock(host, lineage, block, now);
        sharedHash = block.context_hash;
        sharedKey = block.block_key;
      }
      const resolveContext = (ref) => {
        if (sharedKey !== null && ref === sharedKey) return sharedHash;
        const row = this.#db.prepare("SELECT context_hash FROM context_refs WHERE host_server_id=? AND producer_lineage=? AND block_key=?").get(host, lineage, ref);
        return row ? row.context_hash : null;
      };

      // Per-item validation. A bad item comes back rejected with a code; valid siblings still persist (C13).
      const plan = env.items.map((raw) => {
        const n = normalizeItem(raw, resolveContext);
        if (!n.ok) return { rejected: n.code };
        const found = this.#db
          .prepare("SELECT question_id, decision_revision, record_version FROM questions WHERE host_server_id=? AND producer_lineage=? AND producer_key=?")
          .get(host, lineage, n.value.producer_key);
        if (found) {
          const same = this.#db.prepare("SELECT 1 AS ok FROM question_revisions WHERE question_id=? AND payload_hash=?").get(found.question_id, n.payload_hash);
          return same ? { existing: found, dropped: n.dropped } : { rejected: CODES.PAYLOAD_MISMATCH };
        }
        for (const h of n.value.dependent_action_ids) {
          if (this.#db.prepare("SELECT 1 AS ok FROM action_tombstones WHERE dependent_action_id=?").get(h)) return { rejected: CODES.ACTION_ID_ALREADY_BOUND };
        }
        return { item: n, dropped: n.dropped };
      });

      const fresh = plan.filter((p) => p.item).length;
      const open = this.#db.prepare("SELECT COUNT(*) AS n FROM questions WHERE producer_lineage=? AND status='open'").get(lineage).n;
      if (open + fresh > LIMITS.MAX_OPEN_PER_PRODUCER) throw new QuestionsError(CODES.PRODUCER_OPEN_LIMIT);

      const batchId = Ledger.#id("bat");
      const results = plan.map((p, i) => {
        // Echo a key only if the store would have accepted it as one: a rejected receipt never reflects raw producer input.
        const base = { producer_key: isSafeId(env.items[i]?.producer_key) ? env.items[i].producer_key : null };
        if (p.rejected) return { ...base, status: "rejected", code: p.rejected };
        if (p.existing) return { ...base, status: "existing", question_id: p.existing.question_id, decision_revision: p.existing.decision_revision, record_version: p.existing.record_version };
        const v = p.item.value;
        const qid = Ledger.#id("q");
        const digest = computeQuestionDigest({ producer_lineage: lineage, producer_key: v.producer_key, kind: v.kind, title: v.title, keys: v.keys, context_hash: v.context_hash, dependent_action_ids: v.dependent_action_ids });
        this.#db
          .prepare(
            `INSERT INTO questions (question_id, store_id, host_server_id, producer_lineage, producer_key, batch_key, source_agent_id, source_incarnation,
              owner_lineage, kind, title, keys_json, dependent_action_ids_json, context_hash, question_digest, status, decision_revision, record_version, created_at, updated_at)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'open',1,1,?,?)`,
          )
          .run(qid, this.storeId, host, lineage, v.producer_key, env.batch_key ?? null, producer.agent_id, producer.incarnation, lineage, v.kind, v.title, JSON.stringify(v.keys), JSON.stringify(v.dependent_action_ids), v.context_hash, digest, now, now);
        this.#db
          .prepare("INSERT INTO question_revisions (question_id, decision_revision, context_hash, question_digest, payload_hash, payload_json, created_at) VALUES (?,?,?,?,?,?,?)")
          .run(qid, 1, v.context_hash, digest, p.item.payload_hash, JSON.stringify(v), now);
        for (const h of v.dependent_action_ids) {
          this.#db.prepare("INSERT INTO action_tombstones (dependent_action_id, question_id, host_server_id, bound_at) VALUES (?,?,?,?)").run(h, qid, host, now);
        }
        const out = { ...base, status: "created", question_id: qid, decision_revision: 1, record_version: 1 };
        if (v.dependent_action_ids.length) out.held_ids = v.dependent_action_ids;
        if (p.dropped) out.dropped_fields = p.dropped;
        return out;
      });
      const receipt = { batch_id: batchId, results };
      if (sharedHash) receipt.context_hash = sharedHash;
      return receipt;
    });
  }

  static #toEnvelope(input) {
    if (input === null || typeof input !== "object" || Array.isArray(input)) throw new QuestionsError(CODES.INVALID_ENVELOPE);
    let env = input;
    if (!Array.isArray(input.items)) {
      // A single item is a batch of one with no envelope fields.
      env = { items: [input] };
    } else {
      const unknown = Object.keys(input).filter((k) => !["batch_key", "shared_context", "items"].includes(k));
      if (unknown.length) throw new QuestionsError(CODES.INVALID_ENVELOPE, "unknown envelope field");
    }
    if (env.batch_key !== undefined && (typeof env.batch_key !== "string" || env.batch_key.length === 0 || env.batch_key.length > LIMITS.MAX_ID)) {
      throw new QuestionsError(CODES.INVALID_ENVELOPE, "batch_key");
    }
    if (env.items.length < 1) throw new QuestionsError(CODES.INVALID_ENVELOPE, "empty batch");
    if (env.items.length > LIMITS.MAX_BATCH_ITEMS) throw new QuestionsError(CODES.BATCH_TOO_MANY_ITEMS);
    let bytes;
    try {
      bytes = Buffer.byteLength(JSON.stringify(env), "utf8");
    } catch {
      throw new QuestionsError(CODES.INVALID_ENVELOPE);
    }
    if (bytes > LIMITS.MAX_BATCH_BYTES) throw new QuestionsError(CODES.BATCH_TOO_LARGE);
    return env;
  }

  #putContextBlock(host, lineage, block, now) {
    this.#db
      .prepare("INSERT OR IGNORE INTO context_blocks (host_server_id, producer_lineage, context_hash, canonical_json, created_at) VALUES (?,?,?,?,?)")
      .run(host, lineage, block.context_hash, JSON.stringify(block.content), now);
    this.#db
      .prepare("INSERT OR IGNORE INTO context_refs (host_server_id, producer_lineage, block_key, context_hash, created_at) VALUES (?,?,?,?,?)")
      .run(host, lineage, block.block_key, block.context_hash, now);
  }

  /**
   * Revise a shared context block (C13): one new immutable block, then every affected item of THIS producer gets decision_revision+1
   * and the new context_hash, atomically (all or nothing). An answer bound to the old revision becomes `stale` and the item reopens.
   */
  reviseContext(producer, { from_block_key, new_context, expected_revisions }) {
    return this.#write((now) => {
      const owner = this.#requireOwners({ agent_id: producer.agent_id, incarnation: producer.incarnation }, now)[0];
      const host = this.#hostServerId;
      const lineage = owner.owner_lineage;
      if (this.#db.prepare("SELECT COUNT(*) AS n FROM action_attempts WHERE owner_lineage=? AND state IN ('claimed','uncertain')").get(lineage).n > 0) {
        throw new QuestionsError(CODES.NOT_REVISABLE, "claimed or uncertain action");
      }
      const block = normalizeContextBlock(new_context);
      if (!block.ok) throw new QuestionsError(block.code, block.reason);
      const old = this.#db.prepare("SELECT context_hash FROM context_refs WHERE host_server_id=? AND producer_lineage=? AND block_key=?").get(host, lineage, from_block_key);
      if (!old) throw new QuestionsError(CODES.CONTEXT_REF_UNKNOWN);
      const clash = this.#db.prepare("SELECT context_hash FROM context_refs WHERE host_server_id=? AND producer_lineage=? AND block_key=?").get(host, lineage, block.block_key);
      if (clash && clash.context_hash !== block.context_hash) throw new QuestionsError(CODES.CONTEXT_KEY_CONFLICT);
      if (old.context_hash === block.context_hash) throw new QuestionsError(CODES.NOT_REVISABLE, "context unchanged");
      const affected = this.#db
        .prepare("SELECT * FROM questions WHERE host_server_id=? AND producer_lineage=? AND context_hash=? ORDER BY created_at, question_id")
        .all(host, lineage, old.context_hash);
      // A cancelled or withdrawn item is final: it is not revised and does not block its siblings.
      const targets = affected.filter((q) => ["open", "answered"].includes(q.status));
      if (targets.length === 0) throw new QuestionsError(CODES.NOT_REVISABLE, "no revisable items");
      if (expected_revisions) {
        for (const q of targets) {
          if (Object.hasOwn(expected_revisions, q.question_id) && expected_revisions[q.question_id] !== q.decision_revision) throw new QuestionsError(CODES.REVISION_CONFLICT);
        }
      }
      this.#putContextBlock(host, lineage, block, now);
      const revised = [];
      for (const q of targets) {
        const keys = parse(q.keys_json);
        const holds = parse(q.dependent_action_ids_json);
        const rev = q.decision_revision + 1;
        const digest = computeQuestionDigest({ producer_lineage: lineage, producer_key: q.producer_key, kind: q.kind, title: q.title, keys, context_hash: block.context_hash, dependent_action_ids: holds });
        const payload = { producer_key: q.producer_key, kind: q.kind, title: q.title, context_hash: block.context_hash, keys, dependent_action_ids: holds };
        this.#db
          .prepare("INSERT INTO question_revisions (question_id, decision_revision, context_hash, question_digest, payload_hash, payload_json, created_at) VALUES (?,?,?,?,?,?,?)")
          .run(q.question_id, rev, block.context_hash, digest, `sha256:${jcsSha256(payload)}`, JSON.stringify(payload), now);
        if (q.status === "answered") {
          const active = this.#db.prepare("SELECT answer_id FROM answers WHERE question_id=? AND status='active' AND decision='answer'").get(q.question_id);
          if (active) {
            this.#db.prepare("UPDATE answers SET status='stale' WHERE answer_id=?").run(active.answer_id);
            this.#settle(q, "stale", { answer_id: active.answer_id, reason: "context revised", revision: q.decision_revision }, now);
          }
        }
        this.#db
          .prepare("UPDATE questions SET decision_revision=?, context_hash=?, question_digest=?, status='open', record_version=record_version+1, updated_at=? WHERE question_id=?")
          .run(rev, block.context_hash, digest, now, q.question_id);
        revised.push({ producer_key: q.producer_key, question_id: q.question_id, decision_revision: rev, record_version: q.record_version + 1 });
      }
      return { context_hash: block.context_hash, revised };
    });
  }

  // ---- settlement plumbing ----

  /** Record one settlement event and its delivery to the owner's current epoch, then arm at most one wake (C8, C11, C13). */
  #settle(q, status, { answer_id = null, reason = null, revision = q.decision_revision }, now) {
    const seq = Number(
      this.#db
        .prepare("INSERT INTO settlements (question_id, decision_revision, status, answer_id, reason, owner_lineage, created_at) VALUES (?,?,?,?,?,?,?)")
        .run(q.question_id, revision, status, answer_id, reason, q.owner_lineage, now).lastInsertRowid,
    );
    const owner = this.#db.prepare("SELECT owner_epoch FROM owners WHERE owner_lineage=?").get(q.owner_lineage);
    this.#db
      .prepare("INSERT INTO settlement_deliveries (settlement_seq, owner_lineage, owner_epoch, state, created_at) VALUES (?,?,?,'pending',?)")
      .run(seq, q.owner_lineage, owner.owner_epoch, now);
    this.#db.prepare("INSERT OR IGNORE INTO owner_cursors (owner_lineage, owner_epoch) VALUES (?,?)").run(q.owner_lineage, owner.owner_epoch);
    this.#armWake(q.owner_lineage, owner.owner_epoch, now);
    return seq;
  }

  #tombstoneHolds(q, reason, now) {
    this.#db.prepare("UPDATE action_tombstones SET tombstoned_at=COALESCE(tombstoned_at, ?), reason=COALESCE(reason, ?) WHERE question_id=?").run(now, reason, q.question_id);
  }

  /** At most one pending/accepted wake per owner lineage (partial unique index); an uncertain one never suppresses the next (C11). */
  #armWake(lineage, epoch, now) {
    const pending = this.#db
      .prepare("SELECT MAX(settlement_seq) AS m FROM settlement_deliveries WHERE owner_lineage=? AND owner_epoch=? AND state='pending'")
      .get(lineage, epoch);
    if (pending.m == null) return false;
    const live = this.#db.prepare("SELECT wake_id FROM wake_outbox WHERE owner_lineage=? AND state IN ('pending','accepted')").get(lineage);
    if (live) return false;
    // An archived owner is never woken. Its wake was retired as 'owner archived'; arming again for the SAME unacknowledged range
    // would only grow the outbox every watchdog tick, so wait for a newer settlement.
    const retired = this.#db
      .prepare("SELECT MAX(max_seq) AS m FROM wake_outbox WHERE owner_lineage=? AND owner_epoch=? AND state='superseded' AND detail='owner archived'")
      .get(lineage, epoch);
    if (retired.m != null && pending.m <= retired.m) return false;
    this.#db
      .prepare("INSERT INTO wake_outbox (wake_id, owner_lineage, owner_epoch, state, max_seq, created_at, updated_at) VALUES (?,?,?,'pending',?,?,?)")
      .run(Ledger.#id("wk"), lineage, epoch, pending.m, now, now);
    // Bounded history: keep the newest terminal rows per owner lineage (the live row and the latest archived marker always survive).
    this.#db
      .prepare(
        `DELETE FROM wake_outbox WHERE owner_lineage=? AND state IN ('receipt_confirmed','superseded','uncertain')
         AND wake_id NOT IN (SELECT wake_id FROM wake_outbox WHERE owner_lineage=? AND state IN ('receipt_confirmed','superseded','uncertain') ORDER BY created_at DESC, rowid DESC LIMIT ?)`,
      )
      .run(lineage, lineage, LIMITS.WAKE_HISTORY);
    return true;
  }

  #rearmAll() {
    this.#write((now) => {
      const owners = this.#db.prepare("SELECT owner_lineage, owner_epoch FROM owners").all();
      for (const o of owners) this.#armWake(o.owner_lineage, o.owner_epoch, now);
    });
  }

  // ---- operator decisions: Tier A at minimum, fail closed (C5, C9) ----

  /** Issue a single-use, store-issued challenge bound to (question, revision, digest, producer). Grants nothing by itself. */
  issueChallenge({ question_id }) {
    return this.#write((now) => {
      const q = this.#question(question_id);
      if (q.status !== "open") throw new QuestionsError(CODES.NOT_OPEN);
      const live = this.#db
        .prepare("SELECT * FROM challenges WHERE question_id=? AND decision_revision=? AND question_digest=? AND consumed_at IS NULL AND expires_at > ? ORDER BY issued_at DESC LIMIT 1")
        .get(q.question_id, q.decision_revision, q.question_digest, now);
      if (live) return Ledger.#challengeView(live);
      const row = {
        challenge_id: Ledger.#id("chg"),
        question_id: q.question_id,
        decision_revision: q.decision_revision,
        question_digest: q.question_digest,
        producer_lineage: q.producer_lineage,
        producer_key: q.producer_key,
        issued_at: now,
        expires_at: new Date(Date.parse(now) + LIMITS.CHALLENGE_TTL_MS).toISOString(),
      };
      this.#db
        .prepare("INSERT INTO challenges (challenge_id, question_id, decision_revision, question_digest, producer_lineage, producer_key, issued_at, expires_at) VALUES (?,?,?,?,?,?,?,?)")
        .run(row.challenge_id, row.question_id, row.decision_revision, row.question_digest, row.producer_lineage, row.producer_key, row.issued_at, row.expires_at);
      return Ledger.#challengeView(row);
    });
  }

  static #challengeView(r) {
    return { challenge_id: r.challenge_id, question_id: r.question_id, decision_revision: r.decision_revision, question_digest: r.question_digest, expires_at: r.expires_at };
  }

  #question(id) {
    const q = this.#db.prepare("SELECT * FROM questions WHERE question_id = ?").get(id);
    if (!q) throw new QuestionsError(CODES.NOT_FOUND);
    return q;
  }

  /**
   * Operator Submit (`decision: 'answer'`) or cancel (`decision: 'cancel'`). One BEGIN IMMEDIATE transaction: CAS on status and
   * decision_revision, challenge check, full answer validation, verification of the stored envelope, then answer + challenge
   * consumption + tombstones + settlement + delivery + wake. ANY failure rolls back: zero answer, zero tombstone, zero settlement,
   * and the challenge stays unconsumed (F6, F9). The authority tier is the verifier's output; payload actors are ignored.
   */
  settle({ question_id, decision = "answer", decision_revision, expected_record_version, challenge_id, answers, guidance_text, attestation }, verifier = failClosedVerifier) {
    return this.#write((now) => {
      const q = this.#question(question_id);
      if (q.status !== "open") throw new QuestionsError(CODES.NOT_OPEN);
      if (decision !== "answer" && decision !== "cancel") throw new QuestionsError(CODES.ANSWER_INVALID, "decision");
      if (decision_revision !== q.decision_revision) throw new QuestionsError(CODES.REVISION_CONFLICT);
      if (expected_record_version !== undefined && expected_record_version !== q.record_version) throw new QuestionsError(CODES.VERSION_CONFLICT);
      const ch = challenge_id ? this.#db.prepare("SELECT * FROM challenges WHERE challenge_id=?").get(challenge_id) : null;
      if (
        !ch || ch.consumed_at !== null || ch.expires_at <= now || ch.question_id !== q.question_id || ch.decision_revision !== q.decision_revision ||
        ch.question_digest !== q.question_digest || ch.producer_lineage !== q.producer_lineage || ch.producer_key !== q.producer_key
      ) {
        throw new QuestionsError(CODES.CHALLENGE_INVALID);
      }
      let answersMap = null;
      if (decision === "answer") {
        const v = validateAnswers(parse(q.keys_json), answers, guidance_text);
        if (!v.ok) throw new QuestionsError(v.code, v.reason);
        answersMap = v.answers_map;
      }
      const ownerNow = this.#db.prepare("SELECT owner_epoch FROM owners WHERE owner_lineage=?").get(q.owner_lineage);
      const envelope = buildSubmitEnvelope({
        store_id: this.storeId,
        authority_generation: this.#identity.generation,
        host_server_id: q.host_server_id,
        question_id: q.question_id,
        decision_revision: q.decision_revision,
        question_digest: q.question_digest,
        challenge_id: ch.challenge_id,
        producer_lineage: q.producer_lineage,
        producer_key: q.producer_key,
        source_incarnation: q.source_incarnation,
        owner_lineage: q.owner_lineage,
        owner_epoch: ownerNow.owner_epoch,
        context_hash: q.context_hash,
        decision,
        answers_map: answersMap,
      });
      const provenance = requireVerifiedProvenance(verifier.verify(envelope, attestation));
      const answerId = Ledger.#id("ans");
      this.#db.prepare("UPDATE challenges SET consumed_at=? WHERE challenge_id=?").run(now, ch.challenge_id);
      this.#db
        .prepare("INSERT INTO answers (answer_id, question_id, decision_revision, context_hash, question_digest, decision, answers_map_json, challenge_id, provenance_json, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,'active',?)")
        .run(answerId, q.question_id, q.decision_revision, q.context_hash, q.question_digest, decision, answersMap ? JSON.stringify(answersMap) : null, ch.challenge_id, JSON.stringify(provenance), now);
      const status = decision === "answer" ? "answered" : "cancelled";
      this.#db.prepare("UPDATE questions SET status=?, record_version=record_version+1, updated_at=? WHERE question_id=?").run(status, now, q.question_id);
      this.#tombstoneHolds(q, status, now);
      const seq = this.#settle(q, status, { answer_id: answerId }, now);
      return { answer_id: answerId, status, settled_seq: seq, record_version: q.record_version + 1, authorizes: [], provenance: { tier: provenance.tier, channel: provenance.channel } };
    });
  }

  /** Producer withdraws its own open question (CAS on status and optional record_version). Settles `withdrawn`; releases nothing. */
  withdraw(producer, { question_id, expected_record_version, reason }) {
    return this.#write((now) => {
      const owners = this.#requireOwners(producer, now);
      const q = this.#question(question_id);
      if (!owners.some((o) => o.owner_lineage === q.owner_lineage)) throw new QuestionsError(CODES.NOT_OWNER);
      if (q.status !== "open") throw new QuestionsError(CODES.NOT_OPEN);
      if (expected_record_version !== undefined && expected_record_version !== q.record_version) throw new QuestionsError(CODES.VERSION_CONFLICT);
      this.#db.prepare("UPDATE questions SET status='withdrawn', record_version=record_version+1, updated_at=? WHERE question_id=?").run(now, q.question_id);
      this.#tombstoneHolds(q, "withdrawn", now);
      const seq = this.#settle(q, "withdrawn", { reason: reason ? sanitizeBlock(reason).slice(0, 200) : null }, now);
      return { question_id: q.question_id, status: "withdrawn", settled_seq: seq, record_version: q.record_version + 1 };
    });
  }

  // ---- owner read / ack (C8, C13) ----

  /**
   * Repeatable owner read: every unacknowledged settled item for the verified (owner_lineage, owner_epoch, incarnation), oldest first,
   * in one compact response. Reading never consumes its own evidence; `ack_through` piggybacks an ACK of a previously issued range.
   */
  readSettled(caller, { ack_through, limit } = {}) {
    return this.#write((now) => {
      const owners = this.#requireOwners(caller, now);
      if (ack_through !== undefined) this.#ack(owners, ack_through, now);
      const page = Math.max(1, Math.min(Number.isInteger(limit) ? limit : LIMITS.READ_PAGE, LIMITS.READ_PAGE));
      // An agent can own several lineages at once (its own plus a transferred one): one response covers all of them, in seq order.
      const scope = owners.map(() => "(d.owner_lineage=? AND d.owner_epoch=?)").join(" OR ");
      const rows = this.#db
        .prepare(
          `SELECT s.seq, s.question_id, s.decision_revision, s.status, s.answer_id, s.reason, q.producer_key, d.owner_lineage
           FROM settlement_deliveries d JOIN settlements s ON s.seq = d.settlement_seq JOIN questions q ON q.question_id = s.question_id
           WHERE d.state='pending' AND (${scope}) ORDER BY s.seq LIMIT ?`,
        )
        .all(...owners.flatMap((o) => [o.owner_lineage, o.owner_epoch]), page + 1);
      const hasMore = rows.length > page;
      const shown = rows.slice(0, page);
      const items = shown.map((r) => {
        const item = { seq: r.seq, question_id: r.question_id, producer_key: r.producer_key, decision_revision: r.decision_revision, status: r.status, answer_id: r.answer_id, authorizes: [] };
        if (r.reason) item.reason = r.reason;
        if (r.status === "answered") item.answers_map = parse(this.#db.prepare("SELECT answers_map_json AS a FROM answers WHERE answer_id=?").get(r.answer_id).a);
        return item;
      });
      // Issued ranges are tracked per (lineage, epoch): everything up to the last returned seq was returned, so each is contiguous.
      for (const o of owners) {
        const mine = shown.filter((r) => r.owner_lineage === o.owner_lineage);
        if (mine.length) {
          const top = mine[mine.length - 1].seq;
          this.#db.prepare("UPDATE owner_cursors SET issued_through=MAX(issued_through, ?) WHERE owner_lineage=? AND owner_epoch=?").run(top, o.owner_lineage, o.owner_epoch);
        }
      }
      const acked = Math.max(0, ...owners.map((o) => this.#cursor(o).acked_through));
      const through = items.length ? items[items.length - 1].seq : acked;
      return { owner_epoch: owners[0].owner_epoch, lineages: owners.map((o) => ({ owner_lineage: o.owner_lineage, owner_epoch: o.owner_epoch })), items, through_seq: through, has_more: hasMore };
    });
  }

  /** ACK only an issued contiguous range received by this same owner and epoch; arbitrary cursor jumps are refused. */
  ackSettled(caller, { through_seq }) {
    return this.#write((now) => this.#ack(this.#requireOwners(caller, now), through_seq, now));
  }

  #cursor(owner) {
    return this.#db.prepare("SELECT * FROM owner_cursors WHERE owner_lineage=? AND owner_epoch=?").get(owner.owner_lineage, owner.owner_epoch) ?? { issued_through: 0, acked_through: 0 };
  }

  #ack(owners, through, now) {
    if (!Number.isInteger(through) || through < 0) throw new QuestionsError(CODES.ACK_BEYOND_ISSUED, "through_seq");
    if (through > Math.max(0, ...owners.map((o) => this.#cursor(o).issued_through))) throw new QuestionsError(CODES.ACK_BEYOND_ISSUED);
    let rearmed = false;
    let remaining = 0;
    let ackedMax = 0;
    for (const owner of owners) {
      const cur = this.#cursor(owner);
      const upTo = Math.min(through, cur.issued_through); // never past what this lineage was actually shown
      if (upTo > cur.acked_through) {
        this.#db
          .prepare("UPDATE settlement_deliveries SET state='receipt_confirmed' WHERE owner_lineage=? AND owner_epoch=? AND state='pending' AND settlement_seq<=?")
          .run(owner.owner_lineage, owner.owner_epoch, upTo);
        this.#db.prepare("UPDATE owner_cursors SET acked_through=? WHERE owner_lineage=? AND owner_epoch=?").run(upTo, owner.owner_lineage, owner.owner_epoch);
        this.#db
          .prepare("UPDATE wake_outbox SET state='receipt_confirmed', updated_at=? WHERE owner_lineage=? AND owner_epoch=? AND state IN ('pending','accepted','uncertain') AND max_seq<=?")
          .run(now, owner.owner_lineage, owner.owner_epoch, upTo);
      }
      // H+1 arrived while the owner read: keep exactly one wake outstanding for it.
      rearmed = this.#armWake(owner.owner_lineage, owner.owner_epoch, now) || rearmed;
      remaining += this.#db.prepare("SELECT COUNT(*) AS n FROM settlement_deliveries WHERE owner_lineage=? AND owner_epoch=? AND state='pending'").get(owner.owner_lineage, owner.owner_epoch).n;
      ackedMax = Math.max(ackedMax, upTo, cur.acked_through);
    }
    return { acked_through: ackedMax, remaining, wake_rearmed: rearmed };
  }

  // ---- C10 atomic epoch transition ----

  /**
   * Transfer an owner lineage N -> N+1 in one transaction: bump epoch by CAS, supersede N wakes, create successor delivery
   * references for unacknowledged epoch-N events (history is never mutated; `authorizes: []` throughout), arm one successor wake.
   * Authorization is structural here (predecessor initiates AND successor accepts, or a verified operator attestation for a dead
   * predecessor); the plugin exposes no tool for it in Phase 1a. Late epoch-N reads/ACKs then fail STALE_INCARNATION/NOT_OWNER.
   */
  transferOwner({ owner_lineage, expected_epoch, successor, initiated_by, accepted_by, operator_attestation }, verifier = failClosedVerifier) {
    return this.#write((now) => {
      const owner = this.#db.prepare("SELECT * FROM owners WHERE owner_lineage=?").get(owner_lineage);
      if (!owner) throw new QuestionsError(CODES.NOT_FOUND);
      if (owner.owner_epoch !== expected_epoch) throw new QuestionsError(CODES.STALE_EPOCH);
      const live = this.#db.prepare("SELECT COUNT(*) AS n FROM action_attempts WHERE owner_lineage=? AND state IN ('claimed','uncertain')").get(owner_lineage).n;
      if (live > 0) throw new QuestionsError(CODES.TRANSFER_BLOCKED, "claimed or uncertain action");
      const mutual = initiated_by === owner.current_agent_id && accepted_by === successor.agent_id;
      if (!mutual) {
        if (!operator_attestation) throw new QuestionsError(CODES.TRANSFER_UNAUTHORIZED);
        requireVerifiedProvenance(
          verifier.verify({ type: "ade-question-transfer", version: SCHEMA_VERSION, store_id: this.storeId, owner_lineage, expected_epoch, successor_agent_id: successor.agent_id }, operator_attestation),
        );
      }
      const next = owner.owner_epoch + 1;
      this.#db
        .prepare("UPDATE owners SET current_agent_id=?, session_incarnation=?, owner_epoch=?, updated_at=? WHERE owner_lineage=? AND owner_epoch=?")
        .run(successor.agent_id, successor.incarnation, next, now, owner_lineage, owner.owner_epoch);
      this.#db
        .prepare("UPDATE wake_outbox SET state='superseded', detail='owner epoch transfer', updated_at=? WHERE owner_lineage=? AND owner_epoch<=? AND state IN ('pending','accepted')")
        .run(now, owner_lineage, owner.owner_epoch);
      const carried = this.#db
        .prepare("SELECT settlement_seq FROM settlement_deliveries WHERE owner_lineage=? AND owner_epoch=? AND state='pending' ORDER BY settlement_seq")
        .all(owner_lineage, owner.owner_epoch);
      this.#db.prepare("UPDATE settlement_deliveries SET state='superseded' WHERE owner_lineage=? AND owner_epoch=? AND state='pending'").run(owner_lineage, owner.owner_epoch);
      for (const c of carried) {
        this.#db.prepare("INSERT INTO settlement_deliveries (settlement_seq, owner_lineage, owner_epoch, state, created_at) VALUES (?,?,?,'pending',?)").run(c.settlement_seq, owner_lineage, next, now);
      }
      this.#db
        .prepare("INSERT INTO sessions (agent_id, incarnation, updated_at) VALUES (?,?,?) ON CONFLICT(agent_id) DO UPDATE SET incarnation=excluded.incarnation, updated_at=excluded.updated_at")
        .run(successor.agent_id, successor.incarnation, now);
      this.#db.prepare("INSERT OR IGNORE INTO owner_cursors (owner_lineage, owner_epoch) VALUES (?,?)").run(owner_lineage, next);
      const armed = this.#armWake(owner_lineage, next, now);
      return { owner_epoch: next, carried: carried.length, wake_armed: armed };
    });
  }

  // ---- wake outbox (driven by wake.mjs) ----

  pendingWakes() {
    return this.#db
      .prepare(
        `SELECT w.wake_id, w.owner_lineage, w.owner_epoch, w.max_seq, w.attempts, o.current_agent_id AS agent_id,
                (SELECT COUNT(*) FROM settlement_deliveries d WHERE d.owner_lineage=w.owner_lineage AND d.owner_epoch=w.owner_epoch AND d.state='pending') AS n
         FROM wake_outbox w JOIN owners o ON o.owner_lineage=w.owner_lineage WHERE w.state='pending' AND w.send_writer_epoch IS NULL ORDER BY w.created_at`,
      )
      .all();
  }

  /** Claim a wake row inside a TX (send happens outside). Returns null when the wake is no longer current. */
  beginWakeSend(wake_id) {
    return this.#write((now) => {
      const w = this.#db.prepare("SELECT * FROM wake_outbox WHERE wake_id=?").get(wake_id);
      if (!w || w.state !== "pending" || w.send_writer_epoch !== null) return null;
      const owner = this.#db.prepare("SELECT * FROM owners WHERE owner_lineage=?").get(w.owner_lineage);
      const pending = this.#db.prepare("SELECT COUNT(*) AS n FROM settlement_deliveries WHERE owner_lineage=? AND owner_epoch=? AND state='pending'").get(w.owner_lineage, w.owner_epoch).n;
      if (!owner || owner.owner_epoch !== w.owner_epoch || pending === 0) {
        this.#db.prepare("UPDATE wake_outbox SET state='superseded', detail='no longer current', updated_at=? WHERE wake_id=?").run(now, wake_id);
        return null;
      }
      this.#db.prepare("UPDATE wake_outbox SET attempts=attempts+1, send_writer_epoch=?, updated_at=? WHERE wake_id=?").run(this.#identity.epoch, now, wake_id);
      return { wake_id, agent_id: owner.current_agent_id, owner_lineage: w.owner_lineage, owner_epoch: w.owner_epoch, count: pending };
    });
  }

  finishWake(wake_id, outcome, detail) {
    if (!["accepted", "uncertain", "superseded"].includes(outcome)) throw new Error("bad wake outcome");
    return this.#write((now) => {
      this.#db.prepare("UPDATE wake_outbox SET state=?, detail=?, updated_at=? WHERE wake_id=? AND state='pending'").run(outcome, detail ?? null, now, wake_id);
      return true;
    });
  }

  /** Release a claimed-but-unsent wake back to pending (the owner is busy: defer to the next turn boundary, never steer). */
  deferWake(wake_id) {
    return this.#write((now) => {
      this.#db.prepare("UPDATE wake_outbox SET send_writer_epoch=NULL, attempts=MAX(attempts-1,0), updated_at=? WHERE wake_id=? AND state='pending'").run(now, wake_id);
      return true;
    });
  }

  /** Zero-token watchdog: re-arm one wake for any owner with unacknowledged deliveries and no live wake (an uncertain wake never suppresses it). */
  watchdog() {
    return this.#write((now) => {
      let n = 0;
      for (const o of this.#db.prepare("SELECT owner_lineage, owner_epoch FROM owners").all()) if (this.#armWake(o.owner_lineage, o.owner_epoch, now)) n += 1;
      return n;
    });
  }

  // ---- read models for the central screen ----

  /** Everything the central screen needs, as plain data (rendered inert by the client). Never includes provenance secrets. */
  snapshot({ include_settled = true } = {}) {
    // Always return every open question so settled history never crowds out an unanswered item; bound settled history separately.
    const openRows = this.#db
      .prepare("SELECT * FROM questions WHERE status='open' ORDER BY created_at DESC, question_id")
      .all();
    const settledRows = include_settled
      ? this.#db
          .prepare("SELECT * FROM questions WHERE status!='open' ORDER BY updated_at DESC, created_at DESC, question_id LIMIT 500")
          .all()
      : [];
    const rows = [...openRows, ...settledRows];
    const cards = rows.map((q) => {
      const ctx = q.context_hash
        ? parse(this.#db.prepare("SELECT canonical_json AS c FROM context_blocks WHERE host_server_id=? AND producer_lineage=? AND context_hash=?").get(q.host_server_id, q.producer_lineage, q.context_hash)?.c)
        : null;
      const owner = this.#db.prepare("SELECT current_agent_id, owner_epoch FROM owners WHERE owner_lineage=?").get(q.owner_lineage);
      const ans = this.#db.prepare("SELECT answer_id, decision, answers_map_json, provenance_json, status FROM answers WHERE question_id=? AND status='active'").get(q.question_id);
      return {
        store_id: q.store_id,
        question_id: q.question_id,
        host_server_id: q.host_server_id,
        batch_key: q.batch_key,
        kind: q.kind,
        title: q.title,
        keys: parse(q.keys_json),
        context: ctx,
        context_hash: q.context_hash,
        decision_revision: q.decision_revision,
        record_version: q.record_version,
        question_digest: q.question_digest,
        status: q.status,
        origin_agent_id: q.source_agent_id,
        owner_agent_id: owner?.current_agent_id ?? null,
        owner_epoch: owner?.owner_epoch ?? null,
        held_ids: parse(q.dependent_action_ids_json),
        bound_action_banner: "This answer releases no action",
        authorizes: [],
        created_at: q.created_at,
        updated_at: q.updated_at,
        answer: ans ? { answer_id: ans.answer_id, decision: ans.decision, answers_map: parse(ans.answers_map_json), tier: parse(ans.provenance_json).tier } : null,
      };
    });
    const hw = this.#db.prepare("SELECT COALESCE(MAX(record_version),0) AS m, COUNT(*) AS n FROM questions").get();
    return { store_id: this.storeId, host_server_id: this.#hostServerId, read_only: this.readOnly, cards, cursor: `${hw.n}:${this.#db.prepare("SELECT COALESCE(MAX(seq),0) AS s FROM settlements").get().s}:${this.#sumVersions()}` };
  }

  #sumVersions() {
    return this.#db.prepare("SELECT COALESCE(SUM(record_version),0) AS s FROM questions").get().s;
  }

  // ---- test / ops introspection (read-only) ----

  /** Open questions in the ledger (the Fleet view's open-question count). */
  openCount() {
    return this.#db.prepare("SELECT COUNT(*) AS n FROM questions WHERE status='open'").get().n;
  }

  count(table) {
    if (!/^[a-z_]+$/.test(table)) throw new Error("bad table");
    return this.#db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n;
  }

  rows(sql, ...params) {
    if (!/^\s*select\b/i.test(sql)) throw new Error("read-only introspection");
    return this.#db.prepare(sql).all(...params);
  }

  fileMode() {
    return { dir: statSync(dirname(this.path)).mode & 0o777, db: statSync(this.path).mode & 0o777 };
  }

  pragma(name) {
    if (!/^[a-z_]+$/.test(name)) throw new Error("bad pragma");
    return Object.values(this.#db.prepare(`PRAGMA ${name}`).get())[0];
  }
}
