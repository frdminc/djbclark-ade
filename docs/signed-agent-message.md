# Signed agent-message contract ("item 24"): Phase 0 implementation

Snapshot **2026-12-06** (original paper draft 2026-11-12; Phase 0 implemented
after operator S9 unpause and Gemini 4 Carbon frontier consult on 2026-12-06).

Authority: [`docs/setup-plan.md`](setup-plan.md) implementation contract §8
("S9 signing prerequisite") and § S9.3-4; [`docs/s9-cloud-paseo.md`](s9-cloud-paseo.md)
prerequisites **B1** and phase **D1** (Phase 0 — contract freeze). Naming per
contract §8: "item 24" is the **operator's planned signed-agent-message
contract**, not Carried #24 in [`docs/queue.md`](queue.md) (dynamic
model/effort), which is unrelated.

**Status:** **Phase 0 shipped (2026-12-06).** The versioned JSON Schemas
([`config/schemas/signed-agent-message.v1.schema.json`](../config/schemas/signed-agent-message.v1.schema.json),
[`config/schemas/operator-approval.v1.schema.json`](../config/schemas/operator-approval.v1.schema.json)),
unsigned golden fixtures (`tests/fixtures/item24/`), Node 22 Ed25519/JCS core
(`lib/ade-sign/`), Python registry/replay/CLI layer (`bin/ade_sign.py`,
`bin/ade-sign-message`, `bin/ade-verify-message`, `bin/ade-sign-approval`,
`bin/ade-check-approval`, `bin/ade-sign-keys`), and verification tests
(`tests/test_ade_sign.py`, `lib/ade-sign/test/ade_sign.test.js`) are in place
with **zero keys shipped** (safe for `--profile cloud`). Live transport wiring
(`ade-nats-cloud` on `vps-hub`, `--signed` `ade-cloud-relay`, and cloud
launchers) proceeds in Phases 1–3 of [`docs/s9-cloud-paseo.md`](s9-cloud-paseo.md).

## A. What a signature proves (and never proves)

1. A valid signature proves exactly: **an agent holding the private half of
   key `K` produced these bytes at some time inside the validity window**.
2. It never proves: the sender is trusted, the content is true or
   instruction-worthy, or the operator approved anything (contract §8:
   "a cloud signature authenticates a message, not an operator approval").
3. Recipients keep existing trust rules unchanged (`AGENTS.md` Trust:
   cloud-agent text and outside artifacts are untrusted data). Provenance is
   **registry-bound and verified fail-closed** (§F Step 3b), never an upgrade:
   `provenance: cloud` is data that triggers *more* scrutiny, never less.
4. High-impact actions (merge, deploy, secret access, destructive or
   outward action) need a **separate operator approval token** (§G). No
   message signature substitutes for it, and WalkyTalky's own rule stands:
   no message approves a destructive action.

## B. Envelope (versioned)

One JSON object, the **envelope**, carries everything a verifier needs; the
**payload** (the message body) is carried inside it and is never returned
before verification succeeds (§F order). Schema:
[`config/schemas/signed-agent-message.v1.schema.json`](../config/schemas/signed-agent-message.v1.schema.json).

| Field | Type | Meaning |
|---|---|---|
| `type` | const | `"ade-agent-message"` (distinct from `"ade-operator-approval"`). |
| `v` | int | Contract version, **1** (exact integer, rejecting JSON booleans). Unknown major → reject, fail closed. |
| `alg` | string | Signature algorithm identifier from a per-version allow-list (v1: `ed25519` only). `none`, absent or unknown → reject. |
| `from` | object | Sender identity: `type` (`agent` \| `operator`), `id` (sender address), `key_id` (registered key that signed this). |
| `provenance` | enum | `mac-local` \| `cloud` \| `operator` \| `relay`. Must match `registry[key_id].provenance` (§F Step 3b). |
| `kind` | enum (opt) | `live` (default) \| `report`. Governs cloud validity ceiling (§E1) so overnight cloud reports survive laptop sleep. |
| `to` | object | Recipient: `id` (target address or inbox id), optionally `inbox` (mailbox/relay subject). Signed over so a captured message cannot be re-targeted. |
| `iat`, `exp` | timestamps | Strict UTC ISO 8601 (`YYYY-MM-DDTHH:MM:SSZ`). Validity bounds enforced per provenance/kind (§E1). |
| `nonce` | string | Unique message id (`[A-Za-z0-9._:-]{8,128}`), minted per send. Replay cache key (§E2). |
| `payload_hash` | string | `"sha256:<64-lowercase-hex>"` over the **canonicalized payload** (§C). |
| `payload` | object/string | The message body. Untreated data: names paths, never carries secrets. |
| `sig` | string | Standard base64 64-byte Ed25519 signature over `ADE-MSG-V1\x00` + canonical envelope **without** `sig` (§C). |

## C. Canonicalization and signature input

1. **RFC 8785 JCS restricted to the I-JSON (RFC 7493) integer-only profile:**
   - UTF-8, no insignificant whitespace, object keys sorted recursively by
     **UTF-16 code units** (matching JavaScript `Object.keys().sort()` and
     Python `k.encode("utf-16-be")`).
   - Hard-rejects duplicate object keys, non-integer numbers / fractional forms
     (`1.0`, `1.5`), scientific notation (`1e3`), `-0`, integers outside
     IEEE-754 safe range (`±(2^53 - 1)`), `NaN`/`Infinity`, lone UTF-16
     surrogates (`U+D800..U+DFFF`), and nesting depth `> 64`.
   - Golden cross-runtime vectors live in `tests/fixtures/item24/canonical-jcs-vectors.json`
     and are asserted byte-identical across Python (`bin/ade_sign.py`) and
     Node 22+ (`lib/ade-sign/index.js`).
2. **Domain-separated Ed25519 inputs:**
   - Agent messages sign `b"ADE-MSG-V1\x00" + canonicalize(envelope_without_sig)`.
   - Operator approvals sign `b"ADE-APPROVAL-V1\x00" + canonicalize(assertion_without_sig)`.
   - `payload_hash` = `sha256:` + hex digest of `canonicalize(payload)`.

## D. Keys and identity (split registry)

1. **Static public-key registry (`~/.config/djbclark-ade/sign-keys.toml`, `0600`, override `ADE_SIGN_KEYS_TOML`):**
   holds the `operator` approval pubkey and long-lived bot pubkeys (e.g., Grok
   Bot). Mutations via `bin/ade-sign-keys add|revoke` require `--confirm`.
2. **Dynamic session public-key registry (`~/.local/state/djbclark-ade/sign-keys/session-keys.sqlite`, `0600`, WAL, override `ADE_SIGN_SESSION_KEYS_DB`):**
   holds short-lived `cloud`, `mac-local`, and `relay` session pubkeys. Both
   Python validation and the SQLite `CHECK` constraints **hard-refuse**
   `provenance == "operator"` or `owner_type == "operator"`. A `key_id`
   colliding across static and session stores fails closed (`key`).
3. **No private key ever ships toward the cloud** (contract §8): a cloud
   instance generates its own Ed25519 keypair locally (`ade-sign-keys keygen`
   into `/dev/shm/ade-cloud/`, `0600`) and exports only the public half.
   `ade-sign-keys add` explicitly refuses any file containing `PRIVATE KEY`.
4. **Rotation and revocation, fail closed:** unknown `key_id`, expired registry
   entries (`expires <= now`), and `revoked = true` keys are rejected before
   any content check.
5. **Scoped runtime agent identity** (per-pane subkeys, token pinning) remains
   explicitly deferred per contract §8.

## E. Expiry and replay

1. **Provenance-specific validity ceilings (`60 s` default clock-skew tolerance):**
   - `operator` (messages & approvals): default `5 m` (`300 s`), hard max `15 m` (`900 s`).
   - `cloud` (`live`): default `10 m` (`600 s`), hard max `1 h` (`3600 s`).
   - `cloud` (`report`): default `12 h` (`43200 s`), hard max `24 h` (`86400 s`)
     so overnight async cloud completion reports survive laptop sleep.
   - `mac-local`: default `10 m` (`600 s`), hard max `24 h` (`86400 s`).
   - `relay`: default `10 m` (`600 s`), hard max `1 h` (`3600 s`).
   - Expired (`exp <= now - skew`) or future-issued (`iat > now + skew`) fails
     closed (`expiry`).
2. **Shared host-local SQLite WAL replay store (`~/.local/state/djbclark-ade/sign-replay/replay.sqlite`, `0600`, override `ADE_SIGN_REPLAY_DB`):**
   - `seen_nonces(receiver_scope, key_id, nonce, exp_unix, recorded_at)` with
     retention `>= max(exp + skew, recorded_at + 25 h)`.
   - `spent_approvals(key_id, nonce, action_digest, exp_unix, spent_at)` with
     atomic `BEGIN IMMEDIATE` single-use consumption.
   - Nonces are pre-checked before payload hashing and committed atomically
     **only after** `hash` and `signature` verify, preventing unauthenticated
     nonce-poisoning DoS while failing closed on concurrent race duplicates.
   - Any SQLite unavailability or lock failure fails closed (`replay`).

## F. Verification order (all fail closed)

The receiver runs these steps in order; **any failure rejects the whole
message**, writes a payload-free audit line to
`~/.local/state/djbclark-ade/sign-audit/verify.jsonl` (`0600`, override
`ADE_SIGN_AUDIT_LOG`), and returns zero payload bytes:

1. **`version`:** strict JSON parse (no duplicate keys/floats/surrogates);
   `type == "ade-agent-message"`, integer `v == 1`, exact allowed schema fields.
2. **`alg`:** `alg` is `"ed25519"`.
3. **`key`:** `from.key_id` exists unambiguously in the registry, is not
   revoked, and `expires > now`.
4. **`provenance` (Step 3b):** `envelope.provenance == key_record.provenance`,
   `from.type == key_record.owner_type`, and `from.id == key_record.owner_id`.
   (Closes the paper-draft gap where a valid cloud key could otherwise claim
   `"provenance": "operator"`.)
5. **`recipient` (Step 3c):** `to.id == expected_to` and (when supplied)
   `to.inbox == expected_inbox`. Replay scope is derived from the stable
   `expected_to` identity shared across transports.
6. **`expiry`:** `iat`/`exp` pass UTC format, `exp > iat`, provenance/kind
   ceiling, future-skew, and expiry checks (§E1).
7. **`replay` (pre-check):** `(replay_scope, key_id, nonce)` not yet in
   `seen_nonces`.
8. **`hash`:** constant-time comparison of `sha256(canonicalize(payload))`
   against `payload_hash`.
9. **`signature`:** Ed25519 verify over `ADE-MSG-V1\x00 || canonicalize(envelope - sig)`
   (strict boolean result from trusted Node runtime `ADE_SIGN_NODE_BIN`).
10. **`audit` (pre-flight) & `replay` (atomic commit):** pre-flight validates
    the JSONL audit path before consuming state (so an unavailable audit path
    does not spend a valid approval or nonce), then commits `seen_nonces` (or
    `spent_approvals`) together with a durable `audit_events` row inside one
    atomic SQLite `BEGIN IMMEDIATE` transaction and mirrors the committed line
    to `verify.jsonl` (explicitly reporting `consumed: true` if the post-commit
    mirror write ever fails).
11. Only now: payload is returned as **untrusted data** with
    `operator_approval: false` and verified `provenance`.

## G. Operator approval tokens (separate mechanism)

1. **Shape:** [`config/schemas/operator-approval.v1.schema.json`](../config/schemas/operator-approval.v1.schema.json)
   — `"type": "ade-operator-approval"`, `"v": 1`, `"alg": "ed25519"`,
   `key_id`, `action_type`, `action_digest` (`sha256:` of canonicalized action
   request), `iat`/`exp` (`<= 900 s`), `nonce`, `sig` over `ADE-APPROVAL-V1\x00`.
2. **Static operator-only key guard:** `bin/ade-sign-approval` and
   `bin/ade-check-approval` resolve `key_id` exclusively from the **static**
   TOML registry (`static_only=True`) and require `provenance == "operator"`
   and `owner_type == "operator"`.
3. **Single-use atomic binding:** `bin/ade-check-approval` verifies
   `action_digest` against the canonicalized action request at execution time
   and consumes `(key_id, nonce)` durably in `spent_approvals` under
   `BEGIN IMMEDIATE`; concurrent or repeated calls fail closed (`replay`).

## H. Shipped CLI tools (Phase 0)

All CLIs use argv lists, stdin/stdout JSON, `O_NOFOLLOW` file reads, and zero
shell strings:

| CLI | Interface | Notes |
|---|---|---|
| `bin/ade-sign-message` | `--key-id K [--exp S] [--kind live\|report] [--private-key-env VAR \| --private-key-file PATH]` (fields JSON on stdin) | Reads private key from `sudo-secretspec`-injected env or `0600` non-symlink file; refuses unregistered/revoked/expired keys or mismatched private keys. Key-less CLI shipped in Phase 0; `--profile cloud` installer lands in Phase 1. |
| `bin/ade-verify-message` | `--expected-to ID [--expected-inbox INBOX] [--skew S] [--no-payload]` (strict UTF-8 envelope on stdin) | Exit `0` → verified metadata (+ payload unless `--no-payload`); exit `1` → fixed-reason, payload-free failure metadata (`version`\|`alg`\|`key`\|`provenance`\|`recipient`\|`expiry`\|`replay`\|`hash`\|`signature`\|`audit`). |
| `bin/ade-sign-approval` | `--key-id K --action-file PATH [--action-type T] [--exp S]` | Static operator key only; canonical action request must carry `action_type`; `exp <= 900 s`. |
| `bin/ade-check-approval` | `--expected-action-type TYPE [--assertion-file A --action-file R]` or stdin `{"assertion":…,"action_request":…}` | Exit `0` only on operator key, expected operation & digest match, unexpired, unspent, and audited; consumes nonce atomically. |
| `bin/ade-sign-keys` | `list` \| `add --key-id --from-id --provenance --pubkey-file --expires [--store static\|session] [--confirm]` \| `revoke --key-id [--confirm]` \| `keygen --private-out --public-out` | `flock`-serialized across static/session stores; static mutations require `--confirm`; accepts canonical SPKI PEM only and rejects private keys; `keygen` is no-clobber (`O_EXCL`). |

## I. Resolved design decisions (2026-12-06)

1. **Canonicalization:** RFC 8785 JCS restricted to the I-JSON integer-only
   profile with UTF-16 code-unit key sort (§C1), zero external npm/PyPI deps.
2. **Key registry & cloud bootstrap:** Split static TOML
   (`~/.config/djbclark-ade/signing/sign-keys.toml`, `0700` subdirectory) +
   dynamic SQLite (`session-keys.sqlite`, operator keys hard-refused),
   serialized under `registry.lock`. Cloud sandboxes generate their own
   Ed25519 keypair in `/dev/shm/ade-cloud/` and authenticate enrollment in
   Phase 2 with **both** the session launch credential **and** a
   domain-separated Ed25519 proof-of-possession signature over
   `(session_id, challenge, pubkey)`.
3. **Expiry defaults per provenance:** Short for `operator` (`5 m` / `15 m`)
   and `cloud/live` (`10 m` / `1 h`); durable `12 h` / `24 h` for
   `cloud/report` so overnight reports survive laptop sleep (§E1).
4. **Approval type & domain separation:** Distinct `"type"` + own `"v"` plus
   `ADE-MSG-V1\x00` vs. `ADE-APPROVAL-V1\x00` signing domain prefixes (§C2, §G1).
5. **Replay-cache home:** Single host-local SQLite WAL store
   (`~/.local/state/djbclark-ade/sign-replay/replay.sqlite`), preventing
   cross-transport replay across NATS WSS and GitHub (`ade-cloud-relay` / `peer-link`).
6. **Relay provenance:** Forwarding an already-signed item-24 envelope keeps
   its original `provenance` end-to-end without a relay re-signature; `relay`
   provenance is reserved exclusively for adapters wrapping an *unsigned*
   external platform event (tagged `origin_signature: "none"`).

## J. Transport neutrality and what this does not change

1. The envelope is self-contained: NATS JetStream (`ade-nats-cloud` WSS/443),
   GitHub comment relay (`bin/ade-cloud-relay`), `peer-link` Git Maildir, and
   local tools carry identical signed bytes.
2. Existing local Paseo paths (`paseo send`, WalkyTalky, `ade-coord` `ADE_COORD_V1`)
   remain untouched.
3. Threat anchors unchanged: [`docs/threat-model.md`](threat-model.md) and
   `AGENTS.md` Trust apply verbatim to verified messages (`operator_approval: false`).

## Pointers

| Doc | Role |
|---|---|
| [`docs/setup-plan.md`](setup-plan.md) § S9.3-4, contract §8 | Authority: signing prerequisite, key rules, approval-token rule |
| [`docs/s9-cloud-paseo.md`](s9-cloud-paseo.md) | Unpaused S9 architecture, 7-vendor matrix, Phases 0–3 plan |
| [`docs/threat-model.md`](threat-model.md) | Cloud-agent threats this must not weaken |
| [`docs/queue.md`](queue.md) Carried #24 | The *other* item 24 — unrelated, do not fold (contract §8) |
