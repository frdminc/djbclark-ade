import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  APPROVAL_TYPE,
  CLIP_TYPE,
  FLEET_EXEC_TYPE,
  MSG_TYPE,
  SignCoreError,
  canonicalize,
  decodeStrictUtf8,
  generateEd25519Keypair,
  normalizePublicKeyPem,
  parseStrictJson,
  sha256Digest,
  signObject,
  verifyObjectSignature,
} from "../index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI_JS = path.resolve(HERE, "../cli.js");

test("decodeStrictUtf8 rejects malformed UTF-8 and BOM without replacement", () => {
  assert.throws(() => decodeStrictUtf8(Buffer.from([0xff, 0xfe])), /invalid UTF-8/);
  assert.throws(() => decodeStrictUtf8(Buffer.from([0xef, 0xbb, 0xbf, 0x7b, 0x7d])), /BOM/);
  assert.equal(decodeStrictUtf8(Buffer.from('{"a":1}', "utf8")), '{"a":1}');
});

test("parseStrictJson rejects duplicate keys, floats, -0, exponents, lone surrogates without leaking tokens", () => {
  const sentinel = "DUP_KEY_SENTINEL_" + "99182";
  assert.throws(
    () => parseStrictJson(`{"${sentinel}":1,"${sentinel}":2}`),
    (err) => err instanceof SignCoreError && !err.message.includes(sentinel),
  );
  assert.throws(() => parseStrictJson('{"a":1.0}'), /non-integer/);
  assert.throws(() => parseStrictJson('{"a":1.5}'), /non-integer/);
  assert.throws(() => parseStrictJson('{"a":1e3}'), /non-integer/);
  assert.throws(() => parseStrictJson('{"a":-0}'), /negative zero/);
  assert.throws(() => parseStrictJson('{"a":"\\ud800"}'), /lone UTF-16 surrogate/);
  assert.deepEqual(Object.assign({}, parseStrictJson('{"b":2,"a":1}')), { a: 1, b: 2 });
});

test("canonicalize sorts keys by RFC 8785 UTF-16 code units", () => {
  const raw = JSON.stringify({ "\ue000": 1, "\ud83d\ude00": 2, a: 3, Z: 4 });
  const parsed = parseStrictJson(raw);
  const canon = canonicalize(parsed);
  assert.equal(canon, '{"Z":4,"a":3,"\ud83d\ude00":2,"\ue000":1}');
});

test("normalizePublicKeyPem requires canonical SPKI PEM and rejects trailing text or raw keys", () => {
  const kp = generateEd25519Keypair();
  assert.equal(normalizePublicKeyPem(kp.public_key_pem), kp.public_key_pem);
  assert.throws(() => normalizePublicKeyPem(`${kp.public_key_pem}\nextra-garbage`), /canonical SPKI PEM/);
  assert.throws(() => normalizePublicKeyPem(kp.public_key_b64), /canonical SPKI PEM/);
  assert.throws(() => normalizePublicKeyPem(kp.private_key_pem), /private key/);
});

test("domain separation prevents message/approval cross-type confusion", () => {
  const kp = generateEd25519Keypair();
  const payload = { text: "hello", count: 1 };
  const msg = {
    type: MSG_TYPE,
    v: 1,
    alg: "ed25519",
    from: { type: "agent", id: "cloud-1", key_id: "k1" },
    provenance: "cloud",
    to: { id: "lead-1" },
    iat: "2026-12-06T14:00:00Z",
    exp: "2026-12-06T14:10:00Z",
    nonce: "nonce-12345678",
    payload_hash: sha256Digest(canonicalize(payload)),
    payload,
  };
  const signed = signObject(msg, kp.private_key_pem);
  assert.equal(verifyObjectSignature(signed, kp.public_key_pem), true);

  const forged = { ...signed, type: APPROVAL_TYPE };
  assert.equal(verifyObjectSignature(forged, kp.public_key_pem), false);

  const forgedExec = { ...signed, type: FLEET_EXEC_TYPE };
  assert.equal(verifyObjectSignature(forgedExec, kp.public_key_pem), false);

  const forgedClip = { ...signed, type: CLIP_TYPE };
  assert.equal(verifyObjectSignature(forgedClip, kp.public_key_pem), false);

  const clipEnv = {
    type: CLIP_TYPE,
    v: 1,
    alg: "ed25519",
    key_id: "clip-vps-hub-v1",
    sender_role: "clip_vps_hub",
    sender_host: "vps-hub",
    target_role: "mac_clip",
    message_id: "clip-00000001",
    issued_at_ms: 1700000000000,
    ttl_ms: 120000,
    payload_hash: sha256Digest(canonicalize({ kind: "clip.v1", text: "hi", byte_len: 2, sha256: "a".repeat(64) })),
    payload: { kind: "clip.v1", text: "hi", byte_len: 2, sha256: "a".repeat(64) },
  };
  const signedClip = signObject(clipEnv, kp.private_key_pem);
  assert.equal(verifyObjectSignature(signedClip, kp.public_key_pem), true);
  assert.equal(verifyObjectSignature({ ...signedClip, type: MSG_TYPE }, kp.public_key_pem), false);
  assert.equal(verifyObjectSignature({ ...signedClip, type: FLEET_EXEC_TYPE }, kp.public_key_pem), false);

  const rpcEnv = {
    type: FLEET_EXEC_TYPE,
    v: 1,
    alg: "ed25519",
    key_id: "host-vps-hub-k1",
    req_id: "req-00000001",
    caller_host: "vps-hub",
    caller_server_id: "srv_VPS",
    target_host: "mac",
    issued_at_ms: 1700000000000,
    ttl_ms: 15000,
    verb: "admit-check",
    payload_hash: sha256Digest(canonicalize({ kind: "code", req_id: "req-00000001" })),
    payload: { kind: "code", req_id: "req-00000001" },
  };
  const signedRpc = signObject(rpcEnv, kp.private_key_pem);
  assert.equal(verifyObjectSignature(signedRpc, kp.public_key_pem), true);
  assert.equal(verifyObjectSignature({ ...signedRpc, type: MSG_TYPE }, kp.public_key_pem), false);
});

test("CLI drains large piped signed envelope (~240 KiB) cleanly without truncation", () => {
  const kp = generateEd25519Keypair();
  const bigText = "X".repeat(240 * 1024);
  const payload = { blob: bigText };
  const unsigned = {
    type: MSG_TYPE,
    v: 1,
    alg: "ed25519",
    from: { type: "agent", id: "cloud-1", key_id: "k1" },
    provenance: "cloud",
    to: { id: "lead-1" },
    iat: "2026-12-06T14:00:00Z",
    exp: "2026-12-06T14:10:00Z",
    nonce: "nonce-large-0001",
    payload_hash: sha256Digest(canonicalize(payload)),
    payload,
  };
  const req = JSON.stringify({ raw_object: canonicalize(unsigned) });
  const out = execFileSync(process.execPath, [CLI_JS, "sign"], {
    input: req,
    encoding: "utf8",
    env: { HOME: process.env.HOME || "", ADE_SIGN_PRIVATE_KEY_PEM: kp.private_key_pem },
    maxBuffer: 2 * 1024 * 1024,
  });
  const parsed = JSON.parse(out);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.signed.payload.blob.length, bigText.length);
  assert.equal(verifyObjectSignature(parsed.signed, kp.public_key_pem), true);
});
