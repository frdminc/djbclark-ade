#!/usr/bin/env node
import {
  SignCoreError,
  canonicalize,
  decodeStrictUtf8,
  generateEd25519Keypair,
  normalizePublicKeyPem,
  parseStrictJson,
  sha256Digest,
  signObject,
  timingSafeDigestEqual,
  verifyObjectSignature,
} from "./index.js";

async function readStdinBytes() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

function writeAll(str) {
  return new Promise((resolve, reject) => {
    process.stdout.write(str, "utf8", (err) => {
      if (err) reject(err);
      else resolve();
    });
  });
}

async function emit(obj, exitCode = 0) {
  await writeAll(`${JSON.stringify(obj)}\n`);
  process.exitCode = exitCode;
}

async function main() {
  const op = process.argv[2];
  try {
    if (op === "keygen") {
      await emit({ ok: true, ...generateEd25519Keypair() }, 0);
      return;
    }
    const rawBytes = await readStdinBytes();
    const raw = decodeStrictUtf8(rawBytes);

    if (op === "canonicalize") {
      const val = parseStrictJson(raw);
      const canonical = canonicalize(val);
      await emit({ ok: true, canonical, digest: sha256Digest(canonical) }, 0);
      return;
    }
    if (op === "normalize-pubkey") {
      const req = parseStrictJson(raw);
      const public_key_pem = normalizePublicKeyPem(req.public_key);
      await emit({ ok: true, public_key_pem }, 0);
      return;
    }
    if (op === "sign") {
      const req = parseStrictJson(raw);
      const obj = parseStrictJson(req.raw_object);
      const priv = process.env.ADE_SIGN_PRIVATE_KEY_PEM || "";
      if (!priv) {
        await emit({ ok: false, error_code: "key", error: "private key environment variable missing" }, 2);
        return;
      }
      const signed = signObject(obj, priv);
      await emit({ ok: true, signed }, 0);
      return;
    }
    if (op === "verify") {
      const req = parseStrictJson(raw);
      const obj = parseStrictJson(req.raw_object);
      const verified = verifyObjectSignature(obj, req.public_key);
      await emit({ ok: true, verified: verified === true }, 0);
      return;
    }
    if (op === "digest-check") {
      const req = parseStrictJson(raw);
      const val = parseStrictJson(req.raw_object);
      const canonical = canonicalize(val);
      const digest = sha256Digest(canonical);
      const matches = timingSafeDigestEqual(digest, req.expected_digest);
      await emit({ ok: true, digest, matches: matches === true }, 0);
      return;
    }
    await emit({ ok: false, error_code: "usage", error: "unknown operation" }, 2);
  } catch (err) {
    const isCore = err instanceof SignCoreError;
    const code = isCore ? err.code : "error";
    const msg = isCore ? err.message : "internal cryptographic core failure";
    await emit({ ok: false, error_code: code, error: msg }, 1);
  }
}

await main();
