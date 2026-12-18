// Tier A verification boundary (docs/central-questions-plan.md C5).
//
// Phase 1a requires VERIFIED Tier A for every settlement, and a verifier is a synchronous function so the ledger can call it inside
// its write transaction (no network I/O under the lock, C6). A verifier receives the envelope the server rebuilt from stored state
// (never one the caller supplied) and the caller's attestation, and either returns server-computed provenance or throws.
//
// Paseo v0.21.1 gives a plugin RPC handler no caller identity (`PluginHandlerContext` is `{ paseo }`, #11848 / frdminc/paseo#22), so
// the DEFAULT verifier fails closed: until a dedicated Tier A app-attestation IPC exists, every settlement is refused and the
// client stays read-only ("Needs verified device"). The Ed25519 verifier below is the contract that IPC must satisfy; it is what
// the tests and a Phase 1b wiring use.
import { createPublicKey, createPrivateKey, verify as cryptoVerify, sign as cryptoSign } from "node:crypto";
import { canonicalize } from "../shared/jcs.mjs";
import { CODES, QuestionsError, SUBMIT_DOMAIN } from "../shared/contract.mjs";

export const TIERS = Object.freeze({ A: "A", B: "B" });
export const CHANNELS = Object.freeze({ A: "desktop_app", B: "operator_presence" });

const CANONICAL_ED25519_SIG = /^[A-Za-z0-9+/]{85}[AQgw]==$/;

/** Fail closed: no settlement is possible without a configured, verified attestation path. */
export const failClosedVerifier = Object.freeze({
  verify() {
    throw new QuestionsError(CODES.ATTESTATION_UNAVAILABLE, "no Tier A verifier is configured");
  },
});

/** Bytes that get signed: domain separator, then the RFC 8785 JCS bytes of the envelope. */
export function submitSigningBytes(envelope) {
  return Buffer.concat([Buffer.from(SUBMIT_DOMAIN, "utf8"), Buffer.from(canonicalize(envelope), "utf8")]);
}

/** Sign an envelope with an Ed25519 private key (PEM). Used by tests and by the future typed-field IPC; never by a renderer-supplied digest. */
export function signSubmitEnvelope(privateKeyPem, envelope) {
  return cryptoSign(null, submitSigningBytes(envelope), createPrivateKey(privateKeyPem)).toString("base64");
}

/**
 * Ed25519 verifier over a static key registry `{ key_id: publicKeyPem }`. `attestation` is `{ key_id, signature }` only; a
 * payload-supplied actor, channel, tier or request ID is ignored (C4). Presence is NOT proven at this tier.
 */
export function createEd25519Verifier({ keys, tier = TIERS.A }) {
  if (tier !== TIERS.A && tier !== TIERS.B) throw new Error("tier must be A or B");
  const registry = new Map(
    Object.entries(keys).map(([id, pem]) => {
      const key = createPublicKey(pem);
      // A registry key of any other type (RSA, EC, ...) is refused at construction, not at the first forged signature.
      if (key.asymmetricKeyType !== "ed25519") throw new Error(`registry key ${id} is not ed25519`);
      return [id, key];
    }),
  );
  return Object.freeze({
    verify(envelope, attestation) {
      if (attestation === null || typeof attestation !== "object" || typeof attestation.key_id !== "string" || typeof attestation.signature !== "string") {
        throw new QuestionsError(CODES.ATTESTATION_REJECTED, "attestation shape");
      }
      const key = registry.get(attestation.key_id);
      if (!key) throw new QuestionsError(CODES.ATTESTATION_REJECTED, "unknown key");
      // Canonical base64 of exactly 64 bytes (86 chars + "=="; the last data char carries only two live bits): one signature, one encoding.
      if (!CANONICAL_ED25519_SIG.test(attestation.signature)) throw new QuestionsError(CODES.ATTESTATION_REJECTED, "signature encoding");
      let ok = false;
      try {
        const sig = Buffer.from(attestation.signature, "base64");
        ok = sig.length === 64 && cryptoVerify(null, submitSigningBytes(envelope), key, sig);
      } catch {
        ok = false;
      }
      if (!ok) throw new QuestionsError(CODES.ATTESTATION_REJECTED, "signature");
      return { tier, channel: CHANNELS[tier], principal: `key:${attestation.key_id}`, key_id: attestation.key_id, presence_proven: tier === TIERS.B };
    },
  });
}

/** Normalize whatever a verifier returned; anything that is not verified Tier A or B is refused (no unattested settlement exists). */
export function requireVerifiedProvenance(result) {
  if (!result || (result.tier !== TIERS.A && result.tier !== TIERS.B) || typeof result.principal !== "string") {
    throw new QuestionsError(CODES.ATTESTATION_REJECTED, "unverified provenance");
  }
  return {
    tier: result.tier,
    channel: CHANNELS[result.tier],
    principal: result.principal,
    key_id: result.key_id ?? null,
    presence_proven: result.tier === TIERS.B && result.presence_proven === true,
  };
}
