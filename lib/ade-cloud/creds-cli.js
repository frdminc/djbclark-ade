#!/usr/bin/env node
/**
 * Trusted Node 22+ bridge for bin/ade-cloud-creds.
 *
 * Reads a single JSON request on stdin (never secret seeds in argv), writes
 * public JSON metadata to stdout, and writes generated secret payloads ONLY to
 * the private file descriptor named by ADE_CLOUD_SECRET_FD (never stdout).
 *
 * Enforces S9 Phase-2 ade-nats-cloud policy:
 * - CLOUD account JWT: flat JetStream limits in nats.limits (mem_storage,
 *   disk_storage, streams, consumer, max_ack_pending) and cross-account
 *   exports/imports with BRIDGE.
 * - CLOUD session users: allowed_connection_types = ["WEBSOCKET"] only,
 *   single-session pub/sub allowlist, no dynamic resp permissions,
 *   payload <= 256 KiB, subs <= 8, advisory data <= 10 MiB (cumulative byte
 *   budgets enforced in JetStream max_bytes and Mac ade-cloud-intake diode),
 *   ttl 60s..43200s (default 14400s), bearer_token = false.
 * - SYS and BRIDGE (mac-intake) users: allowed_connection_types = ["STANDARD"]
 *   with explicit non-zero limits so nats-server never decodes 0 limits.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import {
  decodePublicKey,
  encodeJwt,
  extractJwtFromCreds,
  formatCredsFile,
  fromSeed,
  generateKeyPair,
  parseCredsStrict,
  parseJsonStrictCaseInsensitive,
  verifyJwt,
  verifyNKeySignature,
} from "./nkeys.js";

const SESSION_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const MIN_TTL_SEC = 60;
const DEFAULT_TTL_SEC = 14400; // 4h
const MAX_TTL_SEC = 43200;     // 12h hard cap
const MAX_SUBS = 8;
const MAX_DATA = 10 * 1024 * 1024; // 10 MiB (advisory in nats-server; enforced in intake/JetStream)
const MAX_PAYLOAD = 256 * 1024;    // 256 KiB (broker-enforced)
const MAX_SKEW_SEC = 60;
const MAX_JWT_BYTES = 128 * 1024;
const OVERFLOW_SEAL_DOMAIN_V1 = "ade-cloud-creds-overflow-seal-v1\n";
const OVERFLOW_SEAL_DOMAIN_V2 = "ade-cloud-creds-overflow-seal-v2\n";

function readStdin(maxBytes = 4 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    process.stdin.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error(`stdin exceeds ${maxBytes} byte limit`));
        process.stdin.destroy();
        return;
      }
      chunks.push(chunk);
    });
    process.stdin.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    process.stdin.on("error", reject);
  });
}

function hasExplicitProp(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key) && obj[key] !== null && obj[key] !== undefined;
}

function computeRevocationsSha256(revMap) {
  const entries = Object.entries(revMap || {})
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return crypto.createHash("sha256").update(JSON.stringify(entries), "utf8").digest("hex");
}

function computePolicySha256(claims) {
  return crypto.createHash("sha256").update(canonicalPolicySignature(claims), "utf8").digest("hex");
}

function signOverflowSeal(opSigner, meta) {
  const payload = {
    version: 2,
    type: "ade-cloud-creds-overflow-seal",
    operator_pub: opSigner.publicKey,
    account_pub: meta.account_pub,
    iat: meta.iat,
    revoked_user_pub: meta.revoked_user_pub,
    revoked_at: meta.revoked_at,
    policy_source_iat: meta.policy_source_iat,
    policy_sha256: meta.policy_sha256,
    revocation_count: meta.revocation_count,
    revocations_sha256: meta.revocations_sha256,
    merged_jwt_bytes: meta.merged_jwt_bytes,
    max_jwt_bytes: meta.max_jwt_bytes,
  };
  const sig = opSigner.sign(Buffer.from(`${OVERFLOW_SEAL_DOMAIN_V2}${JSON.stringify(payload)}`, "utf8"));
  return JSON.stringify({ payload, sig_b64u: sig.toString("base64url") });
}

function verifyOverflowSeal(sealText, expectedOp, expectedAcct) {
  const parsed = parseJsonStrictCaseInsensitive(String(sealText || "").trim());
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("overflow seal must be a JSON object");
  }
  const topKeys = Object.keys(parsed);
  if (
    topKeys.length !== 2 ||
    !Object.prototype.hasOwnProperty.call(parsed, "payload") ||
    !Object.prototype.hasOwnProperty.call(parsed, "sig_b64u")
  ) {
    throw new Error("overflow seal has unexpected top-level keys");
  }
  if (typeof parsed.sig_b64u !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(parsed.sig_b64u)) {
    throw new Error("overflow seal signature encoding invalid");
  }
  const p = parsed.payload;
  if (!p || typeof p !== "object" || Array.isArray(p)) {
    throw new Error("overflow seal payload must be a JSON object");
  }
  if (p.type !== "ade-cloud-creds-overflow-seal" || (p.version !== 1 && p.version !== 2)) {
    throw new Error("unsupported overflow seal version or type");
  }
  if (p.operator_pub !== expectedOp || p.account_pub !== expectedAcct) {
    throw new Error("overflow seal operator or account binding mismatch");
  }
  if (
    !Number.isSafeInteger(p.iat) || p.iat <= 0 ||
    !Number.isSafeInteger(p.revocation_count) || p.revocation_count <= 0 ||
    typeof p.revocations_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(p.revocations_sha256) ||
    !Number.isSafeInteger(p.merged_jwt_bytes) || p.merged_jwt_bytes <= 0 ||
    !Number.isSafeInteger(p.max_jwt_bytes) || p.max_jwt_bytes <= 0
  ) {
    throw new Error("overflow seal payload fields invalid");
  }

  let canonicalPayload;
  let domain;
  if (p.version === 1) {
    domain = OVERFLOW_SEAL_DOMAIN_V1;
    const hasTargetMeta =
      Object.prototype.hasOwnProperty.call(p, "revoked_user_pub") ||
      Object.prototype.hasOwnProperty.call(p, "revoked_at");
    if (hasTargetMeta) {
      if (typeof p.revoked_user_pub !== "string" || !Number.isSafeInteger(p.revoked_at) || p.revoked_at <= 0) {
        throw new Error("overflow seal v1 target metadata invalid");
      }
      decodePublicKey(p.revoked_user_pub, "user");
      canonicalPayload = {
        version: 1,
        type: p.type,
        operator_pub: p.operator_pub,
        account_pub: p.account_pub,
        iat: p.iat,
        revoked_user_pub: p.revoked_user_pub,
        revoked_at: p.revoked_at,
        revocation_count: p.revocation_count,
        revocations_sha256: p.revocations_sha256,
        merged_jwt_bytes: p.merged_jwt_bytes,
        max_jwt_bytes: p.max_jwt_bytes,
      };
    } else {
      canonicalPayload = {
        version: 1,
        type: p.type,
        operator_pub: p.operator_pub,
        account_pub: p.account_pub,
        iat: p.iat,
        revocation_count: p.revocation_count,
        revocations_sha256: p.revocations_sha256,
        merged_jwt_bytes: p.merged_jwt_bytes,
        max_jwt_bytes: p.max_jwt_bytes,
      };
    }
  } else {
    if (
      typeof p.revoked_user_pub !== "string" ||
      !Number.isSafeInteger(p.revoked_at) || p.revoked_at <= 0 ||
      !Number.isSafeInteger(p.policy_source_iat) || p.policy_source_iat <= 0 ||
      typeof p.policy_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(p.policy_sha256)
    ) {
      throw new Error("overflow seal v2 payload fields invalid");
    }
    decodePublicKey(p.revoked_user_pub, "user");
    domain = OVERFLOW_SEAL_DOMAIN_V2;
    canonicalPayload = {
      version: 2,
      type: p.type,
      operator_pub: p.operator_pub,
      account_pub: p.account_pub,
      iat: p.iat,
      revoked_user_pub: p.revoked_user_pub,
      revoked_at: p.revoked_at,
      policy_source_iat: p.policy_source_iat,
      policy_sha256: p.policy_sha256,
      revocation_count: p.revocation_count,
      revocations_sha256: p.revocations_sha256,
      merged_jwt_bytes: p.merged_jwt_bytes,
      max_jwt_bytes: p.max_jwt_bytes,
    };
  }
  if (Object.keys(p).length !== Object.keys(canonicalPayload).length) {
    throw new Error("overflow seal payload has unexpected keys");
  }
  const sigBuf = Buffer.from(parsed.sig_b64u, "base64url");
  const ok = verifyNKeySignature(
    expectedOp,
    Buffer.from(`${domain}${JSON.stringify(canonicalPayload)}`, "utf8"),
    sigBuf,
    "operator"
  );
  if (!ok) {
    throw new Error("overflow seal operator signature verification failed");
  }
  return canonicalPayload;
}

function finalizeAccountJwtOrOverflow({
  opSigner,
  accountPub,
  finalJwt,
  finalIat,
  finalRev,
  preMutationRev,
  policySourceClaims,
  maxJwtBytes,
  existingSeal,
  rebased,
  revokedUserPub,
  revokedAt,
}) {
  const trimmedJwt = String(finalJwt).trim();
  const finalJwtBytes = Buffer.byteLength(trimmedJwt, "utf8") + 1;
  const finalRevHash = computeRevocationsSha256(finalRev);
  const revCount = Object.keys(finalRev).length;
  const policySourceIat = policySourceClaims.iat;
  if (!Number.isSafeInteger(policySourceIat) || policySourceIat <= 0 || !Number.isSafeInteger(finalIat) || finalIat <= 0) {
    throw new Error("account JWT issuance time must be a positive safe integer");
  }
  const policySha256 = computePolicySha256(policySourceClaims);
  if (finalJwtBytes > maxJwtBytes) {
    if (existingSeal) {
      throw new Error(
        `merged account JWT exceeds ${maxJwtBytes} byte ceiling (${finalJwtBytes} bytes) with active overflow seal`
      );
    }
    const overflowSeal = signOverflowSeal(opSigner, {
      account_pub: accountPub,
      iat: finalIat,
      revoked_user_pub: revokedUserPub,
      revoked_at: revokedAt,
      policy_source_iat: policySourceIat,
      policy_sha256: policySha256,
      revocation_count: revCount,
      revocations_sha256: finalRevHash,
      merged_jwt_bytes: finalJwtBytes,
      max_jwt_bytes: maxJwtBytes,
    });
    return {
      ok: true,
      overflow: true,
      rebased: Boolean(rebased),
      account_pub: accountPub,
      operator_pub: opSigner.publicKey,
      iat: finalIat,
      revocation_count: revCount,
      merged_jwt_bytes: finalJwtBytes,
      max_jwt_bytes: maxJwtBytes,
      overflow_seal: overflowSeal,
    };
  }
  let migratedV2Seal = null;
  if (existingSeal) {
    if (existingSeal.version === 2) {
      if (policySourceIat < existingSeal.policy_source_iat) {
        throw new Error(
          "account has an active overflow seal; refusing policy rollback to an older source claim iat"
        );
      }
      if (policySourceIat === existingSeal.policy_source_iat && policySha256 !== existingSeal.policy_sha256) {
        throw new Error(
          "account has an active overflow seal; refusing conflicting account policy at equal source iat"
        );
      }
      const sealedTargetTs = finalRev[existingSeal.revoked_user_pub];
      let normalizedMatch = false;
      if (
        Number.isSafeInteger(sealedTargetTs) &&
        sealedTargetTs >= existingSeal.revoked_at
      ) {
        const aligned = { ...finalRev, [existingSeal.revoked_user_pub]: existingSeal.revoked_at };
        normalizedMatch = computeRevocationsSha256(aligned) === existingSeal.revocations_sha256;
      }
      if (
        finalIat < existingSeal.iat ||
        revCount < existingSeal.revocation_count ||
        (finalRevHash !== existingSeal.revocations_sha256 && !normalizedMatch)
      ) {
        throw new Error(
          "account has an active overflow seal from verified superseding revocations exceeding MAX_JWT_BYTES; " +
          "refusing to publish an incomplete account JWT"
        );
      }
    } else {
      // Authenticated legacy v1 seal transition (both 9-field and 11-field historical shapes):
      // require a verified source policy strictly newer than the sealed iat (since v1 omitted policy digest).
      if (policySourceIat <= existingSeal.iat) {
        throw new Error(
          "account has an active legacy v1 overflow seal; refusing policy rollback " +
          "(source claim iat must be strictly newer than sealed iat)"
        );
      }
      let revSatisfied = finalRevHash === existingSeal.revocations_sha256;
      if (!revSatisfied && existingSeal.revoked_user_pub) {
        const sealedTargetTs = finalRev[existingSeal.revoked_user_pub];
        if (Number.isSafeInteger(sealedTargetTs) && sealedTargetTs >= existingSeal.revoked_at) {
          const aligned = { ...finalRev, [existingSeal.revoked_user_pub]: existingSeal.revoked_at };
          revSatisfied = computeRevocationsSha256(aligned) === existingSeal.revocations_sha256;
        }
      } else if (!revSatisfied && preMutationRev) {
        const preCount = Object.keys(preMutationRev).length;
        if (preCount >= existingSeal.revocation_count) {
          revSatisfied = computeRevocationsSha256(preMutationRev) === existingSeal.revocations_sha256;
        }
      }
      if (finalIat < existingSeal.iat || revCount < existingSeal.revocation_count || !revSatisfied) {
        throw new Error(
          "account has an active legacy v1 overflow seal from verified superseding revocations exceeding MAX_JWT_BYTES; " +
          "refusing to publish an incomplete account JWT"
        );
      }
      // Emit a crash-safe v2 migration seal binding the verified legacy transition to the
      // advanced revocation map & policy BEFORE journaling or sidecar publication.
      migratedV2Seal = signOverflowSeal(opSigner, {
        account_pub: accountPub,
        iat: finalIat,
        revoked_user_pub: revokedUserPub,
        revoked_at: revokedAt,
        policy_source_iat: policySourceIat,
        policy_sha256: policySha256,
        revocation_count: revCount,
        revocations_sha256: finalRevHash,
        merged_jwt_bytes: finalJwtBytes,
        max_jwt_bytes: maxJwtBytes,
      });
    }
  }
  const out = {
    ok: true,
    overflow: false,
    rebased: Boolean(rebased),
    account_pub: accountPub,
    operator_pub: opSigner.publicKey,
    revoked_user_pub: revokedUserPub,
    revoked_at: revokedAt,
    iat: finalIat,
    all_revocations: finalRev,
    revocation_count: revCount,
    claims_update_subject: "$SYS.REQ.CLAIMS.UPDATE",
    account_jwt: trimmedJwt,
  };
  if (migratedV2Seal !== null) {
    out.migrated_v2_seal = migratedV2Seal;
  }
  return out;
}

function writeSecretChannel(secretObj) {
  const fdRaw = process.env.ADE_CLOUD_SECRET_FD || "";
  if (!/^[1-9][0-9]*$/.test(fdRaw)) {
    throw new Error("secret-bearing operations require private ADE_CLOUD_SECRET_FD (>= 3)");
  }
  const fd = Number(fdRaw);
  if (!Number.isSafeInteger(fd) || fd < 3) {
    throw new Error("ADE_CLOUD_SECRET_FD must be >= 3 (never stdout/stderr)");
  }
  fs.writeFileSync(fd, `${JSON.stringify(secretObj)}\n`, { encoding: "utf8" });
}

function sessionPubAllow(sessionId) {
  return [
    `ade.cloud.in.${sessionId}.hello`,
    `ade.cloud.in.${sessionId}.msg`,
    `$JS.API.CONSUMER.INFO.ADE_CLOUD_OUT_V1.out_${sessionId}`,
    `$JS.API.CONSUMER.MSG.NEXT.ADE_CLOUD_OUT_V1.out_${sessionId}`,
    `$JS.ACK.ADE_CLOUD_OUT_V1.out_${sessionId}.>`,
  ];
}

function sessionSubAllow(sessionId) {
  return [`_INBOX.${sessionId}.*`];
}

function validateSessionId(sessionId) {
  if (typeof sessionId !== "string" || !SESSION_ID_RE.test(sessionId)) {
    throw new Error("session_id must match ^[A-Za-z0-9_-]{8,64}$");
  }
}

function handleMintUser(req) {
  validateSessionId(req.session_id);
  const signingSeed = process.env.ADE_CLOUD_SIGNING_SEED || "";
  if (!signingSeed) {
    throw new Error("missing ADE_CLOUD_SIGNING_SEED");
  }
  const signer = fromSeed(signingSeed, "account");
  const accountPub = req.account_pub || signer.publicKey;
  decodePublicKey(accountPub, "account");

  const ttl = req.ttl_sec === undefined || req.ttl_sec === null ? DEFAULT_TTL_SEC : req.ttl_sec;
  if (!Number.isSafeInteger(ttl) || ttl < MIN_TTL_SEC || ttl > MAX_TTL_SEC) {
    throw new Error(`ttl_sec must be an integer between ${MIN_TTL_SEC} and ${MAX_TTL_SEC}`);
  }
  // Always issue from trusted local wall clock (never caller-supplied arbitrary clock).
  const now = Math.floor(Date.now() / 1000);
  const exp = now + ttl;

  const userKp = generateKeyPair("user");
  const pubAllow = sessionPubAllow(req.session_id);
  const subAllow = sessionSubAllow(req.session_id);

  const natsClaims = {
    pub: { allow: pubAllow },
    sub: { allow: subAllow },
    subs: MAX_SUBS,
    data: MAX_DATA,
    payload: MAX_PAYLOAD,
    bearer_token: false,
    allowed_connection_types: ["WEBSOCKET"],
    type: "user",
    version: 2,
  };
  if (accountPub !== signer.publicKey) {
    natsClaims.issuer_account = accountPub;
  }

  const { jwt, claims } = encodeJwt(
    {
      iat: now,
      nbf: now,
      exp,
      sub: userKp.publicKey,
      name: `cloud-${req.session_id}`,
      nats: natsClaims,
    },
    signingSeed,
    "account"
  );

  // Generated .creds (containing user NKey seed) goes ONLY to private ADE_CLOUD_SECRET_FD.
  writeSecretChannel({ creds: formatCredsFile(jwt, userKp.seed) });

  return {
    ok: true,
    session_id: req.session_id,
    user_pub: userKp.publicKey,
    account_pub: accountPub,
    issuer_pub: signer.publicKey,
    jti: claims.jti,
    iat: claims.iat,
    nbf: claims.nbf,
    exp: claims.exp,
    pub_allow: pubAllow,
    sub_allow: subAllow,
    limits: { subs: MAX_SUBS, data: MAX_DATA, payload: MAX_PAYLOAD },
    advisory_limits: ["data"],
    allowed_connection_types: ["WEBSOCKET"],
  };
}

function arraysEqual(a, b) {
  return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((v, i) => v === b[i]);
}

const ALLOWED_TOP_USER_KEYS = new Set(["jti", "iat", "nbf", "exp", "iss", "sub", "name", "nats"]);
const ALLOWED_NATS_USER_KEYS = new Set([
  "pub",
  "sub",
  "subs",
  "data",
  "payload",
  "bearer_token",
  "allowed_connection_types",
  "issuer_account",
  "type",
  "version",
]);
const ALLOWED_PERM_KEYS = new Set(["allow"]);

function assertAllowedKeys(obj, allowedSet, label) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    throw new Error(`${label} must be a JSON object`);
  }
  for (const key of Object.keys(obj)) {
    if (!allowedSet.has(key)) {
      throw new Error(`unexpected or non-canonical field ${label}.${key} rejected`);
    }
  }
}

function handleVerifyUser(req) {
  validateSessionId(req.session_id);
  if (typeof req.account_pub !== "string") {
    throw new Error("account_pub is required");
  }
  decodePublicKey(req.account_pub, "account");
  const expectedIssuer = req.signing_pub || req.account_pub;
  decodePublicKey(expectedIssuer, "account");

  const rawInput = String(req.jwt_or_creds || "");
  let jwtStr;
  let parsedSeed = null;
  if (req.require_matching_seed === true) {
    const parsed = parseCredsStrict(rawInput);
    jwtStr = parsed.jwt;
    parsedSeed = parsed.seed;
  } else {
    jwtStr = extractJwtFromCreds(rawInput);
  }
  const { claims } = verifyJwt(jwtStr, {
    expectedIssuer,
    expectedIssuerRole: "account",
    expectedType: "user",
  });
  decodePublicKey(claims.sub, "user");
  if (req.require_matching_seed === true) {
    const derived = fromSeed(parsedSeed, "user").publicKey;
    if (derived !== claims.sub) {
      throw new Error("credentials seed public key does not match JWT subject");
    }
  }

  // Strict canonical key allowlists eliminate JS vs Go case-insensitive JSON unmarshaling skew.
  assertAllowedKeys(claims, ALLOWED_TOP_USER_KEYS, "claims");
  const nats = claims.nats;
  assertAllowedKeys(nats, ALLOWED_NATS_USER_KEYS, "claims.nats");
  assertAllowedKeys(nats.pub, ALLOWED_PERM_KEYS, "claims.nats.pub");
  assertAllowedKeys(nats.sub, ALLOWED_PERM_KEYS, "claims.nats.sub");

  if (expectedIssuer !== req.account_pub) {
    if (nats.issuer_account !== req.account_pub) {
      throw new Error("issuer_account mismatch for scoped signing key");
    }
  } else if (nats.issuer_account !== undefined && nats.issuer_account !== req.account_pub) {
    throw new Error("unexpected issuer_account mismatch");
  }

  const now = Number.isSafeInteger(req.now) ? req.now : Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp)) {
    throw new Error("iat and exp must be integer epoch seconds");
  }
  const ttl = claims.exp - claims.iat;
  if (ttl < MIN_TTL_SEC || ttl > MAX_TTL_SEC) {
    throw new Error(`token TTL must be between ${MIN_TTL_SEC} and ${MAX_TTL_SEC} seconds`);
  }
  if (claims.iat > now + MAX_SKEW_SEC) {
    throw new Error("token issued in the future");
  }
  if (claims.nbf !== undefined) {
    if (!Number.isSafeInteger(claims.nbf) || claims.nbf > claims.exp) {
      throw new Error("invalid nbf claim");
    }
    if (claims.nbf > now + MAX_SKEW_SEC) {
      throw new Error("token not yet valid (nbf)");
    }
  }
  if (claims.exp <= now) {
    throw new Error("token expired");
  }
  if (nats.bearer_token !== false) {
    throw new Error("bearer_token must be false");
  }
  if (!arraysEqual(nats.allowed_connection_types, ["WEBSOCKET"])) {
    throw new Error("allowed_connection_types must be strictly ['WEBSOCKET']");
  }
  if (!arraysEqual(nats.pub?.allow, sessionPubAllow(req.session_id))) {
    throw new Error("pub.allow does not match exact single-session allowlist");
  }
  if (!arraysEqual(nats.sub?.allow, sessionSubAllow(req.session_id))) {
    throw new Error("sub.allow does not match exact single-session allowlist");
  }
  if (
    !Number.isSafeInteger(nats.subs) || nats.subs < 1 || nats.subs > MAX_SUBS ||
    !Number.isSafeInteger(nats.data) || nats.data < 1 || nats.data > MAX_DATA ||
    !Number.isSafeInteger(nats.payload) || nats.payload < 1 || nats.payload > MAX_PAYLOAD
  ) {
    throw new Error("user limits exceed ade-nats-cloud policy");
  }

  return {
    ok: true,
    session_id: req.session_id,
    user_pub: claims.sub,
    account_pub: req.account_pub,
    issuer_pub: claims.iss,
    jti: claims.jti,
    iat: claims.iat,
    nbf: claims.nbf ?? null,
    exp: claims.exp,
    allowed_connection_types: nats.allowed_connection_types,
  };
}

function handleInitHierarchy() {
  const now = Math.floor(Date.now() / 1000);
  const op = generateKeyPair("operator");
  const sysAcc = generateKeyPair("account");
  const bridgeAcc = generateKeyPair("account");
  const cloudAcc = generateKeyPair("account");
  const cloudSigning = generateKeyPair("account");
  const sysUser = generateKeyPair("user");
  const bridgeUser = generateKeyPair("user");

  const opJwt = encodeJwt(
    {
      iat: now,
      sub: op.publicKey,
      name: "ade-nats-cloud",
      nats: {
        system_account: sysAcc.publicKey,
        strict_signing_key_usage: false,
        type: "operator",
        version: 2,
      },
    },
    op.seed,
    "operator"
  );

  const sysJwt = encodeJwt(
    {
      iat: now,
      sub: sysAcc.publicKey,
      name: "SYS",
      nats: {
        limits: { subs: -1, data: -1, payload: -1, imports: -1, exports: -1, wildcards: true, conn: -1, leaf: 0 },
        exports: [
          { name: "account-monitoring-services", subject: "$SYS.REQ.ACCOUNT.*.*", type: "service", response_type: "Stream" },
          { name: "account-monitoring-streams", subject: "$SYS.ACCOUNT.*.>", type: "stream" },
        ],
        type: "account",
        version: 2,
      },
    },
    op.seed,
    "operator"
  );

  // Signed account-bound Activation JWTs bind each private (token_req: true) export
  // strictly to its named peer account so no other operator-admitted account can import it.
  function makeActivation(exporterSeed, importerPub, name, subject, kind) {
    return encodeJwt(
      {
        iat: now,
        sub: importerPub,
        name,
        nats: {
          subject,
          kind,
          type: "activation",
          version: 2,
        },
      },
      exporterSeed,
      "account"
    ).jwt;
  }

  const actBridgeOut = makeActivation(bridgeAcc.seed, cloudAcc.publicKey, "ade-cloud-out", "ade.cloud.out.>", "stream");
  const actCloudIn = makeActivation(cloudAcc.seed, bridgeAcc.publicKey, "ade-cloud-in", "ade.cloud.in.>", "stream");
  const actCloudJsApi = makeActivation(cloudAcc.seed, bridgeAcc.publicKey, "ade-cloud-js-api", "$JS.API.>", "service");
  const actCloudJsAck = makeActivation(cloudAcc.seed, bridgeAcc.publicKey, "ade-cloud-js-ack", "$JS.ACK.>", "service");

  // BRIDGE holds mac-intake (STANDARD-only TCP over Tailscale :4223) and exchanges
  // only account-activated private exports/imports with CLOUD.
  const bridgeJwt = encodeJwt(
    {
      iat: now,
      sub: bridgeAcc.publicKey,
      name: "BRIDGE",
      nats: {
        limits: { subs: 128, data: -1, payload: 1048576, imports: 16, exports: 16, wildcards: true, conn: 16, leaf: 0 },
        exports: [
          { name: "ade-cloud-out", subject: "ade.cloud.out.>", type: "stream", token_req: true },
        ],
        imports: [
          { name: "ade-cloud-in", subject: "ade.cloud.in.>", account: cloudAcc.publicKey, type: "stream", token: actCloudIn },
          { name: "ade-cloud-js-api", subject: "$JS.API.>", account: cloudAcc.publicKey, type: "service", token: actCloudJsApi },
          { name: "ade-cloud-js-ack", subject: "$JS.ACK.>", account: cloudAcc.publicKey, type: "service", token: actCloudJsAck },
        ],
        type: "account",
        version: 2,
      },
    },
    op.seed,
    "operator"
  );

  // CLOUD owns JetStream streams ADE_CLOUD_IN_V1 / ADE_CLOUD_OUT_V1.
  // NATS v2 embeds JetStreamLimits flat directly inside nats.limits (never nested).
  const cloudJwt = encodeJwt(
    {
      iat: now,
      sub: cloudAcc.publicKey,
      name: "CLOUD",
      nats: {
        signing_keys: [cloudSigning.publicKey],
        limits: {
          subs: 512,
          data: -1,
          payload: MAX_PAYLOAD,
          imports: 16,
          exports: 16,
          wildcards: true,
          conn: 64,
          leaf: 0,
          mem_storage: 64 * 1024 * 1024,
          disk_storage: 512 * 1024 * 1024,
          streams: 4,
          consumer: 128,
          max_ack_pending: 1024,
        },
        exports: [
          { name: "ade-cloud-in", subject: "ade.cloud.in.>", type: "stream", token_req: true },
          { name: "ade-cloud-js-api", subject: "$JS.API.>", type: "service", response_type: "Stream", token_req: true },
          { name: "ade-cloud-js-ack", subject: "$JS.ACK.>", type: "service", token_req: true },
        ],
        imports: [
          { name: "ade-cloud-out", subject: "ade.cloud.out.>", account: bridgeAcc.publicKey, type: "stream", token: actBridgeOut },
        ],
        revocations: {},
        type: "account",
        version: 2,
      },
    },
    op.seed,
    "operator"
  );

  // SYS and BRIDGE users set explicit non-zero limits (nats-server treats omitted as 0)
  // and lock allowed_connection_types to ["STANDARD"] (Tailscale :4223 only, never public :443 WSS).
  const sysUserJwt = encodeJwt(
    {
      iat: now,
      sub: sysUser.publicKey,
      name: "sys-admin",
      nats: {
        pub: { allow: ["$SYS.>"] },
        sub: { allow: ["$SYS.>", "_INBOX.>"] },
        subs: -1,
        data: -1,
        payload: -1,
        bearer_token: false,
        allowed_connection_types: ["STANDARD"],
        type: "user",
        version: 2,
      },
    },
    sysAcc.seed,
    "account"
  );

  const bridgeUserJwt = encodeJwt(
    {
      iat: now,
      sub: bridgeUser.publicKey,
      name: "mac-intake",
      nats: {
        pub: { allow: ["ade.cloud.out.>", "$JS.API.>", "$JS.ACK.>"] },
        sub: { allow: ["ade.cloud.in.>", "_INBOX.>"] },
        subs: 128,
        data: -1,
        payload: 1048576,
        bearer_token: false,
        allowed_connection_types: ["STANDARD"],
        type: "user",
        version: 2,
      },
    },
    bridgeAcc.seed,
    "account"
  );

  // Private seeds and .creds travel ONLY over ADE_CLOUD_SECRET_FD (never stdout).
  writeSecretChannel({
    private: {
      operator_seed: op.seed,
      sys_account_seed: sysAcc.seed,
      bridge_account_seed: bridgeAcc.seed,
      cloud_account_seed: cloudAcc.seed,
      cloud_signing_seed: cloudSigning.seed,
      sys_user_creds: formatCredsFile(sysUserJwt.jwt, sysUser.seed),
      bridge_user_creds: formatCredsFile(bridgeUserJwt.jwt, bridgeUser.seed),
    },
  });

  return {
    ok: true,
    public: {
      operator_pub: op.publicKey,
      sys_account_pub: sysAcc.publicKey,
      bridge_account_pub: bridgeAcc.publicKey,
      cloud_account_pub: cloudAcc.publicKey,
      cloud_signing_pub: cloudSigning.publicKey,
      sys_user_pub: sysUser.publicKey,
      bridge_user_pub: bridgeUser.publicKey,
      operator_jwt: opJwt.jwt,
      sys_jwt: sysJwt.jwt,
      bridge_jwt: bridgeJwt.jwt,
      cloud_jwt: cloudJwt.jwt,
      resolver_preload: {
        [sysAcc.publicKey]: sysJwt.jwt,
        [bridgeAcc.publicKey]: bridgeJwt.jwt,
        [cloudAcc.publicKey]: cloudJwt.jwt,
      },
    },
  };
}

function canonicalPolicySignature(c) {
  function sortVal(v) {
    if (Array.isArray(v)) return v.map(sortVal);
    if (v && typeof v === "object") {
      const out = {};
      for (const k of Object.keys(v).sort()) {
        out[k] = sortVal(v[k]);
      }
      return out;
    }
    return v;
  }
  const copy = structuredClone(c);
  delete copy.jti;
  delete copy.iat;
  if (copy.nats && typeof copy.nats === "object") {
    delete copy.nats.revocations;
  }
  return JSON.stringify(sortVal(copy));
}

function assertNoEqualIatPolicyConflict(candidates) {
  const maxIat = Math.max(...candidates.map((c) => c.iat || 0));
  const freshest = candidates.filter((c) => (c.iat || 0) === maxIat);
  const firstPolicySig = canonicalPolicySignature(freshest[0]);
  for (let i = 1; i < freshest.length; i++) {
    if (canonicalPolicySignature(freshest[i]) !== firstPolicySig) {
      throw new Error("ambiguous account policy conflict at equal iat across verified claims");
    }
  }
  return freshest[0];
}

function handleRevokeUser(req) {
  const operatorSeed = process.env.ADE_CLOUD_SIGNING_SEED || "";
  if (!operatorSeed) {
    throw new Error("missing ADE_CLOUD_SIGNING_SEED (operator seed required to re-sign account JWT)");
  }
  const opSigner = fromSeed(operatorSeed, "operator");
  const expectedOp = req.operator_pub || opSigner.publicKey;
  decodePublicKey(expectedOp, "operator");
  if (opSigner.publicKey !== expectedOp) {
    throw new Error("operator seed does not match expected operator_pub");
  }
  decodePublicKey(req.user_pub, "user");

  const { claims } = verifyJwt(String(req.account_jwt || ""), {
    expectedIssuer: expectedOp,
    expectedIssuerRole: "operator",
    expectedType: "account",
  });

  if (req.expected_account_pub) {
    decodePublicKey(req.expected_account_pub, "account");
    if (claims.sub !== req.expected_account_pub) {
      throw new Error("account JWT subject does not match tracked user account");
    }
  }

  // Enforce monotonic revocation history against BOTH existing --out-jwt AND
  // authoritative per-account state (independent of output filename).
  let minPriorIat = 0;
  const inRev = claims.nats?.revocations && typeof claims.nats.revocations === "object"
    ? claims.nats.revocations
    : {};

  function assertNotStaleAgainst(priorIat, priorRevMap, sourceLabel) {
    if (Number.isSafeInteger(priorIat) && priorIat > 0) {
      minPriorIat = Math.max(minPriorIat, priorIat);
      if ((claims.iat || 0) < priorIat) {
        throw new Error(`stale --account-jwt-file (older than ${sourceLabel})`);
      }
    }
    if (priorRevMap && typeof priorRevMap === "object") {
      for (const [pub, ts] of Object.entries(priorRevMap)) {
        if (!Number.isSafeInteger(inRev[pub]) || inRev[pub] < ts) {
          throw new Error(`stale --account-jwt-file (missing revocations present in ${sourceLabel})`);
        }
      }
    }
  }

  if (req.authoritative_account_state && typeof req.authoritative_account_state === "object") {
    assertNotStaleAgainst(
      req.authoritative_account_state.last_iat,
      req.authoritative_account_state.revocations,
      "authoritative account state"
    );
  }

  let recClaims = null;
  if (hasExplicitProp(req, "recovery_jwt")) {
    const { claims: verifiedRec } = verifyJwt(String(req.recovery_jwt), {
      expectedIssuer: expectedOp,
      expectedIssuerRole: "operator",
      expectedType: "account",
    });
    recClaims = verifiedRec;
    if (recClaims.sub !== claims.sub) {
      throw new Error("recovery sidecar JWT belongs to a different account");
    }
    assertNotStaleAgainst(recClaims.iat || 0, recClaims.nats?.revocations || {}, "recovery sidecar JWT");
  }

  let existClaims = null;
  if (hasExplicitProp(req, "existing_out_jwt")) {
    const { claims: verifiedExist } = verifyJwt(String(req.existing_out_jwt), {
      expectedIssuer: expectedOp,
      expectedIssuerRole: "operator",
      expectedType: "account",
    });
    existClaims = verifiedExist;
    if (existClaims.sub !== claims.sub) {
      throw new Error("existing --out-jwt belongs to a different account");
    }
    assertNotStaleAgainst(existClaims.iat || 0, existClaims.nats?.revocations || {}, "authoritative --out-jwt");
  }

  let existingSeal = null;
  if (hasExplicitProp(req, "overflow_seal")) {
    existingSeal = verifyOverflowSeal(req.overflow_seal, expectedOp, claims.sub);
  }
  const maxJwtBytes = Number.isSafeInteger(req.max_jwt_bytes) && req.max_jwt_bytes > 0
    ? req.max_jwt_bytes
    : MAX_JWT_BYTES;

  // Enforce identical equal-iat policy conflict check across all verified candidates in the ordinary path too.
  assertNoEqualIatPolicyConflict([
    claims,
    ...(existClaims ? [existClaims] : []),
    ...(recClaims ? [recClaims] : []),
  ]);

  const wallNow = Math.floor(Date.now() / 1000);
  const minCutoff = Number.isSafeInteger(req.min_revocation_epoch) ? req.min_revocation_epoch : 0;
  const preMutationRev = { ...inRev };
  const existingRev = { ...inRev };
  const prevTs = existingRev[req.user_pub];
  const sealRevFloor = existingSeal && existingSeal.revoked_user_pub === req.user_pub ? existingSeal.revoked_at : 0;
  const revTs = Math.max(wallNow, minCutoff, sealRevFloor, Number.isSafeInteger(prevTs) ? prevTs : 0);
  existingRev[req.user_pub] = revTs;

  const nextIat = Math.max(wallNow, (claims.iat || 0) + 1, minPriorIat + 1, existingSeal ? existingSeal.iat + 1 : 0);
  const nextClaims = {
    ...claims,
    iat: nextIat,
    nats: {
      ...claims.nats,
      revocations: existingRev,
    },
  };
  const updated = encodeJwt(nextClaims, operatorSeed, "operator");
  if (updated.claims.iat !== nextIat) {
    throw new Error("encoded account JWT iat mismatch");
  }
  return finalizeAccountJwtOrOverflow({
    opSigner,
    accountPub: claims.sub,
    finalJwt: updated.jwt,
    finalIat: nextIat,
    finalRev: existingRev,
    preMutationRev,
    policySourceClaims: claims,
    maxJwtBytes,
    existingSeal,
    rebased: false,
    revokedUserPub: req.user_pub,
    revokedAt: revTs,
  });
}

function handleReconcilePendingRevoke(req) {
  const operatorSeed = process.env.ADE_CLOUD_SIGNING_SEED || "";
  if (!operatorSeed) {
    throw new Error("missing ADE_CLOUD_SIGNING_SEED (operator seed required to reconcile pending revocation)");
  }
  const opSigner = fromSeed(operatorSeed, "operator");
  const expectedOp = req.operator_pub || opSigner.publicKey;
  decodePublicKey(expectedOp, "operator");
  if (opSigner.publicKey !== expectedOp) {
    throw new Error("operator seed does not match expected operator_pub");
  }
  decodePublicKey(req.user_pub, "user");

  if (!Number.isSafeInteger(req.expected_iat) || req.expected_iat <= 0) {
    throw new Error("expected_iat must be a positive integer");
  }
  if (!Number.isSafeInteger(req.expected_revoked_at) || req.expected_revoked_at <= 0) {
    throw new Error("expected_revoked_at must be a positive integer");
  }

  // Verify the caller's input account JWT is operator-signed.
  const { claims: inClaims } = verifyJwt(String(req.account_jwt || ""), {
    expectedIssuer: expectedOp,
    expectedIssuerRole: "operator",
    expectedType: "account",
  });
  // Verify the pending account JWT is operator-signed and targets the same account.
  const { claims: pendClaims } = verifyJwt(String(req.pending_jwt || ""), {
    expectedIssuer: expectedOp,
    expectedIssuerRole: "operator",
    expectedType: "account",
  });
  if (pendClaims.sub !== inClaims.sub) {
    throw new Error("pending revocation JWT belongs to a different account than --account-jwt-file");
  }
  if (req.expected_account_pub) {
    decodePublicKey(req.expected_account_pub, "account");
    if (pendClaims.sub !== req.expected_account_pub) {
      throw new Error("pending revocation JWT subject does not match tracked user account");
    }
  }
  const pendRev = pendClaims.nats?.revocations && typeof pendClaims.nats.revocations === "object"
    ? pendClaims.nats.revocations
    : {};
  if (!Number.isSafeInteger(pendRev[req.user_pub])) {
    throw new Error("pending revocation JWT does not revoke the requested user_pub");
  }
  if (pendClaims.iat !== req.expected_iat) {
    throw new Error("pending revocation JWT iat does not match journal metadata");
  }
  if (pendRev[req.user_pub] !== req.expected_revoked_at) {
    throw new Error("pending revocation JWT revoked_at does not match journal metadata");
  }

  // Bind pending claim to persisted authoritative account baseline as well.
  const authState = req.authoritative_account_state;
  if (!authState || typeof authState !== "object" || !Number.isSafeInteger(authState.last_iat) || authState.last_iat <= 0) {
    throw new Error("missing or malformed authoritative_account_state");
  }
  if (authState.last_iat !== pendClaims.iat) {
    throw new Error("pending revocation JWT iat does not match authoritative account last_iat");
  }
  const authRev = authState.revocations && typeof authState.revocations === "object" ? authState.revocations : {};
  for (const [pub, ts] of Object.entries(authRev)) {
    if (!Number.isSafeInteger(pendRev[pub]) || pendRev[pub] < ts) {
      throw new Error("pending revocation JWT omits revocations from authoritative account state");
    }
  }

  let existClaims = null;
  if (hasExplicitProp(req, "existing_out_jwt")) {
    const verified = verifyJwt(String(req.existing_out_jwt), {
      expectedIssuer: expectedOp,
      expectedIssuerRole: "operator",
      expectedType: "account",
    });
    existClaims = verified.claims;
    if (existClaims.sub !== pendClaims.sub) {
      throw new Error("existing --out-jwt belongs to a different account");
    }
  }

  let recClaims = null;
  if (hasExplicitProp(req, "recovery_jwt")) {
    const verified = verifyJwt(String(req.recovery_jwt), {
      expectedIssuer: expectedOp,
      expectedIssuerRole: "operator",
      expectedType: "account",
    });
    recClaims = verified.claims;
    if (recClaims.sub !== pendClaims.sub) {
      throw new Error("recovery sidecar JWT belongs to a different account");
    }
  }

  let existingSeal = null;
  if (hasExplicitProp(req, "overflow_seal")) {
    existingSeal = verifyOverflowSeal(req.overflow_seal, expectedOp, pendClaims.sub);
  }
  const maxJwtBytes = Number.isSafeInteger(req.max_jwt_bytes) && req.max_jwt_bytes > 0
    ? req.max_jwt_bytes
    : MAX_JWT_BYTES;

  // Compare policies of the freshest candidates across ALL verified claims (input, pending,
  // existing output, and recovery sidecar) BEFORE deciding whether to publish original or rebase.
  const baseClaims = assertNoEqualIatPolicyConflict([
    inClaims,
    pendClaims,
    ...(existClaims ? [existClaims] : []),
    ...(recClaims ? [recClaims] : []),
  ]);

  // Determine whether any verified input, existing output, or recovery sidecar supersedes pendClaims.
  function isSupersededBy(otherClaims) {
    if (!otherClaims) return false;
    if ((otherClaims.iat || 0) > (pendClaims.iat || 0)) return true;
    const otherRev = otherClaims.nats?.revocations || {};
    for (const [pub, ts] of Object.entries(otherRev)) {
      if (!Number.isSafeInteger(pendRev[pub]) || pendRev[pub] < ts) {
        return true;
      }
    }
    return false;
  }

  const needsRebase = isSupersededBy(inClaims) || isSupersededBy(existClaims) || isSupersededBy(recClaims);
  if (!needsRebase) {
    return finalizeAccountJwtOrOverflow({
      opSigner,
      accountPub: pendClaims.sub,
      finalJwt: String(req.pending_jwt).trim(),
      finalIat: pendClaims.iat,
      finalRev: pendRev,
      preMutationRev: pendRev,
      policySourceClaims: baseClaims,
      maxJwtBytes,
      existingSeal,
      rebased: false,
      revokedUserPub: req.user_pub,
      revokedAt: pendRev[req.user_pub],
    });
  }

  const mergedRev = {};
  for (const src of [
    inClaims.nats?.revocations,
    existClaims?.nats?.revocations,
    recClaims?.nats?.revocations,
    pendRev,
    authRev,
  ]) {
    if (src && typeof src === "object") {
      for (const [pub, ts] of Object.entries(src)) {
        if (Number.isSafeInteger(ts) && ts > 0) {
          mergedRev[pub] = Math.max(mergedRev[pub] || 0, ts);
        }
      }
    }
  }
  const preMutationRev = { ...mergedRev };
  const wallNow = Math.floor(Date.now() / 1000);
  const minCutoff = Number.isSafeInteger(req.min_revocation_epoch) ? req.min_revocation_epoch : 0;
  const sealRevFloor = existingSeal && existingSeal.revoked_user_pub === req.user_pub ? existingSeal.revoked_at : 0;
  const revTs = Math.max(wallNow, minCutoff, sealRevFloor, mergedRev[req.user_pub] || 0);
  mergedRev[req.user_pub] = revTs;

  const nextIat = Math.max(
    wallNow,
    (inClaims.iat || 0) + 1,
    (existClaims?.iat || 0) + 1,
    (recClaims?.iat || 0) + 1,
    (pendClaims.iat || 0) + 1,
    (authState.last_iat || 0) + 1,
    existingSeal ? existingSeal.iat + 1 : 0
  );
  const nextClaims = {
    ...baseClaims,
    iat: nextIat,
    nats: {
      ...baseClaims.nats,
      revocations: mergedRev,
    },
  };
  const updated = encodeJwt(nextClaims, operatorSeed, "operator");
  if (updated.claims.iat !== nextIat) {
    throw new Error("encoded account JWT iat mismatch");
  }
  return finalizeAccountJwtOrOverflow({
    opSigner,
    accountPub: baseClaims.sub,
    finalJwt: updated.jwt,
    finalIat: nextIat,
    finalRev: mergedRev,
    preMutationRev,
    policySourceClaims: baseClaims,
    maxJwtBytes,
    existingSeal,
    rebased: true,
    revokedUserPub: req.user_pub,
    revokedAt: revTs,
  });
}

async function main() {
  const op = process.argv[2];
  if (!op) {
    throw new Error("missing operation");
  }
  const raw = await readStdin();
  const req = raw.trim() ? JSON.parse(raw) : {};
  let res;
  if (op === "mint-user") {
    res = handleMintUser(req);
  } else if (op === "verify-user") {
    res = handleVerifyUser(req);
  } else if (op === "init-hierarchy") {
    res = handleInitHierarchy();
  } else if (op === "revoke-user") {
    res = handleRevokeUser(req);
  } else if (op === "reconcile-pending-revoke") {
    res = handleReconcilePendingRevoke(req);
  } else {
    throw new Error(`unsupported operation: ${op}`);
  }
  process.stdout.write(`${JSON.stringify(res)}\n`);
}

main().catch((err) => {
  process.stdout.write(`${JSON.stringify({ ok: false, error: err?.message || "operation failed" })}\n`);
  process.exit(1);
});
