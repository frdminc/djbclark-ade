/**
 * Zero-dependency NATS NKey (Ed25519 + CRC16-XMODEM + strict RFC 4648 Base32)
 * and NATS JWT v2 (ed25519-nkey) primitives for Node 22+.
 */
import crypto from "node:crypto";

export const PREFIX_BYTE_SEED = 18 << 3;      // 'S' (0x90)
export const PREFIX_BYTE_PRIVATE = 15 << 3;   // 'P' (0x78)
export const PREFIX_BYTE_OPERATOR = 14 << 3;  // 'O' (0x70)
export const PREFIX_BYTE_ACCOUNT = 0 << 3;    // 'A' (0x00)
export const PREFIX_BYTE_USER = 20 << 3;      // 'U' (0xA0)
export const PREFIX_BYTE_SERVER = 13 << 3;    // 'N' (0x68)
export const PREFIX_BYTE_CLUSTER = 2 << 3;    // 'C' (0x10)
export const PREFIX_BYTE_CURVE = 23 << 3;     // 'X' (0xB8)

const ROLE_TO_PREFIX = Object.freeze({
  operator: PREFIX_BYTE_OPERATOR,
  account: PREFIX_BYTE_ACCOUNT,
  user: PREFIX_BYTE_USER,
  server: PREFIX_BYTE_SERVER,
  cluster: PREFIX_BYTE_CLUSTER,
  curve: PREFIX_BYTE_CURVE,
});

const PREFIX_TO_ROLE = Object.freeze(
  Object.fromEntries(Object.entries(ROLE_TO_PREFIX).map(([k, v]) => [v, k]))
);

// RFC 8410 fixed DER prefixes for 32-byte raw Ed25519 keys.
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B32_DECODE = (() => {
  const map = new Int8Array(128).fill(-1);
  for (let i = 0; i < B32_ALPHABET.length; i++) {
    map[B32_ALPHABET.charCodeAt(i)] = i;
  }
  return map;
})();

/**
 * CRC16-XMODEM (poly 0x1021, init 0x0000), matching nats-io/nkeys.
 */
export function crc16(buf) {
  let crc = 0;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i] << 8;
    for (let bit = 0; bit < 8; bit++) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc;
}

/**
 * Strict RFC 4648 uppercase Base32 encoding without '=' padding.
 */
export function base32Encode(buf) {
  const bytes = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  let out = "";
  let bits = 0;
  let value = 0;
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32_ALPHABET[(value >>> bits) & 31];
    }
  }
  if (bits > 0) {
    out += B32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

/**
 * Strict RFC 4648 uppercase Base32 decoding without padding.
 * Rejects lowercase, padding, non-alphabet chars, invalid lengths, and non-zero trailing pad bits.
 */
export function base32Decode(str) {
  if (typeof str !== "string" || str.length === 0) {
    throw new Error("base32 input must be a non-empty string");
  }
  const rem = str.length % 8;
  if (rem === 1 || rem === 3 || rem === 6) {
    throw new Error("invalid base32 length");
  }
  const out = Buffer.alloc(Math.floor((str.length * 5) / 8));
  let bits = 0;
  let value = 0;
  let pos = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 128 || B32_DECODE[code] === -1) {
      throw new Error("invalid base32 character");
    }
    value = (value << 5) | B32_DECODE[code];
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[pos++] = (value >>> bits) & 0xff;
    }
  }
  if (bits > 0 && (value & ((1 << bits) - 1)) !== 0) {
    throw new Error("non-canonical trailing base32 bits");
  }
  return out;
}

export function base64UrlEncode(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  return b.toString("base64url");
}

const B64URL_RE = /^[A-Za-z0-9_-]+$/;

export function base64UrlDecode(str) {
  if (typeof str !== "string" || str.length === 0 || !B64URL_RE.test(str)) {
    throw new Error("invalid base64url segment");
  }
  if (str.length % 4 === 1) {
    throw new Error("invalid base64url length");
  }
  const decoded = Buffer.from(str, "base64url");
  if (decoded.toString("base64url") !== str) {
    throw new Error("non-canonical base64url segment");
  }
  return decoded;
}

function encodeRawWithCrc(prefixAndPayload) {
  const out = Buffer.alloc(prefixAndPayload.length + 2);
  prefixAndPayload.copy(out, 0);
  out.writeUInt16LE(crc16(prefixAndPayload), prefixAndPayload.length);
  return base32Encode(out);
}

function decodeRawWithCrc(str) {
  const raw = base32Decode(str);
  if (raw.length < 4) {
    throw new Error("nkey payload too short");
  }
  const body = raw.subarray(0, raw.length - 2);
  const want = raw.readUInt16LE(raw.length - 2);
  const got = crc16(body);
  if (got !== want) {
    throw new Error("nkey crc16 mismatch");
  }
  return body;
}

export function encodePublicKey(role, rawPubKey32) {
  const prefix = ROLE_TO_PREFIX[role];
  if (prefix === undefined || role === "curve") {
    throw new Error(`unsupported signing role: ${role}`);
  }
  const pub = Buffer.from(rawPubKey32);
  if (pub.length !== 32) {
    throw new Error("raw public key must be 32 bytes");
  }
  return encodeRawWithCrc(Buffer.concat([Buffer.from([prefix]), pub]));
}

export function encodeSeed(role, rawSeed32) {
  const prefix = ROLE_TO_PREFIX[role];
  if (prefix === undefined || role === "curve") {
    throw new Error(`unsupported seed role: ${role}`);
  }
  const seed = Buffer.from(rawSeed32);
  if (seed.length !== 32) {
    throw new Error("raw seed must be 32 bytes");
  }
  // Exact nats-io/nkeys 2-byte seed prefix bit-packing.
  const b1 = PREFIX_BYTE_SEED | (prefix >> 5);
  const b2 = (prefix & 31) << 3;
  return encodeRawWithCrc(Buffer.concat([Buffer.from([b1, b2]), seed]));
}

export function decodePublicKey(pubStr, expectedRole = null) {
  if (typeof pubStr !== "string" || pubStr.length !== 56) {
    throw new Error("public nkey must be 56 characters");
  }
  const body = decodeRawWithCrc(pubStr);
  if (body.length !== 33) {
    throw new Error("invalid public nkey byte length");
  }
  const prefix = body[0];
  const role = PREFIX_TO_ROLE[prefix];
  if (!role || role === "curve") {
    throw new Error("unknown public nkey prefix");
  }
  if (expectedRole !== null && role !== expectedRole) {
    throw new Error(`expected ${expectedRole} public key, got ${role}`);
  }
  return {
    role,
    prefixByte: prefix,
    rawPubKey: Buffer.from(body.subarray(1)),
  };
}

export function fromSeed(seedStr, expectedRole = null) {
  if (typeof seedStr !== "string" || seedStr.length !== 58) {
    throw new Error("nkey seed must be 58 characters");
  }
  const body = decodeRawWithCrc(seedStr);
  if (body.length !== 34) {
    throw new Error("invalid seed byte length");
  }
  const b1 = body[0];
  const b2 = body[1];
  if ((b1 & 0xf8) !== PREFIX_BYTE_SEED) {
    throw new Error("invalid seed prefix");
  }
  if ((b2 & 0x07) !== 0) {
    throw new Error("invalid seed role padding bits");
  }
  const rolePrefix = ((b1 & 0x07) << 5) | (b2 >>> 3);
  const role = PREFIX_TO_ROLE[rolePrefix];
  if (!role || role === "curve") {
    throw new Error("unknown seed role prefix");
  }
  if (expectedRole !== null && role !== expectedRole) {
    throw new Error(`expected ${expectedRole} seed, got ${role}`);
  }
  const rawSeed = Buffer.from(body.subarray(2));
  const privKeyObj = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, rawSeed]),
    format: "der",
    type: "pkcs8",
  });
  const pubSpki = crypto.createPublicKey(privKeyObj).export({ format: "der", type: "spki" });
  const rawPubKey = Buffer.from(pubSpki.subarray(pubSpki.length - 32));
  const publicKey = encodePublicKey(role, rawPubKey);
  return {
    role,
    prefixByte: rolePrefix,
    seed: seedStr,
    publicKey,
    sign(messageBytes) {
      return crypto.sign(null, Buffer.from(messageBytes), privKeyObj);
    },
  };
}

export function generateKeyPair(role) {
  if (!(role in ROLE_TO_PREFIX) || role === "curve") {
    throw new Error(`unsupported keypair role: ${role}`);
  }
  const rawSeed = crypto.randomBytes(32);
  const seed = encodeSeed(role, rawSeed);
  return fromSeed(seed, role);
}

export function verifyNKeySignature(pubStr, messageBytes, sigBytes, expectedRole = null) {
  const decoded = decodePublicKey(pubStr, expectedRole);
  const sig = Buffer.from(sigBytes);
  if (sig.length !== 64) {
    return false;
  }
  const pubKeyObj = crypto.createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, decoded.rawPubKey]),
    format: "der",
    type: "spki",
  });
  return crypto.verify(null, Buffer.from(messageBytes), pubKeyObj, sig);
}

const JWT_HEADER = Object.freeze({ typ: "JWT", alg: "ed25519-nkey" });
// Exact Go struct field order of nats-io/jwt/v2 ClaimsData (excluding jti and nested nats).
const CLAIMS_DATA_HASH_ORDER = Object.freeze(["aud", "exp", "iat", "iss", "name", "nbf", "sub"]);

/**
 * Serialize JSON with Go encoding/json.Marshal HTML & line-separator escaping
 * so computeNatsJti matches nats-io/jwt/v2 ClaimsData.hash() for all UTF-8 names.
 */
function goEscapeJson(str) {
  return str
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

/**
 * Strict recursive JSON parser that rejects duplicate keys (including case-insensitive
 * collisions matching Go encoding/json's case-folded struct field unmarshaling).
 */
export function parseJsonStrictCaseInsensitive(text) {
  if (typeof text !== "string") {
    throw new Error("JSON input must be a string");
  }
  let pos = 0;
  const len = text.length;

  function skipWs() {
    while (pos < len) {
      const ch = text.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  }

  function parseString() {
    if (text[pos] !== '"') {
      throw new Error("expected JSON string");
    }
    const start = pos;
    pos++;
    while (pos < len) {
      const ch = text[pos];
      if (ch === "\\") {
        pos += 2;
        if (pos > len) throw new Error("unterminated escape in JSON string");
      } else if (ch === '"') {
        pos++;
        return JSON.parse(text.slice(start, pos));
      } else if (ch.charCodeAt(0) < 0x20) {
        throw new Error("unescaped control character in JSON string");
      } else {
        pos++;
      }
    }
    throw new Error("unterminated JSON string");
  }

  function parseValue(depth) {
    if (depth > 32) {
      throw new Error("JSON nesting depth exceeded");
    }
    skipWs();
    if (pos >= len) throw new Error("unexpected end of JSON");
    const ch = text[pos];
    if (ch === "{") {
      pos++;
      skipWs();
      const obj = Object.create(null);
      const seenFolded = new Set();
      if (text[pos] === "}") {
        pos++;
        return { ...obj };
      }
      while (true) {
        skipWs();
        const key = parseString();
        const folded = key.toLowerCase();
        if (seenFolded.has(folded)) {
          throw new Error(`duplicate or case-colliding JSON key rejected: ${key}`);
        }
        seenFolded.add(folded);
        skipWs();
        if (text[pos] !== ":") throw new Error("expected ':' after JSON object key");
        pos++;
        obj[key] = parseValue(depth + 1);
        skipWs();
        if (text[pos] === "}") {
          pos++;
          return { ...obj };
        }
        if (text[pos] !== ",") throw new Error("expected ',' or '}' in JSON object");
        pos++;
      }
    }
    if (ch === "[") {
      pos++;
      skipWs();
      const arr = [];
      if (text[pos] === "]") {
        pos++;
        return arr;
      }
      while (true) {
        arr.push(parseValue(depth + 1));
        skipWs();
        if (text[pos] === "]") {
          pos++;
          return arr;
        }
        if (text[pos] !== ",") throw new Error("expected ',' or ']' in JSON array");
        pos++;
      }
    }
    if (ch === '"') return parseString();
    if (text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    const m = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(pos));
    if (m) {
      pos += m[0].length;
      return JSON.parse(m[0]);
    }
    throw new Error("unexpected token in JSON");
  }

  const result = parseValue(0);
  skipWs();
  if (pos !== len) throw new Error("trailing data in JSON");
  return result;
}

/**
 * Compute NATS v2 jti = uppercase Base32(SHA-512/256(JSON(ordered omit-empty ClaimsData without jti/nats))),
 * matching nats-io/jwt/v2 ClaimsData.hash() including Go JSON HTML escaping.
 */
export function computeNatsJti(claims) {
  const ordered = {};
  for (const key of CLAIMS_DATA_HASH_ORDER) {
    const val = claims[key];
    if (val === undefined || val === null || val === "" || val === 0) {
      continue;
    }
    ordered[key] = val;
  }
  const serialized = goEscapeJson(JSON.stringify(ordered));
  const hash = crypto.createHash("sha512-256").update(serialized, "utf8").digest();
  return base32Encode(hash);
}

export function encodeJwt(claimsInput, signingSeed, expectedSignerRole = null) {
  const signer = fromSeed(signingSeed, expectedSignerRole);
  const base = { ...claimsInput };
  delete base.jti;
  base.iss = signer.publicKey;
  if (!Number.isSafeInteger(base.iat) || base.iat <= 0) {
    base.iat = Math.floor(Date.now() / 1000);
  }
  const jti = computeNatsJti(base);
  const payload = { jti, ...base };
  const seg0 = base64UrlEncode(Buffer.from(JSON.stringify(JWT_HEADER), "utf8"));
  const seg1 = base64UrlEncode(Buffer.from(JSON.stringify(payload), "utf8"));
  const signingInput = `${seg0}.${seg1}`;
  const sig = signer.sign(Buffer.from(signingInput, "ascii"));
  const seg2 = base64UrlEncode(sig);
  return {
    jwt: `${signingInput}.${seg2}`,
    claims: payload,
  };
}

export function verifyJwt(jwtStr, { expectedIssuer = null, expectedIssuerRole = null, expectedType = null } = {}) {
  if (typeof jwtStr !== "string") {
    throw new Error("jwt must be a string");
  }
  const trimmed = jwtStr.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 3) {
    throw new Error("jwt must have 3 dot-separated segments");
  }
  const [seg0, seg1, seg2] = parts;
  const header = parseJsonStrictCaseInsensitive(base64UrlDecode(seg0).toString("utf8"));
  if (!header || typeof header !== "object" || header.typ !== "JWT" || header.alg !== "ed25519-nkey") {
    throw new Error("unsupported NATS JWT header");
  }
  const headerKeys = Object.keys(header);
  if (headerKeys.length !== 2 || !headerKeys.includes("typ") || !headerKeys.includes("alg")) {
    throw new Error("unexpected NATS JWT header fields");
  }
  const claims = parseJsonStrictCaseInsensitive(base64UrlDecode(seg1).toString("utf8"));
  if (!claims || typeof claims !== "object" || typeof claims.iss !== "string" || typeof claims.sub !== "string") {
    throw new Error("NATS JWT missing iss or sub");
  }
  if (expectedIssuer !== null && claims.iss !== expectedIssuer) {
    throw new Error("NATS JWT issuer mismatch");
  }
  decodePublicKey(claims.iss, expectedIssuerRole);
  decodePublicKey(claims.sub, null);
  if (!Number.isSafeInteger(claims.iat) || claims.iat <= 0) {
    throw new Error("NATS JWT iat must be a positive safe integer");
  }

  if (expectedType !== null) {
    if (!claims.nats || typeof claims.nats !== "object" || claims.nats.type !== expectedType || claims.nats.version !== 2) {
      throw new Error(`NATS JWT type/version mismatch (expected ${expectedType} v2)`);
    }
  }
  const sig = base64UrlDecode(seg2);
  const signingInput = Buffer.from(`${seg0}.${seg1}`, "ascii");
  const ok = verifyNKeySignature(claims.iss, signingInput, sig, expectedIssuerRole);
  if (!ok) {
    throw new Error("NATS JWT signature verification failed");
  }
  return { header, claims };
}

export function formatCredsFile(userJwt, userSeed) {
  fromSeed(userSeed, "user");
  return (
    "-----BEGIN NATS USER JWT-----\n" +
    `${userJwt.trim()}\n` +
    "------END NATS USER JWT------\n\n" +
    "************************* IMPORTANT *************************\n" +
    "NKEY Seed printed below can be used to sign and prove identity.\n" +
    "NKEYs are sensitive and should be treated as secrets.\n\n" +
    "-----BEGIN USER NKEY SEED-----\n" +
    `${userSeed.trim()}\n` +
    "------END USER NKEY SEED------\n\n" +
    "*************************************************************\n"
  );
}

export function extractJwtFromCreds(text) {
  const m = text.match(/-----BEGIN NATS USER JWT-----\s+([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\s+------END NATS USER JWT------/);
  if (m) {
    return m[1];
  }
  const trimmed = text.trim();
  if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(trimmed)) {
    return trimmed;
  }
  throw new Error("no NATS USER JWT found in input");
}

export function extractSeedFromCreds(text) {
  const m = text.match(/-----BEGIN USER NKEY SEED-----\s+(SU[A-Z2-7]{56})\s+------END USER NKEY SEED------/);
  if (!m) {
    throw new Error("no USER NKEY SEED block found in credentials file");
  }
  return m[1];
}

const CREDS_ALLOWED_BANNER_LINES = new Set([
  "",
  "************************* IMPORTANT *************************",
  "NKEY Seed printed below can be used to sign and prove identity.",
  "NKEYs are sensitive and should be treated as secrets.",
  "*************************************************************",
]);

/**
 * Strict line-delimited two-block NATS .creds parser matching formatCredsFile and
 * nats-io/nkeys creds_utils.go: rejects any unrecognized decorated sections or inline whitespace,
 * and requires exact line-delimited order: (1) NATS USER JWT, (2) USER NKEY SEED.
 */
export function parseCredsStrict(text) {
  if (typeof text !== "string") {
    throw new Error("credentials must be a string");
  }
  const lines = text.split(/\r?\n/);
  const blocks = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line === "-----BEGIN NATS USER JWT-----") {
      if (i + 2 >= lines.length || lines[i + 2] !== "------END NATS USER JWT------") {
        throw new Error("malformed line-delimited NATS USER JWT block");
      }
      const val = lines[i + 1];
      if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(val)) {
        throw new Error("invalid JWT line inside NATS USER JWT block");
      }
      blocks.push({ label: "NATS USER JWT", value: val });
      i += 3;
      continue;
    }
    if (line === "-----BEGIN USER NKEY SEED-----") {
      if (i + 2 >= lines.length || lines[i + 2] !== "------END USER NKEY SEED------") {
        throw new Error("malformed line-delimited USER NKEY SEED block");
      }
      const val = lines[i + 1];
      if (!/^SU[A-Z2-7]{56}$/.test(val)) {
        throw new Error("invalid seed line inside USER NKEY SEED block");
      }
      blocks.push({ label: "USER NKEY SEED", value: val });
      i += 3;
      continue;
    }
    if (!CREDS_ALLOWED_BANNER_LINES.has(line)) {
      throw new Error("unrecognized or malformed line in NATS credentials file");
    }
    i += 1;
  }
  if (blocks.length !== 2) {
    throw new Error(`expected exactly 2 decorated NATS credential blocks, found ${blocks.length}`);
  }
  if (blocks[0].label !== "NATS USER JWT" || blocks[1].label !== "USER NKEY SEED") {
    throw new Error("NATS credentials blocks must appear in order: NATS USER JWT then USER NKEY SEED");
  }
  return { jwt: blocks[0].value, seed: blocks[1].value };
}
