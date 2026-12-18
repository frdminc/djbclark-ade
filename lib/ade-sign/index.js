import crypto from "node:crypto";

export const MSG_TYPE = "ade-agent-message";
export const APPROVAL_TYPE = "ade-operator-approval";
export const FLEET_EXEC_TYPE = "ade-fleet-exec";
export const CLIP_TYPE = "ade-clip";
export const CONTRACT_VERSION = 1;
export const ALLOWED_ALGS = new Set(["ed25519"]);
export const MSG_DOMAIN = Buffer.from("ADE-MSG-V1\x00", "utf8");
export const APPROVAL_DOMAIN = Buffer.from("ADE-APPROVAL-V1\x00", "utf8");
export const FLEET_EXEC_DOMAIN = Buffer.from("ADE-FLEET-EXEC-V1\x00", "utf8");
export const CLIP_DOMAIN = Buffer.from("ADE-CLIP-V1\x00", "utf8");
export const MAX_DEPTH = 64;

export class SignCoreError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "SignCoreError";
    this.code = code;
  }
}

function hasLoneSurrogate(str) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= str.length) return true;
      const next = str.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/**
 * Decode raw bytes strictly as UTF-8 with no replacement characters and no BOM.
 */
export function decodeStrictUtf8(buf) {
  if (!Buffer.isBuffer(buf)) {
    throw new SignCoreError("parse", "input must be a byte buffer");
  }
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    throw new SignCoreError("parse", "UTF-8 BOM rejected");
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(buf);
  } catch {
    throw new SignCoreError("parse", "invalid UTF-8 byte sequence");
  }
}

/**
 * Strict JSON parser enforcing the I-JSON (RFC 7493) integer-only subset:
 * - Rejects duplicate object keys
 * - Rejects non-integer numbers, fractional forms (1.0), exponent forms (1e5), and -0
 * - Rejects lone UTF-16 surrogates
 * - Enforces bounded nesting depth
 * - Emits only fixed public error messages (never interpolates unverified input)
 */
export function parseStrictJson(raw) {
  if (typeof raw !== "string") {
    throw new SignCoreError("parse", "input must be a UTF-8 string");
  }
  if (raw.length > 0 && raw.charCodeAt(0) === 0xfeff) {
    throw new SignCoreError("parse", "UTF-8 BOM rejected");
  }
  const len = raw.length;
  let pos = 0;

  function skipWs() {
    while (pos < len) {
      const c = raw.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function parseString() {
    if (raw[pos] !== '"') {
      throw new SignCoreError("parse", "expected string");
    }
    const start = pos;
    pos += 1;
    while (pos < len) {
      const ch = raw[pos];
      if (ch === "\\") {
        pos += 2;
        if (pos > len) {
          throw new SignCoreError("parse", "unterminated escape sequence");
        }
        continue;
      }
      if (ch === '"') {
        pos += 1;
        let decoded;
        try {
          decoded = JSON.parse(raw.slice(start, pos));
        } catch {
          throw new SignCoreError("parse", "invalid JSON string");
        }
        if (hasLoneSurrogate(decoded)) {
          throw new SignCoreError("parse", "lone UTF-16 surrogate rejected");
        }
        return decoded;
      }
      if (raw.charCodeAt(pos) < 0x20) {
        throw new SignCoreError("parse", "unescaped control character in string");
      }
      pos += 1;
    }
    throw new SignCoreError("parse", "unterminated string");
  }

  function parseNumber() {
    const start = pos;
    if (raw[pos] === "-") pos += 1;
    if (pos >= len) {
      throw new SignCoreError("parse", "invalid number");
    }
    if (raw[pos] === "0") {
      pos += 1;
      if (pos < len && raw[pos] >= "0" && raw[pos] <= "9") {
        throw new SignCoreError("parse", "leading zero in JSON number");
      }
    } else if (raw[pos] >= "1" && raw[pos] <= "9") {
      while (pos < len && raw[pos] >= "0" && raw[pos] <= "9") pos += 1;
    } else {
      throw new SignCoreError("parse", "invalid number");
    }
    if (pos < len && (raw[pos] === "." || raw[pos] === "e" || raw[pos] === "E")) {
      throw new SignCoreError("parse", "non-integer number rejected by integer-only JCS profile");
    }
    const token = raw.slice(start, pos);
    if (token === "-0") {
      throw new SignCoreError("parse", "negative zero rejected");
    }
    const val = Number(token);
    if (!Number.isSafeInteger(val) || String(val) !== token) {
      throw new SignCoreError("parse", "integer outside IEEE-754 safe integer range");
    }
    return val;
  }

  function parseValue(depth) {
    if (depth > MAX_DEPTH) {
      throw new SignCoreError("parse", "nesting depth exceeded");
    }
    skipWs();
    if (pos >= len) {
      throw new SignCoreError("parse", "unexpected end of JSON input");
    }
    const ch = raw[pos];
    if (ch === "{") {
      pos += 1;
      skipWs();
      const obj = Object.create(null);
      if (raw[pos] === "}") {
        pos += 1;
        return obj;
      }
      while (true) {
        skipWs();
        const key = parseString();
        if (Object.prototype.hasOwnProperty.call(obj, key)) {
          throw new SignCoreError("parse", "duplicate object key rejected");
        }
        skipWs();
        if (raw[pos] !== ":") {
          throw new SignCoreError("parse", "expected colon after object key");
        }
        pos += 1;
        obj[key] = parseValue(depth + 1);
        skipWs();
        if (raw[pos] === ",") {
          pos += 1;
          continue;
        }
        if (raw[pos] === "}") {
          pos += 1;
          return obj;
        }
        throw new SignCoreError("parse", "expected comma or closing brace");
      }
    }
    if (ch === "[") {
      pos += 1;
      skipWs();
      const arr = [];
      if (raw[pos] === "]") {
        pos += 1;
        return arr;
      }
      while (true) {
        arr.push(parseValue(depth + 1));
        skipWs();
        if (raw[pos] === ",") {
          pos += 1;
          continue;
        }
        if (raw[pos] === "]") {
          pos += 1;
          return arr;
        }
        throw new SignCoreError("parse", "expected comma or closing bracket");
      }
    }
    if (ch === '"') return parseString();
    if (ch === "-" || (ch >= "0" && ch <= "9")) return parseNumber();
    if (raw.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (raw.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (raw.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    throw new SignCoreError("parse", "unexpected token in JSON input");
  }

  const value = parseValue(0);
  skipWs();
  if (pos !== len) {
    throw new SignCoreError("parse", "trailing tokens after JSON value");
  }
  return value;
}

/**
 * RFC 8785 JCS serializer restricted to the I-JSON integer-only profile.
 * Object keys are sorted by UTF-16 code units (standard JS string comparison).
 */
export function canonicalize(value, depth = 0) {
  if (depth > MAX_DEPTH) {
    throw new SignCoreError("canonicalize", "nesting depth exceeded");
  }
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (Object.is(value, -0)) {
      throw new SignCoreError("canonicalize", "negative zero rejected");
    }
    if (!Number.isSafeInteger(value)) {
      throw new SignCoreError("canonicalize", "non-integer or unsafe number rejected");
    }
    return String(value);
  }
  if (t === "string") {
    if (hasLoneSurrogate(value)) {
      throw new SignCoreError("canonicalize", "lone UTF-16 surrogate rejected");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalize(item, depth + 1)).join(",")}]`;
  }
  if (t === "object") {
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = [];
    for (const key of keys) {
      if (hasLoneSurrogate(key)) {
        throw new SignCoreError("canonicalize", "lone UTF-16 surrogate in key rejected");
      }
      const v = value[key];
      if (v === undefined) {
        throw new SignCoreError("canonicalize", "undefined object value rejected");
      }
      parts.push(`${JSON.stringify(key)}:${canonicalize(v, depth + 1)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new SignCoreError("canonicalize", "unsupported JSON value type");
}

export function sha256Digest(canonicalStr) {
  const hex = crypto.createHash("sha256").update(Buffer.from(canonicalStr, "utf8")).digest("hex");
  return `sha256:${hex}`;
}

export function timingSafeDigestEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const rawPublicKey = spkiDer.subarray(spkiDer.length - 32);
  return {
    public_key_pem: publicKeyPem,
    private_key_pem: privateKeyPem,
    public_key_b64: rawPublicKey.toString("base64"),
  };
}

const PEM_SPKI_RE = /^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----$/;

/**
 * Parse and strictly normalize an Ed25519 public key into canonical SPKI PEM.
 * Rejects any trailing/extra text outside the single PEM block and refuses private keys.
 */
export function normalizePublicKeyPem(pubInput) {
  if (typeof pubInput !== "string" || !pubInput.trim()) {
    throw new SignCoreError("key", "public key is empty");
  }
  const trimmed = pubInput.trim();
  if (trimmed.includes("PRIVATE KEY")) {
    throw new SignCoreError("key", "private key material rejected");
  }
  if (!PEM_SPKI_RE.test(trimmed)) {
    throw new SignCoreError("key", "public key must be a single canonical SPKI PEM block");
  }
  let keyObj;
  try {
    keyObj = crypto.createPublicKey(trimmed);
  } catch {
    throw new SignCoreError("key", "invalid SPKI PEM public key");
  }
  if (keyObj.asymmetricKeyType !== "ed25519") {
    throw new SignCoreError("key", "public key must be Ed25519");
  }
  return keyObj.export({ type: "spki", format: "pem" });
}

function loadPublicKey(pubInput) {
  const canonicalPem = normalizePublicKeyPem(pubInput);
  return crypto.createPublicKey(canonicalPem);
}

function loadPrivateKey(privInput) {
  if (typeof privInput !== "string" || !privInput.trim()) {
    throw new SignCoreError("key", "private key is empty");
  }
  let keyObj;
  try {
    keyObj = crypto.createPrivateKey(privInput.trim());
  } catch {
    throw new SignCoreError("key", "invalid PKCS8 private key");
  }
  if (keyObj.asymmetricKeyType !== "ed25519") {
    throw new SignCoreError("key", "private key must be Ed25519");
  }
  return keyObj;
}

function domainForType(objType) {
  if (objType === MSG_TYPE) return MSG_DOMAIN;
  if (objType === APPROVAL_TYPE) return APPROVAL_DOMAIN;
  if (objType === FLEET_EXEC_TYPE) return FLEET_EXEC_DOMAIN;
  if (objType === CLIP_TYPE) return CLIP_DOMAIN;
  throw new SignCoreError("version", "unknown signed object type");
}

export function signObject(unsignedObj, privateKeyPem) {
  const domain = domainForType(unsignedObj?.type);
  const copy = Object.create(null);
  for (const [k, v] of Object.entries(unsignedObj)) {
    if (k !== "sig") copy[k] = v;
  }
  const canon = canonicalize(copy);
  const signInput = Buffer.concat([domain, Buffer.from(canon, "utf8")]);
  const privKey = loadPrivateKey(privateKeyPem);
  const sig = crypto.sign(null, signInput, privKey).toString("base64");
  return { ...copy, sig };
}

/**
 * Cryptographic primitive ONLY (signature verification without policy/replay/expiry checks).
 * Callers MUST enforce full item-24 policy in bin/ade_sign.py.
 */
export function verifyObjectSignature(signedObj, publicKeyInput) {
  const domain = domainForType(signedObj?.type);
  if (typeof signedObj?.sig !== "string" || !/^[A-Za-z0-9+/]{85}[AQgw]==$/.test(signedObj.sig)) {
    return false;
  }
  const sigBuf = Buffer.from(signedObj.sig, "base64");
  if (sigBuf.length !== 64 || sigBuf.toString("base64") !== signedObj.sig) {
    return false;
  }
  const copy = Object.create(null);
  for (const [k, v] of Object.entries(signedObj)) {
    if (k !== "sig") copy[k] = v;
  }
  const canon = canonicalize(copy);
  const signInput = Buffer.concat([domain, Buffer.from(canon, "utf8")]);
  const pubKey = loadPublicKey(publicKeyInput);
  return crypto.verify(null, signInput, pubKey, sigBuf);
}
