// RFC 8785 JCS, integer-only profile, plus SHA-256 helpers. A runtime-neutral copy of the rules in
// lib/ade-sign/index.js (docs/signed-agent-message.md): keys sort by UTF-16 code units (never
// localeCompare), numbers must be safe integers, lone surrogates and undefined values are rejected.
// shared/jcs.test.mjs pins this copy to lib/ade-sign byte for byte.
import { createHash } from "node:crypto";

export const MAX_DEPTH = 64;

export class CanonError extends Error {
  constructor(message) {
    super(message);
    this.name = "CanonError";
  }
}

function hasLoneSurrogate(str) {
  for (let i = 0; i < str.length; i += 1) {
    const c = str.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const n = str.charCodeAt(i + 1);
      if (!(n >= 0xdc00 && n <= 0xdfff)) return true;
      i += 1;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function canonicalize(value, depth = 0) {
  if (depth > MAX_DEPTH) throw new CanonError("nesting depth exceeded");
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (Object.is(value, -0)) throw new CanonError("negative zero rejected");
    if (!Number.isSafeInteger(value)) throw new CanonError("non-integer or unsafe number rejected");
    return String(value);
  }
  if (t === "string") {
    if (hasLoneSurrogate(value)) throw new CanonError("lone UTF-16 surrogate rejected");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((item) => canonicalize(item, depth + 1)).join(",")}]`;
  if (t === "object") {
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = [];
    for (const key of keys) {
      if (hasLoneSurrogate(key)) throw new CanonError("lone UTF-16 surrogate in key rejected");
      const v = value[key];
      if (v === undefined) throw new CanonError("undefined object value rejected");
      parts.push(`${JSON.stringify(key)}:${canonicalize(v, depth + 1)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new CanonError("unsupported JSON value type");
}

/** Lowercase hex SHA-256 over the JCS bytes of `value`. The store computes every hash; a producer-supplied one is never trusted. */
export function jcsSha256(value) {
  return createHash("sha256").update(Buffer.from(canonicalize(value), "utf8")).digest("hex");
}
