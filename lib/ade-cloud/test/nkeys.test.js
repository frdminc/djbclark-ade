import test from "node:test";
import assert from "node:assert/strict";
import {
  base32Decode,
  base32Encode,
  computeNatsJti,
  crc16,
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
} from "../nkeys.js";
import crypto from "node:crypto";

test("NKey seed and public key generation, prefix bytes, length, and CRC16 validation", () => {
  for (const [role, seedPrefix, pubPrefix] of [
    ["operator", "SO", "O"],
    ["account", "SA", "A"],
    ["user", "SU", "U"],
  ]) {
    const kp = generateKeyPair(role);
    assert.equal(kp.seed.length, 58);
    assert.equal(kp.publicKey.length, 56);
    assert.ok(kp.seed.startsWith(seedPrefix), `expected ${seedPrefix}, got ${kp.seed}`);
    assert.ok(kp.publicKey.startsWith(pubPrefix), `expected ${pubPrefix}, got ${kp.publicKey}`);

    const reloaded = fromSeed(kp.seed, role);
    assert.equal(reloaded.publicKey, kp.publicKey);

    const pub = decodePublicKey(kp.publicKey, role);
    assert.equal(pub.role, role);
    assert.equal(pub.rawPubKey.length, 32);

    const msg = Buffer.from("ade-nats-cloud-challenge-test", "utf8");
    const sig = kp.sign(msg);
    assert.equal(sig.length, 64);
    assert.equal(verifyNKeySignature(kp.publicKey, msg, sig, role), true);
    assert.equal(verifyNKeySignature(kp.publicKey, Buffer.from("tampered"), sig, role), false);

    // Corrupting the final checksum char must fail CRC16.
    const badChar = kp.seed.endsWith("A") ? "B" : "A";
    const badSeed = kp.seed.slice(0, -1) + badChar;
    assert.throws(() => fromSeed(badSeed, role), /crc16|canonical/i);
  }
});

test("strict base32 rejects lowercase, padding, and non-zero trailing bits", () => {
  const encoded = base32Encode(Buffer.from([0x01, 0x02, 0x03]));
  assert.deepEqual(base32Decode(encoded), Buffer.from([0x01, 0x02, 0x03]));
  assert.throws(() => base32Decode(encoded.toLowerCase()), /invalid base32 character/);
  assert.throws(() => base32Decode(`${encoded}===`), /invalid base32 character/);
  // Single byte 0x00 encodes as "AA"; "AB" sets a non-zero trailing pad bit.
  assert.deepEqual(base32Decode("AA"), Buffer.from([0x00]));
  assert.throws(() => base32Decode("AB"), /non-canonical/);
  // Known CRC16-XMODEM vector: "123456789" -> 0x31C3
  assert.equal(crc16(Buffer.from("123456789", "ascii")), 0x31c3);
});

test("NATS v2 JWT roundtrip, tamper rejection, and .creds extraction", () => {
  const acc = generateKeyPair("account");
  const user = generateKeyPair("user");
  const { jwt, claims } = encodeJwt(
    {
      iat: 1796565600,
      exp: 1796580000,
      sub: user.publicKey,
      name: "cloud-sess_12345678",
      nats: {
        allowed_connection_types: ["WEBSOCKET"],
        bearer_token: false,
        type: "user",
        version: 2,
      },
    },
    acc.seed,
    "account"
  );
  assert.equal(claims.iss, acc.publicKey);
  assert.ok(typeof claims.jti === "string" && claims.jti.length >= 50);

  const verified = verifyJwt(jwt, {
    expectedIssuer: acc.publicKey,
    expectedIssuerRole: "account",
    expectedType: "user",
  });
  assert.equal(verified.claims.sub, user.publicKey);

  // Tamper payload segment -> signature mismatch
  const segs = jwt.split(".");
  const tamperedPayload = Buffer.from(
    JSON.stringify({ ...verified.claims, exp: 9999999999 }),
    "utf8"
  ).toString("base64url");
  assert.throws(
    () => verifyJwt(`${segs[0]}.${tamperedPayload}.${segs[2]}`, { expectedIssuer: acc.publicKey }),
    /signature verification failed/
  );

  // Wrong issuer rejected
  const otherAcc = generateKeyPair("account");
  assert.throws(
    () => verifyJwt(jwt, { expectedIssuer: otherAcc.publicKey }),
    /issuer mismatch/
  );

  // .creds formatting + strict ordered two-block parsing (matching nats-io/nkeys)
  const creds = formatCredsFile(jwt, user.seed);
  assert.equal(extractJwtFromCreds(creds), jwt);
  const parsed = parseCredsStrict(creds);
  assert.equal(parsed.jwt, jwt);
  assert.equal(parsed.seed, user.seed);
  const reversed =
    `-----BEGIN USER NKEY SEED-----\n${user.seed}\n------END USER NKEY SEED------\n` +
    `-----BEGIN NATS USER JWT-----\n${jwt}\n------END NATS USER JWT------\n`;
  assert.throws(() => parseCredsStrict(reversed), /in order/);
  const triple = `${creds}\n-----BEGIN USER NKEY SEED-----\n${user.seed}\n------END USER NKEY SEED------\n`;
  assert.throws(() => parseCredsStrict(triple), /expected exactly 2/);
  const extraDecorated = `-----BEGIN EXTRA-----\nfoo\n------END EXTRA------\n${creds}`;
  assert.throws(() => parseCredsStrict(extraDecorated), /unrecognized or malformed line/);
  const inlineWs = `-----BEGIN NATS USER JWT----- ${jwt} ------END NATS USER JWT------\n-----BEGIN USER NKEY SEED-----\n${user.seed}\n------END USER NKEY SEED------\n`;
  assert.throws(() => parseCredsStrict(inlineWs), /unrecognized or malformed line/);
});

test("computeNatsJti matches nats-io/jwt/v2 SHA-512/256 with Go HTML escaping and no top-level tags", () => {
  // Reference vector: Go ClaimsData{Expires:1796580000, IssuedAt:1796565600, Issuer:"OISS", Name:"a<b&c>", Subject:"ASUB"}
  // marshals with HTML escaping and ignores non-ClaimsData fields like top-level tags and nats.
  const canonicalJson =
    '{"exp":1796580000,"iat":1796565600,"iss":"OISS","name":"a\\u003cb\\u0026c\\u003e","sub":"ASUB"}';
  const expected = base32Encode(crypto.createHash("sha512-256").update(canonicalJson, "utf8").digest());
  const got = computeNatsJti({
    sub: "ASUB",
    jti: "SHOULD_BE_IGNORED",
    name: "a<b&c>",
    iss: "OISS",
    iat: 1796565600,
    exp: 1796580000,
    aud: "",
    nbf: 0,
    tags: ["must-be-ignored-in-base-claims"],
    nats: { type: "account", version: 2, extra: "ignored" },
  });
  assert.equal(got, expected);
  assert.equal(got.length, 52);

  // Strict case-insensitive duplicate key rejection
  assert.throws(() => parseJsonStrictCaseInsensitive('{"resp":1,"Resp":2}'), /duplicate or case-colliding/);
  assert.throws(() => parseJsonStrictCaseInsensitive('{"a":{"pub":1,"PUB":2}}'), /duplicate or case-colliding/);
});
