import assert from "node:assert/strict";
import { test } from "node:test";
import { canonicalize as theirs } from "../../../lib/ade-sign/index.js";
import { canonicalize, jcsSha256 } from "./jcs.mjs";

test("JCS copy matches lib/ade-sign byte for byte", () => {
  const vectors = [
    { b: 2, a: [1, { z: null, y: true }], "\u00e9": "x", "\ud83d\ude00": 1 },
    "line\u2028sep \"q\"",
    [],
    {},
    { n: -7, big: 9007199254740991 },
  ];
  for (const v of vectors) assert.equal(canonicalize(v), theirs(v));
});

test("JCS rejects floats, negative zero, lone surrogates, undefined", () => {
  assert.throws(() => canonicalize({ a: 1.5 }));
  assert.throws(() => canonicalize(-0));
  assert.throws(() => canonicalize("\ud800"));
  assert.throws(() => canonicalize({ a: undefined }));
});

test("keys sort by UTF-16 code units, not locale", () => {
  assert.equal(canonicalize({ b: 1, a: 2, B: 3 }), '{"B":3,"a":2,"b":1}');
  assert.equal(jcsSha256({ a: 1 }), jcsSha256({ a: 1 }));
});
