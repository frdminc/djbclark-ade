import assert from "node:assert/strict";
import test from "node:test";
import {
  isInert,
  previewText,
  sanitizeId,
  sanitizeText,
  stripText,
  uniqueLabels,
} from "./sanitize.mjs";

const cp = (...points) => String.fromCodePoint(...points);

test("bidi, control, zero-width and tag characters are stripped", () => {
  const hostile = [
    `a${cp(0x202e)}b`, // right-to-left override
    `a${cp(0x2066)}b${cp(0x2069)}`, // isolates
    `a${cp(0x200b)}b${cp(0xfeff)}`, // zero width, BOM
    `a${cp(0x0007)}b${cp(0x001b)}[31m`, // bell, escape sequence start
    `a${cp(0x0085)}b`, // C1 NEL
    `a${cp(0xe0041)}b`, // tag character
    `a${cp(0x2028)}b${cp(0x2029)}c`, // line/paragraph separator
    "a\r\nb\tc",
  ];
  for (const text of hostile) {
    const cleaned = sanitizeText(text, 100);
    assert.ok(isInert(cleaned), `inert after sanitizing: ${JSON.stringify(text)}`);
    assert.ok(!/[\r\n\t]/.test(cleaned));
  }
  assert.equal(sanitizeText(`a${cp(0x202e)}b`), "a b");
});

test("non-string values never stringify", () => {
  const hostile = { toString: () => "pwned" };
  for (const value of [hostile, 42, null, undefined, ["x"], true]) {
    assert.equal(sanitizeText(value), "");
    assert.equal(stripText(value), "");
  }
});

test("lengths are clamped by code point, surrogate pairs intact", () => {
  const emoji = cp(0x1f600).repeat(300);
  const out = sanitizeText(emoji, 20);
  assert.equal(Array.from(out).length, 20);
  assert.ok(out.endsWith("…"));
  assert.ok(!/[\ud800-\udbff](?![\udc00-\udfff])/.test(out), "no lone surrogate");
});

test("ids must be plain; anything else is refused", () => {
  assert.equal(sanitizeId("f2b33fca-4b14-479b-acfc-47eba3659f02"), "f2b33fca-4b14-479b-acfc-47eba3659f02");
  for (const bad of ["", "../x", "a b", "a\nb", `a${cp(0x202e)}b`, "x".repeat(200), 5, null, "-lead"]) {
    assert.equal(sanitizeId(bad), "", `refused: ${JSON.stringify(bad)}`);
  }
});

test("previews keep the tail so shared prefixes stay distinguishable", () => {
  const prefix = "p".repeat(300);
  assert.equal(sanitizeText(`${prefix}1`, 40), sanitizeText(`${prefix}2`, 40), "plain clamp collides");
  assert.notEqual(previewText(`${prefix}1`, 40), previewText(`${prefix}2`, 40));
  assert.ok(Array.from(previewText(`${prefix}1`, 40)).length <= 40);
  assert.equal(previewText("short title", 40), "short title");
});

test("uniqueLabels adds a short id only to colliding or empty labels", () => {
  const labels = uniqueLabels([
    { id: "aaaaaaaa-1", text: "same" },
    { id: "bbbbbbbb-2", text: "same" },
    { id: "cccccccc-3", text: "different" },
    { id: "dddddddd-4", text: "" },
  ]);
  assert.equal(labels.get("cccccccc-3"), "different");
  assert.equal(labels.get("aaaaaaaa-1"), "same [aaaaaaa]");
  assert.equal(labels.get("bbbbbbbb-2"), "same [bbbbbbb]");
  assert.equal(labels.get("dddddddd-4"), "(untitled) [ddddddd]");
});
