import assert from "node:assert/strict";
import test from "node:test";
import {
  hasForbiddenClipControlChar,
  hasForbiddenClipFormatChar,
  refusedClipCodeUnits,
} from "../clip-text-policy.js";

// Dependency-free: runs without installing the NATS clients. `tests/test_ade_clip.py` compares this module's
// refused set with `bin/ade_clip.py` so the Python and JS sides cannot drift (issue #1573).
const FORMAT_CODE_UNITS = [
  0x061c, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
  0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
  0x2060, 0x2066, 0x2067, 0x2068, 0x2069, 0xfeff,
];

test("issue #1573: the refused code-unit set is exactly NUL, C0 except TAB/LF/CR, DEL, C1, bidi controls and zero-width characters", () => {
  const expected = new Set(FORMAT_CODE_UNITS);
  for (let cp = 0x00; cp <= 0x1f; cp++) if (![0x09, 0x0a, 0x0d].includes(cp)) expected.add(cp);
  expected.add(0x7f);
  for (let cp = 0x80; cp <= 0x9f; cp++) expected.add(cp);
  assert.deepEqual(refusedClipCodeUnits(), [...expected].sort((a, b) => a - b));
});

test("issue #1573: each refused format character is detected, and neighbours and ordinary text pass", () => {
  for (const cp of FORMAT_CODE_UNITS) {
    assert.equal(hasForbiddenClipFormatChar(`a${String.fromCharCode(cp)}b`), true, `U+${cp.toString(16)}`);
    assert.equal(hasForbiddenClipControlChar(`a${String.fromCharCode(cp)}b`), false, `U+${cp.toString(16)} is not a control`);
  }
  for (const cp of [0x061b, 0x061d, 0x200a, 0x2010, 0x2029, 0x202f, 0x205f, 0x2061, 0x2065, 0x206a, 0xfefe, 0xff00]) {
    assert.equal(hasForbiddenClipFormatChar(`a${String.fromCharCode(cp)}b`), false, `U+${cp.toString(16)}`);
  }
  assert.equal(hasForbiddenClipFormatChar("\tline1\r\nline2 — €   日本語 🚀"), false);
  assert.equal(hasForbiddenClipFormatChar(42), false);
});
