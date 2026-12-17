import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const read = (p) => readFileSync(new URL(p, import.meta.url), "utf8");

test("B1: the screen imports React Native primitives from react-native, not the deprecated plugin re-export", () => {
  const src = read("./inbox-screen.tsx");
  assert.match(src, /import \{[^}]*\bPressable\b[^}]*\} from "react-native"/);
  assert.ok(!src.includes("@getpaseo/plugin/client/react-native"));
});

test("B2: the server entry never calls the nonexistent AgentHandle.get() and uses the paged list shape through the adapters", () => {
  const src = read("../index.server.ts");
  assert.ok(!/\.get\?\.\(\)|\.get\(\)/.test(src));
  assert.ok(!/agents\.list\(\)/.test(src));
  assert.match(src, /collectFleet/);
  assert.match(src, /createOpenBeforeHandler/);
});

test("M2: the screen renders refs, age, digest, a guidance input and wires focus; multi_select uses the checkbox role", () => {
  const src = read("./inbox-screen.tsx");
  for (const needle of ["card.context?.refs", "card.created_at", "card.digest", "Guidance (optional)", "focus.focus(card.key)", '"checkbox"', "openQuestions: data.open_questions"]) assert.ok(src.includes(needle), needle);
});

test("the plugin's shipped source is ASCII-safe in .mjs files (no raw bidi or invisible characters)", () => {
  for (const f of ["../shared/contract.mjs", "../client/view-model.mjs", "../server/ledger.mjs", "../server/adapters.mjs", "../server/wake.mjs", "../server/tools.mjs", "../server/attestation.mjs"]) {
    const text = read(f);
    for (let i = 0; i < text.length; i += 1) {
      assert.ok(text.charCodeAt(i) <= 0x7f, `${f} offset ${i}`);
    }
  }
});

test("enqueue tool schema defers per-item rejection to the ledger instead of failing the whole batch on one malformed item", () => {
  const src = read("../index.server.ts");
  assert.match(src, /items:\s*z\.array\(z\.union\(\[Item,\s*z\.record\(z\.string\(\),\s*z\.unknown\(\)\)\]\)\)\.min\(1\)/);
});
