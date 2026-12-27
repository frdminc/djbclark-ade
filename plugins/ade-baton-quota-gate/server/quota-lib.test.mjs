import test from "node:test";
import assert from "node:assert/strict";
import { BATON_WRITER_TITLE, isBatonWriter, quotaVerdict, targetProvider, vendorFor } from "./quota-lib.mjs";
import { registerAdeBatonQuotaGate } from "./hook.mjs";

const writer = (over = {}) => ({
  config: { provider: "grok/grok-4.7", title: BATON_WRITER_TITLE, ...over },
  metadata: {},
  workspaceId: "wks_x",
});

function fakeServer() {
  const hooks = {};
  return {
    hooks,
    addHook(name, handler) {
      hooks[name] = handler;
      return () => delete hooks[name];
    },
  };
}

test("isBatonWriter matches the exact Baton writer title and the label markers", () => {
  assert.equal(isBatonWriter(writer()), true);
  assert.equal(isBatonWriter({ config: { title: "handoff writer" } }), false);
  assert.equal(isBatonWriter({ config: {}, metadata: { "baton-writer": "1" } }), true);
  assert.equal(isBatonWriter({ config: {}, labels: { "baton-writer": "1" } }), true);
  assert.equal(isBatonWriter({ config: { title: "Lead djbclark-ade" } }), false);
  assert.equal(isBatonWriter(undefined), false);
});

test("targetProvider accepts combined and separate forms", () => {
  assert.equal(targetProvider({ provider: "grok/grok-4.7" }), "grok");
  assert.equal(targetProvider({ provider: "claude", model: "claude-opus-5-5" }), "claude");
  assert.equal(targetProvider({}), null);
  assert.equal(targetProvider({ provider: "  " }), null);
});

test("vendorFor honors the aiuse provider_to_vendor table", () => {
  assert.equal(vendorFor("claude", { provider_to_vendor: { claude: "anthropic" } }), "anthropic");
  assert.equal(vendorFor("grok", {}), "grok");
  assert.equal(vendorFor("grok", undefined), "grok");
});

const ENVELOPE = { fresh: true, stale_pools: [], unavailable: [] };

const GROK_OK = {
  ...ENVELOPE,
  available: [
    { pool_id: "grok:default", fresh: true, usable_now: true, headroom_above_floor_percent: 80 },
  ],
  semantics: { provider_to_vendor: { claude: "anthropic" } },
};

test("quotaVerdict allows when the vendor has a usable pool above floor", () => {
  const v = quotaVerdict({ payload: GROK_OK, provider: "grok" });
  assert.equal(v.allow, true);
  assert.equal(v.pool_id, "grok:default");
  assert.equal(v.headroom, 80);
});

test("quotaVerdict maps claude onto its anthropic vendor rows", () => {
  const payload = {
    ...ENVELOPE,
    available: [{ pool_id: "anthropic:subscription", fresh: true, usable_now: true, headroom_above_floor_percent: 5 }],
    semantics: { provider_to_vendor: { claude: "anthropic" } },
  };
  const v = quotaVerdict({ payload, provider: "claude" });
  assert.equal(v.allow, true);
  assert.equal(v.vendor, "anthropic");
});

test("quotaVerdict blocks exhausted pools and unknown vendors, and refuses a mixed vendor row set", () => {
  const exhausted = quotaVerdict({ payload: { ...ENVELOPE, available: [], semantics: {} }, provider: "grok" });
  assert.equal(exhausted.allow, false);
  assert.match(exhausted.reason, /no grok pool/);

  const unusable = quotaVerdict({
    payload: { ...ENVELOPE, available: [{ pool_id: "grok:default", fresh: true, usable_now: false, headroom_above_floor_percent: 50 }], semantics: {} },
    provider: "grok",
  });
  assert.equal(unusable.allow, false);
  assert.match(unusable.reason, /not every grok pool is usable/);

  // Vendor-match finding: a Claude writer must not pass on the API pool while the
  // subscription pool (its active route) is exhausted — every vendor row counts.
  const mixed = quotaVerdict({
    payload: {
      ...ENVELOPE,
      available: [
        { pool_id: "anthropic:claude_api", fresh: true, usable_now: true, headroom_above_floor_percent: 90 },
        { pool_id: "anthropic:subscription", fresh: true, usable_now: false, headroom_above_floor_percent: 0 },
      ],
      semantics: { provider_to_vendor: { claude: "anthropic" } },
    },
    provider: "claude",
  });
  assert.equal(mixed.allow, false);
  assert.match(mixed.reason, /not every anthropic pool is usable/);
});

test("quotaVerdict refuses a stale reading and a target pool in stale_pools", () => {
  const staleTarget = quotaVerdict({
    payload: { ...GROK_OK, stale_pools: [{ provider: "grok", stale_reason: "reading is 2 hours old" }] },
    provider: "grok",
  });
  assert.equal(staleTarget.allow, false);
  assert.match(staleTarget.reason, /is stale: reading is 2 hours old/);

  // A stale pool of another provider does not block this one.
  const other = quotaVerdict({
    payload: { ...GROK_OK, stale_pools: [{ provider: "codex", stale_reason: "x" }] },
    provider: "grok",
  });
  assert.equal(other.allow, true);
});

test("quotaVerdict refuses an incomplete envelope, a stale row, and an exhausted pool listed in unavailable[]", () => {
  for (const key of ["fresh", "stale_pools", "unavailable"]) {
    const { [key]: _dropped, ...partial } = GROK_OK;
    assert.equal(quotaVerdict({ payload: partial, provider: "grok" }).allow, false, key);
  }
  const staleRow = quotaVerdict({
    payload: { ...GROK_OK, available: [{ ...GROK_OK.available[0], fresh: false }] },
    provider: "grok",
  });
  assert.match(staleRow.reason, /not fresh/);

  // Live `--available` shape: the exhausted subscription is only in unavailable[].
  const hidden = quotaVerdict({
    payload: {
      ...ENVELOPE,
      available: [{ pool_id: "anthropic:claude_api", fresh: true, usable_now: true, headroom_above_floor_percent: 90 }],
      unavailable: [{ provider: "claude", pool_id: "anthropic:subscription", reason: "exhausted" }],
      semantics: { provider_to_vendor: { claude: "anthropic" } },
    },
    provider: "claude",
  });
  assert.equal(hidden.allow, false);
  assert.match(hidden.reason, /anthropic:subscription \(exhausted\)/);

  // Another provider's stale pool turns the top-level flag false without blocking.
  const otherStale = quotaVerdict({
    payload: { ...GROK_OK, fresh: false, stale_pools: [{ provider: "googledeveloper" }] },
    provider: "grok",
  });
  assert.equal(otherStale.allow, true);
});

test("hook passes non-writer creations through without calling aiuse", async () => {
  const s = fakeServer();
  let calls = 0;
  registerAdeBatonQuotaGate(s, {
    runAiuse: async () => {
      calls += 1;
      return GROK_OK;
    },
    env: {},
  });
  const plain = { request: { config: { provider: "pi/pi-model", title: "Lead djbclark-ade" }, metadata: {} } };
  const out = await s.hooks["agent.create.before"](plain);
  assert.equal(out, plain.request); // the hook returns the request object, not the wrapper
  assert.equal(calls, 0);
});

test("hook allows a writer when the pool is healthy, and returns the payload unchanged", async () => {
  const s = fakeServer();
  let calls = 0;
  registerAdeBatonQuotaGate(s, {
    runAiuse: async () => {
      calls += 1;
      return GROK_OK;
    },
    env: {},
  });
  const payload = { request: writer() };
  const out = await s.hooks["agent.create.before"](payload);
  assert.equal(out, payload.request);
  assert.equal(calls, 1);
});

test("hook fails closed when aiuse is missing, unreadable, or the pool is exhausted", async () => {
  for (const [name, runAiuse, provider] of [
    ["missing", async () => { throw new Error("ENOENT"); }, "grok"],
    ["bad-json", async () => ({}), "grok"],
    ["exhausted", async () => ({ ...ENVELOPE, available: [], semantics: {} }), "grok"],
  ]) {
    const s = fakeServer();
    registerAdeBatonQuotaGate(s, { runAiuse, env: {} });
    await assert.rejects(
      () => s.hooks["agent.create.before"]({ request: writer({ provider: `${provider}/x` }) }),
      (err) => err instanceof Error && err.message.startsWith("ade-baton-quota-gate: refusing"),
      name,
    );
  }
});

test("hook refuses a writer with no provider, and ADE_BATON_QUOTA_GATE=off disables the gate", async () => {
  const s = fakeServer();
  let calls = 0;
  registerAdeBatonQuotaGate(s, {
    runAiuse: async () => {
      calls += 1;
      return GROK_OK;
    },
    env: {},
  });
  await assert.rejects(
    () => s.hooks["agent.create.before"]({ request: { config: { title: BATON_WRITER_TITLE }, metadata: {} } }),
    /no provider in the request config/,
  );

  const off = fakeServer();
  registerAdeBatonQuotaGate(off, { runAiuse: async () => { throw new Error("should not run"); }, env: { ADE_BATON_QUOTA_GATE: "off" } });
  const payload = { request: writer() };
  assert.equal(await off.hooks["agent.create.before"](payload), payload.request);
  assert.equal(calls, 0);
});
