/**
 * Pure decision logic for the ade-baton-quota-gate plugin: which agent
 * creations are Baton handoff writers, which provider/pool they target, and
 * whether a fresh `aiuse --available --json` reading leaves that pool
 * headroom above its floor. No I/O here; hook.mjs owns the spawn.
 */

export const BATON_WRITER_TITLE = "[Handoff writer]";
export const BATON_WRITER_LABEL = "baton-writer";

/**
 * A creation is a Baton handoff writer when Baton's own markers are present:
 * the exact writer title (paseo-baton server/controller.ts BATON_WRITER_TITLE)
 * and, when the payload carries it, the baton-writer label/metadata. Matching
 * the title alone is deliberate: the label may not survive into the
 * agent.create.before payload on every host, and the title is what Baton
 * always sets.
 */
export function isBatonWriter(request) {
  const config = request?.config ?? {};
  if (config.title === BATON_WRITER_TITLE) return true;
  const meta = request?.metadata ?? {};
  if (meta[BATON_WRITER_LABEL] === "1") return true;
  const labels = request?.labels ?? {};
  return labels[BATON_WRITER_LABEL] === "1";
}

/**
 * Baton passes one combined "provider/model" string as config.provider; the
 * hook reference documents provider and model as separate fields. Accept both.
 */
export function targetProvider(config) {
  const raw = String(config?.provider ?? "").trim();
  if (!raw) return null;
  const slash = raw.indexOf("/");
  if (slash > 0) return raw.slice(0, slash).trim().toLowerCase();
  return raw.toLowerCase();
}

/** aiuse maps providers onto vendors (claude -> anthropic); honor its table. */
export function vendorFor(provider, semantics) {
  const map = semantics?.provider_to_vendor ?? {};
  const hit = map[provider];
  return typeof hit === "string" && hit ? hit.toLowerCase() : provider;
}

/**
 * The verdict, fail closed. `--available` puts usable pools in `available[]` and
 * exhausted ones in `unavailable[]`, so both are read:
 *
 * - the envelope must carry a boolean `fresh` and the `stale_pools` and
 *   `unavailable` arrays (a schema-less or truncated reading refuses);
 * - the target provider must not be in `stale_pools`;
 * - no `unavailable[]` row of the target provider (the launch goes to the
 *   provider's active route, which the manifest cannot name);
 * - at least one `available[]` row of the target vendor, and EVERY such row
 *   fresh, usable now and above its floor.
 *
 * Freshness is judged per target row, not by the top-level `fresh` flag, which
 * any unrelated stale pool turns false.
 */
export function quotaVerdict({ payload, provider }) {
  const semantics = payload?.semantics ?? {};
  const vendor = vendorFor(provider, semantics);
  const refuse = (reason) => ({ allow: false, vendor, pool_id: null, headroom: null, reason });
  if (typeof payload?.fresh !== "boolean" || !Array.isArray(payload?.stale_pools) ||
      !Array.isArray(payload?.unavailable) || !Array.isArray(payload?.available)) {
    return refuse("the aiuse reading lacks fresh, stale_pools, available or unavailable");
  }
  const lower = (value) => String(value ?? "").toLowerCase();
  const stale = payload.stale_pools.filter((row) => lower(row?.provider) === provider);
  if (stale.length > 0) {
    return refuse(`the aiuse reading for ${provider} is stale: ${stale.map((row) => row.stale_reason || "unknown").join("; ")}`);
  }
  const down = payload.unavailable.filter((row) => lower(row?.provider) === provider);
  if (down.length > 0) {
    return refuse(`${provider} has unavailable pool(s): ${down.map((row) => `${row.pool_id} (${row.reason || "unknown"})`).join(", ")}`);
  }
  const matched = payload.available.filter((row) => lower(row?.pool_id).startsWith(`${vendor}:`));
  if (matched.length === 0) return refuse(`no ${vendor} pool in the aiuse reading`);
  if (!matched.every((row) => row?.fresh === true && row?.stale !== true)) {
    return refuse(`the aiuse reading of a ${vendor} pool is not fresh`);
  }
  if (!matched.every((row) => row?.usable_now === true && Number(row?.headroom_above_floor_percent) > 0)) {
    return refuse(`not every ${vendor} pool is usable above its floor`);
  }
  const best = matched.reduce((a, b) =>
    Number(b.headroom_above_floor_percent) > Number(a.headroom_above_floor_percent) ? b : a,
  );
  return {
    allow: true,
    vendor,
    pool_id: best.pool_id,
    headroom: Number(best.headroom_above_floor_percent),
    reason: `all ${matched.length} ${vendor} pool(s) have headroom above floor`,
  };
}
