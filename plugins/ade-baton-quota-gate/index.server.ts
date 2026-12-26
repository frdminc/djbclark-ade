import type { PluginServerContext } from "@getpaseo/plugin/server";
import { registerAdeBatonQuotaGate } from "./server/hook.mjs";

/**
 * Paseo server entry: gate Baton [Handoff writer] agent creation on the target
 * pool's live quota headroom (operator ruling 2026-12-23, "do it"). The gate is
 * fail closed and disabled only by ADE_BATON_QUOTA_GATE=off.
 */
export default function contribute(server: PluginServerContext) {
  return registerAdeBatonQuotaGate(server, {});
}
