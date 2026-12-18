import type { PluginClientContext } from "@getpaseo/plugin/client";
import { registerAdeCodexPlanClient } from "./client/commands.mjs";

export default function contribute(client: PluginClientContext) {
  return registerAdeCodexPlanClient(client);
}
