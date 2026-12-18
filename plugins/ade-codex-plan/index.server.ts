import { defineAgentTool, type PluginServerContext } from "@getpaseo/plugin/server";
import { z } from "zod";
import { EXIT_PLAN_SUMMARY_MAX_LENGTH, EXIT_PLAN_TOOL_NAME } from "./shared/codex-plan-contract.mjs";
import { createExitPlanModeExecutor, registerAdeCodexPlanServer } from "./server/codex-plan-lib.mjs";

export default function contribute(server: PluginServerContext) {
  const state = {
    active: new Set<string>(),
    pendingContinue: new Map<string, string>(),
  };

  const exitPlanTool = defineAgentTool({
    name: EXIT_PLAN_TOOL_NAME,
    title: "Exit Codex Plan Mode for implementation",
    description:
      `Disable Codex Plan Mode (plan_mode=false) once all /loose or /steps questions are answered and you are ready to implement. Paseo starts the next turn in normal mode by default. Omit summary or provide brief next steps (at most ${EXIT_PLAN_SUMMARY_MAX_LENGTH} UTF-16 code units).`,
    input: z.object({
      resume_implementation: z
        .boolean()
        .optional()
        .default(true)
        .describe("When true (default), automatically start the implementation turn after this planning turn ends."),
      summary: z
        .string()
        .max(EXIT_PLAN_SUMMARY_MAX_LENGTH)
        .optional()
        .describe(`Optional bullets with agreed next steps for the implementation turn. Maximum ${EXIT_PLAN_SUMMARY_MAX_LENGTH} UTF-16 code units.`),
    }),
    execute: createExitPlanModeExecutor(state),
  });

  return registerAdeCodexPlanServer(server, { exitPlanTool, state });
}
