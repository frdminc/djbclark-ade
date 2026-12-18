export const CODEX_PROVIDER = "codex";

export const PLAN_SLASH_COMMANDS = Object.freeze([
  {
    name: "loose",
    description: "Audit loose ends (auto-enables Codex Plan Mode before sending)",
    argumentHint: "[focus]",
  },
  {
    name: "steps",
    description: "Step through open decisions one at a time (auto-enables Codex Plan Mode first)",
    argumentHint: "[item numbers or topic]",
  },
]);

export const PLAN_COMMAND_NAMES = new Set(PLAN_SLASH_COMMANDS.map((c) => c.name));

export const META_ACTIVE = "ade-codex-plan.active";
export const META_COMMAND = "ade-codex-plan.command";
export const META_PENDING_TURN = "ade-codex-plan.pendingTurn";
export const META_CONTINUE = "ade-codex-plan.continue";
export const META_CONTINUE_SUMMARY = "ade-codex-plan.continueSummary";

export const EXIT_PLAN_TOOL_NAME = "ade_codex_exit_plan_mode";
export const EXIT_PLAN_SUMMARY_MAX_LENGTH = 1200;

export function formatSlashCommand(name, args) {
  const trimmed = typeof args === "string" ? args.trim() : "";
  return trimmed ? `/${name} ${trimmed}` : `/${name}`;
}

/**
 * Extract plain prompt text from either a string prompt or structured content blocks.
 */
export function extractPromptText(prompt) {
  if (typeof prompt === "string") return prompt;
  if (!Array.isArray(prompt)) return "";
  const parts = [];
  for (const block of prompt) {
    if (block && typeof block === "object" && block.type === "text" && typeof block.text === "string") {
      parts.push(block.text);
    }
  }
  return parts.join("\n");
}

/**
 * Match a leading `/loose` or `/steps` (or Codex `$loose` / `$steps`) invocation.
 * Also matches a single-line peer/ADE instruction starting with `/loose` or `/steps`.
 */
export function parsePlanSlashCommand(prompt) {
  const text = extractPromptText(prompt).trim();
  if (!text) return null;
  const match = /^[/$]([A-Za-z0-9_-]+)(?:\s+([\s\S]*))?$/.exec(text);
  if (!match) return null;
  const name = match[1].toLowerCase();
  if (!PLAN_COMMAND_NAMES.has(name)) return null;
  return { name, args: (match[2] ?? "").trim() };
}

/**
 * Return true when an agent snapshot currently has Codex `plan_mode` enabled.
 */
export function isPlanModeEnabled(agent) {
  if (!agent || typeof agent !== "object") return false;
  if (agent.options && typeof agent.options === "object" && agent.options.plan_mode === true) {
    return true;
  }
  if (Array.isArray(agent.features)) {
    const feature = agent.features.find((f) => f && f.id === "plan_mode");
    if (feature && feature.value === true) return true;
  }
  const collab = agent.runtimeInfo?.extra?.collaborationMode;
  if (typeof collab === "string" && collab.toLowerCase().includes("plan")) {
    return true;
  }
  return false;
}
