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

function parseLeadingCommand(text) {
  const match = /^[/$]([A-Za-z0-9_-]+)(?:\s+([\s\S]*))?$/.exec(text.trim());
  if (!match) return null;
  const name = match[1].toLowerCase();
  if (!PLAN_COMMAND_NAMES.has(name)) return null;
  return { name, args: (match[2] ?? "").trim() };
}

const MESSAGE_MARKER = "\n\n<paseo-message";
const MARKER_FORMAT = /^<paseo-message((?:\s+[a-z-]+="[^"<>]*")+)\/>$/;

// Paseo coalesces queued messages into a prompt with a trailing marker per
// message. Read each body using its UTF-16 length so marker-shaped text inside
// a message cannot become a separate command.
function readMarkedMessages(text) {
  const messages = [];
  let rest = text.replace(/\n+$/, "");
  while (rest) {
    const markerStart = rest.lastIndexOf(MESSAGE_MARKER);
    if (markerStart < 0) return null;
    const marker = MARKER_FORMAT.exec(rest.slice(markerStart + 2));
    if (!marker) return null;
    const attributes = new Map();
    for (const [, name, value] of marker[1].matchAll(/\s+([a-z-]+)="([^"<>]*)"/g)) {
      if (attributes.has(name)) return null;
      attributes.set(name, value);
    }
    const rawLength = attributes.get("length");
    const length = Number(rawLength);
    const kind = attributes.get("kind");
    if (
      !attributes.get("message-id") || !kind || !/^\d+$/.test(rawLength ?? "")
      || !Number.isSafeInteger(length) || length > markerStart
    ) {
      return null;
    }

    const bodyStart = markerStart - length;
    messages.push({ kind, body: rest.slice(bodyStart, markerStart) });
    const prefix = rest.slice(0, bodyStart);
    rest = prefix.replace(/\n+$/, "");
    if (rest && rest === prefix) return null;
  }
  return messages.length ? messages.reverse() : null;
}

/**
 * Match a leading `/loose` or `/steps` (or Codex `$loose` / `$steps`) in a
 * plain prompt or at the start of an individual user or peer message.
 */
export function parsePlanSlashCommand(prompt) {
  const text = extractPromptText(prompt);
  const messages = readMarkedMessages(text);
  if (!messages) return parseLeadingCommand(text);
  for (const { kind, body } of messages) {
    if (kind !== "user-message" && kind !== "agent-message") continue;
    const command = parseLeadingCommand(body);
    if (command) return command;
  }
  return null;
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
