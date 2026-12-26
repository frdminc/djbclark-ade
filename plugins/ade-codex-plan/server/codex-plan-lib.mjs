import {
  CODEX_PROVIDER,
  EXIT_PLAN_SUMMARY_MAX_LENGTH,
  EXIT_PLAN_TOOL_NAME,
  META_ACTIVE,
  META_COMMAND,
  META_CONTINUE,
  META_CONTINUE_SUMMARY,
  META_PENDING_TURN,
  isPlanModeEnabled,
  parsePlanSlashCommand,
} from "../shared/codex-plan-contract.mjs";

const CONTINUATION_BASE_PROMPT =
  "Plan mode is now off. Begin implementing the agreed decisions.";

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function hasPendingQuestionOrPlan(agent) {
  const pending = agent?.pendingPermissions;
  if (!Array.isArray(pending) || pending.length === 0) return false;
  return pending.some(
    (req) => req && typeof req === "object" && (req.kind === "question" || req.kind === "plan"),
  );
}

function hasAnyPendingPermissions(agent) {
  return Array.isArray(agent?.pendingPermissions) && agent.pendingPermissions.length > 0;
}

function buildContinuationPrompt(summary) {
  const trimmed = typeof summary === "string" ? summary.trim() : "";
  if (!trimmed) return CONTINUATION_BASE_PROMPT;
  return `${CONTINUATION_BASE_PROMPT}\n\nAgreed next steps:\n${trimmed}`;
}

async function safeSetMetadata(handle, patch) {
  if (typeof handle?.setMetadata !== "function") return false;
  try {
    await handle.setMetadata(patch);
    return true;
  } catch {
    return false;
  }
}

/**
 * Create the server-side tool execution handler for `ade_codex_exit_plan_mode`.
 */
export function createExitPlanModeExecutor(state) {
  return async function executeExitPlanMode(input, { agent, paseo }) {
    const agentId = agent?.id;
    if (!agentId) {
      return { isError: true, text: "Missing agent id." };
    }
    if (agent.provider !== CODEX_PROVIDER) {
      return {
        text: `Agent provider is ${agent.provider}; Codex plan_mode toggle is not applicable.`,
        structuredContent: { changed: false, provider: agent.provider },
      };
    }

    const resumeImplementation = input?.resume_implementation !== false;
    const summary = typeof input?.summary === "string"
      ? input.summary.trim().slice(0, EXIT_PLAN_SUMMARY_MAX_LENGTH)
      : "";
    const handle = paseo.agents.ref(agentId);

    const refreshed = (await handle.refresh?.().catch(() => null))?.agent ?? null;
    const meta = isPlainObject(refreshed?.metadata) ? refreshed.metadata : {};
    const pluginOwned = state.active.has(agentId) || meta[META_ACTIVE] === true;
    if (!pluginOwned) {
      return {
        isError: true,
        text: "Refused: Plan Mode was not enabled by ade-codex-plan for /loose or /steps; manual Plan Mode is never exited by this tool.",
        structuredContent: { changed: false, reason: "not_plugin_owned" },
      };
    }
    if (meta[META_PENDING_TURN] === true) {
      return {
        isError: true,
        text: "Refused: the queued /loose or /steps turn has not started yet.",
        structuredContent: { changed: false, reason: "pending_turn" },
      };
    }
    if (hasPendingQuestionOrPlan(refreshed)) {
      return {
        isError: true,
        text: "Refused: pending question or plan approval cards must be resolved before exiting Plan Mode.",
        structuredContent: { changed: false, reason: "pending_question_or_plan" },
      };
    }

    await handle.setOptions({ plan_mode: false });

    state.active.delete(agentId);
    if (resumeImplementation) {
      state.pendingContinue.set(agentId, summary);
    } else {
      state.pendingContinue.delete(agentId);
    }

    await safeSetMetadata(handle, {
      [META_ACTIVE]: null,
      [META_COMMAND]: null,
      [META_PENDING_TURN]: null,
      [META_CONTINUE]: resumeImplementation ? true : null,
      [META_CONTINUE_SUMMARY]: resumeImplementation && summary ? summary : null,
    });

    const text = resumeImplementation
      ? "Codex plan_mode is now disabled for the next turn. Wrap up this planning turn briefly with the agreed decisions; implementation will start automatically on the next turn in normal mode."
      : "Codex plan_mode is now disabled for the next turn.";

    return {
      text,
      structuredContent: {
        plan_mode: false,
        resume_implementation: resumeImplementation,
      },
    };
  };
}

/**
 * Register server hooks for `ade-codex-plan`:
 * 1. `agent.open.before`: attach `ade_codex_exit_plan_mode` tool and short Codex guidance.
 * 2. `agent.prompt.before` (when supported by the Paseo daemon): enable `plan_mode: true`
 *    on `/loose` and `/steps` prompts for Codex across UI, CLI, MCP, and peer sends.
 * 3. `agent.turn.after`: auto-continue into implementation after `ade_codex_exit_plan_mode`,
 *    or fall back to disabling plugin-enabled `plan_mode` once no question/plan cards remain.
 */
export function registerAdeCodexPlanServer(server, deps = {}) {
  const log = deps.log ?? ((line) => console.error(line));
  const exitPlanTool = deps.exitPlanTool ?? null;
  const state = deps.state ?? {
    active: new Set(),
    pendingContinue: new Map(),
  };

  const cleanups = [];

  // 1. Attach exit-plan tool on interactive Codex opens (strict-host safe: tools only, no appendSystemPrompt).
  cleanups.push(
    server.addHook("agent.open.before", async ({ request }) => {
      if (request?.provider !== CODEX_PROVIDER || request?.purpose !== "interactive") {
        return;
      }
      if (!exitPlanTool) return;
      const existingTools = Array.isArray(request.tools) ? request.tools : [];
      if (existingTools.some((t) => t?.name === EXIT_PLAN_TOOL_NAME)) {
        return;
      }

      return {
        ...request,
        tools: [...existingTools, exitPlanTool],
      };
    }),
  );

  // 2. Register blocking `agent.prompt.before` when the host daemon supports it.
  try {
    cleanups.push(
      server.addHook("agent.prompt.before", async ({ request }, { paseo }) => {
        if (request?.provider !== CODEX_PROVIDER) return;
        const parsed = parsePlanSlashCommand(request.prompt);
        if (!parsed) return;

        const handle = paseo?.agents?.ref?.(request.agentId);
        let snap = null;
        if (handle && typeof handle.refresh === "function") {
          snap = (await handle.refresh().catch(() => null))?.agent ?? null;
        }
        // A soft steer and an idle queue dispatch can both say "steer".
        // Paseo projects a queued follow-up as running even after the active
        // turn has ended. Only arm Plan Mode when a new turn can negotiate it.
        const queuedFollowUp = snap?.activeTurn === null && snap.nextTurnPending === true;
        if (request.activeTurnBehavior === "steer" && snap?.status !== "idle" && !queuedFollowUp) {
          return;
        }

        const alreadyPlan =
          request.options?.plan_mode === true || isPlanModeEnabled(snap);
        if (alreadyPlan) return;

        state.active.add(request.agentId);
        state.pendingContinue.delete(request.agentId);
        if (handle) {
          await safeSetMetadata(handle, {
            [META_ACTIVE]: true,
            [META_COMMAND]: parsed.name,
            [META_PENDING_TURN]: null,
            [META_CONTINUE]: null,
            [META_CONTINUE_SUMMARY]: null,
          });
        }

        return {
          ...request,
          options: {
            ...(isPlainObject(request.options) ? request.options : {}),
            plan_mode: true,
          },
        };
      }),
    );
  } catch (err) {
    // Stock Paseo daemons without `agent.prompt.before` rely on index.client.ts slash commands.
    log(`ade-codex-plan: agent.prompt.before unavailable (${err?.message ?? err}); using client slash commands only`);
  }

  // 3. Turn-end transition: auto-continue into implementation or turn off plugin-owned plan_mode.
  cleanups.push(
    server.addHook("agent.turn.after", async (event, { paseo }) => {
      const agent = event?.agent;
      if (!agent || agent.provider !== CODEX_PROVIDER) return;
      const agentId = agent.id;
      if (!agentId) return;

      const handle = paseo?.agents?.ref?.(agentId);
      if (!handle) return;

      const refreshed = (await handle.refresh?.().catch(() => null))?.agent ?? null;
      const meta = isPlainObject(refreshed?.metadata) ? refreshed.metadata : {};

      const wantsContinue = state.pendingContinue.has(agentId) || meta[META_CONTINUE] === true;
      const summary = state.pendingContinue.get(agentId) ?? (typeof meta[META_CONTINUE_SUMMARY] === "string" ? meta[META_CONTINUE_SUMMARY] : "");

      if (wantsContinue) {
        // Always consume the one-shot continuation flag before sending so we can never loop.
        state.pendingContinue.delete(agentId);
        state.active.delete(agentId);
        await safeSetMetadata(handle, {
          [META_ACTIVE]: null,
          [META_COMMAND]: null,
          [META_PENDING_TURN]: null,
          [META_CONTINUE]: null,
          [META_CONTINUE_SUMMARY]: null,
        });

        if (event.outcome?.kind !== "completed") return;
        if (hasAnyPendingPermissions(refreshed)) return;
        if (isPlanModeEnabled(refreshed)) {
          await handle.setOptions({ plan_mode: false }).catch(() => {});
        }
        await handle.send(buildContinuationPrompt(summary));
        return;
      }

      const pluginOwned = state.active.has(agentId) || meta[META_ACTIVE] === true;
      if (!pluginOwned) return;

      // If /loose or /steps was queued behind an already-running turn, this turn.after belongs
      // to that earlier turn. Clear the pending-turn marker and keep plan_mode armed for the
      // queued /loose or /steps turn that starts next.
      if (meta[META_PENDING_TURN] === true) {
        await safeSetMetadata(handle, { [META_PENDING_TURN]: null });
        return;
      }

      // Keep plan_mode active while an async question or plan-approval card awaits the user.
      if (hasPendingQuestionOrPlan(refreshed)) return;

      // Turn completed with no remaining questions/plans, or was canceled/failed: restore normal mode.
      state.active.delete(agentId);
      if (isPlanModeEnabled(refreshed)) {
        await handle.setOptions({ plan_mode: false });
      }
      await safeSetMetadata(handle, {
        [META_ACTIVE]: null,
        [META_COMMAND]: null,
        [META_PENDING_TURN]: null,
      });
    }),
  );

  return () => {
    for (const cleanup of cleanups) {
      cleanup?.();
    }
  };
}
