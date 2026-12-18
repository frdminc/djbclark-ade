import {
  CODEX_PROVIDER,
  META_ACTIVE,
  META_COMMAND,
  META_CONTINUE,
  META_CONTINUE_SUMMARY,
  META_PENDING_TURN,
  PLAN_SLASH_COMMANDS,
  formatSlashCommand,
  isPlanModeEnabled,
} from "../shared/codex-plan-contract.mjs";

/**
 * Enable Codex plan_mode before forwarding `/loose` or `/steps` from the Paseo composer.
 * Non-Codex agents pass through with no option or metadata mutations.
 */
export async function handlePlanSlashCommand({ name, args, agent, paseo }) {
  const handle = paseo.agents.ref(agent.id);
  const text = formatSlashCommand(name, args);

  let latest = agent;
  if (typeof handle.refresh === "function") {
    const refreshed = await handle.refresh().catch(() => null);
    if (refreshed?.agent) latest = refreshed.agent;
  }

  const isRunning = latest.status === "running";

  if (latest.provider === CODEX_PROVIDER && !isPlanModeEnabled(latest)) {
    await handle.setOptions({ plan_mode: true });
    if (typeof handle.setMetadata === "function") {
      await handle
        .setMetadata({
          [META_ACTIVE]: true,
          [META_COMMAND]: name,
          [META_PENDING_TURN]: isRunning ? true : null,
          [META_CONTINUE]: null,
          [META_CONTINUE_SUMMARY]: null,
        })
        .catch(() => {});
    }
  }

  const sendOptions = isRunning ? { activeTurnBehavior: "queue" } : undefined;
  await handle.send(text, sendOptions);
}

/**
 * Register client slash commands `/loose` and `/steps` in Paseo's composer.
 */
export function registerAdeCodexPlanClient(client) {
  const cleanups = PLAN_SLASH_COMMANDS.map((cmd) =>
    client.addSlashCommand({
      name: cmd.name,
      description: cmd.description,
      argumentHint: cmd.argumentHint,
      context: "agent",
      async onSubmit({ agent, paseo, args }) {
        await handlePlanSlashCommand({ name: cmd.name, args, agent, paseo });
      },
    }),
  );

  return () => {
    for (const cleanup of cleanups) {
      cleanup?.();
    }
  };
}
