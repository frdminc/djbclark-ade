// Thin adapters between the ledger and the Paseo v0.21.1 plugin SDK, kept in plain JS so they are unit-testable with fakes.
// SDK facts verified against packages/plugin/src (v0.21.1): `paseo.agents.ref(id)` returns a handle with `refresh()` ->
// `{agent, project} | null` (there is NO `.get()`); `send(text, {activeTurnBehavior, unarchive})`; `paseo.agents.list({page:{limit,cursor}})`
// -> `{entries: [{agent, project}], pageInfo: {hasMore, nextCursor}}`.

import { QuestionsError } from "../shared/contract.mjs";

export const FLEET_PAGE_LIMIT = 100;
export const FLEET_MAX_PAGES = 20;

/** @returns {Promise<{archived: boolean, busy: boolean} | null>} null when the daemon cannot tell (the wake stays pending). */
export async function inspectAgent(paseo, agentId) {
  if (!paseo) return null;
  const found = await paseo.agents.ref(agentId).refresh();
  const agent = found?.agent;
  if (!agent) return null;
  return { archived: Boolean(agent.archivedAt), busy: agent.status === "running" };
}

/** Queue-only, never un-archives: a wake must not resurrect an archived owner or steer a running one. */
export async function sendWake(paseo, agentId, text) {
  if (!paseo) throw new Error("no daemon handle");
  await paseo.agents.ref(agentId).send(text, { activeTurnBehavior: "queue", unarchive: false });
}

/**
 * Track 0 roster feed. Anything the daemon cannot give us is "unavailable", never an empty list read as zero.
 * A failed later page keeps the rows already read but marks the whole agents feed unavailable (a partial roster is not a count).
 */
export async function collectFleet({ paseo, ledger, now = Date.now() }) {
  /** @type {Record<string, {status: "ok" | "unavailable"}>} */
  const feeds = { agents: { status: "unavailable" }, stalls: { status: "unavailable" }, questions: { status: "ok" } };
  const agents = [];
  try {
    let cursor;
    for (let page = 0; page < FLEET_MAX_PAGES; page += 1) {
      const res = await paseo.agents.list({ page: { limit: FLEET_PAGE_LIMIT, ...(cursor ? { cursor } : {}) } });
      for (const { agent } of res?.entries ?? []) {
        const status = agent.status ?? "idle";
        agents.push({
          host_server_id: ledger.hostServerId,
          agent_id: agent.id,
          title: agent.title ?? agent.id,
          status,
          ...(status === "error" ? { error: { source: "daemon" } } : {}),
        });
      }
      if (!res?.pageInfo?.hasMore || !res.pageInfo.nextCursor) {
        feeds.agents = { status: "ok" };
        break;
      }
      cursor = res.pageInfo.nextCursor;
    }
  } catch {
    feeds.agents = { status: "unavailable" };
  }
  let open_questions = 0;
  try {
    open_questions = ledger.openCount();
  } catch {
    feeds.questions = { status: "unavailable" };
  }
  return { now, feeds, agents, open_questions };
}

/**
 * Handler body for `agent.open.before`. It NEVER throws: a hook that throws can abort the agent open, and a read-only (foreign
 * daemon) or fenced ledger must simply attach no tools instead of breaking every agent on the daemon.
 * @param {{ledger: import('./ledger.mjs').Ledger, enrollLabel: string, enrollValue: string, makeTools: (ctx: {agentId: string, incarnation: string}) => unknown[], newIncarnation: () => string, onPaseo?: (p: unknown) => void}} deps
 */
export function createOpenBeforeHandler({ ledger, enrollLabel, enrollValue, makeTools, newIncarnation, onPaseo }) {
  return async ({ request }, { paseo }) => {
    try {
      onPaseo?.(paseo);
      if (request.purpose !== "interactive") return;
      if (request.labels?.[enrollLabel] !== enrollValue) return;
      if (ledger.readOnly) return; // READ_ONLY or FENCED: no tools, and the open proceeds untouched
      const incarnation = newIncarnation();
      try {
        ledger.registerSession({ agent_id: request.agentId, incarnation });
      } catch (e) {
        if (e instanceof QuestionsError) return;
        return;
      }
      return { ...request, tools: [...(request.tools ?? []), ...makeTools({ agentId: request.agentId, incarnation })] };
    } catch {
      return; // never abort an agent open
    }
  };
}

/** Debounced wake scheduler with a real `dispose()` so no timer survives plugin unload or a closed ledger. */
export function createWakeScheduler({ run, delayMs = 250, setT = setTimeout, clearT = clearTimeout }) {
  let timer = null;
  let disposed = false;
  return {
    schedule() {
      if (disposed || timer) return;
      timer = setT(() => {
        timer = null;
        if (disposed) return;
        Promise.resolve()
          .then(run)
          .catch(() => undefined);
      }, delayMs);
    },
    dispose() {
      disposed = true;
      if (timer) clearT(timer);
      timer = null;
    },
    get pending() {
      return timer !== null;
    },
  };
}
