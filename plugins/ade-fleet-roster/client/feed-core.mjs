/**
 * Read-only agent feed for the Fleet roster: paginated snapshots plus the live update stream.
 * Plain JS with no React so it can be tested with a fake `paseo`. It never sends, steers, approves or archives.
 *
 * Rules:
 * - Nothing is published until the initial load has finished, so a live update that lands after page 1
 *   cannot show a partial list as ready (and cannot baseline Unread from a partial list).
 * - If the feed is stopped while a list call is still pending, the subscription is released as soon as it
 *   resolves, so nothing leaks daemon-side.
 */

export const PAGE_LIMIT = 200;
export const MAX_PAGES = 10;
export const PUBLISH_DELAY_MS = 250;

export function initialFeedState() {
  return { status: "loading", agents: null, workspaceTitles: new Map(), partial: false, error: null };
}

/**
 * @param paseo the SDK api (agents.list / agents.subscribe / workspaces.list)
 * @param options.onState called with each new state (coalesced)
 * @param options.setTimer / clearTimer injectable for tests
 * @returns stop(): idempotent teardown
 */
export function startFleetFeed(paseo, { onState, delayMs = PUBLISH_DELAY_MS, setTimer = setTimeout, clearTimer = clearTimeout }) {
  let stopped = false;
  let loaded = false;
  let partial = false;
  let timer = null;
  let workspaceTitles = new Map();
  const byId = new Map();
  // Ids touched by a live update (upsert or remove) since the start. A snapshot page that resolves later is
  // older than any such update, so it must not overwrite the newer state or resurrect a removed agent.
  const liveTouched = new Set();
  let release = null;
  let unsubscribe = null;

  const emit = (state) => {
    if (!stopped) onState(state);
  };

  const publish = () => {
    if (stopped || !loaded || timer) return;
    timer = setTimer(() => {
      timer = null;
      emit({ status: "ready", agents: [...byId.values()], workspaceTitles, partial, error: null });
    }, delayMs);
  };

  const mergePage = (entries) => {
    for (const entry of entries) {
      if (!liveTouched.has(entry.agent.id)) byId.set(entry.agent.id, entry.agent);
    }
  };

  async function load() {
    // Register the live listener first so no update between the snapshot and the subscription is lost.
    unsubscribe = paseo.agents.subscribe((update) => {
      if (update.kind === "upsert") {
        liveTouched.add(update.agent.id);
        byId.set(update.agent.id, update.agent);
      } else if (update.kind === "remove") {
        liveTouched.add(update.agentId);
        byId.delete(update.agentId);
      }
      publish();
    });
    let first;
    try {
      first = await paseo.agents.list({ subscribe: {}, page: { limit: PAGE_LIMIT } });
    } catch (error) {
      emit({
        status: "error",
        agents: null,
        workspaceTitles,
        partial: false,
        error: error instanceof Error ? error.message : "agent feed failed",
      });
      return;
    }
    release = () => first.subscription.release();
    if (stopped) {
      // The viewer left while the list call was pending: release now, nothing else will.
      void Promise.resolve(release()).catch(() => {});
      release = null;
      return;
    }
    mergePage(first.entries);
    let cursor = first.pageInfo.hasMore ? first.pageInfo.nextCursor : null;
    for (let page = 1; cursor && page < MAX_PAGES && !stopped; page += 1) {
      try {
        const next = await paseo.agents.list({ page: { limit: PAGE_LIMIT, cursor } });
        mergePage(next.entries);
        cursor = next.pageInfo.hasMore ? next.pageInfo.nextCursor : null;
      } catch {
        partial = true;
        cursor = null;
      }
    }
    if (cursor) partial = true;
    try {
      const workspaces = await paseo.workspaces.list();
      workspaceTitles = new Map(
        workspaces.entries.map((workspace) => [workspace.id, String(workspace.title ?? workspace.name ?? "")]),
      );
    } catch {
      // Workspace names are decoration; the roster does not depend on them.
    }
    loaded = true;
    publish();
  }

  void load();

  return function stop() {
    if (stopped) return;
    stopped = true;
    if (timer) clearTimer(timer);
    timer = null;
    unsubscribe?.();
    unsubscribe = null;
    if (release) {
      void Promise.resolve(release()).catch(() => {});
      release = null;
    }
  };
}
