import type { PaseoApi } from "@getpaseo/client";
import { useEffect, useState } from "react";

const PAGE_LIMIT = 200;
const MAX_PAGES = 10;
const PUBLISH_DELAY_MS = 250;

export interface FleetFeedState {
  /** "loading" before the first snapshot; "error" when the agent feed could not be read at all. */
  status: "loading" | "ready" | "error";
  /** Raw agent snapshots, or null when the feed is unavailable. null is never shown as an empty roster. */
  agents: unknown[] | null;
  workspaceTitles: Map<string, string>;
  /** True when a later page failed: the roster shows what loaded and says so. */
  partial: boolean;
  error: string | null;
}

const INITIAL: FleetFeedState = {
  status: "loading",
  agents: null,
  workspaceTitles: new Map(),
  partial: false,
  error: null,
};

/**
 * Read-only feed of the local daemon's agents: paginated snapshots plus the live update stream.
 * Never sends, steers, approves or archives. Updates are coalesced so a busy fleet does not thrash the UI.
 */
export function useFleetFeed(paseo: PaseoApi): FleetFeedState {
  const [state, setState] = useState<FleetFeedState>(INITIAL);

  useEffect(() => {
    let cancelled = false;
    const byId = new Map<string, unknown>();
    let workspaceTitles = new Map<string, string>();
    let partial = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let release: (() => Promise<void>) | null = null;
    let unsubscribe: (() => void) | null = null;

    const publish = () => {
      if (cancelled || timer) return;
      timer = setTimeout(() => {
        timer = null;
        if (cancelled) return;
        setState({
          status: "ready",
          agents: [...byId.values()],
          workspaceTitles,
          partial,
          error: null,
        });
      }, PUBLISH_DELAY_MS);
    };

    async function load() {
      // Register the live listener first so no update between the snapshot and the subscription is lost.
      unsubscribe = paseo.agents.subscribe((update) => {
        if (update.kind === "upsert") byId.set(update.agent.id, update.agent);
        else if (update.kind === "remove") byId.delete(update.agentId);
        publish();
      });
      try {
        const first = await paseo.agents.list({ subscribe: {}, page: { limit: PAGE_LIMIT } });
        release = () => first.subscription.release();
        for (const entry of first.entries) byId.set(entry.agent.id, entry.agent);
        let cursor = first.pageInfo.hasMore ? first.pageInfo.nextCursor : null;
        for (let page = 1; cursor && page < MAX_PAGES && !cancelled; page += 1) {
          try {
            const next = await paseo.agents.list({ page: { limit: PAGE_LIMIT, cursor } });
            for (const entry of next.entries) byId.set(entry.agent.id, entry.agent);
            cursor = next.pageInfo.hasMore ? next.pageInfo.nextCursor : null;
          } catch {
            partial = true;
            cursor = null;
          }
        }
        if (cursor) partial = true;
      } catch (error) {
        if (!cancelled) {
          setState({
            status: "error",
            agents: null,
            workspaceTitles,
            partial: false,
            error: error instanceof Error ? error.message : "agent feed failed",
          });
        }
        return;
      }
      try {
        const workspaces = await paseo.workspaces.list();
        workspaceTitles = new Map(
          workspaces.entries.map((workspace) => [
            workspace.id,
            String((workspace as { title?: string | null; name?: string }).title ?? (workspace as { name?: string }).name ?? ""),
          ]),
        );
      } catch {
        // Workspace names are decoration; the roster does not depend on them.
      }
      publish();
    }

    void load();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
      unsubscribe?.();
      void release?.().catch(() => {});
    };
  }, [paseo]);

  return state;
}
