import type { PaseoApi } from "@getpaseo/client";
import { useEffect, useState } from "react";
import { initialFeedState, startFleetFeed } from "./feed-core.mjs";

export interface FleetFeedState {
  /** "loading" before the first complete snapshot; "error" when the agent feed could not be read at all. */
  status: "loading" | "ready" | "error";
  /** Raw agent snapshots, or null when the feed is unavailable. null is never shown as an empty roster. */
  agents: unknown[] | null;
  workspaceTitles: Map<string, string>;
  /** True when a later page failed or was cut off: the roster shows what loaded and says so. */
  partial: boolean;
  error: string | null;
}

/** React wrapper over the testable feed core. Read only. */
export function useFleetFeed(paseo: PaseoApi): FleetFeedState {
  const [state, setState] = useState<FleetFeedState>(initialFeedState() as FleetFeedState);
  useEffect(() => startFleetFeed(paseo, { onState: (next: FleetFeedState) => setState(next) }), [paseo]);
  return state;
}
