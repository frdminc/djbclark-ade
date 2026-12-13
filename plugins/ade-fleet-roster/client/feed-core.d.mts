export interface FeedState {
  status: "loading" | "ready" | "error";
  agents: unknown[] | null;
  workspaceTitles: Map<string, string>;
  partial: boolean;
  error: string | null;
}
export declare const PAGE_LIMIT: number;
export declare const MAX_PAGES: number;
export declare const PUBLISH_DELAY_MS: number;
export declare function initialFeedState(): FeedState;
export declare function startFleetFeed(
  paseo: unknown,
  options: {
    onState: (state: FeedState) => void;
    delayMs?: number;
    setTimer?: (fn: () => void, ms: number) => unknown;
    clearTimer?: (handle: unknown) => void;
  },
): () => void;
