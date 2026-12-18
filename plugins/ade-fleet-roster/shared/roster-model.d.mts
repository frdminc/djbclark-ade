export type BucketName = "needs_action" | "in_progress" | "idle_closed";
export declare const BUCKETS: readonly BucketName[];
export declare const BUCKET_TITLES: Readonly<Record<BucketName, string>>;
export declare const WAIT_KINDS: readonly string[];

export interface RosterRecord {
  id: string;
  title: string;
  status: string;
  provider: string;
  workspaceId: string;
  workspace: string;
  parentId: string;
  archived: boolean;
  retired: boolean;
  box: string;
  repo: string;
  kind: string;
  wait: string;
  errored: boolean;
  fingerprint: string;
  createdAt: string;
}
export interface RosterView extends RosterRecord {
  actionKind: "error" | "stalled" | null;
  waiting: boolean;
  waitReason: string | null;
}
export interface SeenStore {
  observe(records: RosterRecord[]): void;
  isUnread(record: RosterRecord): boolean;
  markSeen(record: RosterRecord | undefined): void;
  markAllSeen(records: RosterRecord[]): void;
  snapshot(): Map<string, string>;
}
export interface StallSummary {
  coverage: "available" | "unavailable";
  freshIds: Set<string>;
  staleIgnored: number;
}
export interface Roster {
  coverage: { agents: "available" | "unavailable"; stalls: "available" | "unavailable"; operatorBlockers: "unavailable" };
  counts: {
    total: number | null;
    needs_action: number | null;
    in_progress: number | null;
    idle_closed: number | null;
    unread: number | null;
    errors: number | null;
    stalls: number | null;
  };
  buckets: Record<BucketName, RosterView[]>;
  records: Map<string, RosterRecord>;
  bucketOf: Map<string, BucketName>;
  unreadIds: Set<string>;
  stalls: StallSummary;
  dropped: number;
  truncated: number;
}
export interface SectionRow {
  id: string;
  key: string;
  label: string;
  detail: string;
  unread: boolean;
  bucket: BucketName | undefined;
  actionKind: "error" | "stalled" | null;
  depth: number;
  glimpse: boolean;
  childCount?: number;
  collapsedParent?: boolean;
}
export interface Section {
  bucket: BucketName;
  title: string;
  count: number | null;
  collapsed: boolean;
  rows: SectionRow[];
}
export declare function normalizeAgent(raw: unknown, workspaceTitles?: Map<string, string>): RosterRecord | null;
export declare function acceptStall(
  entry: unknown,
  context?: { hostId?: string; now?: number; maxAgeMs?: number },
): { fresh: boolean; reason?: string; agentId?: string };
export declare function summarizeStalls(feed: unknown, context?: { hostId?: string; now?: number }): StallSummary;
export declare function buildRoster(
  rawAgents: unknown[] | null | undefined,
  options?: { workspaceTitles?: Map<string, string>; seen?: SeenStore | null; stalls?: unknown[] | null; hostId?: string },
): Roster;
export declare function countText(value: number | null | undefined): string;
export declare function buildSections(
  roster: Roster,
  ui?: { collapsedBuckets?: Set<string>; collapsedParents?: Set<string> },
): Section[];
export declare function createSeenStore(
  storage?: { getItem(key: string): string | null; setItem(key: string, value: string): void } | null,
  key?: string,
): SeenStore;
