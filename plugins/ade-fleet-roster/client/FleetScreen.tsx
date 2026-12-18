import type { PluginScreenProps } from "@getpaseo/plugin/client";
import { usePaseo } from "@getpaseo/plugin/client";
import { useCallback, useMemo, useState } from "react";
import { Platform, Pressable, ScrollView, Text, View } from "react-native";
import {
  BUCKET_TITLES,
  buildRoster,
  buildSections,
  countText,
  createSeenStore,
  normalizeAgent,
} from "../shared/roster-model.mjs";
import { sanitizeText } from "../shared/sanitize.mjs";
import { useFleetFeed } from "./fleet-feed";

const SEEN_STORAGE = (): { getItem(k: string): string | null; setItem(k: string, v: string): void } | null => {
  try {
    // Browser storage exists only on web; native clients keep unread state in memory for the session.
    if (Platform.OS !== "web") return null;
    const storage = (globalThis as { localStorage?: Storage }).localStorage;
    return storage ?? null;
  } catch {
    return null;
  }
};

export const CENTRAL_QUESTIONS_NOTICE =
  "Read-only roster. No steer, approve, archive or send is offered here. Central questions aren't supported yet, so pending native permission and question cards are not shown or counted.";

/** The Fleet roster screen: one local daemon, plain text only, navigation links only. */
export function FleetScreen({ theme, layout, host, navigation }: PluginScreenProps) {
  const paseo = usePaseo();
  const feed = useFleetFeed(paseo);
  const seen = useMemo(() => createSeenStore(SEEN_STORAGE()), []);
  const [collapsedBuckets, setCollapsedBuckets] = useState<Set<string>>(() => new Set(["idle_closed"]));
  const [collapsedParents, setCollapsedParents] = useState<Set<string>>(() => new Set());
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [seenRevision, setSeenRevision] = useState(0);

  const roster = useMemo(() => {
    // Track unread (baseline on first sight) before the roster reads the seen state. Idempotent.
    if (feed.agents) seen.observe(feed.agents.flatMap((raw) => normalizeAgent(raw) ?? []));
    return buildRoster(feed.agents, { workspaceTitles: feed.workspaceTitles, seen, hostId: host.id });
    // seenRevision rebuilds the roster after the viewer looks at an agent.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [feed.agents, feed.workspaceTitles, seen, host.id, seenRevision]);
  const sections = useMemo(
    () => buildSections(roster, { collapsedBuckets, collapsedParents }),
    [roster, collapsedBuckets, collapsedParents],
  );

  const styles = useMemo(
    () => ({
      screen: { flex: 1, backgroundColor: theme.colors.surface0 },
      content: { padding: layout.compact ? 12 : 20, gap: 12 },
      notice: {
        color: theme.colors.foregroundMuted,
        fontSize: 13,
        padding: 10,
        borderWidth: 1,
        borderColor: theme.colors.border,
        borderRadius: 8,
      },
      warn: { color: theme.colors.statusWarning, fontSize: 13 },
      header: { color: theme.colors.foreground, fontSize: layout.compact ? 16 : 18, fontWeight: "600" as const },
      muted: { color: theme.colors.foregroundMuted, fontSize: 12 },
      sectionHead: { flexDirection: "row" as const, justifyContent: "space-between" as const, paddingVertical: 8 },
      row: { paddingVertical: 8, paddingRight: 8, borderRadius: 6 },
      rowSelected: { backgroundColor: theme.colors.surface2 },
      title: { color: theme.colors.foreground, fontSize: 14 },
      danger: { color: theme.colors.statusDanger },
      link: { color: theme.colors.accent, fontSize: 12, paddingVertical: 4 },
    }),
    [theme, layout.compact],
  );

  const toggleBucket = useCallback((bucket: string) => {
    setCollapsedBuckets((current) => {
      const next = new Set(current);
      if (!next.delete(bucket)) next.add(bucket);
      return next;
    });
  }, []);
  const toggleParent = useCallback((id: string) => {
    setCollapsedParents((current) => {
      const next = new Set(current);
      if (!next.delete(id)) next.add(id);
      return next;
    });
  }, []);

  const lookAt = useCallback(
    (id: string) => {
      const record = roster.records.get(id);
      if (record) {
        seen.markSeen(record);
        setSeenRevision((value) => value + 1);
      }
    },
    [roster, seen],
  );

  // Selection survives refreshes: it is an id held in state, never an index or an array position, and is
  // not cleared when the agent briefly leaves a snapshot. The ScrollView is uncontrolled and rows keep
  // stable keys, so a data refresh does not move the scroll position.

  const counts = roster.counts;
  const summary = [
    `Needs Action ${countText(counts.needs_action)}`,
    `In Progress / Waiting ${countText(counts.in_progress)}`,
    `Idle / Closed ${countText(counts.idle_closed)}`,
    `Unread ${countText(counts.unread)}`,
  ].join("  ·  ");

  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content}>
      <Text style={styles.header} accessibilityRole="header">
        Fleet
      </Text>
      <Text style={styles.notice}>{CENTRAL_QUESTIONS_NOTICE}</Text>

      {feed.status === "loading" ? <Text style={styles.muted}>Loading agents from this host…</Text> : null}
      {feed.status === "error" ? (
        <Text style={styles.warn}>
          Agent feed unavailable on this host; counts are unavailable, not zero. {sanitizeText(feed.error, 200)}
        </Text>
      ) : null}
      {roster.truncated > 0 || roster.dropped > 0 ? (
        <Text style={styles.warn}>
          {`Not shown: ${roster.truncated} over the display cap, ${roster.dropped} with unusable ids. Counts cover only the agents shown.`}
        </Text>
      ) : null}
      {feed.partial ? (
        <Text style={styles.warn}>Partial: a later page of agents failed to load; counts may be low.</Text>
      ) : null}

      <Text style={styles.title}>{summary}</Text>
      <Text style={styles.muted}>
        {`Errors ${countText(counts.errors)}  ·  Stalls: ${
          roster.coverage.stalls === "available" ? countText(counts.stalls) : "unavailable"
        }  ·  Operator blockers: ${roster.coverage.operatorBlockers}  ·  Each agent is counted once.`}
      </Text>

      {sections.map((section) => (
        <View key={section.bucket}>
          <Pressable
            accessibilityRole="button"
            accessibilityState={{ expanded: !section.collapsed }}
            accessibilityLabel={`${BUCKET_TITLES[section.bucket as keyof typeof BUCKET_TITLES]}, ${countText(section.count)} agents, ${section.collapsed ? "collapsed" : "expanded"}`}
            onPress={() => toggleBucket(section.bucket)}
            style={styles.sectionHead}
          >
            <Text style={styles.header}>{`${section.collapsed ? "▸" : "▾"} ${section.title}`}</Text>
            <Text style={styles.title}>{countText(section.count)}</Text>
          </Pressable>
          {section.rows.map((row: any) => {
            const selected = row.id === selectedId && !row.glimpse;
            return (
              <View
                key={row.key}
                style={[styles.row, selected ? styles.rowSelected : null, { paddingLeft: 8 + row.depth * 16 }]}
              >
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel={`Select ${row.label}`}
                  onPress={() => {
                    setSelectedId(row.id);
                    lookAt(row.id);
                  }}
                >
                  <Text style={[styles.title, row.actionKind === "error" ? styles.danger : null]}>
                    {`${row.unread ? "● " : ""}${row.glimpse ? "↳ " : ""}${row.label}`}
                  </Text>
                  <Text style={styles.muted}>{row.detail}</Text>
                </Pressable>
                {row.childCount > 0 ? (
                  <Pressable accessibilityRole="button" onPress={() => toggleParent(row.id)}>
                    <Text style={styles.link}>
                      {row.collapsedParent ? `Show ${row.childCount} children` : `Hide ${row.childCount} children`}
                    </Text>
                  </Pressable>
                ) : null}
                {navigation?.openAgent ? (
                  <Pressable
                    accessibilityRole="link"
                    accessibilityLabel={`Jump to agent ${row.label}`}
                    onPress={() => {
                      lookAt(row.id);
                      navigation.openAgent({ agentId: row.id, serverId: host.id });
                    }}
                  >
                    <Text style={styles.link}>Open agent ›</Text>
                  </Pressable>
                ) : null}
              </View>
            );
          })}
          {section.rows.length === 0 && roster.coverage.agents === "available" ? (
            <Text style={styles.muted}>{section.collapsed ? "Collapsed." : "None."}</Text>
          ) : null}
        </View>
      ))}
    </ScrollView>
  );
}
