import { useEffect, useMemo, useRef, useState } from "react";
import { useRpc, useSubscription } from "@getpaseo/plugin/client";
import { Pressable, Text, View } from "react-native";
import { ScrollView, TextInput } from "@getpaseo/plugin/client/ui";
import { challengeRpc, changesSubscription, fleetRpc, snapshotRpc, submitRpc } from "../shared/rpc";
import { DraftStore, FocusModel, NEEDS_VERIFIED_DEVICE, buildActionView, buildFleetView, submitState, cardKey } from "./view-model.mjs";

// Every producer string below goes through view-model.mjs and renders as plain <Text>: never HtmlFrame, never Markdown, never a
// producer-supplied handler. Options are numbered, the recommendation is a badge, and nothing is selected for the operator. The
// Submit press is explicit, per item; there is no bulk accept, no timer, no clipboard write and no navigation away from this screen.
// This file is verified by typecheck/lint only in Phase 1a; the rules it relies on are unit-tested in view-model.test.mjs.

type Card = ReturnType<typeof buildActionView>["groups"][number]["cards"][number];

export function InboxScreen() {
  const [tab, setTab] = useState<"action" | "fleet">("action");
  return (
    <View>
      <View style={{ flexDirection: "row", gap: 8, padding: 8 }}>
        <Pressable accessibilityRole="tab" onPress={() => setTab("action")}><Text>{tab === "action" ? "[Action]" : "Action"}</Text></Pressable>
        <Pressable accessibilityRole="tab" onPress={() => setTab("fleet")}><Text>{tab === "fleet" ? "[Fleet]" : "Fleet"}</Text></Pressable>
      </View>
      {tab === "action" ? <ActionView /> : <FleetView />}
    </View>
  );
}

function ActionView() {
  const snapshot = useRpc(snapshotRpc);
  const challenge = useRpc(challengeRpc);
  const submit = useRpc(submitRpc);
  const [data, setData] = useState<Awaited<ReturnType<typeof snapshot>> | null>(null);
  const [, bump] = useState(0);
  const drafts = useRef(new DraftStore()).current;
  const focus = useRef(new FocusModel()).current;
  const [message, setMessage] = useState<string | null>(null);

  const refresh = () => void snapshot({ include_settled: true }).then(setData).catch(() => setMessage("unavailable"));
  useEffect(refresh, []);
  useSubscription(changesSubscription, {}, refresh);

  // Shortcut keys (J/K, 1-9, R, L) are a tested model in view-model.mjs (FocusModel); wiring DOM key events is deferred in 1a.
  const view = useMemo(() => buildActionView((data?.cards ?? []) as never[]), [data]);
  useEffect(() => {
    const cards = (data?.cards ?? []) as never[];
    drafts.prune(cards);
    focus.reconcile(view.groups.flatMap((g) => g.cards.map((c: Card) => c.key)));
    bump((n) => n + 1);
  }, [data]);

  const attestationAvailable = data?.attestation_available === true;
  const doSubmit = async (card: Card, decision: "answer" | "cancel") => {
    const raw = (data?.cards ?? []).find((c: unknown) => cardKey(c as never) === card.key) as never;
    const ch = await challenge({ question_id: card.question_id });
    if (!ch.ok || !ch.challenge) return setMessage(String(ch.code ?? "unavailable"));
    // The signed attestation comes from the app's typed-field Tier A IPC (frdminc/paseo#22). Not present on v0.21.1: the ledger refuses.
    const r = await submit({ question_id: card.question_id, decision, decision_revision: card.decision_revision, challenge_id: String((ch.challenge as { challenge_id: string }).challenge_id), ...(decision === "answer" ? (drafts.answersFor(raw) as { answers?: Record<string, unknown>; guidance_text?: string }) : {}) });
    setMessage(r.ok ? null : String(r.code));
    refresh();
  };

  if (!data) return <Text>{message ?? "Loading…"}</Text>;
  return (
    <ScrollView>
      {!attestationAvailable ? <Text>{NEEDS_VERIFIED_DEVICE}. Read-only until a verified device is available.</Text> : null}
      {message ? <Text>{message}</Text> : null}
      <Text>{view.counts.open} open · {view.counts.settled} settled</Text>
      {view.groups.flatMap((g) => g.cards).map((card) => {
        const raw = (data.cards as never[]).find((c) => cardKey(c) === card.key) as never;
        const st = submitState(raw, drafts, { attestationAvailable });
        return (
          <Pressable key={card.key} accessibilityRole="button" onPress={() => { focus.focus(card.key); bump((n) => n + 1); }} style={{ borderWidth: focus.focused === card.key ? 2 : 1, padding: 8, marginVertical: 4 }}>
            <Text>{card.banner}</Text>
            <Text>{card.kind} · {card.status} · rev {card.decision_revision} · host {card.host} · origin {card.origin} · owner {card.owner}</Text>
            <Text>{card.title}</Text>
            <Text>asked {card.created_at} · digest {String(card.digest).slice(0, 12)}</Text>
            {card.context ? <Text>{card.context.origin}{card.context.background ? `\n${card.context.background}` : ""}</Text> : null}
            {(card.context?.refs ?? []).map((ref: string, i: number) => (<Text key={i}>ref: {ref}</Text>))}
            {card.keys.map((k: Card["keys"][number]) => (
              <View key={k.key}>
                <Text>{k.prompt}</Text>
                {k.options.map((o: Card["keys"][number]["options"][number], i: number) => {
                  const picked = drafts.get(raw).keys[k.key]?.selected?.includes(o.id);
                  return (
                    <Pressable key={o.id} disabled={card.status !== "open"} accessibilityRole={k.kind === "multi_select" ? "checkbox" : "radio"} accessibilityState={{ selected: Boolean(picked) }} onPress={() => { drafts.choose(raw, k.key, o.id); bump((n) => n + 1); }}>
                      <Text>{picked ? "(x)" : "( )"} {i + 1}. {o.label}{k.recommended_option_id === o.id ? " (Recommended)" : ""}{o.consequence ? ` — ${o.consequence}` : ""}</Text>
                    </Pressable>
                  );
                })}
                {k.allow_free_text || k.kind === "free_text" ? (
                  <TextInput value={drafts.get(raw).keys[k.key]?.text ?? ""} onChangeText={(t: string) => { drafts.setText(raw, k.key, t); bump((n) => n + 1); }} />
                ) : null}
              </View>
            ))}
            {card.status === "open" ? (
              <TextInput placeholder="Guidance (optional)" value={drafts.get(raw).guidance ?? ""} onChangeText={(t: string) => { drafts.setGuidance(raw, t); bump((n) => n + 1); }} />
            ) : null}
            {card.status === "open" ? (
              <View style={{ flexDirection: "row", gap: 8 }}>
                <Pressable disabled={!st.enabled} onPress={() => void doSubmit(card, "answer")}><Text>{st.enabled ? "Submit" : `Submit (${st.reason})`}</Text></Pressable>
                <Pressable disabled={!attestationAvailable} onPress={() => void doSubmit(card, "cancel")}><Text>Cancel question</Text></Pressable>
              </View>
            ) : null}
          </Pressable>
        );
      })}
    </ScrollView>
  );
}

function FleetView() {
  const fleet = useRpc(fleetRpc);
  const [data, setData] = useState<Awaited<ReturnType<typeof fleet>> | null>(null);
  useEffect(() => void fleet({}).then(setData).catch(() => setData(null)), []);
  if (!data) return <Text>unavailable</Text>;
  const v = buildFleetView({ agents: data.agents as never[], feeds: data.feeds as never, now: data.now, openQuestions: data.open_questions });
  return (
    <ScrollView>
      <Text>Read-only. Needs Action {String(v.counts.needs_action)} · In Progress / Waiting {String(v.counts.in_progress_waiting)} · Idle / Closed {String(v.counts.idle_closed)} · Unread {String(v.counts.unread)} · Open questions {String(v.counts.open_questions)}</Text>
      {v.rows.map((r) => (<Text key={r.key}>{r.title}{r.unread ? " · unread" : ""}</Text>))}
    </ScrollView>
  );
}
