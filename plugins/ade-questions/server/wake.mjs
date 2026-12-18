// Safe, content-free wakes (docs/central-questions-plan.md C8, C11, C13; B5).
//
// A wake is a hint, never the answer: the owner reads with `ade_questions_read_settled`. The dispatcher claims a pending row inside
// a transaction, sends OUTSIDE any lock, then records `accepted` or `uncertain`. It never steers or interrupts, never wakes an
// archived owner, and defers a busy owner to the next turn boundary (Pi's 60 s busy timeout, B5). A crash mid-send leaves a row the
// next writer epoch marks `uncertain`; the watchdog then arms one fresh wake, so a lost wake cannot lose an answer.

export const WAKE_TOOLS = Object.freeze({ read: "ade_questions_read_settled", ack: "ade_questions_ack_settled" });

/** Opaque text: a count and the tool name only, never question text, answers, repo names or PR titles (C12). */
export function wakeText(count) {
  return `Central questions update: ${count} settled item${count === 1 ? "" : "s"}. Call ${WAKE_TOOLS.read} to read them, then ${WAKE_TOOLS.ack} with the returned through_seq.`;
}

/**
 * @param {import('./ledger.mjs').Ledger} ledger
 * @param {{ inspect: (agentId: string) => Promise<{archived: boolean, busy: boolean} | null>, send: (agentId: string, text: string) => Promise<void> }} io
 */
export async function dispatchWakes(ledger, io) {
  const summary = { sent: 0, deferred: 0, archived: 0, uncertain: 0, skipped: 0 };
  for (const w of ledger.pendingWakes()) {
    let state;
    try {
      state = await io.inspect(w.agent_id);
    } catch {
      state = null;
    }
    if (!state) {
      summary.skipped += 1; // unknown agent state: leave pending, never guess
      continue;
    }
    if (state.archived) {
      ledger.finishWake(w.wake_id, "superseded", "owner archived");
      summary.archived += 1;
      continue;
    }
    if (state.busy) {
      summary.deferred += 1; // retried from agent.turn.after, never steered
      continue;
    }
    const claim = ledger.beginWakeSend(w.wake_id);
    if (!claim) continue;
    try {
      await io.send(claim.agent_id, wakeText(claim.count));
      ledger.finishWake(w.wake_id, "accepted");
      summary.sent += 1;
    } catch (e) {
      ledger.finishWake(w.wake_id, "uncertain", String(e?.message ?? e).slice(0, 120));
      summary.uncertain += 1;
    }
  }
  return summary;
}
