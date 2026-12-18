// Agent-tool executors for ade-questions (pure of the Paseo SDK so they test without a daemon). index.server.ts wraps them in
// defineAgentTool. The producer identity is `{ agent_id, incarnation }` from trusted execution context (the per-agent MCP token and
// the open that attached the tool), never from a tool argument (C4, C5).
import { CODES, QuestionsError } from "../shared/contract.mjs";

export const TOOL_NAMES = Object.freeze({
  enqueue: "ade_questions_enqueue",
  read: "ade_questions_read_settled",
  ack: "ade_questions_ack_settled",
  revise: "ade_questions_revise_context",
  withdraw: "ade_questions_withdraw",
});

function fail(e) {
  if (e instanceof QuestionsError) return { isError: true, text: e.code, structuredContent: { ok: false, code: e.code } };
  throw e;
}

/** Compact: ids, revisions and statuses only. Never echoes question text, options or context (C13). */
export function enqueueExecutor(ledger, producerOf) {
  return (input, ctx) => {
    try {
      const receipt = ledger.enqueue(producerOf(ctx), input);
      const made = receipt.results.filter((r) => r.status === "created").length;
      const bad = receipt.results.filter((r) => r.status === "rejected").length;
      return { text: `queued ${made} of ${receipt.results.length}${bad ? `, ${bad} rejected` : ""}; continue independent work`, structuredContent: { ok: true, ...receipt } };
    } catch (e) {
      return fail(e);
    }
  };
}

export function readSettledExecutor(ledger, producerOf) {
  return (input, ctx) => {
    try {
      const r = ledger.readSettled(producerOf(ctx), { ack_through: input?.ack_through, limit: input?.limit });
      return { text: `${r.items.length} settled item(s); ack with through_seq=${r.through_seq}`, structuredContent: { ok: true, ...r } };
    } catch (e) {
      return fail(e);
    }
  };
}

export function ackSettledExecutor(ledger, producerOf) {
  return (input, ctx) => {
    try {
      const r = ledger.ackSettled(producerOf(ctx), { through_seq: input.through_seq });
      return { text: `acked through ${r.acked_through}`, structuredContent: { ok: true, ...r } };
    } catch (e) {
      return fail(e);
    }
  };
}

export function reviseExecutor(ledger, producerOf) {
  return (input, ctx) => {
    try {
      const r = ledger.reviseContext(producerOf(ctx), input);
      return { text: `revised ${r.revised.length} item(s)`, structuredContent: { ok: true, ...r } };
    } catch (e) {
      return fail(e);
    }
  };
}

export function withdrawExecutor(ledger, producerOf) {
  return (input, ctx) => {
    try {
      const r = ledger.withdraw(producerOf(ctx), input);
      return { text: "withdrawn", structuredContent: { ok: true, ...r } };
    } catch (e) {
      return fail(e);
    }
  };
}

export { CODES };
