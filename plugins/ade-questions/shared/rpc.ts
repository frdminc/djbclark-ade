import { defineRpc, defineSubscription } from "@getpaseo/plugin";
import { z } from "zod";

// Wire contracts between the central screen and the backend writer. A plugin RPC handler has NO caller identity on Paseo v0.21.1
// (`PluginHandlerContext` is `{ paseo }`), so nothing here is authority: a settlement is accepted only with a verified Tier A
// attestation the ledger checks itself (docs/central-questions-plan.md C5). Everything returned is plain data the client renders inert.

const Card = z.record(z.string(), z.unknown());

export const snapshotRpc = defineRpc({
  name: "ade-questions.snapshot",
  input: z.object({ include_settled: z.boolean().optional() }),
  output: z.object({
    store_id: z.string(),
    host_server_id: z.string(),
    read_only: z.boolean(),
    attestation_available: z.boolean(),
    cursor: z.string(),
    cards: z.array(Card),
  }),
});

export const challengeRpc = defineRpc({
  name: "ade-questions.challenge",
  input: z.object({ question_id: z.string().min(1) }),
  output: z.object({ ok: z.boolean(), code: z.string().optional(), challenge: Card.optional() }),
});

export const submitRpc = defineRpc({
  name: "ade-questions.submit",
  input: z.object({
    question_id: z.string().min(1),
    decision: z.enum(["answer", "cancel"]),
    decision_revision: z.number().int(),
    expected_record_version: z.number().int().optional(),
    challenge_id: z.string().min(1),
    answers: z.record(z.string(), z.unknown()).optional(),
    guidance_text: z.string().optional(),
    attestation: z.record(z.string(), z.unknown()).optional(),
  }),
  output: z.object({ ok: z.boolean(), code: z.string().optional(), result: Card.optional() }),
});

export const fleetRpc = defineRpc({
  name: "ade-questions.fleet",
  input: z.object({}),
  output: z.object({
    now: z.number().int(),
    feeds: z.record(z.string(), z.object({ status: z.enum(["ok", "unavailable"]) })),
    agents: z.array(Card),
    open_questions: z.number().int(),
  }),
});

export const changesSubscription = defineSubscription({
  name: "ade-questions.changes",
  input: z.object({}),
  event: z.object({ cursor: z.string() }),
});
