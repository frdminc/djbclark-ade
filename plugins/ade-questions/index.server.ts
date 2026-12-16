import { defineAgentTool, type PluginServerContext } from "@getpaseo/plugin/server";
import { randomUUID } from "node:crypto";
import { homedir } from "node:os";
import { join } from "node:path";
import { z } from "zod";
import { changesSubscription, challengeRpc, fleetRpc, snapshotRpc, submitRpc } from "./shared/rpc";
import { Ledger } from "./server/ledger.mjs";
import { failClosedVerifier } from "./server/attestation.mjs";
import { QuestionsError } from "./shared/contract.mjs";
import { dispatchWakes } from "./server/wake.mjs";
import {
  TOOL_NAMES,
  ackSettledExecutor,
  enqueueExecutor,
  readSettledExecutor,
  reviseExecutor,
  withdrawExecutor,
} from "./server/tools.mjs";

// Phase 1a no-action pilot (docs/central-questions-plan.md D3, E2). Installed nowhere by default: tools attach only to agents that
// carry the label `ade.questions=pilot`, no Standing Order 13 enrollment is implied, and settlement fails closed until a verified
// Tier A attestation path (frdminc/paseo#22 typed-field IPC) is wired as the verifier below.
const ENROLL_LABEL = "ade.questions";
const ENROLL_VALUE = "pilot";
const MAX_WAKE_DEBOUNCE_MS = 250;
const WATCHDOG_MS = 5 * 60 * 1000;

// The model-facing schemas describe the intended shape. They stay permissive on purpose: the ledger is the validator, and it
// DROPS agent-supplied defaults, selections and handlers instead of failing the whole call (C13).
const Option = z.object({ id: z.string(), label: z.string(), consequence: z.string().optional() }).passthrough();
const Key = z
  .object({
    key: z.string(),
    prompt: z.string(),
    kind: z.enum(["single_select", "multi_select", "free_text"]),
    options: z.array(Option).optional(),
    recommended_option_id: z.string().optional().describe("A display hint only. It is never preselected and never counts as an answer."),
    allow_free_text: z.boolean().optional(),
  })
  .passthrough();
const Item = z
  .object({
    producer_key: z.string().describe("Your own stable idempotency key for this item. Retrying the same key and payload is safe."),
    kind: z.enum(["decision", "informational", "clarification"]),
    title: z.string(),
    context_ref: z.string().optional().describe("block_key of shared_context in this call, or of an earlier block of yours."),
    keys: z.array(Key).min(1),
    dependent_action_ids: z.array(z.string()).optional().describe("Opaque labels of the work you are holding. Phase 1a releases nothing."),
  })
  .passthrough();
const EnqueueInput = z
  .object({
    batch_key: z.string().optional(),
    shared_context: z.object({ block_key: z.string(), origin: z.string(), background: z.string().optional(), refs: z.array(z.string()).optional() }).passthrough().optional(),
    items: z.array(Item).min(1),
  })
  .passthrough();

function stateDir(): string {
  return join(process.env.PASEO_HOME ?? join(homedir(), ".paseo"), "ade-questions");
}

export default function contribute(server: PluginServerContext) {
  const dir = stateDir();
  const daemonServerId = process.env.PASEO_SERVER_ID ?? `home:${process.env.PASEO_HOME ?? homedir()}`;
  const ledger = Ledger.open({ dir, daemonServerId });
  const verifier = failClosedVerifier; // Phase 1a: no Tier A path exists on v0.21.1, so no settlement is possible (C5)
  const attestationAvailable = verifier !== failClosedVerifier;
  let api: any = null; // the latest `paseo` seen in a hook; wake sends use it and never fire before one exists
  let wakeTimer: ReturnType<typeof setTimeout> | null = null;

  const io = {
    async inspect(agentId: string) {
      if (!api) return null;
      const agent = await api.agents.ref(agentId).get?.();
      if (!agent) return null;
      return { archived: Boolean(agent.archivedAt), busy: agent.status === "running" };
    },
    async send(agentId: string, text: string) {
      await api.agents.ref(agentId).send(text, { activeTurnBehavior: "queue", unarchive: false });
    },
  };
  const wake = () => {
    if (wakeTimer || !api) return;
    wakeTimer = setTimeout(() => {
      wakeTimer = null;
      void dispatchWakes(ledger, io).catch(() => undefined);
    }, MAX_WAKE_DEBOUNCE_MS);
  };
  const offChange = ledger.onChange(wake);
  const watchdog = setInterval(() => {
    try {
      ledger.watchdog();
      wake();
    } catch {
      /* a fenced or read-only instance simply stops arming wakes */
    }
  }, WATCHDOG_MS);
  watchdog.unref?.();

  const offs: Array<() => void> = [offChange, () => clearInterval(watchdog)];

  // Tools are built per interactive open so each carries that open's incarnation: a stale session's tool calls are rejected.
  offs.push(
    server.addHook("agent.open.before", async ({ request }, { paseo }) => {
      api = paseo;
      if (request.purpose !== "interactive") return;
      if (request.labels?.[ENROLL_LABEL] !== ENROLL_VALUE) return;
      const incarnation = randomUUID();
      ledger.registerSession({ agent_id: request.agentId, incarnation });
      const producerOf = (ctx: { agent: { id: string } }) => ({ agent_id: ctx.agent.id, incarnation });
      const tools = [
        defineAgentTool({
          name: TOOL_NAMES.enqueue,
          title: "Queue questions for the operator (non-blocking)",
          description:
            "Queue one question or a batch (up to 12 items) in the central operator inbox and RETURN IMMEDIATELY with ids only. Keep doing independent work; hold only the actions that depend on the answer. Never block, never preselect, never ask for secrets. Phase 1a is informational only: an item that carries an action is rejected. Answers come back through " + TOOL_NAMES.read + ".",
          input: EnqueueInput,
          execute: enqueueExecutor(ledger, producerOf),
        }),
        defineAgentTool({
          name: TOOL_NAMES.read,
          title: "Read settled central questions",
          description: "Return every unacknowledged settled item (answered, cancelled, withdrawn, stale) in one compact response. Repeatable. Then call " + TOOL_NAMES.ack + " with through_seq, or pass ack_through next time.",
          input: z.object({ ack_through: z.number().int().optional(), limit: z.number().int().optional() }),
          execute: readSettledExecutor(ledger, producerOf),
        }),
        defineAgentTool({
          name: TOOL_NAMES.ack,
          title: "Acknowledge settled central questions",
          description: "Acknowledge receipt of the range a previous read returned. Only an issued range can be acknowledged.",
          input: z.object({ through_seq: z.number().int() }),
          execute: ackSettledExecutor(ledger, producerOf),
        }),
        defineAgentTool({
          name: TOOL_NAMES.revise,
          title: "Revise shared context of your queued questions",
          description: "Replace the shared context block of your own items atomically. Answers given to the old revision become stale and the items need a new decision.",
          input: z.object({ from_block_key: z.string(), new_context: z.object({ block_key: z.string(), origin: z.string(), background: z.string().optional(), refs: z.array(z.string()).optional() }), expected_revisions: z.record(z.string(), z.number().int()).optional() }),
          execute: reviseExecutor(ledger, producerOf),
        }),
        defineAgentTool({
          name: TOOL_NAMES.withdraw,
          title: "Withdraw one of your open questions",
          description: "Withdraw an open question you queued. It settles as withdrawn and releases nothing.",
          input: z.object({ question_id: z.string(), expected_record_version: z.number().int().optional(), reason: z.string().optional() }),
          execute: withdrawExecutor(ledger, producerOf),
        }),
      ];
      return { ...request, tools: [...request.tools, ...tools] };
    }),
  );
  offs.push(
    server.addHook("agent.turn.after", async (_event, { paseo }) => {
      api = paseo;
      wake(); // a busy owner is woken at the turn boundary, never steered (B5)
    }),
  );

  const guard = <T>(fn: () => T) => {
    try {
      return { ok: true as const, value: fn() };
    } catch (e) {
      if (e instanceof QuestionsError) return { ok: false as const, code: e.code };
      throw e;
    }
  };

  server.handle(snapshotRpc, (input) => ({ ...ledger.snapshot({ include_settled: input.include_settled ?? true }), attestation_available: attestationAvailable }));
  server.handle(challengeRpc, (input) => {
    const r = guard(() => ledger.issueChallenge({ question_id: input.question_id }));
    return r.ok ? { ok: true, challenge: r.value } : { ok: false, code: r.code };
  });
  server.handle(submitRpc, (input) => {
    const r = guard(() => ledger.settle(input as never, verifier));
    return r.ok ? { ok: true, result: r.value } : { ok: false, code: r.code };
  });
  server.handle(fleetRpc, async (_input, { paseo }) => {
    // Track 0 roster feed. Anything the daemon cannot give us is "unavailable", never an empty list read as zero.
    const feeds: Record<string, { status: "ok" | "unavailable" }> = { agents: { status: "unavailable" }, stalls: { status: "unavailable" }, questions: { status: "ok" } };
    let agents: Array<Record<string, unknown>> = [];
    try {
      const listed: any = await (paseo as any).agents.list();
      agents = (listed?.agents ?? listed ?? []).map((a: any) => ({ host_server_id: ledger.hostServerId, agent_id: a.id, title: a.title ?? a.id, status: a.status ?? "idle" }));
      feeds.agents = { status: "ok" };
    } catch {
      agents = [];
    }
    return { now: Date.now(), feeds, agents };
  });
  server.handle(changesSubscription, (_input, { push, signal }) => {
    const send = () => void push({ cursor: ledger.snapshot({ include_settled: false }).cursor });
    send();
    const off = ledger.onChange(send);
    signal.addEventListener("abort", off, { once: true });
    return off;
  });

  return () => {
    for (const off of offs.splice(0)) off();
    ledger.close();
  };
}
