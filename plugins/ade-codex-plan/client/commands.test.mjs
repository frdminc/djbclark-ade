import test from "node:test";
import assert from "node:assert/strict";
import { handlePlanSlashCommand, registerAdeCodexPlanClient } from "./commands.mjs";
import {
  META_ACTIVE,
  META_COMMAND,
  META_PENDING_TURN,
} from "../shared/codex-plan-contract.mjs";

function makeFakePaseo(agentState) {
  const calls = [];
  const handle = {
    async refresh() {
      calls.push({ op: "refresh" });
      return { agent: { ...agentState } };
    },
    async setOptions(patch) {
      calls.push({ op: "setOptions", patch });
      agentState.options = { ...agentState.options, ...patch };
    },
    async setMetadata(patch) {
      calls.push({ op: "setMetadata", patch });
      agentState.metadata = { ...agentState.metadata, ...patch };
    },
    async send(text, options) {
      calls.push({ op: "send", text, options });
    },
  };
  return {
    calls,
    paseo: {
      agents: {
        ref(id) {
          assert.equal(id, agentState.id);
          return handle;
        },
      },
    },
  };
}

test("enables plan_mode before sending /loose on idle Codex agent", async () => {
  const state = { id: "agent-1", provider: "codex", status: "idle", options: {} };
  const { calls, paseo } = makeFakePaseo(state);

  await handlePlanSlashCommand({ name: "loose", args: "check tests", agent: state, paseo });

  assert.deepEqual(
    calls.map((c) => c.op),
    ["refresh", "setOptions", "setMetadata", "send"],
  );
  assert.deepEqual(calls[1].patch, { plan_mode: true });
  assert.equal(calls[2].patch[META_ACTIVE], true);
  assert.equal(calls[2].patch[META_COMMAND], "loose");
  assert.equal(calls[2].patch[META_PENDING_TURN], null);
  assert.equal(calls[3].text, "/loose check tests");
  assert.equal(calls[3].options, undefined);
});

test("queues send and sets pendingTurn when Codex agent is already running", async () => {
  const state = { id: "agent-2", provider: "codex", status: "running", options: {} };
  const { calls, paseo } = makeFakePaseo(state);

  await handlePlanSlashCommand({ name: "steps", args: "", agent: state, paseo });

  assert.deepEqual(calls[1].patch, { plan_mode: true });
  assert.equal(calls[2].patch[META_PENDING_TURN], true);
  assert.equal(calls[3].text, "/steps");
  assert.deepEqual(calls[3].options, { activeTurnBehavior: "queue" });
});

test("does not stamp active metadata when Codex agent was already manually in plan_mode", async () => {
  const state = { id: "agent-3", provider: "codex", status: "idle", options: { plan_mode: true } };
  const { calls, paseo } = makeFakePaseo(state);

  await handlePlanSlashCommand({ name: "steps", args: "1 2", agent: state, paseo });

  assert.deepEqual(
    calls.map((c) => c.op),
    ["refresh", "send"],
  );
  assert.equal(calls[1].text, "/steps 1 2");
});

test("leaves non-Codex agents untouched and forwards command verbatim", async () => {
  const state = { id: "agent-4", provider: "claude", status: "idle", options: {} };
  const { calls, paseo } = makeFakePaseo(state);

  await handlePlanSlashCommand({ name: "loose", args: "", agent: state, paseo });

  assert.deepEqual(
    calls.map((c) => c.op),
    ["refresh", "send"],
  );
  assert.equal(calls[1].text, "/loose");
});

test("registerAdeCodexPlanClient registers both /loose and /steps and cleans up", async () => {
  const registered = [];
  const cleaned = [];
  const client = {
    addSlashCommand(cmd) {
      registered.push(cmd);
      return () => cleaned.push(cmd.name);
    },
  };

  const dispose = registerAdeCodexPlanClient(client);
  assert.deepEqual(
    registered.map((c) => c.name),
    ["loose", "steps"],
  );
  assert.ok(registered.every((c) => c.context === "agent"));

  dispose();
  assert.deepEqual(cleaned, ["loose", "steps"]);
});
