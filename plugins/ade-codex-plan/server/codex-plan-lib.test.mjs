import test from "node:test";
import assert from "node:assert/strict";
import { createExitPlanModeExecutor, registerAdeCodexPlanServer } from "./codex-plan-lib.mjs";
import {
  EXIT_PLAN_TOOL_NAME,
  META_ACTIVE,
  META_COMMAND,
  META_CONTINUE,
  META_CONTINUE_SUMMARY,
  META_PENDING_TURN,
} from "../shared/codex-plan-contract.mjs";

function makeServer({ rejectPromptBefore = false } = {}) {
  const hooks = new Map();
  return {
    hooks,
    addHook(name, handler) {
      if (rejectPromptBefore && name === "agent.prompt.before") {
        throw new Error("Unknown hook: agent.prompt.before");
      }
      hooks.set(name, handler);
      return () => hooks.delete(name);
    },
  };
}

function makeFakePaseo(agentState) {
  const calls = [];
  const handle = {
    async refresh() {
      calls.push({ op: "refresh" });
      return { agent: { ...agentState, metadata: { ...agentState.metadata } } };
    },
    async setOptions(patch) {
      calls.push({ op: "setOptions", patch });
      agentState.options = { ...agentState.options, ...patch };
    },
    async setMetadata(patch) {
      calls.push({ op: "setMetadata", patch });
      agentState.metadata = { ...agentState.metadata };
      for (const [k, v] of Object.entries(patch)) {
        if (v === null) delete agentState.metadata[k];
        else agentState.metadata[k] = v;
      }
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

test("agent.open.before injects exit tool only for interactive Codex sessions without appendSystemPrompt", async () => {
  const server = makeServer();
  const fakeTool = { name: EXIT_PLAN_TOOL_NAME };
  registerAdeCodexPlanServer(server, { exitPlanTool: fakeTool, log: () => {} });

  const openHook = server.hooks.get("agent.open.before");
  const claudeOut = await openHook({
    request: { provider: "claude", purpose: "interactive", tools: [] },
  });
  assert.equal(claudeOut, undefined);

  const historyOut = await openHook({
    request: { provider: "codex", purpose: "history", tools: [] },
  });
  assert.equal(historyOut, undefined);

  const codexOut = await openHook({
    request: { provider: "codex", purpose: "interactive", tools: [] },
  });
  assert.equal(codexOut.tools.length, 1);
  assert.equal(codexOut.tools[0].name, EXIT_PLAN_TOOL_NAME);
  assert.equal("appendSystemPrompt" in codexOut, false);
});

test("agent.prompt.before enables plan_mode on /loose and /steps for Codex and skips non-matching", async () => {
  const server = makeServer();
  const state = { active: new Set(), pendingContinue: new Map() };
  registerAdeCodexPlanServer(server, { state, log: () => {} });

  const promptHook = server.hooks.get("agent.prompt.before");
  const agentState = { id: "a1", provider: "codex", options: {}, metadata: {} };
  const { paseo } = makeFakePaseo(agentState);

  const res = await promptHook(
    { request: { agentId: "a1", provider: "codex", prompt: "/steps 1 3", options: {} } },
    { paseo },
  );
  assert.deepEqual(res.options, { plan_mode: true });
  assert.equal(state.active.has("a1"), true);
  assert.equal(agentState.metadata[META_ACTIVE], true);
  assert.equal(agentState.metadata[META_COMMAND], "steps");

  const plainRes = await promptHook(
    { request: { agentId: "a1", provider: "codex", prompt: "fix the bug", options: {} } },
    { paseo },
  );
  assert.equal(plainRes, undefined);

  const claudeRes = await promptHook(
    { request: { agentId: "a1", provider: "claude", prompt: "/loose", options: {} } },
    { paseo },
  );
  assert.equal(claudeRes, undefined);
});

test("degrades cleanly when host daemon does not support agent.prompt.before", () => {
  const logs = [];
  const server = makeServer({ rejectPromptBefore: true });
  const dispose = registerAdeCodexPlanServer(server, { log: (m) => logs.push(m) });
  assert.ok(server.hooks.has("agent.open.before"));
  assert.ok(server.hooks.has("agent.turn.after"));
  assert.equal(server.hooks.has("agent.prompt.before"), false);
  assert.equal(logs.length, 1);
  dispose();
});

function markedMessage(body, id, kind = "agent-message") {
  const source = kind === "agent-message" ? ' source-agent-id="peer"' : "";
  return `${body}\n\n<paseo-message kind="${kind}" message-id="${id}"${source} length="${body.length}"/>`;
}

test("queued /loose asks for Plan Mode alone and after an ordinary queued message", async () => {
  const loose = markedMessage("/loose backlog", "two");
  const ordinary = markedMessage("Ordinary note with emoji 📋", "one", "user-message");
  for (const prompt of [loose, `${ordinary}\n\n${loose}`, [
    { type: "text", text: ordinary },
    { type: "text", text: loose },
  ]]) {
    const server = makeServer();
    registerAdeCodexPlanServer(server, { log: () => {} });
    const agent = { id: "a1", provider: "codex", options: {}, metadata: {} };
    const { paseo } = makeFakePaseo(agent);
    const request = { agentId: "a1", provider: "codex", prompt, options: { fast_mode: true } };
    const result = await server.hooks.get("agent.prompt.before")({ request }, { paseo });
    assert.deepEqual(result, { ...request, options: { fast_mode: true, plan_mode: true } });
    assert.equal(agent.metadata[META_COMMAND], "loose");
  }
});

test("queued examples and notifications do not enable Plan Mode", async () => {
  const server = makeServer();
  registerAdeCodexPlanServer(server, { log: () => {} });
  const agent = { id: "a1", provider: "codex", options: {}, metadata: {} };
  const { paseo } = makeFakePaseo(agent);
  const hook = server.hooks.get("agent.prompt.before");
  const example = markedMessage("/loose example", "nested");
  for (const prompt of [
    "Try this later:\n/loose",
    markedMessage(`Here is an example:\n\n${example}`, "outer", "user-message"),
    markedMessage("/loose notification", "notice", "schedule"),
    `Unmarked prose\n\n${example}`,
  ]) {
    const request = { agentId: "a1", provider: "codex", prompt, options: {} };
    assert.equal(await hook({ request }, { paseo }), undefined);
  }
});

test("a soft-steer offer leaves the running turn alone and idle dispatch asks for Plan Mode", async () => {
  const server = makeServer();
  const state = { active: new Set(), pendingContinue: new Map() };
  registerAdeCodexPlanServer(server, { state, log: () => {} });
  const agent = {
    id: "a1", provider: "codex", status: "running", activeTurn: { turnId: "first" },
    nextTurnPending: false, options: {}, metadata: {},
  };
  const { paseo, calls } = makeFakePaseo(agent);
  const hook = server.hooks.get("agent.prompt.before");
  const prompt = [
    markedMessage("Ordinary message", "one"),
    markedMessage("/loose backlog", "two"),
  ].join("\n\n");
  const request = { agentId: "a1", provider: "codex", prompt };

  assert.equal(await hook({ request: { ...request, activeTurnBehavior: "steer" } }, { paseo }), undefined);
  assert.deepEqual(calls, [{ op: "refresh" }]);
  assert.equal(state.active.has(agent.id), false);
  assert.deepEqual(agent.metadata, {});

  agent.activeTurn = null;
  agent.nextTurnPending = true;
  const result = await hook({ request: { ...request, activeTurnBehavior: "steer" } }, { paseo });
  assert.deepEqual(result.options, { plan_mode: true });
  assert.equal(agent.metadata[META_COMMAND], "loose");
});

test("ade_codex_exit_plan_mode disables plan_mode and auto-continues once on turn.after", async () => {
  const server = makeServer();
  const state = { active: new Set(["a2"]), pendingContinue: new Map() };
  const execute = createExitPlanModeExecutor(state);
  registerAdeCodexPlanServer(server, { state, log: () => {} });

  const agentState = {
    id: "a2",
    provider: "codex",
    options: { plan_mode: true },
    metadata: { [META_ACTIVE]: true },
    pendingPermissions: [],
  };
  const { calls, paseo } = makeFakePaseo(agentState);

  const toolResult = await execute(
    { resume_implementation: true, summary: "- Apply fix\n- Run tests" },
    { agent: { id: "a2", provider: "codex" }, paseo },
  );
  assert.equal(toolResult.structuredContent.plan_mode, false);
  assert.equal(agentState.options.plan_mode, false);
  assert.equal(agentState.metadata[META_CONTINUE], true);
  assert.equal(agentState.metadata[META_CONTINUE_SUMMARY], "- Apply fix\n- Run tests");

  const turnAfter = server.hooks.get("agent.turn.after");
  await turnAfter(
    { agent: { id: "a2", provider: "codex" }, outcome: { kind: "completed" } },
    { paseo },
  );

  const sends = calls.filter((c) => c.op === "send");
  assert.equal(sends.length, 1);
  assert.match(sends[0].text, /Plan mode is now off/);
  assert.match(sends[0].text, /Apply fix/);
  assert.equal(agentState.metadata[META_CONTINUE], undefined);

  // Second turn.after must not loop.
  await turnAfter(
    { agent: { id: "a2", provider: "codex" }, outcome: { kind: "completed" } },
    { paseo },
  );
  assert.equal(calls.filter((c) => c.op === "send").length, 1);
});

test("exit executor keeps at most 1200 UTF-16 code units without the tool validator", async () => {
  const atLimit = "a".repeat(1198) + "🙂";
  for (const summary of [atLimit, `${atLimit}b`]) {
    const agentState = {
      id: "summary-agent",
      provider: "codex",
      options: { plan_mode: true },
      metadata: { [META_ACTIVE]: true },
      pendingPermissions: [],
    };
    const { paseo } = makeFakePaseo(agentState);
    const state = { active: new Set(), pendingContinue: new Map() };
    const execute = createExitPlanModeExecutor(state);

    await execute({ summary }, { agent: agentState, paseo });

    assert.equal(agentState.metadata[META_CONTINUE_SUMMARY], atLimit);
    assert.equal(state.pendingContinue.get(agentState.id), atLimit);
  }
});

test("ade_codex_exit_plan_mode refuses manual Plan Mode, pendingTurn, and unresolved questions", async () => {
  const state = { active: new Set(), pendingContinue: new Map() };
  const execute = createExitPlanModeExecutor(state);

  // Manual Plan Mode (no META_ACTIVE, not in state.active) -> must refuse.
  const manualAgent = {
    id: "a-manual",
    provider: "codex",
    options: { plan_mode: true },
    metadata: {},
    pendingPermissions: [],
  };
  const manual = makeFakePaseo(manualAgent);
  const manualRes = await execute(
    { resume_implementation: true },
    { agent: { id: "a-manual", provider: "codex" }, paseo: manual.paseo },
  );
  assert.equal(manualRes.isError, true);
  assert.equal(manualRes.structuredContent.reason, "not_plugin_owned");
  assert.equal(manualAgent.options.plan_mode, true);
  assert.equal(manual.calls.filter((c) => c.op === "setOptions").length, 0);

  // Queued turn not started yet (META_PENDING_TURN) -> must refuse.
  const queuedAgent = {
    id: "a-queued",
    provider: "codex",
    options: { plan_mode: true },
    metadata: { [META_ACTIVE]: true, [META_PENDING_TURN]: true },
    pendingPermissions: [],
  };
  const queued = makeFakePaseo(queuedAgent);
  const queuedRes = await execute(
    { resume_implementation: true },
    { agent: { id: "a-queued", provider: "codex" }, paseo: queued.paseo },
  );
  assert.equal(queuedRes.isError, true);
  assert.equal(queuedRes.structuredContent.reason, "pending_turn");
  assert.equal(queuedAgent.options.plan_mode, true);

  // Pending question permission -> must refuse.
  const pendingAgent = {
    id: "a-pending",
    provider: "codex",
    options: { plan_mode: true },
    metadata: { [META_ACTIVE]: true },
    pendingPermissions: [{ id: "q1", kind: "question" }],
  };
  const pending = makeFakePaseo(pendingAgent);
  const pendingRes = await execute(
    { resume_implementation: true },
    { agent: { id: "a-pending", provider: "codex" }, paseo: pending.paseo },
  );
  assert.equal(pendingRes.isError, true);
  assert.equal(pendingRes.structuredContent.reason, "pending_question_or_plan");
  assert.equal(pendingAgent.options.plan_mode, true);
});

test("turn.after fallback turns off plugin-owned plan_mode once no pending questions remain", async () => {
  const server = makeServer();
  registerAdeCodexPlanServer(server, { log: () => {} });
  const turnAfter = server.hooks.get("agent.turn.after");

  const agentState = {
    id: "a3",
    provider: "codex",
    options: { plan_mode: true },
    metadata: { [META_ACTIVE]: true },
    pendingPermissions: [{ id: "p1", kind: "question" }],
  };
  const { calls, paseo } = makeFakePaseo(agentState);

  // Still has a pending question -> keep plan_mode ON.
  await turnAfter(
    { agent: { id: "a3", provider: "codex" }, outcome: { kind: "completed" } },
    { paseo },
  );
  assert.equal(agentState.options.plan_mode, true);
  assert.equal(calls.filter((c) => c.op === "setOptions").length, 0);

  // Question resolved -> turn completes -> turn plan_mode OFF.
  agentState.pendingPermissions = [];
  await turnAfter(
    { agent: { id: "a3", provider: "codex" }, outcome: { kind: "completed" } },
    { paseo },
  );
  assert.equal(agentState.options.plan_mode, false);
  assert.equal(agentState.metadata[META_ACTIVE], undefined);
});

test("turn.after preserves plan_mode across an earlier running turn when pendingTurn is set", async () => {
  const server = makeServer();
  registerAdeCodexPlanServer(server, { log: () => {} });
  const turnAfter = server.hooks.get("agent.turn.after");

  const agentState = {
    id: "a4",
    provider: "codex",
    options: { plan_mode: true },
    metadata: { [META_ACTIVE]: true, [META_PENDING_TURN]: true },
    pendingPermissions: [],
  };
  const { paseo } = makeFakePaseo(agentState);

  // Earlier turn finishes -> keep plan_mode ON, clear pendingTurn.
  await turnAfter(
    { agent: { id: "a4", provider: "codex" }, outcome: { kind: "completed" } },
    { paseo },
  );
  assert.equal(agentState.options.plan_mode, true);
  assert.equal(agentState.metadata[META_PENDING_TURN], undefined);
  assert.equal(agentState.metadata[META_ACTIVE], true);

  // Queued /steps turn finishes -> now turn plan_mode OFF.
  await turnAfter(
    { agent: { id: "a4", provider: "codex" }, outcome: { kind: "completed" } },
    { paseo },
  );
  assert.equal(agentState.options.plan_mode, false);
  assert.equal(agentState.metadata[META_ACTIVE], undefined);
});

test("turn.after never touches manually enabled plan_mode (no META_ACTIVE)", async () => {
  const server = makeServer();
  registerAdeCodexPlanServer(server, { log: () => {} });
  const turnAfter = server.hooks.get("agent.turn.after");

  const agentState = {
    id: "a5",
    provider: "codex",
    options: { plan_mode: true },
    metadata: {},
    pendingPermissions: [],
  };
  const { calls, paseo } = makeFakePaseo(agentState);

  await turnAfter(
    { agent: { id: "a5", provider: "codex" }, outcome: { kind: "completed" } },
    { paseo },
  );
  assert.equal(agentState.options.plan_mode, true);
  assert.equal(calls.filter((c) => c.op === "setOptions").length, 0);
});
