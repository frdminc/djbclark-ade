// paseo-set-model.mjs: the node half of bin/paseo-set-model. Runs inside Paseo's Electron node
// (ELECTRON_RUN_AS_NODE=1) or plain node (for unpacked @getpaseo/cli installs) and talks to the
// daemon through the CLI's client (or sibling @getpaseo/client on bundled 0.20+/0.21+ builds):
//   set <agent-id-or-prefix> <[provider/]model> [--dry-run] [--host HOST]   switch model in place
//   get <agent-id-or-prefix> [--json] [--host HOST]                         inspect current model
//   autoaccept <agent-id-or-prefix> [--dry-run]                             turn auto_accept ON
//   list [--host HOST]                                                      list all agents as JSON
// The daemon's set_agent_model_request is what the Paseo UI's model picker sends; the CLI has no
// command for it (docs/upstream-issues.md section 17). `autoaccept` uses the daemon's
// set_agent_feature_request (client.setAgentFeature(agentId, featureId, value)), which is the same
// call the UI's "Auto accept permission prompts" toggle makes — djbclark (2026-10-24): "you should
// always open other agents that are part of you with the paseo 'Auto accept permission prompts'
// enabled", and clicking a toggle is not a mechanism an agent can rely on.
// Exit codes: 0 ok, 1 error, 2 usage, 3 no such agent, 4 the re-fetch shows another model.
// PASEO_SET_MODEL_CLI_DIST: the resolved @getpaseo/cli dist directory (set by the launcher).
// PASEO_PASSWORD, if set, is forwarded for authentication to explicit --host / PASEO_HOST endpoints
// (matching upstream `paseo` CLI behavior). `autoaccept` refuses both --host and PASEO_HOST because
// its post-write verification reads local ~/.paseo state files.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const DIST = process.env.PASEO_SET_MODEL_CLI_DIST;
if (!DIST) { console.error("error: PASEO_SET_MODEL_CLI_DIST is not set"); process.exit(1); }
const loadFrom = (base, rel) => import(pathToFileURL(path.join(base, rel)).href);
const load = (rel) => loadFrom(DIST, rel);

// A leading `provider/` on a model names a provider; only these are treated as one, because an
// omp model id is itself `anthropic/claude-…` and must pass through whole.
const PROVIDERS = new Set(["claude", "codex", "opencode", "omp", "copilot", "gemini", "cursor", "pi"]);
const USAGE =
  "usage: paseo-set-model.mjs set <agent> <[provider/]model> [--dry-run] [--require-idle | --require-quiescent] [--host HOST]"
  + " | get <agent> [--json] [--host HOST]"
  + " | autoaccept <agent> [--dry-run]"
  + " | list [--host HOST]";

const modelOf = (a) => a.model ?? a.config?.model ?? a.runtimeInfo?.model ?? "?";
const summary = (a) => ({
  id: a.id,
  name: a.title ?? null,
  provider: a.provider,
  model: modelOf(a),
  status: a.status,
  archived: Boolean(a.archivedAt),
  ...(a.parentAgentId ? { parentAgentId: a.parentAgentId } : {}),
});

const hasControlChars = (s) => {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
};

function parseArgv(raw) {
  let host;
  const remaining = [];
  for (let i = 0; i < raw.length; i++) {
    const tok = raw[i];
    if (tok === "--host" || tok.startsWith("--host=")) {
      if (host !== undefined) return null;
      let val;
      if (tok === "--host") {
        if (i + 1 >= raw.length) return null;
        val = raw[++i];
      } else {
        val = tok.slice("--host=".length);
      }
      if (!val || !val.trim() || val.startsWith("-") || hasControlChars(val)) return null;
      host = val;
    } else {
      remaining.push(tok);
    }
  }
  const [cmd, ...rest] = remaining;
  if (cmd !== "set" && cmd !== "get" && cmd !== "list" && cmd !== "autoaccept") return null;
  const flags = rest.filter((x) => x.startsWith("-"));
  const pos = rest.filter((x) => !x.startsWith("-"));
  if (cmd === "set" && (pos.length !== 2 || flags.some((f) => !["--dry-run", "--require-idle", "--require-quiescent"].includes(f)))) return null;
  if (cmd === "get" && (pos.length !== 1 || flags.some((f) => f !== "--json"))) return null;
  if (cmd === "autoaccept" && (host !== undefined || pos.length !== 1 || flags.some((f) => f !== "--dry-run"))) return null;
  if (cmd === "list" && (pos.length !== 0 || flags.length !== 0)) return null;
  return { cmd, pos, flags, host };
}

const parsed = parseArgv(process.argv.slice(2));
if (!parsed) {
  console.error(USAGE);
  process.exit(2);
}
const { cmd, pos, flags, host } = parsed;
if (cmd === "autoaccept" && (process.env.PASEO_HOST ?? "").trim()) {
  console.error("error: autoaccept reads local ~/.paseo state files and does not support PASEO_HOST");
  process.exit(2);
}

const LEGACY_LOCAL_CREDENTIAL_PATTERN = /^[A-Za-z0-9_-]{43}$/;
function readLegacyLocalCredential(home) {
  try {
    const token = fs.readFileSync(path.join(home, "local-credential"), "utf8").trim();
    return LEGACY_LOCAL_CREDENTIAL_PATTERN.test(token) ? token : undefined;
  } catch {
    return undefined;
  }
}

async function importFirst(base, candidates) {
  let lastErr;
  for (const rel of candidates) {
    try {
      return await loadFrom(base, rel);
    } catch (e) {
      if (e?.code === "ERR_MODULE_NOT_FOUND") {
        lastErr = e;
        continue;
      }
      throw e;
    }
  }
  throw lastErr ?? new Error(`cannot resolve module under ${base}`);
}

async function connectClient(hostArg) {
  try {
    const { connectToDaemon } = await load("utils/client.js");
    const { selectDaemonTarget } = await load("utils/daemon-target.js");
    const targetOpts = hostArg ? { host: hostArg } : {};
    const c = await connectToDaemon({ target: selectDaemonTarget(targetOpts) });
    return { client: c, classic: true };
  } catch (e) {
    if (e?.code !== "ERR_MODULE_NOT_FOUND") throw e;
  }

  // Bundled @getpaseo/cli (>= 0.20): connect via sibling @getpaseo/client and @getpaseo/server.
  const scopeDir = path.resolve(DIST, "../..");
  const clientMod = await importFirst(scopeDir, [
    "client/dist/node/index.js",
    "client/dist/node/lean.js",
  ]);
  const makeClient = clientMod.createHostClient ?? clientMod.createLeanHostClient;
  if (typeof makeClient !== "function") {
    throw new Error(`@getpaseo/client under ${scopeDir} exports neither createHostClient nor createLeanHostClient`);
  }

  let endpoint = hostArg;
  let localCredential;
  if (!endpoint) {
    if (process.env.PASEO_HOME && process.env.PASEO_HOST) {
      throw new Error("PASEO_HOME and PASEO_HOST are both set. Choose --host explicitly or unset one.");
    }
    if (process.env.PASEO_HOST) {
      endpoint = process.env.PASEO_HOST;
    } else {
      const serverMod = await importFirst(scopeDir, [
        "server/dist/server/server/daemon-files.js",
        "server/dist/server/server/daemon-instance.js",
      ]);
      const home = typeof serverMod.resolvePaseoHome === "function"
        ? serverMod.resolvePaseoHome(process.env)
        : (process.env.PASEO_HOME || path.join(os.homedir(), ".paseo"));
      const instance = await serverMod.waitForDaemonReady(home, { timeoutMs: 15_000 });
      endpoint = instance?.ownerEndpoint ?? instance?.listen;
      if (!endpoint) throw new Error(`Paseo daemon at ${home} reported no listen or owner endpoint`);
      if (!instance?.ownerEndpoint) {
        if (typeof serverMod.readLocalCredentialForTarget === "function") {
          // Depending on the build this returns the credential or a promise of it (0.21.1 is
          // synchronous, so `.catch` on its result threw). `await` accepts both; a throw or a
          // rejection means no credential.
          try {
            localCredential = await serverMod.readLocalCredentialForTarget(home, endpoint);
          } catch {
            localCredential = undefined;
          }
        } else {
          localCredential = readLegacyLocalCredential(home);
        }
      }
    }
  }

  const password = process.env.PASEO_PASSWORD || undefined;
  const c = makeClient(endpoint, {
    clientId: `paseo-set-model-${process.pid}`,
    ...(password ? { password } : {}),
    // @getpaseo/client 0.20/0.21 reads `localCredential` (a function); 0.22 reads the string
    // `legacyLocalCredential`. Each client ignores the key it does not know.
    ...(localCredential
      ? { localCredential: () => localCredential, legacyLocalCredential: localCredential }
      : {}),
    connectTimeoutMs: 15_000,
    reconnect: { enabled: false },
  });
  try {
    await c.connect();
    return { client: c, classic: false };
  } catch (err) {
    await c.close().catch(() => {});
    throw err;
  }
}

const MAX_LIST_PAGES = 1000;

async function listAllAgents(c, classic) {
  const filter = { includeArchived: true, includeBackground: true };
  if (classic) {
    try {
      const { fetchAllAgents } = await load("utils/agent-directory.js");
      return await fetchAllAgents(c, { filter });
    } catch (e) {
      if (e?.code !== "ERR_MODULE_NOT_FOUND") throw e;
    }
  }
  const all = [];
  let cursor;
  const seenCursors = new Set();
  for (let page = 0; page < MAX_LIST_PAGES; page++) {
    const payload = await c.fetchAgents(cursor ? { filter, cursor } : { filter });
    const entries = Array.isArray(payload?.entries) ? payload.entries : [];
    for (const entry of entries) all.push(entry?.agent ?? entry);
    const nextCursor = payload?.pageInfo?.nextCursor || payload?.nextCursor;
    if (typeof nextCursor !== "string" || nextCursor.length === 0 || seenCursors.has(nextCursor)) {
      return all;
    }
    seenCursors.add(nextCursor);
    cursor = nextCursor;
  }
  throw new Error(`fetchAgents exceeded ${MAX_LIST_PAGES} pages without completing`);
}

let client;
let code = 1;

// every exit goes through here: `process.exit` inside the work would skip the `finally` that closes the client and could
// cut off a large `list` JSON still queued in the stdout pipe (Codex pass 1 on PR 31, P1)
async function work() {
  const connected = await connectClient(host);
  client = connected.client;
  if (cmd === "list") {
    const agents = await listAllAgents(client, connected.classic);
    console.log(JSON.stringify(agents.map(summary), null, 1));
    return 0;
  }
  if (cmd === "get") {
    const [id] = pos;
    const got = await client.fetchAgent({ agentId: id });
    if (!got) { console.error(`no agent ${id}`); return 3; }
    const a = got.agent;
    if (flags.includes("--json")) {
      console.log(JSON.stringify(summary(a)));
    } else {
      console.log(`agent ${a.id.slice(0, 7)} provider=${a.provider} status=${a.status} model=${modelOf(a)}`);
    }
    return 0;
  }
  if (cmd === "autoaccept") {
    // Turn auto_accept ON through the daemon's own set_agent_feature_request — the same call the
    // UI's "Auto accept permission prompts" toggle makes.
    //
    // Note on verification: fetchAgent does NOT return `features` (its keys are id, provider, cwd,
    // workspaceId, model, runtimeInfo, status, modes, title, labels…), and set_agent_feature is a
    // write-only RPC whose response carries only accepted/error. So the current value and the
    // re-check are read from the agent's OWN state file (~/.paseo/agents/<cwd-slug>/<id>.json),
    // which is what the daemon and the UI both persist to. Read-only; this script never writes it.
    const [agentId] = pos;
    const got = await client.fetchAgent({ agentId });
    if (!got) { console.error(`no agent ${agentId}`); return 3; }
    const a = got.agent;
    const stateFile = () => {
      const slug = String(a.cwd).replace(/\//g, "-").replace(/^-/, "");
      return path.join(os.homedir(), ".paseo", "agents", slug, `${a.id}.json`);
    };
    const readFeature = () => {
      try {
        const d = JSON.parse(fs.readFileSync(stateFile(), "utf8"));
        const f = (d.features ?? []).find((x) => x?.id === "auto_accept");
        if (!f) return { declared: false, value: undefined };
        return { declared: true, value: f.value === true, mirror: d.config?.featureValues?.auto_accept };
      } catch (e) {
        return { declared: false, value: undefined, error: String(e?.message ?? e) };
      }
    };
    const before = readFeature();
    if (before.error) console.error(`note: cannot read the state file (${before.error})`);
    if (!before.declared) {
      console.error(`agent ${a.id.slice(0, 7)} (${a.provider}) declares no auto_accept feature; not applicable`);
      return 1;
    }
    console.log(`agent ${a.id.slice(0, 7)} provider=${a.provider} title=${a.title ?? "-"} auto_accept=${before.value}`);
    if (flags.includes("--dry-run")) return 0;
    if (before.value === true) { console.log("already on"); return 0; }
    await client.setAgentFeature(a.id, "auto_accept", true);
    // The daemon persists the feature ASYNCHRONOUSLY: an immediate re-read can still show the old
    // value and read as a failure when the write is fine (hit on the first run against a
    // just-created tab, 2026-10-25). Poll briefly before declaring it did not take.
    let after = readFeature();
    for (let i = 0; i < 20 && after.value !== true; i++) {
      await new Promise((r) => setTimeout(r, 250));
      after = readFeature();
    }
    console.log(after.value === true
      ? "auto_accept: off -> on"
      : "auto_accept: the daemon accepted the request but the state file still shows off after 5s");
    return after.value === true ? 0 : 4;
  }
  const [id, requested] = pos;
  const got = await client.fetchAgent({ agentId: id });
  if (!got) { console.error(`no agent ${id}`); return 3; }
  const a = got.agent;
  const idleOnly = flags.includes("--require-idle");
  if (idleOnly || flags.includes("--require-quiescent")) {
    const eligible = a.status === "idle" || (!idleOnly && (a.status === "error" || a.status === "closed"));
    if (a.archivedAt || !eligible || !Array.isArray(a.pendingPermissions) || a.pendingPermissions.length) {
      console.error("model switch refused: agent is no longer quiescent or has a pending card");
      return 1;
    }
  }
  let model = requested;
  const slash = requested.indexOf("/");
  if (slash > 0) {
    const prefix = requested.slice(0, slash);
    if (prefix === a.provider) model = requested.slice(slash + 1);
    else if (PROVIDERS.has(prefix)) {
      console.error(`refusing ${requested}: agent ${a.id.slice(0, 7)} runs on provider ${a.provider}, setModel is per provider`);
      return 1;
    }
  }
  const before = modelOf(a);
  console.log(`agent ${a.id.slice(0, 7)} provider=${a.provider} status=${a.status} model=${before}`);
  if (flags.includes("--dry-run")) return 0;
  try {
    await client.setAgentModel(a.id, model);
  } catch (e) {
    console.error(`post-mutation/set unresolved: setAgentModel failed (${e?.message ?? e})`);
    return 8;
  }
  let after;
  try {
    const refreshed = await client.fetchAgent({ agentId: a.id });
    after = refreshed?.agent;
  } catch (e) {
    console.error(`post-mutation readback unavailable: ${e?.message ?? e}`);
    return 8;
  }
  if (!after) {
    console.error("post-mutation readback unavailable: fetchAgent returned no agent");
    return 8;
  }
  const now = modelOf(after);
  console.log(`set: ${before} -> ${now}`);
  return now === model ? 0 : 4;
}

try {
  code = await work();
} catch (e) {
  console.error(`error: ${e?.message ?? e}`);
  code = 1;
} finally {
  if (client) await client.close().catch(() => {});
}
// let both pipes drain before the process ends: a large `list` JSON must reach the governor whole
await new Promise((resolve) => process.stdout.write("", resolve));
await new Promise((resolve) => process.stderr.write("", resolve));
process.exit(code);
