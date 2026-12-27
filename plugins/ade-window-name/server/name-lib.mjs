import { bindSnapshot } from "./snapshot-binding.mjs";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

import { accessSync, constants, readFileSync, realpathSync } from "node:fs";
import { userInfo } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// Python owns the window and tab naming policy. The hook gathers facts and applies its decision.
const SCRIPT_TIMEOUT_MS = 20_000;
const SETTLED_MAX = 1000;
const NAME_MAX = 100; // bin/ade_ws_names.py NAME_LIMIT

const execFileAsync = promisify(execFile);

// Older plugin agent handles lack update(). Verify the fallback CLI targets
// the same daemon as the handle.
async function tabRenameCommand(handle, { signal, env, exec = execFileAsync }) {
  if (typeof handle.update === "function") return (title) => handle.update({ title });
  const id = handle.id;
  const serverId = handle.address?.serverId;
  if (typeof id !== "string" || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iu.test(id)) {
    throw new Error("invalid Paseo agent id");
  }
  if (typeof serverId !== "string" || !serverId) throw new Error("missing Paseo server id");
  const options = { signal, env, timeout: SCRIPT_TIMEOUT_MS };
  const { stdout } = await exec("paseo", ["status", "--json"], options);
  if (JSON.parse(stdout).serverId !== serverId) throw new Error("CLI and plugin target different Paseo daemons");
  return (name) => exec("paseo", ["agent", "update", `--name=${name}`, "--force-user-title", "--", id], options);
}

export function validLeadTabName(name) {
  return typeof name === "string" && [...name].length <= NAME_MAX && name === name.trim() &&
    /^LEAD(?: |$)/u.test(name) && !/[\p{Cc}\p{Cf}\p{Cs}\p{Co}]/u.test(name);
}

// Keep this eligibility check aligned with ade_ws_names.is_lead_tab. The
// decision script repeats it before proposing a write.
function needsLeadTabName(agent, parent) {
  const labels = agent.labels ?? {};
  const role = String(labels["ade.role"] ?? "").trim().toLowerCase();
  const watcher = ["watch-all", "watcher", "load-watch", "load_watch", "load-watcher", "controller", "operator"].includes(role);
  const excluded = ["ade.lead", "slice", "paseo.parent-agent-id", "ade.handed_off_to", "ade.internal", "baton-writer"];
  return labels["ade.box"] === "LEAD" && !parent && !agent.archivedAt && !agent.background &&
    !excluded.some((key) => labels[key]) && !/^(?:1|true|yes)$/iu.test(String(labels["ade.retired"] ?? "")) &&
    !watcher && (!validLeadTabName(agent.title) || / {2}|^LEAD lead(?: |$)|^LEAD -$/iu.test(agent.title));
}

const errText = (err) => String(err instanceof Error ? err.message : err);

/**
 * Reviewed plugin directory (never the agent's worktree). Paseo bundles `index.server.ts` to CommonJS and evaluates it, where
 * `import.meta.url` is undefined (the ade-claim #638 D2 lesson): order is (1) a real `file:` URL (plain Node ESM, the tests),
 * (2) Paseo's install record `<home>/.paseo/config.json` `plugins["ade-window-name"].path`, (3) the shared checkout
 * `<home>/src/djbclark-ade/plugins/ade-window-name`. `<home>` is the account's home from the password database, never `$HOME`.
 *
 * @param {{ metaUrl?: unknown, home?: string }} [opts]
 */
export function resolvePluginRoot({ metaUrl, home = userInfo().homedir } = {}) {
  if (typeof metaUrl === "string" && metaUrl.startsWith("file:")) {
    return join(dirname(fileURLToPath(metaUrl)), "..");
  }
  try {
    const raw = readFileSync(join(home, ".paseo", "config.json"), "utf8");
    const path = JSON.parse(raw)?.plugins?.["ade-window-name"]?.path;
    if (typeof path === "string" && path.startsWith("/")) return path;
  } catch {
    // no readable install record: fall through to the shared checkout
  }
  return join(home, "src", "djbclark-ade", "plugins", "ade-window-name");
}

/** The decision script: `ADE_WS_AUTONAME_PY`, else `<plugin root>/../../bin/ade_ws_autoname.py`. Throws when unreadable. */
export function resolveDecisionScript({ env = process.env, pluginRoot, readable = isReadable } = {}) {
  const candidate = env.ADE_WS_AUTONAME_PY || join(pluginRoot, "..", "..", "bin", "ade_ws_autoname.py");
  if (!candidate.startsWith("/") || !readable(candidate)) {
    throw new Error(`ade_ws_autoname.py is not readable at ${candidate}; set ADE_WS_AUTONAME_PY to an absolute path`);
  }
  return candidate;
}

function isReadable(path) {
  try {
    accessSync(path, constants.R_OK);
    return true;
  } catch {
    return false;
  }
}

/** Observe mode: `ADE_WINDOW_NAME_DRY_RUN` set to anything but 0/false/no/off/empty logs the planned name and renames nothing. */
export function isDryRun(env = process.env) {
  const v = String(env.ADE_WINDOW_NAME_DRY_RUN ?? "").trim().toLowerCase();
  return v !== "" && !["0", "false", "no", "off"].includes(v);
}

/** Run the decision script: JSON on stdin, JSON on stdout. Resolves to the parsed object; rejects on a non-zero exit or bad JSON. */
export function runDecision({ python = "python3", script, info, timeoutMs = SCRIPT_TIMEOUT_MS, exec = execFile, signal }) {
  return new Promise((resolve, reject) => {
    const child = exec(python, ["-I", script], { encoding: "utf8", timeout: timeoutMs, maxBuffer: 1 << 20, ...(signal ? { signal } : {}) }, (err, stdout, stderr) => {
      if (err) return reject(new Error(`ade_ws_autoname failed: ${errText(err)}${stderr ? `: ${String(stderr).slice(0, 300)}` : ""}`));
      try {
        resolve(JSON.parse(stdout));
      } catch (e) {
        reject(new Error(`ade_ws_autoname printed unreadable output: ${errText(e)}`));
      }
    });
    child.stdin?.on("error", () => {}); // python gone before it read the input: the exit status reports it
    child.stdin?.end(JSON.stringify(info));
  });
}

const entryAgent = (entry) => entry?.agent ?? entry;
const createdMs = (a) => {
  const t = Date.parse(a?.createdAt ?? "");
  return Number.isFinite(t) ? t : null;
};

/**
 * True when `self` is the window's first agent: no other (non-archived, non-background) agent in the window was created earlier
 * by `createdAt`, ties broken by id. When a time is missing on either side, a window holding no other agent decides.
 */
export function isFirstAgent(self, entries) {
  const others = entries.map(entryAgent).filter((a) => a && a.id !== self.id);
  const mine = createdMs(self);
  return others.every((o) => {
    const theirs = createdMs(o);
    if (mine === null || theirs === null) return false;
    return theirs > mine || (theirs === mine && String(o.id) > String(self.id));
  });
}

export function isDefaultTitle(windowTitle, titleSource) {
  // A mirrored tab title can also be a deliberate window title on older hosts.
  return titleSource !== "user" && (windowTitle == null ||
    (typeof windowTitle === "string" && windowTitle.trim() === ""));
}

const SCHEME_NAME = /^(?:(?:LEAD|WORKERS|OTHER) [A-Za-z0-9][A-Za-z0-9._-]*|WATCH all)$/;
const WATCH_TAB = /^WATCH all(?: \([^()]+\))?$/;
const WATCH_LAUNCH = 'paseo run --new-workspace local --cwd "$HOME" --label ade.role=watch-all --title "WATCH all (topic)"';

const sameRealpath = (a, b) => {
  if (a == null || b == null || a === "" || b === "") return false;
  try {
    return realpathSync(a) === realpathSync(b);
  } catch {
    return false;
  }
};

/** True when another agent already holds this window (not the one being opened). */
function workspaceHeldByOther(entries, wid, openingId) {
  return entries.some((entry) => {
    const agent = entryAgent(entry);
    if (!agent || agent.workspaceId !== wid) return false;
    if (openingId && agent.id === openingId) return false;
    return true;
  });
}

async function guardWatchLaunch({ request }, { paseo }, home = userInfo().homedir) {
  if (request.reason !== "create") return;
  const titled = WATCH_TAB.test(request.title ?? "");
  if (!titled && request.labels?.["ade.role"] !== "watch-all") return;
  const wid = request.workspaceId;
  const openingId = request.agentId ?? null;
  const launchError = () => new Error(`Launch WATCH all in a fresh home workspace with ${WATCH_LAUNCH}`);
  const homePath = realpathSync(home);
  if (!wid || request.background || !sameRealpath(request.cwd, homePath)) throw launchError();
  const workspace = await paseo.workspaces.ref(wid).refresh();
  if (!workspace || workspace.background || workspace.archivingAt || workspace.archivedAt) throw launchError();
  // Paseo may set workspaceDirectory under ~/.paseo while cwd stays $HOME; cwd is authoritative.
  const wsHome = workspace.cwd ?? workspace.workspaceDirectory;
  if (wsHome != null && wsHome !== "" && !sameRealpath(wsHome, homePath)) throw launchError();
  let cursor;
  do {
    const listed = await paseo.agents.list({
      filter: { includeArchived: true, includeBackground: true },
      page: { limit: 200, ...(cursor ? { cursor } : {}) },
    });
    if (!Array.isArray(listed?.entries) || workspaceHeldByOther(listed.entries, wid, openingId)) {
      throw launchError();
    }
    cursor = listed.pageInfo?.nextCursor;
  } while (cursor);
}

/**
 * Handle one agent event. Returns a short outcome record (also the log line) and never throws.
 *
 * @param {{ id: string, workspaceId: string|null, parentAgentId?: string|null, cwd: string, title?: string|null, background?: boolean }} agent
 * @param {{ paseo: any }} context
 * @param {{ env?: object, pluginRoot?: string, run?: typeof runDecision, log?: (line: string) => void, settled?: Set<string>, python?: string, signal?: AbortSignal }} [deps]
 */
export async function handleAgentEvent(agent, context, deps = {}) {
  const env = deps.env ?? process.env;
  const log = deps.log ?? ((line) => console.error(line));
  const settled = deps.settled ?? new Set();
  const signal = deps.signal;
  const live = () => {
    // The run was abandoned (handler budget spent, or Paseo cancelled the hook): stop before any further daemon write.
    if (signal?.aborted) throw new Error("aborted");
  };
  const out = (outcome, extra = {}) => {
    const rec = { hook: "window-name", agent: agent?.id, workspace: agent?.workspaceId ?? null, outcome, ...extra };
    log(`ade-window-name ${JSON.stringify(rec)}`);
    return rec;
  };
  try {
    const wid = agent?.workspaceId;
    if (!wid) return out("skip", { reason: "agent has no window" });
    if (agent.background) return out("skip", { reason: "background agent" });
    const { paseo } = context;
    const tabHandle = paseo.agents.ref(agent.id);
    const self = (await tabHandle.refresh())?.agent ?? {};
    live();
    const parent = self.parentAgentId ?? agent.parentAgentId ?? null;
    const leadTab = needsLeadTabName(self, parent);
    if (settled.has(wid) && !leadTab) return out("skip", { reason: "window settled" });
    const handle = paseo.workspaces.ref(wid);
    const ws = await handle.refresh();
    live();
    if (!ws) return out("skip", { reason: "window not found" });
    if (ws.background || ws.archivingAt || ws.archivedAt) {
      remember(settled, wid);
      return out("skip", { reason: "background window" });
    }
    const title = self.title ?? agent.title ?? null;
    const script = resolveDecisionScript({ env, pluginRoot: deps.pluginRoot });
    const run = deps.run ?? runDecision;
    const mergedLabels = { ...agent.labels, ...self.labels };
    const tabAgent = { title, parentAgentId: parent, labels: mergedLabels };
    const cwd = self.cwd ?? agent.cwd;
    let tabOutcome;
    if (leadTab) {
      const decision = await run({
        python: deps.python ?? env.ADE_PYTHON ?? "python3", script,
        info: { cwd, tabOnly: true, agent: { ...tabAgent, title: self.title, labels: self.labels } }, signal,
      });
      live();
      if (decision?.action === "rename-tab") {
        const name = decision.name;
        if (!validLeadTabName(name)) {
          return out("error", { error: "decision script returned an invalid lead tab title" });
        }
        if (isDryRun(env)) {
          tabOutcome = out("would-rename-tab", { name });
        } else {
          try {
            const rename = await tabRenameCommand(tabHandle, { signal, env, exec: deps.exec });
            const latest = (await tabHandle.refresh())?.agent;
            live();
            if (latest && latest.title === self.title && latest.workspaceId === wid &&
                !latest.archivedAt && !latest.background &&
                (latest.parentAgentId ?? null) === (self.parentAgentId ?? null) &&
                JSON.stringify(latest.labels ?? {}) === JSON.stringify(self.labels ?? {})) {
              await rename(name);
              live();
              tabOutcome = out("renamed-tab", { name });
            }
          } catch (err) {
            live();
            tabOutcome = out("tab-rename-error", { error: errText(err) });
          }
        }
      }
    }
    if (settled.has(wid)) return tabOutcome ?? out("skip", { reason: "window settled" });
    // First-agent check before the title check: a joiner's event must not settle a prompt-titled window its first agent has yet to name.
    const listed = await paseo.agents.list({});
    live();
    const inWindow = (listed?.entries ?? []).filter((e) => entryAgent(e)?.workspaceId === wid);
    if (!isFirstAgent({ ...self, id: agent.id }, inWindow)) return out("skip", { reason: "not the window's first agent" });
    const info = {
      cwd,
      windowTitle: ws.title ?? null,
      titleSource: ws.titleSource,
      firstAgent: true,
      background: false,
      agent: tabAgent,
    };
    const decision = await run({ python: deps.python ?? env.ADE_PYTHON ?? "python3", script, info, ...(signal ? { signal } : {}) });
    live();
    const rename = decision?.action === "rename";
    const pin = decision?.pin === true;
    if (!rename && !pin) {
      if (decision?.retry !== true) remember(settled, wid);
      return out("skip", { reason: decision?.reason ?? "no decision" });
    }
    if (rename && !validName(decision.name)) return out("error", { error: `decision script returned an invalid name: ${JSON.stringify(decision.name)?.slice(0, 120)}` });
    if (isDryRun(env)) return out(rename ? "would-rename" : "would-pin", { name: decision.name, kind: decision.kind, pin });
    const again = await handle.refresh();
    live();
    if (!again || again.archivingAt || again.archivedAt || again.background) {
      return out("skip", { reason: "window is no longer active" });
    }
    if (pin && !again.pinnedAt) {
      await handle.setPinned(true);
      live();
    }
    const latest = pin ? await handle.refresh() : again;
    live();
    if (!rename || !latest || latest.archivingAt || latest.archivedAt || latest.background ||
        !isDefaultTitle(latest.title, latest.titleSource)) {
      remember(settled, wid);
      return out("skip", { reason: decision.reason ?? "window was named while deciding" });
    }
    try {
      await handle.setTitle(decision.name, undefined, { titleSource: "automation" });
    } catch (err) {
      if (err?.code !== "title_locked" && err?.errorCode !== "title_locked") throw err;
      remember(settled, wid);
      return out("skip", { reason: "title_locked" });
    }
    remember(settled, wid);
    return out("renamed", { name: decision.name, kind: decision.kind });
  } catch (err) {
    if (signal?.aborted) return out("skip", { reason: "aborted (handler budget spent or hook cancelled)" });
    return out("error", { error: errText(err) });
  }
}

/** Defence in depth on the decision script's output: a string in the scheme, within the window-name limit. */
export function validName(name) {
  return typeof name === "string" && [...name].length <= NAME_MAX && !/[\p{Cc}\p{Cf}\p{Cs}\p{Co}]/u.test(name) && SCHEME_NAME.test(name);
}

function remember(settled, wid) {
  if (settled.size >= SETTLED_MAX) settled.delete(settled.values().next().value);
  settled.add(wid);
}

export const HANDLER_BUDGET_MS = 25_000; // under Paseo's 30 s notification timeout (REQUEST_TIMEOUT_MS)

/** Race `promise` against `ms`; on expiry abort `controller` (so the abandoned run stops) and reject. */
function withTimeout(promise, ms, controller) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new Error(`ade-window-name handler exceeded ${ms} ms`));
    }, ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/**
 * Register both hooks. One event per window at a time: while one is in flight for a window, another event for it is dropped (a
 * later `turn.after` comes anyway), so nothing queues behind Paseo's 30 s notification timeout. Each run has its own
 * AbortController, aborted when the run exceeds its budget (`timeoutMs`, default 25 s) or Paseo cancels the hook
 * (`context.signal`): the python child is killed and the run writes nothing more, so the slot it frees is really free.
 *
 * @param {{ addHook: (name: string, handler: Function) => () => void }} server
 * @param {Parameters<typeof handleAgentEvent>[2] & { timeoutMs?: number, managed?: boolean }} [deps]
 */
export function registerAdeWindowNameHooks(server, deps = {}) {
  if (deps.managed) {
    const { root } = bindSnapshot(deps.pluginRoot, "ade-window-name",
      ["bin/ade_ws_autoname.py", "bin/ade_ws_names.py"], deps.env ?? process.env);
    deps = { ...deps, env: { ...(deps.env ?? process.env), ADE_WS_AUTONAME_PY: join(root, "bin/ade_ws_autoname.py") } };
  }
  const settled = deps.settled ?? new Set();
  const pluginRoot = deps.pluginRoot ?? resolvePluginRoot({ metaUrl: import.meta?.url });
  const log = deps.log ?? ((line) => console.error(line));
  const budget = deps.timeoutMs ?? HANDLER_BUDGET_MS;
  const inFlight = new Set();
  const handler = async ({ agent }, context) => {
    const key = agent?.workspaceId ?? "";
    if (inFlight.has(key)) return;
    inFlight.add(key);
    const controller = new AbortController();
    const outer = context?.signal;
    const onAbort = () => controller.abort();
    if (outer?.aborted) controller.abort();
    else outer?.addEventListener?.("abort", onAbort, { once: true });
    try {
      await withTimeout(handleAgentEvent(agent, context, { ...deps, pluginRoot, settled, signal: controller.signal }), budget, controller);
    } catch (err) {
      log(`ade-window-name ${JSON.stringify({ hook: "window-name", agent: agent?.id, outcome: "error", error: errText(err) })}`);
    } finally {
      outer?.removeEventListener?.("abort", onAbort);
      inFlight.delete(key);
    }
  };
  const offs = ["agent.create.after", "agent.turn.after"].map((name) => server.addHook(name, handler));
  offs.push(server.addHook("agent.open.before", (event, context) => guardWatchLaunch(event, context)));
  return () => offs.forEach((off) => off());
}
