import { bindSnapshot } from "./snapshot-binding.mjs";
import { spawn as nodeSpawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { userInfo } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  appendObserveLog,
  buildAdeClaimsBindOwnerArgv,
  buildAdeClaimsRebindOwnerArgv,
  classifyOwnerAgent,
  buildObserveEntry,
  buildAdeClaimsReleaseArgv,
  buildAdeGitGuardInstallArgv,
  claimAllowsAgent,
  formatObserveLine,
  mergeOpenBeforeEnv,
  parseAgentCreateAfterAgent,
  parseAgentOpenBeforeRequest,
  parseClaimPointer,
  parseWorkspaceArchivePayload,
  parseWorktreePayload,
  planWorktreeClaimCreate,
  resolveAdeClaimsScript,
  resolveClaimForCwd,
  resolveClaimMode,
  resolveTrustedAdeClaimsScript,
  resolveTrustedAdeGitGuard,
  resolveTrustedAgentBinDir,
} from "./claim-lib.mjs";

/**
 * Reviewed plugin directory (never the agent's worktree), and where it came from.
 *
 * Paseo bundles `index.server.ts` to CommonJS and `eval`s it (daemon `compiler-build.js` format "cjs",
 * `bundle-evaluator.js`), and never tells the plugin its own directory; so in the daemon `import.meta.url`
 * is undefined and `fileURLToPath(undefined)` threw at load ("The "path" argument must be of type string
 * or an instance of URL. Received undefined", #638 D2). Order: (1) a real `file:` URL (plain Node ESM, the
 * tests); (2) Paseo's own install record, `<home>/.paseo/config.json` `plugins["ade-claim"].path` (the
 * directory the code was compiled from; absolute, own-user file); (3) the shared checkout
 * `<home>/src/djbclark-ade/plugins/ade-claim`. `<home>` is the account's home directory, never `$HOME`
 * (an env value must not redirect where trusted helpers are looked up; same rule as the mode file).
 * `ADE_CLAIMS_PY`, `ADE_GIT_GUARD` and `ADE_AGENT_BIN` still override each tool.
 *
 * @param {{ metaUrl?: unknown, home?: string }} [opts]
 * @returns {{ root: string, source: "file-url" | "paseo-install-record" | "home-fallback" }}
 */
export function resolvePluginRoot({ metaUrl, home = userInfo().homedir } = {}) {
  if (typeof metaUrl === "string" && metaUrl.startsWith("file:")) {
    return { root: join(dirname(fileURLToPath(metaUrl)), ".."), source: "file-url" };
  }
  try {
    const raw = readFileSync(join(home, ".paseo", "config.json"), "utf8");
    const path = JSON.parse(raw)?.plugins?.["ade-claim"]?.path;
    if (typeof path === "string" && path.startsWith("/")) {
      return { root: path, source: "paseo-install-record" };
    }
  } catch {
    // no readable install record: fall through to the shared checkout
  }
  return { root: join(home, "src", "djbclark-ade", "plugins", "ade-claim"), source: "home-fallback" };
}

// Legacy resolution is lazy; module evaluation never reads registration.

/** Per-process cap for a plugin subprocess; Paseo rejects a hook RPC after 10 s (REQUEST_TIMEOUT_MS). */
export const SPAWN_TIMEOUT_MS = 4000;
/** agent.open.before spends at most this on the claim lookup, well under Paseo's 10 s hook budget. */
export const OPEN_BEFORE_DEADLINE_MS = 5000;
/** A registry read is reused for this long (and shared while in flight) by concurrent lookups. */
export const REGISTRY_TTL_MS = 2000;

/** Cap on a subprocess's collected stdout and stderr, each; past it the process group is killed. */
export const SPAWN_MAX_BUFFER = 16 * 1024 * 1024;

/**
 * Production spawner: non-blocking (a synchronous spawn would stall the one plugin process that serves
 * every hook), with a per-process timeout. The child runs in its own process group (`detached`) so a
 * timeout or an output overflow kills the whole group with SIGKILL: a wrapper script (`ade-git-guard` is
 * bash running python3 as a child) would otherwise leave a grandchild holding the pipes open. Resolves on
 * `close`, never rejects, with the `{status, stdout, stderr}` shape of spawnSync; a timeout or an overflow
 * gives status null and a message in stderr. Stdin is ignored.
 *
 * @param {string} cmd
 * @param {string[]} args
 * @param {{ timeoutMs?: number, maxBuffer?: number }} [opts]
 * @returns {Promise<{ status: number | null, stdout: string, stderr: string }>}
 */
export function spawnAsync(cmd, args, opts = {}) {
  const timeoutMs = opts.timeoutMs ?? SPAWN_TIMEOUT_MS;
  const maxBuffer = opts.maxBuffer ?? SPAWN_MAX_BUFFER;
  return new Promise((resolve) => {
    let settled = false;
    let timer;
    const done = (r) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(r);
    };
    try {
      const child = nodeSpawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], detached: true });
      /** @type {Buffer[]} */ const out = [];
      /** @type {Buffer[]} */ const err = [];
      let outBytes = 0;
      let errBytes = 0;
      /** @type {string | null} */
      let killedFor = null;
      const killGroup = (why) => {
        if (killedFor) return;
        killedFor = why;
        try {
          if (typeof child.pid === "number") process.kill(-child.pid, "SIGKILL");
          else child.kill("SIGKILL");
        } catch {
          try { child.kill("SIGKILL"); } catch { /* already gone */ }
        }
      };
      timer = setTimeout(() => killGroup(`${cmd} timed out after ${timeoutMs}ms`), timeoutMs);
      child.stdout.on("data", (b) => {
        outBytes += b.length;
        if (outBytes > maxBuffer) return killGroup(`${cmd} output exceeded ${maxBuffer} bytes`);
        out.push(b);
      });
      child.stderr.on("data", (b) => {
        errBytes += b.length;
        if (errBytes > maxBuffer) return killGroup(`${cmd} output exceeded ${maxBuffer} bytes`);
        err.push(b);
      });
      child.on("error", (e) => done({ status: null, stdout: "", stderr: errText(e) }));
      child.on("close", (code) => {
        const stdout = Buffer.concat(out).toString("utf8");
        const stderr = Buffer.concat(err).toString("utf8");
        if (killedFor) return done({ status: null, stdout, stderr: killedFor });
        done({ status: typeof code === "number" ? code : null, stdout, stderr });
      });
    } catch (e) {
      done({ status: null, stdout: "", stderr: errText(e) });
    }
  });
}

/**
 * Coalesces `ade_claims.py list` reads: concurrent callers for one script share the in-flight promise and a
 * success is reused for `ttlMs`. Failures are never cached.
 *
 * @param {() => Date} now
 * @param {number} [ttlMs]
 * @returns {(script: string, load: () => Promise<any>) => Promise<any>}
 */
export function createRegistryReader(now, ttlMs = REGISTRY_TTL_MS) {
  /** @type {Map<string, { promise?: Promise<any>, value?: any, at?: number }>} */
  const entries = new Map();
  return (script, load) => {
    const hit = entries.get(script);
    if (hit?.promise) return hit.promise;
    if (hit?.value && now().getTime() - /** @type {number} */ (hit.at) < ttlMs) return Promise.resolve(hit.value);
    const entry = {};
    entry.promise = Promise.resolve().then(load).then(
      (value) => {
        entries.set(script, { value, at: now().getTime() });
        return value;
      },
      (err) => {
        entries.delete(script);
        throw err;
      },
    );
    entries.set(script, entry);
    return entry.promise;
  };
}

/** Install soft-fail codes (do not abort worktree.create.after). */
const INSTALL_SOFT_FAIL = new Set([73, 78]);

/**
 * Everything a hook touches outside its own arguments, so tests run offline: the daemon env, the state
 * dir (mode flag + observe JSONL), the process spawner and the clock. Production uses the defaults.
 *
 * @typedef {{
 *   managed?: boolean,
 *   env?: NodeJS.ProcessEnv | Record<string, string | undefined>,
 *   stateDir?: string,
 *   spawn?: (cmd: string, args: string[], opts?: object) => any,
 *   openBeforeDeadlineMs?: number,
 *   now?: () => Date,
 *   pluginRoot?: string,
 *   log?: (line: string) => void,
 * }} HookDeps
 */

/** @param {HookDeps} [deps] */
function hookContext(deps = {}) {
  let env = deps.env ?? process.env;
  let pluginRoot = deps.pluginRoot;
  if (deps.managed) {
    const { root } = bindSnapshot(pluginRoot, "ade-claim", [
      "bin/ade_claims.py", "bin/ade-git-guard", "libexec/agent-bin/git",
      "libexec/git-hooks/pre-push", "libexec/git-hooks/reference-transaction",
    ], env);
    // Internal exact bindings, constructed only after rejecting caller overrides.
    env = { ...env, ADE_CLAIMS_PY: join(root, "bin/ade_claims.py"),
      ADE_GIT_GUARD: join(root, "bin/ade-git-guard"), ADE_AGENT_BIN: join(root, "libexec/agent-bin") };
  } else pluginRoot ??= resolvePluginRoot({ metaUrl: import.meta?.url }).root;
  const now = deps.now ?? (() => new Date());
  return {
    env,
    stateDir: deps.stateDir,
    spawn: deps.spawn ?? spawnAsync,
    now,
    readRegistry: createRegistryReader(now),
    openBeforeDeadlineMs: deps.openBeforeDeadlineMs ?? OPEN_BEFORE_DEADLINE_MS,
    pluginRoot,
    log: deps.log ?? ((line) => console.error(line)),
  };
}

/** Mode for THIS call: env flag and state file are re-read every time (no daemon restart). */
function callMode(ctx) {
  return resolveClaimMode({ env: ctx.env, stateDir: ctx.stateDir });
}

/**
 * One line per hook call: stderr (plugin logs) plus the append-only JSONL for the D3 soak.
 * Never throws; `planned` is argv or an env delta, never the launch env or a secret.
 */
function record(ctx, m, hook, planned, ids, error) {
  const entry = buildObserveEntry({ hook, mode: m.mode, reason: m.reason, planned, ids, error, now: ctx.now() });
  ctx.log(formatObserveLine(entry));
  appendObserveLog(entry, { stateDir: ctx.stateDir });
}

class DeadlineError extends Error {}

/** Race `promise` against a timer; the loser's later rejection is swallowed by the race. */
function withDeadline(promise, ms, message) {
  let timer;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new DeadlineError(message)), ms);
  });
  return Promise.race([promise, deadline]).finally(() => clearTimeout(timer));
}

const errText = (err) => String(err instanceof Error ? err.message : err);

/** @param {string} cwd */
export async function gitRevParseHead(cwd, spawn = spawnAsync) {
  const r = await spawn("git", ["-C", cwd, "rev-parse", "HEAD"], { encoding: "utf8" });
  if (r.status !== 0 || !r.stdout?.trim()) {
    throw new Error(`git rev-parse HEAD failed in ${cwd}: ${r.stderr?.trim() || r.status}`);
  }
  return r.stdout.trim();
}

/** @param {string} cwd */
export async function gitRemoteOriginUrl(cwd, spawn = spawnAsync) {
  const r = await spawn(
    "git",
    ["-C", cwd, "config", "--get", "remote.origin.url"],
    { encoding: "utf8" },
  );
  if (r.status !== 0) return "";
  return (r.stdout || "").trim();
}

/** @param {string} cwd */
export async function gitRevParseGitDir(cwd, spawn = spawnAsync) {
  const r = await spawn("git", ["-C", cwd, "rev-parse", "--git-dir"], { encoding: "utf8" });
  if (r.status !== 0 || !r.stdout?.trim()) {
    throw new Error(`git rev-parse --git-dir failed in ${cwd}: ${r.stderr?.trim() || r.status}`);
  }
  const raw = r.stdout.trim();
  return raw.startsWith("/") ? raw : join(cwd, raw);
}

/**
 * Resolve the active claim for a workspace cwd.
 * Prefer the per-worktree pointer only when the registry confirms it is active
 * on this path; otherwise fall back to path match. Always reads the registry.
 *
 * @param {string} cwd
 * @param {string} script
 * @param {Function} [spawn]
 * @param {ReturnType<typeof createRegistryReader>} [readRegistry] coalescing reader (default: uncached)
 * @returns {Promise<{ id: string, path: string, owner?: Record<string, unknown> } | null>}
 */
export async function lookupClaimForCwd(cwd, script, spawn = spawnAsync, readRegistry = (_s, load) => load()) {
  let pointer = null;
  try {
    const gitDir = await gitRevParseGitDir(cwd, spawn);
    pointer = parseClaimPointer(readFileSync(join(gitDir, "ade-claim"), "utf8"));
  } catch {
    // Missing git dir / pointer / unreadable: registry-only.
  }
  const claims = await readRegistry(script, async () => {
    const run = await spawn("python3", [script, "list", "--json", "--state", "active"], { encoding: "utf8" });
    if (run.status !== 0) {
      const detail = (run.stderr || run.stdout || "").trim();
      throw new Error(`ade_claims.py list failed (exit ${run.status})${detail ? `: ${detail}` : ""}`);
    }
    try {
      return JSON.parse(run.stdout || "[]");
    } catch (err) {
      throw new Error(`ade_claims.py list --json was not JSON: ${err}`);
    }
  });
  return resolveClaimForCwd(claims, cwd, pointer);
}

/**
 * Run trusted ade-git-guard install on a new worktree. Soft-fails (logs) on
 * missing binary, 73/78, or other non-zero so a claim create is never rolled back.
 *
 * @param {string} worktreePath
 * @param {HookDeps} [deps]
 * @returns {Promise<string>} outcome for the log: "ok" | "skipped: …" | "failed (exit N)"
 */
export async function runTrustedAdeGitGuardInstall(worktreePath, deps = {}) {
  const ctx = hookContext(deps);
  let guard;
  try {
    guard = resolveTrustedAdeGitGuard(ctx.env, { pluginRoot: ctx.pluginRoot });
  } catch (err) {
    ctx.log(`ade-claim: skipping ade-git-guard install: ${err}`);
    return "skipped: no trusted ade-git-guard";
  }
  const { argv } = buildAdeGitGuardInstallArgv({ adeGitGuard: guard, worktreePath });
  const run = await ctx.spawn(guard, argv, { encoding: "utf8" });
  if (run.status === 0) return "ok";
  const detail = (run.stderr || run.stdout || "").trim();
  const soft = INSTALL_SOFT_FAIL.has(run.status ?? -1);
  ctx.log(
    `ade-claim: ade-git-guard install failed (exit ${run.status})${soft ? " (soft)" : ""}${detail ? `: ${detail}` : ""}`,
  );
  return `failed (exit ${run.status})${soft ? " (soft)" : ""}`;
}

/**
 * W2: claim the worktree (`ade_claims.py new --ttl`), then install ref hooks via trusted
 * ade-git-guard. In observe mode (see resolveClaimMode) it logs the planned argv and does nothing else,
 * and never throws: observing must not abort a worktree creation.
 *
 * @param {{ addHook: (name: string, handler: Function) => () => void }} server
 * @param {HookDeps} [deps]
 */
export function registerWorktreeClaimHook(server, deps = {}) {
  const ctx = hookContext(deps);
  return server.addHook("worktree.create.after", async ({ worktree }) => {
    const m = callMode(ctx);
    const observing = m.mode === "observe";
    /** @type {Record<string, unknown>} */
    let ids = {};
    try {
      const wt = parseWorktreePayload(worktree);
      ids = { worktree: wt.path, branch: wt.branch };
      const script = resolveAdeClaimsScript(wt, ctx.env, { pluginRoot: ctx.pluginRoot });
      const baseSha = await gitRevParseHead(wt.path, ctx.spawn);
      const repoOrigin = await gitRemoteOriginUrl(wt.path, ctx.spawn);
      const plan = planWorktreeClaimCreate(wt, {
        adeClaimsScript: script,
        baseSha,
        repoOrigin,
        env: ctx.env,
      });
      let guard = null;
      try {
        guard = resolveTrustedAdeGitGuard(ctx.env, { pluginRoot: ctx.pluginRoot });
      } catch { /* install is soft-skipped without a trusted guard */ }
      const planned = {
        argv: [plan.python, script, ...plan.argv],
        ttlHours: plan.ttlHours,
        // oxlint-disable-next-line unicorn/no-thenable -- `then` is a plain data field of the planned record, never awaited
        then: guard ? [guard, "install", wt.path] : null,
      };
      if (observing) {
        record(ctx, m, "worktree.create.after", planned, ids);
        return;
      }
      const run = await ctx.spawn(plan.python, [script, ...plan.argv], { encoding: "utf8" });
      if (run.status !== 0) {
        const detail = (run.stderr || run.stdout || "").trim();
        throw new Error(`ade_claims.py new failed (exit ${run.status})${detail ? `: ${detail}` : ""}`);
      }
      const install = await runTrustedAdeGitGuardInstall(wt.path, deps);
      record(ctx, m, "worktree.create.after", { ...planned, install }, ids);
    } catch (err) {
      record(ctx, m, "worktree.create.after", null, ids, errText(err));
      if (observing) return;
      throw err;
    }
  });
}

/**
 * W2 follow-up: mark the workspace claim released on archive (teardown follows).
 * Notification hook: never throw.
 *
 * @param {{ addHook: (name: string, handler: Function) => () => void }} server
 * @param {HookDeps} [deps]
 */
export function registerWorkspaceArchiveReleaseHook(server, deps = {}) {
  const ctx = hookContext(deps);
  const hook = "workspace.archive.after";
  return server.addHook(hook, async ({ workspace }) => {
    const m = callMode(ctx);
    /** @type {Record<string, unknown>} */
    let ids = {};
    let parsed;
    try {
      parsed = parseWorkspaceArchivePayload(workspace);
      ids = { workspace: parsed.id, cwd: parsed.cwd };
    } catch (err) {
      record(ctx, m, hook, null, ids, errText(err));
      return;
    }
    let script;
    try {
      script = resolveTrustedAdeClaimsScript(ctx.env, { pluginRoot: ctx.pluginRoot });
    } catch (err) {
      record(ctx, m, hook, null, ids, `skipping release: ${errText(err)}`);
      return;
    }
    let claim;
    try {
      // Mutating hook: always a fresh, uncached registry read (a coalesced result may predate a bind).
      claim = await lookupClaimForCwd(parsed.cwd, script, ctx.spawn);
    } catch (err) {
      record(ctx, m, hook, null, ids, `claim lookup failed: ${errText(err)}`);
      return;
    }
    if (!claim) {
      record(ctx, m, hook, { action: "none", why: "no active claim for cwd" }, ids);
      return;
    }
    const { python, argv } = buildAdeClaimsReleaseArgv({ adeClaimsScript: script, claimId: claim.id });
    const planned = { argv: [python, script, ...argv] };
    ids = { ...ids, claim: claim.id };
    if (m.mode === "observe") {
      record(ctx, m, hook, planned, ids);
      return;
    }
    const run = await ctx.spawn(python, [script, ...argv], { encoding: "utf8" });
    if (run.status !== 0) {
      const detail = (run.stderr || run.stdout || "").trim();
      record(ctx, m, hook, planned, ids,
        `release failed (exit ${run.status})${detail ? `: ${detail}` : ""}`);
      return;
    }
    record(ctx, m, hook, planned, ids);
  });
}

/**
 * W3+W4: on every open (create's first launch and resumes):
 * - export ADE_CLAIM_ID when a claim exists for cwd
 * - put trusted libexec/agent-bin first on PATH (git → ade-git-guard)
 * agent.create.after cannot change env (Paseo notification); open.before can.
 * Observe mode: lookups still run (read-only), the planned env delta is logged, and the request is
 * returned untouched (undefined) — no ADE_CLAIM_ID, no PATH change, never throws.
 *
 * @param {{ addHook: (name: string, handler: Function) => () => void }} server
 * @param {HookDeps} [deps]
 */
export function registerAgentClaimEnvHook(server, deps = {}) {
  const ctx = hookContext(deps);
  const hook = "agent.open.before";
  return server.addHook(hook, async ({ request }) => {
    const m = callMode(ctx);
    const observing = m.mode === "observe";
    /** @type {Record<string, unknown>} */
    let ids = {};
    let parsed;
    try {
      parsed = parseAgentOpenBeforeRequest(request);
      ids = { agent: parsed.agentId, cwd: parsed.cwd };
    } catch (err) {
      record(ctx, m, hook, null, ids, errText(err));
      if (observing) return undefined;
      throw err;
    }
    let agentBinDir = null;
    try {
      agentBinDir = resolveTrustedAgentBinDir(ctx.env, { pluginRoot: ctx.pluginRoot });
    } catch {
      // PATH shim optional when ADE_AGENT_BIN unset and plugin is not beside a checkout.
    }
    let claimId = null;
    let lookupError;
    try {
      const script = resolveTrustedAdeClaimsScript(ctx.env, { pluginRoot: ctx.pluginRoot });
      // The coalesced/TTL read serves the common no-claim (or foreign-owner) outcome. An outcome that would
      // EXPORT ADE_CLAIM_ID is never decided from cached data: another agent may have been bound since that
      // read, and the claim id doubles as an owner key in ade_claims.py. It is confirmed by a read that starts
      // inside this call (uncoalesced, uncached). Both reads share the one deadline.
      claimId = await withDeadline(
        (async () => {
          const claim = await lookupClaimForCwd(parsed.cwd, script, ctx.spawn, ctx.readRegistry);
          if (!claim || !claimAllowsAgent(claim, parsed.agentId)) return null;
          const confirm = await lookupClaimForCwd(parsed.cwd, script, ctx.spawn);
          return confirm && confirm.id === claim.id && claimAllowsAgent(confirm, parsed.agentId)
            ? confirm.id : null;
        })(),
        ctx.openBeforeDeadlineMs,
        `claim lookup timed out after ${ctx.openBeforeDeadlineMs}ms`,
      );
      // Foreign/missing claim: still may prepend PATH; never export ADE_CLAIM_ID.
    } catch (err) {
      // No claim / unreadable registry / deadline: still may prepend PATH. Only a deadline is recorded.
      if (err instanceof DeadlineError) lookupError = errText(err);
    }
    const env = mergeOpenBeforeEnv(parsed.env, {
      claimId,
      agentBinDir,
      fallbackPath: ctx.env.PATH,
    });
    // Env delta only: names, plus the two values this plugin itself sets. Never the launch env.
    const planned = {
      wouldChange: Boolean(env),
      ADE_CLAIM_ID: claimId ? { set: claimId }
        : (Object.prototype.hasOwnProperty.call(parsed.env, "ADE_CLAIM_ID") ? "clear" : "unchanged"),
      PATH: agentBinDir ? { prepend: agentBinDir } : "unchanged",
    };
    record(ctx, m, hook, planned, claimId ? { ...ids, claim: claimId } : ids, lookupError);
    if (observing || !env) return undefined;
    return { ...request, env };
  });
}

/**
 * Q4 (operator ruling 2026-11-20): an active claim whose owner agent is archived (or gone) passes to the next
 * agent created in its workspace, so a reused workspace whose every agent was archived does not leave the new agent
 * without a write identity (agent.open.before ran before the rebind, so a Claude-provider agent has no ADE_CLAIM_ID on its first launch; ade_claims.is_mine accepts its PASEO_AGENT_ID as owner.record of this claim shape instead, M1). Fails closed: the owner must be PROVEN archived or gone by one
 * SDK lookup (`classifyOwnerAgent`); a live owner, a failed lookup and any odd answer leave the claim
 * alone. The swap is `ade_claims.py rebind-owner`, a compare-and-swap on the exact owner that was inspected, on an
 * ACTIVE claim only (a released or expired claim is never revived). No handoff record is read, so nothing stale
 * can be replayed (queue Carried 58 a). One log line per call: observe logs the planned argv, enforce the argv and
 * the outcome.
 *
 * @param {ReturnType<typeof hookContext>} ctx
 * @param {{ mode: string, reason?: string }} m
 * @param {string} hook
 * @param {import("@getpaseo/plugin/server").PluginHookContext | undefined} context
 * @param {{ claim: { id: string, owner?: Record<string, unknown> }, parsed: { id: string, cwd: string },
 *           script: string, ids: Record<string, unknown> }} a
 */
async function rebindArchivedOwner(ctx, m, hook, context, { claim, parsed, script, ids }) {
  const owner = claim.owner && typeof claim.owner === "object" ? claim.owner : {};
  const oldOwner = typeof owner.agent === "string" ? owner.agent.trim() : "";
  const baseIds = { ...ids, claim: claim.id, workspace: parsed.cwd };
  // Only the shape `bind-owner` writes for a Paseo agent is ours to take: owner.agent === owner.record and no
  // owner.session. A harness label (`codex`, `pi`, ... with the real identity in owner.session) is never a Paseo
  // agent id: Paseo answers AGENT_NOT_FOUND for it while the owner may be live (adversary H1).
  const ownerRecord = typeof owner.record === "string" ? owner.record.trim() : "";
  const ownerSession = typeof owner.session === "string" ? owner.session.trim() : "";
  if (!oldOwner || ownerRecord !== oldOwner || ownerSession) {
    record(ctx, m, hook, { action: "none", why: "claim owned by another agent" }, baseIds);
    return;
  }
  let state = "unknown";
  try {
    if (!context?.signal?.aborted) {
      const result = await context?.paseo?.agents.ref(oldOwner).refresh();
      if (!context?.signal?.aborted) state = classifyOwnerAgent(oldOwner, result);
    }
  } catch {
    // SDK errors (including denied and ambiguous lookups) prove nothing about the owner.
  }
  if (state === "live") {
    record(ctx, m, hook, { action: "none", why: "claim owned by another agent" }, baseIds);
    return;
  }
  if (state === "unknown") {
    record(ctx, m, hook, { action: "none", why: "owner state unknown, not rebinding" }, baseIds,
      `owner lookup failed for ${oldOwner}: no rebind`);
    return;
  }
  let built;
  try {
    built = buildAdeClaimsRebindOwnerArgv({
      adeClaimsScript: script, claimId: claim.id, fromAgent: oldOwner, ownerAgent: parsed.id, ownerState: state,
    });
  } catch (err) {
    record(ctx, m, hook, null, baseIds, `rebind-owner argv: ${errText(err)}`);
    return;
  }
  const planned = {
    action: "rebind-owner",
    owner_state: state,
    from: oldOwner,
    to: parsed.id,
    claim: claim.id,
    workspace: parsed.cwd,
    argv: [built.python, built.script, ...built.argv],
  };
  const idsRebind = { ...baseIds, from: oldOwner };
  if (m.mode === "observe") {
    record(ctx, m, hook, planned, idsRebind);
    return;
  }
  const run = await ctx.spawn(built.python, [built.script, ...built.argv], { encoding: "utf8" });
  if (run.status !== 0) {
    const detail = (run.stderr || run.stdout || "").trim();
    record(ctx, m, hook, planned, idsRebind, `rebind-owner failed (exit ${run.status})${detail ? `: ${detail}` : ""}`);
    return;
  }
  record(ctx, m, hook, planned, idsRebind);
}

/**
 * W3: bind owner.agent (and owner.record) once the agent id exists.
 * Observe mode logs the planned bind-owner argv and does not write the registry.
 *
 * @param {{ addHook: (name: string, handler: Function) => () => void }} server
 * @param {HookDeps} [deps]
 */
export function registerAgentClaimOwnerHook(server, deps = {}) {
  const ctx = hookContext(deps);
  const hook = "agent.create.after";
  return server.addHook(hook, async ({ agent }, context) => {
    const m = callMode(ctx);
    /** @type {Record<string, unknown>} */
    let ids = {};
    let parsed;
    try {
      parsed = parseAgentCreateAfterAgent(agent);
      ids = { agent: parsed.id, cwd: parsed.cwd };
    } catch (err) {
      record(ctx, m, hook, null, ids, errText(err));
      if (m.mode === "observe") return;
      throw err;
    }
    let script;
    try {
      script = resolveTrustedAdeClaimsScript(ctx.env, { pluginRoot: ctx.pluginRoot });
    } catch (err) {
      record(ctx, m, hook, null, ids, `no trusted ade_claims.py: ${errText(err)}`);
      return;
    }
    let claim;
    try {
      // Mutating hook: always a fresh, uncached registry read (a coalesced result may predate a bind).
      claim = await lookupClaimForCwd(parsed.cwd, script, ctx.spawn);
    } catch (err) {
      record(ctx, m, hook, null, ids, `claim lookup failed: ${errText(err)}`);
      return;
    }
    if (!claim) {
      record(ctx, m, hook, { action: "none", why: "no active claim for cwd" }, ids);
      return;
    }
    if (!claimAllowsAgent(claim, parsed.id)) {
      // Another agent owns it: never overwrite a live owner; an archived or gone owner is rebound (Q4).
      await rebindArchivedOwner(ctx, m, hook, context, { claim, parsed, script, ids });
      return;
    }
    const { python, argv } = buildAdeClaimsBindOwnerArgv({
      adeClaimsScript: script,
      claimId: claim.id,
      ownerAgent: parsed.id,
      ownerRecord: parsed.id,
    });
    const planned = { argv: [python, script, ...argv] };
    ids = { ...ids, claim: claim.id };
    if (m.mode === "observe") {
      record(ctx, m, hook, planned, ids);
      return;
    }
    const run = await ctx.spawn(python, [script, ...argv], { encoding: "utf8" });
    if (run.status !== 0) {
      const detail = (run.stderr || run.stdout || "").trim();
      // Notification hook: log only so a bind miss never aborts creation (already finished).
      record(ctx, m, hook, planned, ids,
        `bind-owner failed (exit ${run.status})${detail ? `: ${detail}` : ""}`);
      return;
    }
    record(ctx, m, hook, planned, ids);
  });
}

/**
 * Register W2 + W2-follow-up + W3 + W4 hooks; returns a disposer that removes all of them.
 *
 * @param {{ addHook: (name: string, handler: Function) => () => void }} server
 * @param {HookDeps} [deps]
 */
export function registerAdeClaimHooks(server, deps = {}) {
  // Validate explicit context before registering even notification/observe hooks.
  hookContext(deps);
  const removeWt = registerWorktreeClaimHook(server, deps);
  const removeArchive = registerWorkspaceArchiveReleaseHook(server, deps);
  const removeEnv = registerAgentClaimEnvHook(server, deps);
  const removeOwner = registerAgentClaimOwnerHook(server, deps);
  return () => {
    removeWt();
    removeArchive();
    removeEnv();
    removeOwner();
  };
}
