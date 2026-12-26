import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { homedir } from "node:os";
import { dirname, join, delimiter, isAbsolute } from "node:path";
import { closeSync, constants, existsSync, fstatSync, lstatSync, openSync, readFileSync, realpathSync, statSync } from "node:fs";
import net from "node:net";
import { execFileSync, spawn } from "node:child_process";
import { resolveRuntimePaths } from "./runtime-paths.mjs";

const BACKOFF_MS = [1000, 2000, 5000, 15000, 30000];
const ALLOWED_ENV = new Set([
  "PATH", "HOME", "XDG_CONFIG_HOME", "LANG", "LC_ALL", "LC_CTYPE",
  "TMPDIR", "TMP", "TEMP", "ADE_NATS_URL", "ADE_COORD_CONFIG",
  "ADE_COORD_NODE", "ADE_COORD_ENROLLMENT_MARKER", "ADE_STATE_DIR",
  "ADE_COORD_METRICS", "PASEO_HOME", "PASEO_DAEMON_HOME",
]);
const HOOK_SAFE_TOKEN_RE = /^[A-Za-z0-9_-]{1,128}$/;
export const COORD_REQUIRED_PACKAGES = Object.freeze([
  "@nats-io/jetstream",
  "@nats-io/nats-core",
  "@nats-io/obj",
  "@nats-io/transport-node",
]);
const STDERR_SNIPPET_BYTES = 4096;
const SAFE_PACKAGE_RE = /^@?[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)?$/;

export function missingCoordDeps(stderrText, runtimeRoot, { checkFilesystem = true, hasFile = existsSync } = {}) {
  if (typeof stderrText === "string" && stderrText) {
    const match = stderrText.match(/Cannot find package ['"]([^'"]+)['"]/);
    if (match && stderrText.includes("ERR_MODULE_NOT_FOUND") && SAFE_PACKAGE_RE.test(match[1])) {
      return [match[1]];
    }
  }
  if (checkFilesystem && typeof runtimeRoot === "string" && runtimeRoot) {
    return COORD_REQUIRED_PACKAGES.filter(
      pkg => !hasFile(join(runtimeRoot, "lib/ade-coord/node_modules", pkg, "package.json")),
    );
  }
  return [];
}

export function formatMissingDepsLog(missingPackages, runtimeRoot) {
  const pkgs = missingPackages.join(", ");
  const safeRoot = String(runtimeRoot ?? "").replace(/[\r\n]+/g, " ");
  const nmPath = join(safeRoot, "lib/ade-coord/node_modules");
  return `ade-coord: CoordDaemon cannot start because runtime dependencies are missing (${pkgs} absent under ${nmPath}); install the ade-coord-runtime artifact with bin/ade-coord-install, point Paseo at ~/.local/share/djbclark-ade/coord/current/plugins/ade-coord (bin/ade-paseo-plugins reconcile), and reload ade-coord — do not run npm install in a shared checkout`;
}

function configuration() {
  let file = process.env.ADE_COORD_CONFIG;
  if (!file) {
    try {
      file = JSON.parse(readFileSync(process.env.ADE_COORD_ENROLLMENT_MARKER || join(homedir(), ".local/state/ade-coord/enrollment.json"), "utf8")).config;
    } catch (error) {
      if (error.code === "ENOENT") return null;
      throw new Error("ADE enrollment marker unavailable");
    }
  }
  let cfg;
  try {
    cfg = { ...JSON.parse(readFileSync(file, "utf8")), _adeConfigPath: file };
  } catch {
    throw new Error("ADE enrollment unavailable");
  }
  if (!cfg.state_dir) return cfg;
  const uid = process.getuid?.();
  try {
    const dst = lstatSync(cfg.state_dir);
    if (dst.isSymbolicLink() || !dst.isDirectory() || (dst.mode & 0o022) !== 0 || (uid !== undefined && dst.uid !== uid)) {
      throw new Error("Untrusted state directory");
    }
  } catch (err) {
    if (err.code !== "ENOENT") throw err instanceof Error ? err : new Error("Untrusted state directory");
  }
  const regPath = join(cfg.state_dir, "enrolled_registry.json");
  let reg;
  try {
    const fd = openSync(regPath, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      const fst = fstatSync(fd);
      if (!fst.isFile() || (fst.mode & 0o022) !== 0 || (uid !== undefined && fst.uid !== 0 && fst.uid !== uid)) {
        throw new Error("Untrusted enrolled registry file");
      }
      reg = JSON.parse(readFileSync(fd, "utf8"));
    } finally {
      closeSync(fd);
    }
  } catch (err) {
    if (err?.code === "ENOENT") return cfg;
    throw err?.message?.startsWith("Untrusted") ? err : new Error("Invalid enrolled registry");
  }
  const isPlain = v => Boolean(v && typeof v === "object" && !Array.isArray(v));
  if (!isPlain(reg) || reg.version !== 1 || reg.generation !== cfg.generation ||
      !isPlain(reg.roles) || !isPlain(reg.aliases) || !isPlain(reg.assignments) || !isPlain(reg.claims)) {
    throw new Error("Invalid enrolled registry");
  }
  const roles = { ...cfg.roles };
  for (const [roleId, rMeta] of Object.entries(reg.roles)) {
    if (!HOOK_SAFE_TOKEN_RE.test(roleId) || !isPlain(rMeta)) throw new Error("Invalid enrolled registry role");
    if (Object.hasOwn(cfg.roles ?? {}, roleId)) {
      const stRole = cfg.roles[roleId];
      const mergedRole = { ...rMeta, ...stRole };
      if (rMeta.owner) mergedRole.owner = rMeta.owner;
      if (typeof rMeta.state === "string") mergedRole.state = rMeta.state;
      if (rMeta.ownership_epoch !== undefined) mergedRole.ownership_epoch = rMeta.ownership_epoch;
      roles[roleId] = mergedRole;
    } else {
      roles[roleId] = { ...rMeta };
    }
  }
  const aliases = { ...cfg.aliases };
  for (const [agentId, roleId] of Object.entries(reg.aliases)) {
    if (!HOOK_SAFE_TOKEN_RE.test(agentId) || !HOOK_SAFE_TOKEN_RE.test(String(roleId))) throw new Error("Invalid enrolled alias");
    if (Object.hasOwn(cfg.aliases ?? {}, agentId) && cfg.aliases[agentId] !== roleId) {
      throw new Error("Conflicting enrolled alias");
    }
    aliases[agentId] = roleId;
  }
  const assignments = { ...cfg.assignments };
  for (const [workerId, aMeta] of Object.entries(reg.assignments)) {
    if (!HOOK_SAFE_TOKEN_RE.test(workerId) || !isPlain(aMeta) || !HOOK_SAFE_TOKEN_RE.test(String(aMeta.recipient_role)) || !HOOK_SAFE_TOKEN_RE.test(String(aMeta.message_id))) {
      throw new Error("Invalid enrolled assignment");
    }
    const stA = cfg.assignments?.[workerId];
    if (stA && (stA.recipient_role !== aMeta.recipient_role || (stA.message_id && stA.message_id !== aMeta.message_id))) {
      throw new Error("Conflicting enrolled assignment");
    }
    assignments[workerId] = { ...aMeta };
  }
  const claims = { ...cfg.claims };
  for (const [claimId, cMeta] of Object.entries(reg.claims)) {
    if (!HOOK_SAFE_TOKEN_RE.test(claimId) || !isPlain(cMeta) || !HOOK_SAFE_TOKEN_RE.test(String(cMeta.role_id)) ||
        !Array.isArray(cMeta.resources) || !cMeta.resources.every(p => typeof p === "string" && isAbsolute(p) && !p.includes("\0"))) {
      throw new Error("Invalid enrolled claim");
    }
    if (Object.hasOwn(cfg.claims ?? {}, claimId) && cfg.claims[claimId].role_id !== cMeta.role_id) {
      throw new Error("Conflicting enrolled claim");
    }
    const claimOwner = cMeta.owner ?? roles[cMeta.role_id]?.owner;
    if (claimOwner && cfg.identity && (claimOwner.host !== cfg.identity.host || claimOwner.server !== cfg.identity.server)) {
      continue;
    }
    claims[claimId] = { ...cMeta };
  }
  return { ...cfg, roles, aliases, assignments, claims };
}

function admissionMarker(cfg, role) {
  if (!cfg.state_dir) throw new Error("Enrolled admission state directory required");
  const path = join(cfg.state_dir, "admission-" + createHash("sha256").update(role).digest("hex") + ".json");
  try {
    const value = JSON.parse(readFileSync(path, "utf8"));
    if (value.role_id !== role || typeof value.generation !== "string" || !value.owner ||
        (!Number.isSafeInteger(value.ownership_epoch) || value.ownership_epoch < 1) ||
        !["host", "server", "agent"].every(key => typeof value.owner[key] === "string" && value.owner[key]) ||
        !["draining", "retired"].includes(value.state)) {
      throw new Error();
    }
    return value;
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw new Error("Enrolled admission marker unavailable");
  }
}

function assertAdmission(marker, current) {
  if (marker && marker.generation === current.record.generation &&
      marker.ownership_epoch === current.record.ownership_epoch &&
      isDeepStrictEqual(marker.owner, current.record.owner)) {
    throw new Error("Enrolled role admission is draining or retired");
  }
}

function verifyTrustedExecutable(candidate, realpathFn, statFn) {
  const real = realpathFn(candidate);
  const st = statFn(real);
  const uid = process.getuid?.();
  if (!st.isFile() || (st.mode & 0o022) !== 0 || (st.mode & 0o111) === 0 || (uid !== undefined && st.uid !== 0 && st.uid !== uid)) {
    throw new Error("Pinned Node interpreter untrusted");
  }
  return real;
}

const STANDALONE_NODE_PATHS = ["/opt/homebrew/bin/node", "/run/current-system/sw/bin/node", "/usr/local/bin/node", "/usr/bin/node"];
const sqliteSupportCache = new Map();

function defaultNodeSupportsSqlite(realNodePath) {
  if (sqliteSupportCache.has(realNodePath)) return sqliteSupportCache.get(realNodePath);
  let supported = false;
  try {
    execFileSync(realNodePath, ["--input-type=module", "-e", "await import('node:sqlite')"], {
      env: { PATH: "/usr/bin:/bin" },
      stdio: "ignore",
      timeout: 3000,
    });
    supported = true;
  } catch {
    supported = false;
  }
  sqliteSupportCache.set(realNodePath, supported);
  return supported;
}

export function resolveNodeInterpreter(cfg, { execPath = process.execPath, env = process.env, versions = process.versions, realpathFn = realpathSync, statFn = statSync, supportsSqliteFn = defaultNodeSupportsSqlite } = {}) {
  if (!cfg?.node_binary && !env.ADE_COORD_NODE && execPath === process.execPath && Boolean(versions?.electron)) {
    for (const candidatePath of STANDALONE_NODE_PATHS) {
      try {
        const real = verifyTrustedExecutable(candidatePath, realpathFn, statFn);
        if (supportsSqliteFn(real)) return real;
      } catch {}
    }
  }
  const candidate = cfg?.node_binary ?? env.ADE_COORD_NODE ?? execPath;
  if (typeof candidate !== "string" || !isAbsolute(candidate)) {
    throw new Error("Pinned Node interpreter path required");
  }
  return verifyTrustedExecutable(candidate, realpathFn, statFn);
}

export function resolvePythonInterpreter(cfg) {
  const candidate = cfg?.python_binary;
  if (!candidate) return "python3";
  if (typeof candidate !== "string" || !isAbsolute(candidate)) {
    throw new Error("Pinned Python interpreter path required");
  }
  const real = realpathSync(candidate);
  const st = statSync(real);
  const uid = process.getuid?.();
  if (!st.isFile() || (st.mode & 0o022) !== 0 || (st.mode & 0o111) === 0 || (uid !== undefined && st.uid !== 0 && st.uid !== uid)) {
    throw new Error("Pinned Python interpreter untrusted");
  }
  // Match the daemon's configured Python policy, including its sticky-parent exception.
  const parent = statSync(dirname(real));
  const sticky = (parent.mode & 0o1000) !== 0;
  if (!sticky && ((parent.mode & 0o022) !== 0 || (uid !== undefined && parent.uid !== 0 && parent.uid !== uid))) {
    throw new Error("Pinned Python interpreter untrusted");
  }
  return real;
}

export function execute(argv, input, { signal, timeoutMs = 30000, killGraceMs = 2000 } = {}) {
  return new Promise((resolve, reject) => {
    const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => ALLOWED_ENV.has(key)));
    const child = spawn(process.env.ADE_COORD_PYTHON ?? "python3", argv, { env, detached: true, stdio: ["pipe", "pipe", "ignore"] });
    let text = "", failed = false, stopping = false, settled = false, hardTimer, finalTimer;
    const error = () => Object.assign(
      new Error(stopping ? "ADE controller timed out or was aborted" : "ADE controller failed closed"),
      { code: stopping ? "EXECUTOR_TIMEOUT" : "EXECUTOR_FAILED", pid: child.pid },
    );
    const rejectOnce = () => { if (!settled) { settled = true; reject(error()); } };
    const kill = signalName => { try { if (child.pid) process.kill(-child.pid, signalName); } catch {} };
    const stop = () => {
      if (stopping) return;
      stopping = true;
      kill("SIGTERM");
      hardTimer = setTimeout(() => kill("SIGKILL"), killGraceMs);
      finalTimer = setTimeout(rejectOnce, killGraceMs * 2);
    };
    signal?.addEventListener("abort", stop, { once: true });
    if (signal?.aborted) stop();
    const timeout = setTimeout(stop, timeoutMs);
    child.stdout.on("data", d => { text += d; if (text.length > 4 * 1024 * 1024) stop(); });
    child.once("error", () => { failed = true; });
    child.once("close", code => {
      clearTimeout(timeout); clearTimeout(hardTimer); clearTimeout(finalTimer);
      signal?.removeEventListener("abort", stop);
      if (settled) return;
      try {
        const value = JSON.parse(text);
        if (stopping || failed || code !== 0 || !value.ok) throw new Error();
        settled = true;
        resolve(value.result);
      } catch {
        rejectOnce();
      }
    });
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify(input ?? {}));
  });
}

export function socketRequest(stateDir, command, input, { timeoutMs = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const makeUnavailable = msg => Object.assign(new Error(msg), { code: "SOCKET_UNAVAILABLE" });
    if (!stateDir) { reject(makeUnavailable("Enrolled state directory required")); return; }
    const sockPath = join(stateDir, "coord.sock");
    try {
      const dst = lstatSync(stateDir), sst = lstatSync(sockPath);
      const uid = process.getuid?.();
      if (dst.isSymbolicLink() || !dst.isDirectory() || sst.isSymbolicLink() || !sst.isSocket() ||
          (uid !== undefined && (dst.uid !== uid || sst.uid !== uid))) {
        reject(new Error("Coordination socket path untrusted"));
        return;
      }
    } catch {
      reject(makeUnavailable("Coordination daemon socket unavailable"));
      return;
    }
    const conn = net.createConnection(sockPath);
    let text = "", done = false, wrote = false;
    const finish = (err, val) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      conn.destroy();
      if (err) reject(err);
      else resolve(val);
    };
    const timer = setTimeout(() => finish(new Error("Coordination daemon socket timed out")), timeoutMs);
    conn.on("error", err => {
      if (!wrote || err?.code === "ENOENT" || err?.code === "ECONNREFUSED") {
        finish(makeUnavailable("Coordination daemon socket unavailable"));
      } else {
        finish(err);
      }
    });
    conn.on("data", chunk => {
      text += chunk.toString("utf8");
      if (text.length > 4 * 1024 * 1024) { finish(new Error("Coordination daemon reply too large")); return; }
      const nl = text.indexOf("\n");
      if (nl !== -1) {
        try {
          const parsed = JSON.parse(text.slice(0, nl));
          if (!parsed?.ok) finish(Object.assign(new Error(parsed?.error?.code ?? "Coordination daemon refused request"), { daemonCode: parsed?.error?.code }));
          else finish(null, parsed.result);
        } catch {
          finish(new Error("Malformed coordination daemon reply"));
        }
      }
    });
    conn.once("end", () => finish(new Error("Coordination daemon closed connection prematurely")));
    wrote = true;
    conn.write(JSON.stringify({ command, input: input ?? {} }) + "\n");
  });
}

function contributeLegacy(server, paths, deps) {
  const { driver, controller } = paths;
  const read = deps.configuration ?? configuration, run = deps.execute ?? execute;
  const schedule = deps.setInterval ?? setInterval, cancel = deps.clearInterval ?? clearInterval;
  const abort = new AbortController(), inflight = new Map();
  let stopped = false;
  const pump = () => {
    if (stopped) return;
    let cfg;
    try { cfg = read(); } catch { return; }
    for (const [role, settings] of Object.entries(cfg?.roles ?? {})) {
      if (settings.controller !== true || inflight.has(role)) continue;
      const pending = run([controller, "--role", role], {}, { signal: abort.signal }).catch(() => {}).finally(() => inflight.delete(role));
      inflight.set(role, pending);
    }
  };
  const remove = server.addHook("agent.open.before", async ({ request }) => {
    const cfg = read();
    const enrolled = request.labels?.["ade.coord.role"];
    const role = enrolled ?? cfg?.aliases?.[request.agentId];
    if (!role) return;
    if (!cfg?.roles?.[role]) throw new Error("Enrolled role configuration missing");
    const before = admissionMarker(cfg, role);
    const current = await run([driver, "role", "get"], { role_id: role }, { signal: abort.signal });
    if (current?.record?.state !== "active" || current.record.owner.agent !== request.agentId ||
        current.record.owner.host !== cfg.identity?.host || current.record.owner.server !== cfg.identity?.server) {
      throw new Error("Current active local enrolled role authority required");
    }
    assertAdmission(before, current);
    assertAdmission(admissionMarker(cfg, role), current);
    if (request.purpose === "history") return;
    return {
      ...request,
      env: {
        ...request.env,
        ADE_COORD_ROLE: role,
        ADE_COORD_CONFIG: cfg._adeConfigPath ?? request.env.ADE_COORD_CONFIG ?? process.env.ADE_COORD_CONFIG ?? "",
        PATH: paths.agentBin + delimiter + (request.env.PATH ?? process.env.PATH ?? ""),
        ADE_COORD_INSTRUCTIONS: paths.instructions,
      },
    };
  });
  const timer = schedule(pump, 30000);
  pump();
  return async () => {
    stopped = true;
    cancel(timer);
    remove();
    abort.abort();
    await Promise.allSettled(inflight.values());
  };
}

export function contribute(server, deps = {}) {
  const paths = resolveRuntimePaths({ metaUrl: import.meta?.url });
  // The plugin retains these paths even after a newer daemon starts.
  const runtimeFd = openSync(paths.root, "r");
  try {
    const teardown = contributeHooks(server, paths, deps);
    let completion;
    return () => completion ??= teardown().finally(() => closeSync(runtimeFd));
  } catch (error) {
    closeSync(runtimeFd);
    throw error;
  }
}

function contributeHooks(server, paths, deps) {
  const read = deps.configuration ?? configuration;
  const useLegacy = Boolean(deps.execute) || Boolean(process.env.ADE_COORD_SYNTHETIC_EXECUTOR) ||
    (Boolean(process.env.ADE_COORD_PYTHON) && process.env.ADE_COORD_FORCE_DAEMON !== "1");
  if (useLegacy) return contributeLegacy(server, paths, deps);

  let stopped = false, child = null, childExitPromise = null, respawnTimer = null, crashCount = 0, loggedMissingDepsKey = null;
  const abort = new AbortController();
  const spawner = deps.spawn ?? spawn;
  const sockCall = deps.socketCall ?? socketRequest;
  const log = deps.log ?? (line => console.error(line));

  const ensureDaemon = () => {
    if (stopped || child || respawnTimer) return;
    let cfg;
    try { cfg = read(); } catch { cfg = null; }
    if (!cfg?.state_dir) return;
    let nodeBin, py, currentPaths;
    let stage = "runtime";
    try {
      try { currentPaths = resolveRuntimePaths({}); } catch { currentPaths = resolveRuntimePaths({ metaUrl: import.meta?.url }); }
      stage = "node";
      nodeBin = resolveNodeInterpreter(cfg);
      stage = "python";
      py = resolvePythonInterpreter(cfg);
    } catch {
      deps.onSupervisorError?.(stage);
      return;
    }
    const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => ALLOWED_ENV.has(key) && key !== "ADE_COORD_PYTHON"));
    env.ELECTRON_RUN_AS_NODE = "1";
    env.MALLOC_ARENA_MAX = "2";
    env.NODE_OPTIONS = (typeof cfg.node_options === "string" && cfg.node_options.trim())
      ? cfg.node_options.trim()
      : "--max-old-space-size=128 --max-semi-space-size=2";
    if (cfg._adeConfigPath) env.ADE_COORD_CONFIG = cfg._adeConfigPath;
    const daemonScript = deps.daemonPath ?? currentPaths.daemon;
    const launched = spawner(
      py,
      [currentPaths.flockExec, "--state-dir", cfg.state_dir, "--", nodeBin, daemonScript, "--state-dir", cfg.state_dir],
      { env, stdio: ["pipe", "pipe", "pipe"] },
    );
    child = launched;
    let stderrText = "";
    if (typeof launched.stderr?.on === "function") {
      launched.stderr.on("data", chunk => {
        if (stderrText.length < STDERR_SNIPPET_BYTES) {
          stderrText += String(chunk).slice(0, STDERR_SNIPPET_BYTES - stderrText.length);
        }
      });
    }
    launched.stdout?.resume?.();
    launched.stderr?.resume?.();
    childExitPromise = new Promise(resolveExit => {
      launched.once("error", () => {
        if (child === launched) child = null;
        resolveExit();
      });
      launched.once("close", code => {
        if (child === launched) child = null;
        resolveExit();
        if (stopped || code === 75) return;
        const upgradeExit = code === 76;
        if (!upgradeExit && code !== 0) {
          const missing = missingCoordDeps(stderrText, currentPaths.root, { checkFilesystem: !deps.daemonPath });
          if (missing.length > 0) {
            const key = `${currentPaths.root}\0${missing.join(",")}`;
            if (loggedMissingDepsKey !== key) {
              loggedMissingDepsKey = key;
              log(formatMissingDepsLog(missing, currentPaths.root));
            }
            deps.onSupervisorError?.("deps");
          }
        }
        const delay = upgradeExit ? 100 : BACKOFF_MS[Math.min(crashCount, BACKOFF_MS.length - 1)];
        crashCount = upgradeExit ? 0 : Math.min(crashCount + 1, BACKOFF_MS.length - 1);
        respawnTimer = setTimeout(() => { respawnTimer = null; ensureDaemon(); }, delay);
        respawnTimer.unref?.();
      });
    });
    // Reset crash backoff if daemon stays healthy past 15s.
    setTimeout(() => {
      if (child === launched) {
        crashCount = 0;
        loggedMissingDepsKey = null;
      }
    }, 15_000).unref?.();
  };

  ensureDaemon();

  const callWithWarmup = async (stateDir, command, payload, opts) => {
    const deadline = Date.now() + (deps.startupGraceMs ?? 2000);
    while (true) {
      try {
        return await sockCall(stateDir, command, payload, opts);
      } catch (err) {
        if (err?.code !== "SOCKET_UNAVAILABLE" || stopped || Date.now() >= deadline) throw err;
        await new Promise(r => setTimeout(r, 100));
      }
    }
  };

  const offOpen = server.addHook("agent.open.before", async ({ request }) => {
    const cfg = read();
    const enrolled = request.labels?.["ade.coord.role"];
    const roleHint = enrolled ?? cfg?.aliases?.[request.agentId];
    if (!roleHint && !cfg?.aliases_dynamic) return;
    if (!cfg?.roles?.[roleHint] && roleHint) throw new Error("Enrolled role configuration missing");
    ensureDaemon();
    const before = roleHint ? admissionMarker(cfg, roleHint) : null;
    let role, configPath = cfg._adeConfigPath;
    try {
      const check = await callWithWarmup(cfg.state_dir, "hook open-before", {
        agentId: request.agentId,
        purpose: request.purpose,
        labels: request.labels ?? {},
        generation: cfg.generation,
      }, { timeoutMs: 5000 });
      if (!check?.enrolled) return;
      role = check.role;
      configPath = check.configPath ?? configPath;
      const after = admissionMarker(cfg, role);
      if (before && before.state) {
        // Double check local admission markers even if socket returned ok.
        const cur = await sockCall(cfg.state_dir, "role get", { role_id: role, generation: cfg.generation }, { timeoutMs: 5000 });
        assertAdmission(before, cur);
        assertAdmission(after, cur);
      } else if (after && after.state) {
        const cur = await sockCall(cfg.state_dir, "role get", { role_id: role, generation: cfg.generation }, { timeoutMs: 5000 });
        assertAdmission(after, cur);
      }
    } catch (err) {
      if (err?.code !== "SOCKET_UNAVAILABLE" || cfg?.aliases_dynamic || !roleHint) throw err;
      const run = deps.fallbackExecute ?? execute;
      const current = await run([paths.driver, "role", "get"], { role_id: roleHint }, { signal: abort.signal });
      if (current?.record?.state !== "active" || current.record.owner.agent !== request.agentId ||
          current.record.owner.host !== cfg.identity?.host || current.record.owner.server !== cfg.identity?.server) {
        throw new Error("Current active local enrolled role authority required");
      }
      assertAdmission(before, current);
      assertAdmission(admissionMarker(cfg, roleHint), current);
      role = roleHint;
    }
    if (request.purpose === "history") return;
    return {
      ...request,
      env: {
        ...request.env,
        ADE_COORD_ROLE: role,
        ADE_COORD_CONFIG: configPath ?? request.env.ADE_COORD_CONFIG ?? process.env.ADE_COORD_CONFIG ?? "",
        PATH: paths.agentBin + delimiter + (request.env.PATH ?? process.env.PATH ?? ""),
        ADE_COORD_INSTRUCTIONS: paths.instructions,
      },
    };
  });

  const notifyIdle = agentId => {
    if (stopped || !agentId) return;
    try {
      const cfg = read();
      if (!cfg?.state_dir) return;
      sockCall(cfg.state_dir, "hook agent-idle", { agentId }, { timeoutMs: 2000 }).catch(() => {});
    } catch {}
  };

  const offTurn = server.addHook("agent.turn.after", async event => {
    try { notifyIdle(event?.agentId ?? event?.agent?.id); } catch {}
  });
  const offClose = server.addHook("agent.close.after", async event => {
    try { notifyIdle(event?.agentId ?? event?.agent?.id); } catch {}
  });

  return async () => {
    stopped = true;
    abort.abort();
    if (respawnTimer) { clearTimeout(respawnTimer); respawnTimer = null; }
    offOpen();
    offTurn();
    offClose();
    if (child) {
      const target = child;
      try { target.stdin?.end(); } catch {}
      const sigTimer = setTimeout(() => { try { target.kill("SIGTERM"); } catch {} }, 1000);
      const killTimer = setTimeout(() => { try { target.kill("SIGKILL"); } catch {} }, 3000);
      await Promise.race([childExitPromise, new Promise(r => setTimeout(r, 3500))]);
      clearTimeout(sigTimer);
      clearTimeout(killTimer);
    }
  };
}
