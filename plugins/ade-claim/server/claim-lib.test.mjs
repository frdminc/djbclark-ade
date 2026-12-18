import assert from "node:assert/strict";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  registerAdeClaimHooks,
  registerAgentClaimEnvHook,
  registerAgentClaimOwnerHook,
  registerWorkspaceArchiveReleaseHook,
  registerWorktreeClaimHook,
  resolvePluginRoot,
  spawnAsync,
} from "./hook.mjs";
import {
  CLAIM_MODE_FILE,
  CLAIM_OBSERVE_LOG,
  MODE_FILE_READ_CAP,
  appendObserveLog,
  buildObserveEntry,
  redactUrlUserinfo,
  resolveClaimMode,
  activeClaimForPath,
  buildAdeClaimsBindOwnerArgv,
  buildAdeClaimsNewArgv,
  buildAdeClaimsRebindOwnerArgv,
  classifyOwnerAgent,
  buildAdeClaimsReleaseArgv,
  buildAdeGitGuardInstallArgv,
  claimAllowsAgent,
  DEFAULT_CLAIM_TTL_HOURS,
  deriveClaimId,
  isAdeClaimDryRun,
  mergeAdeClaimIdEnv,
  mergeAgentBinPath,
  mergeOpenBeforeEnv,
  parseAgentCreateAfterAgent,
  parseAgentOpenBeforeRequest,
  parseClaimPointer,
  parseWorkspaceArchivePayload,
  parseWorktreePayload,
  planWorktreeClaimCreate,
  resolveAdeClaimsScript,
  resolveClaimForCwd,
  resolveClaimTtlHours,
  resolveTrustedAdeClaimsScript,
  resolveTrustedAdeGitGuard,
  resolveTrustedAgentBinDir,
} from "./claim-lib.mjs";

const FIXTURE = {
  path: "/home/me/src/djbclark-ade.cursor-feature-wt",
  branch: "cursor/feature-x",
  sourceCheckout: "/home/me/src/djbclark-ade",
};

test("parseWorktreePayload accepts Paseo docs shape", () => {
  assert.deepEqual(parseWorktreePayload(FIXTURE), FIXTURE);
});

test("parseWorktreePayload rejects missing branch", () => {
  assert.throws(
    () => parseWorktreePayload({ path: "/x", sourceCheckout: "/y" }),
    /worktree\.branch/,
  );
});

test("deriveClaimId sanitizes branch and path basename and appends unique suffix", () => {
  const id = deriveClaimId(FIXTURE, { randomHex: () => "a1b2c3d4" });
  assert.equal(id, "wt-cursor-feature-x-djbclark-ade.cursor-feature-wt-a1b2c3d4");
  const a = deriveClaimId(FIXTURE);
  const b = deriveClaimId(FIXTURE);
  assert.notEqual(a, b);
});

test("buildAdeClaimsNewArgv maps hook fields to ade_claims.py new", () => {
  const built = buildAdeClaimsNewArgv(FIXTURE, {
    adeClaimsScript: "/opt/ade/bin/ade_claims.py",
    baseSha: "deadbeef",
    repoOrigin: "git@github.com:djbclark/djbclark-ade.git",
    ttlHours: 72,
    ownerRecord: "rec-1",
  });
  assert.equal(built.python, "python3");
  assert.equal(built.script, "/opt/ade/bin/ade_claims.py");
  assert.equal(built.argv[0], "new");
  assert.equal(built.argv[1], "--id");
  assert.match(built.argv[2], /^wt-cursor-feature-x-djbclark-ade\.cursor-feature-wt-[0-9a-f]{8}$/);
  assert.deepEqual(built.argv.slice(3), [
    "--path", FIXTURE.path,
    "--branch", FIXTURE.branch,
    "--base-sha", "deadbeef",
    "--created-by", "paseo-ade-claim-plugin",
    "--repo-origin", "git@github.com:djbclark/djbclark-ade.git",
    "--owner-record", "rec-1",
    "--ttl", "72",
  ]);
});

test("buildAdeClaimsNewArgv marks a claim with no owner --ownerless (bind-owner completes it)", () => {
  const base = { adeClaimsScript: "/opt/ade/bin/ade_claims.py", baseSha: "deadbeef" };
  assert.ok(buildAdeClaimsNewArgv(FIXTURE, base).argv.includes("--ownerless"));
  assert.ok(!buildAdeClaimsNewArgv(FIXTURE, { ...base, ownerRecord: "rec-1" }).argv.includes("--ownerless"));
  assert.ok(!buildAdeClaimsNewArgv(FIXTURE, { ...base, ownerAgent: "a" }).argv.includes("--ownerless"));
});

test("resolveClaimTtlHours defaults to 72 and reads ADE_CLAIM_TTL", () => {
  assert.equal(resolveClaimTtlHours({}), DEFAULT_CLAIM_TTL_HOURS);
  assert.equal(resolveClaimTtlHours({ ADE_CLAIM_TTL: "24" }), 24);
  assert.equal(resolveClaimTtlHours({ ADE_CLAIM_TTL: "0" }), 0);
  assert.throws(() => resolveClaimTtlHours({ ADE_CLAIM_TTL: "-1" }), /ADE_CLAIM_TTL/);
  assert.throws(() => resolveClaimTtlHours({ ADE_CLAIM_TTL: "nope" }), /ADE_CLAIM_TTL/);
});

test("isAdeClaimDryRun accepts 1/true/yes", () => {
  assert.equal(isAdeClaimDryRun({}), false);
  assert.equal(isAdeClaimDryRun({ ADE_CLAIM_DRY_RUN: "0" }), false);
  assert.equal(isAdeClaimDryRun({ ADE_CLAIM_DRY_RUN: "1" }), true);
  assert.equal(isAdeClaimDryRun({ ADE_CLAIM_DRY_RUN: "TRUE" }), true);
  assert.equal(isAdeClaimDryRun({ ADE_CLAIM_DRY_RUN: " yes " }), true);
});

test("planWorktreeClaimCreate always wires --ttl and marks dry-run", () => {
  const live = planWorktreeClaimCreate(FIXTURE, {
    adeClaimsScript: "/opt/ade/bin/ade_claims.py",
    baseSha: "deadbeef",
    env: {},
  });
  assert.equal(live.dryRun, false);
  assert.equal(live.ttlHours, 72);
  assert.ok(live.argv.includes("--ttl"));
  assert.equal(live.argv[live.argv.indexOf("--ttl") + 1], "72");

  const dry = planWorktreeClaimCreate(FIXTURE, {
    adeClaimsScript: "/opt/ade/bin/ade_claims.py",
    baseSha: "cafebabe",
    env: { ADE_CLAIM_DRY_RUN: "1", ADE_CLAIM_TTL: "12" },
  });
  assert.equal(dry.dryRun, true);
  assert.equal(dry.ttlHours, 12);
  assert.equal(dry.argv[dry.argv.indexOf("--ttl") + 1], "12");
});

test("resolveAdeClaimsScript prefers ADE_CLAIMS_PY when readable", () => {
  // ADE_CLAIMS_PY must point at an existing readable path in this environment.
  const self = new URL(import.meta.url).pathname;
  assert.equal(
    resolveAdeClaimsScript(FIXTURE, { ADE_CLAIMS_PY: self }),
    self,
  );
});

test("resolveAdeClaimsScript refuses checkout-local helpers", () => {
  assert.throws(
    () => resolveAdeClaimsScript(FIXTURE, {}, {}),
    /ADE_CLAIMS_PY|checkout-local/,
  );
});

test("resolveAdeClaimsScript walks pluginRoot for bin/ade_claims.py", () => {
  // This repo layout: plugins/ade-claim/server → … → bin/ade_claims.py
  const pluginRoot = new URL("..", import.meta.url).pathname;
  const script = resolveAdeClaimsScript(FIXTURE, {}, { pluginRoot });
  assert.match(script, /\/bin\/ade_claims\.py$/);
});

test("resolveTrustedAdeClaimsScript does not need a worktree payload", () => {
  const pluginRoot = new URL("..", import.meta.url).pathname;
  const script = resolveTrustedAdeClaimsScript({}, { pluginRoot });
  assert.match(script, /\/bin\/ade_claims\.py$/);
});

test("parseAgentOpenBeforeRequest accepts Paseo docs shape", () => {
  assert.deepEqual(
    parseAgentOpenBeforeRequest({
      agentId: "agent-123",
      cwd: FIXTURE.path,
      env: { COMPANY_ENV: "development" },
    }),
    {
      agentId: "agent-123",
      cwd: FIXTURE.path,
      env: { COMPANY_ENV: "development" },
    },
  );
});

test("parseAgentOpenBeforeRequest rejects missing cwd", () => {
  assert.throws(
    () => parseAgentOpenBeforeRequest({ agentId: "a" }),
    /request\.cwd/,
  );
});

test("parseAgentCreateAfterAgent accepts agent id and cwd", () => {
  assert.deepEqual(
    parseAgentCreateAfterAgent({ id: "agent-9", cwd: FIXTURE.path, title: null }),
    { id: "agent-9", cwd: FIXTURE.path },
  );
});

test("parseWorkspaceArchivePayload accepts Paseo docs shape", () => {
  assert.deepEqual(
    parseWorkspaceArchivePayload({ id: "ws-1", cwd: FIXTURE.path, name: "feature" }),
    { id: "ws-1", cwd: FIXTURE.path },
  );
});

test("parseWorkspaceArchivePayload rejects missing cwd", () => {
  assert.throws(
    () => parseWorkspaceArchivePayload({ id: "ws-1" }),
    /workspace\.cwd/,
  );
});

test("activeClaimForPath matches active claim by trimmed path", () => {
  const claims = [
    { id: "other", path: "/elsewhere", shown_state: "active" },
    { id: "wt-claim-1", path: `${FIXTURE.path}/`, shown_state: "active" },
    { id: "released", path: FIXTURE.path, shown_state: "released" },
  ];
  assert.equal(activeClaimForPath(claims, FIXTURE.path)?.id, "wt-claim-1");
  assert.equal(activeClaimForPath(claims, "/no/such"), null);
});

test("parseClaimPointer trims and validates", () => {
  assert.equal(parseClaimPointer("  wt-claim-1\n"), "wt-claim-1");
  assert.equal(parseClaimPointer("   "), null);
  assert.throws(() => parseClaimPointer("bad id!"), /valid claim id/);
});

test("mergeAdeClaimIdEnv adds ADE_CLAIM_ID or no-ops when already set", () => {
  assert.deepEqual(
    mergeAdeClaimIdEnv({ FOO: "1" }, "wt-claim-1"),
    { FOO: "1", ADE_CLAIM_ID: "wt-claim-1" },
  );
  assert.equal(mergeAdeClaimIdEnv({ ADE_CLAIM_ID: "wt-claim-1" }, "wt-claim-1"), undefined);
  assert.equal(mergeAdeClaimIdEnv({}, null), undefined);
});

test("mergeAdeClaimIdEnv clears foreign ADE_CLAIM_ID when claimId is null", () => {
  assert.deepEqual(
    mergeAdeClaimIdEnv({ FOO: "1", ADE_CLAIM_ID: "foreign-claim" }, null),
    { FOO: "1" },
  );
  assert.deepEqual(
    mergeOpenBeforeEnv({ ADE_CLAIM_ID: "foreign-claim", PATH: "/usr/bin" }, {
      claimId: null,
      agentBinDir: "/opt/ade/libexec/agent-bin",
    }),
    { PATH: "/opt/ade/libexec/agent-bin:/usr/bin" },
  );
});

test("buildAdeClaimsBindOwnerArgv maps owner bind fields", () => {
  const built = buildAdeClaimsBindOwnerArgv({
    adeClaimsScript: "/opt/ade/bin/ade_claims.py",
    claimId: "wt-claim-1",
    ownerAgent: "agent-123",
    ownerRecord: "agent-123",
  });
  assert.deepEqual(built, {
    python: "python3",
    script: "/opt/ade/bin/ade_claims.py",
    argv: [
      "bind-owner",
      "--id", "wt-claim-1",
      "--owner-agent", "agent-123",
      "--owner-record", "agent-123",
    ],
  });
});

test("buildAdeClaimsReleaseArgv maps release id", () => {
  assert.deepEqual(
    buildAdeClaimsReleaseArgv({
      adeClaimsScript: "/opt/ade/bin/ade_claims.py",
      claimId: "wt-claim-1",
    }),
    {
      python: "python3",
      script: "/opt/ade/bin/ade_claims.py",
      argv: ["release", "--id", "wt-claim-1"],
    },
  );
});

test("buildAdeGitGuardInstallArgv maps install path", () => {
  assert.deepEqual(
    buildAdeGitGuardInstallArgv({
      adeGitGuard: "/opt/ade/bin/ade-git-guard",
      worktreePath: FIXTURE.path,
    }),
    {
      guard: "/opt/ade/bin/ade-git-guard",
      argv: ["install", FIXTURE.path],
    },
  );
});

test("resolveClaimForCwd validates pointer against registry", () => {
  const claims = [
    { id: "stale", path: FIXTURE.path, shown_state: "released" },
    { id: "wt-claim-1", path: FIXTURE.path, shown_state: "active" },
    { id: "other-ws", path: "/elsewhere", shown_state: "active" },
  ];
  assert.equal(resolveClaimForCwd(claims, FIXTURE.path, "stale")?.id, "wt-claim-1");
  assert.equal(resolveClaimForCwd(claims, FIXTURE.path, "other-ws")?.id, "wt-claim-1");
  assert.equal(resolveClaimForCwd(claims, FIXTURE.path, "wt-claim-1")?.id, "wt-claim-1");
});

test("claimAllowsAgent only for unbound or matching owner", () => {
  assert.equal(claimAllowsAgent({ owner: {} }, "agent-a"), true);
  assert.equal(claimAllowsAgent({ owner: { agent: "agent-a" } }, "agent-a"), true);
  assert.equal(claimAllowsAgent({ owner: { agent: "agent-a" } }, "agent-b"), false);
  assert.equal(claimAllowsAgent({ owner: { record: "agent-b" } }, "agent-b"), true);
});

test("mergeAgentBinPath prepends and dedupes", () => {
  assert.deepEqual(
    mergeAgentBinPath({ PATH: "/usr/bin:/opt/ade/libexec/agent-bin" }, "/opt/ade/libexec/agent-bin"),
    { PATH: "/opt/ade/libexec/agent-bin:/usr/bin" },
  );
  assert.equal(
    mergeAgentBinPath({ PATH: "/opt/ade/libexec/agent-bin:/usr/bin" }, "/opt/ade/libexec/agent-bin"),
    undefined,
  );
  assert.deepEqual(
    mergeAgentBinPath({}, "/opt/ade/libexec/agent-bin", { fallbackPath: "/usr/bin" }),
    { PATH: "/opt/ade/libexec/agent-bin:/usr/bin" },
  );
});

test("mergeOpenBeforeEnv combines claim id and agent-bin PATH", () => {
  assert.deepEqual(
    mergeOpenBeforeEnv({ FOO: "1" }, {
      claimId: "wt-claim-1",
      agentBinDir: "/opt/ade/libexec/agent-bin",
      fallbackPath: "/usr/bin",
    }),
    {
      FOO: "1",
      ADE_CLAIM_ID: "wt-claim-1",
      PATH: "/opt/ade/libexec/agent-bin:/usr/bin",
    },
  );
  assert.equal(
    mergeOpenBeforeEnv({
      ADE_CLAIM_ID: "wt-claim-1",
      PATH: "/opt/ade/libexec/agent-bin:/usr/bin",
    }, {
      claimId: "wt-claim-1",
      agentBinDir: "/opt/ade/libexec/agent-bin",
    }),
    undefined,
  );
});

test("resolveTrustedAgentBinDir walks pluginRoot for libexec/agent-bin", () => {
  const pluginRoot = new URL("..", import.meta.url).pathname;
  const dir = resolveTrustedAgentBinDir({}, { pluginRoot });
  assert.match(dir, /\/libexec\/agent-bin$/);
});

test("resolveTrustedAdeGitGuard walks pluginRoot for bin/ade-git-guard", () => {
  const pluginRoot = new URL("..", import.meta.url).pathname;
  const guard = resolveTrustedAdeGitGuard({}, { pluginRoot });
  assert.match(guard, /\/bin\/ade-git-guard$/);
});

// ---------------------------------------------------------------------------
// Observe mode (#638 D1): one predicate, every hook, switchable per call.
// ---------------------------------------------------------------------------

function tmp(prefix = "ade-claim-obs-") {
  return mkdtempSync(join(tmpdir(), prefix));
}

/** A state dir the way the plugin expects it: own-user, not group/world-writable. */
function stateDirWith(modeText) {
  const dir = tmp();
  chmodSync(dir, 0o700);
  if (modeText !== undefined) writeFileSync(join(dir, CLAIM_MODE_FILE), modeText);
  return dir;
}

const CLEAN_ENV = {}; // no ADE_CLAIM_DRY_RUN

test("resolveClaimMode: missing file fails safe to observe", () => {
  const m = resolveClaimMode({ env: CLEAN_ENV, stateDir: stateDirWith() });
  assert.equal(m.mode, "observe");
  assert.match(m.reason, /missing/);
  assert.equal(resolveClaimMode({ env: CLEAN_ENV, stateDir: join(tmp(), "nope") }).mode, "observe");
});

test("resolveClaimMode: file says enforce / observe / garbage (re-read per call)", () => {
  const dir = stateDirWith("enforce\n");
  assert.equal(resolveClaimMode({ env: CLEAN_ENV, stateDir: dir }).mode, "enforce");
  writeFileSync(join(dir, CLAIM_MODE_FILE), "  Enforce  ");
  assert.equal(resolveClaimMode({ env: CLEAN_ENV, stateDir: dir }).mode, "enforce");
  writeFileSync(join(dir, CLAIM_MODE_FILE), "observe\n");
  assert.equal(resolveClaimMode({ env: CLEAN_ENV, stateDir: dir }).mode, "observe");
  for (const junk of ["", "enforced", "enforce observe", "yes", "1", "ENFORCE\u0000"]) {
    writeFileSync(join(dir, CLAIM_MODE_FILE), junk);
    assert.equal(resolveClaimMode({ env: CLEAN_ENV, stateDir: dir }).mode, "observe", JSON.stringify(junk));
  }
});

test("resolveClaimMode: env ADE_CLAIM_DRY_RUN forces observe over an enforce file", () => {
  const dir = stateDirWith("enforce");
  for (const v of ["1", "true", "YES", "on", "dry", "2"]) {
    assert.equal(resolveClaimMode({ env: { ADE_CLAIM_DRY_RUN: v }, stateDir: dir }).mode, "observe", v);
  }
  for (const v of ["0", "false", "no", "off", "", "  "]) {
    assert.equal(resolveClaimMode({ env: { ADE_CLAIM_DRY_RUN: v }, stateDir: dir }).mode, "enforce", JSON.stringify(v));
  }
});

test("resolveClaimMode: refuses symlinks, odd owners/perms, big files, bad dirs", () => {
  const real = tmp();
  writeFileSync(join(real, "elsewhere"), "enforce");
  // symlinked mode file
  const linked = stateDirWith();
  symlinkSync(join(real, "elsewhere"), join(linked, CLAIM_MODE_FILE));
  assert.equal(resolveClaimMode({ env: CLEAN_ENV, stateDir: linked }).mode, "observe");
  // symlinked state dir
  const dirLink = join(tmp(), "state");
  writeFileSync(join(real, CLAIM_MODE_FILE), "enforce");
  chmodSync(real, 0o700);
  symlinkSync(real, dirLink);
  assert.equal(resolveClaimMode({ env: CLEAN_ENV, stateDir: dirLink }).mode, "observe");
  assert.equal(resolveClaimMode({ env: CLEAN_ENV, stateDir: real }).mode, "enforce");
  // group/world-writable file or dir
  const loose = stateDirWith("enforce");
  chmodSync(join(loose, CLAIM_MODE_FILE), 0o666);
  assert.equal(resolveClaimMode({ env: CLEAN_ENV, stateDir: loose }).mode, "observe");
  chmodSync(join(loose, CLAIM_MODE_FILE), 0o600);
  chmodSync(loose, 0o777);
  assert.equal(resolveClaimMode({ env: CLEAN_ENV, stateDir: loose }).mode, "observe");
  // mode file is a directory
  const asDir = stateDirWith();
  mkdirSync(join(asDir, CLAIM_MODE_FILE));
  assert.equal(resolveClaimMode({ env: CLEAN_ENV, stateDir: asDir }).mode, "observe");
  // over the read cap, even when it starts with "enforce"
  const big = stateDirWith("enforce" + " ".repeat(MODE_FILE_READ_CAP));
  const m = resolveClaimMode({ env: CLEAN_ENV, stateDir: big });
  assert.equal(m.mode, "observe");
  assert.match(m.reason, /too large/);
});

test("buildObserveEntry caps and cleans values", () => {
  const e = buildObserveEntry({
    hook: "agent.open.before",
    mode: "observe",
    planned: { PATH: { prepend: "/x" }, note: "a\nb".repeat(500) },
    ids: { agent: "a1" },
    now: new Date("2026-11-13T01:02:03.000Z"),
  });
  assert.equal(e.ts, "2026-11-13T01:02:03.000Z");
  assert.ok(/** @type {string} */ (e.planned.note).length <= 512);
  assert.ok(!String(e.planned.note).includes("\n"));
});

test("appendObserveLog appends JSONL at 0600, rotates at the cap, refuses a symlink log", () => {
  const dir = stateDirWith();
  const base = { ts: "t", hook: "h", mode: "observe", planned: null };
  assert.equal(appendObserveLog({ ...base, n: 1 }, { stateDir: dir }), true);
  assert.equal(appendObserveLog({ ...base, n: 2 }, { stateDir: dir }), true);
  const logPath = join(dir, CLAIM_OBSERVE_LOG);
  const lines = readFileSync(logPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(lines.map((l) => l.n), [1, 2]);
  assert.equal(statSyncMode(logPath), 0o600);
  // rotate: tiny cap forces .1, new file holds only the newest line
  assert.equal(appendObserveLog({ ...base, n: 3 }, { stateDir: dir, maxBytes: 10 }), true);
  assert.equal(readFileSync(logPath, "utf8").trim().split("\n").length, 1);
  assert.equal(readFileSync(`${logPath}.1`, "utf8").trim().split("\n").length, 2);
  // oversize line is replaced by a stub, never written whole
  assert.equal(appendObserveLog({ ...base, planned: "x".repeat(10000) }, { stateDir: dir }), true);
  assert.match(readFileSync(logPath, "utf8"), /"truncated":true/);
  // a symlinked log is refused (and the link target untouched)
  const evil = stateDirWith();
  const target = join(tmp(), "target");
  writeFileSync(target, "keep\n");
  symlinkSync(target, join(evil, CLAIM_OBSERVE_LOG));
  assert.equal(appendObserveLog(base, { stateDir: evil }), false);
  assert.equal(readFileSync(target, "utf8"), "keep\n");
});

function statSyncMode(path) {
  return statSync(path).mode & 0o777;
}

/**
 * Offline harness: a fake Paseo server, fake trusted tools on disk (never executed), and a scripted
 * spawn that records every call. A call is "mutating" when it would write the registry or install hooks.
 */
function harness({ modeText, env = {}, claims } = {}) {
  const stateDir = stateDirWith(modeText);
  const tools = tmp("ade-claim-tools-");
  const claimsPy = join(tools, "ade_claims.py");
  const guard = join(tools, "ade-git-guard");
  const agentBin = join(tools, "agent-bin");
  mkdirSync(agentBin);
  writeFileSync(claimsPy, "# stub\n");
  writeFileSync(guard, "# stub\n");
  chmodSync(guard, 0o755);
  writeFileSync(join(agentBin, "git"), "# stub\n");
  const cwd = tmp("ade-claim-cwd-");
  const rows = claims ?? [{ id: "wt-test-1", path: cwd, shown_state: "active" }];
  /** @type {{ cmd: string, args: string[] }[]} */
  const calls = [];
  const spawn = (cmd, args) => {
    calls.push({ cmd, args });
    const sub = cmd === "git" ? args.slice(2).join(" ") : args[1];
    if (cmd === "git") {
      if (sub === "rev-parse HEAD") return { status: 0, stdout: "abc1234def\n", stderr: "" };
      if (sub === "config --get remote.origin.url") return { status: 0, stdout: "git@example.com:o/r.git\n", stderr: "" };
      if (sub === "rev-parse --git-dir") return { status: 0, stdout: ".git\n", stderr: "" };
    }
    if (cmd === "python3" && sub === "list") return { status: 0, stdout: JSON.stringify(rows), stderr: "" };
    return { status: 0, stdout: "", stderr: "" };
  };
  const lines = [];
  const deps = {
    env: { ADE_CLAIMS_PY: claimsPy, ADE_GIT_GUARD: guard, ADE_AGENT_BIN: agentBin, PATH: "/usr/bin", ...env },
    stateDir,
    spawn,
    log: (l) => lines.push(l),
    now: () => new Date("2026-11-13T00:00:00.000Z"),
  };
  const mutating = () => calls.filter((c) =>
    (c.cmd === "python3" && ["new", "bind-owner", "rebind-owner", "release"].includes(c.args[1])) || c.cmd === guard);
  const jsonl = () => {
    try {
      return readFileSync(join(stateDir, CLAIM_OBSERVE_LOG), "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
    } catch {
      return [];
    }
  };
  const hooks = new Map();
  const server = { addHook: (name, fn) => { hooks.set(name, fn); return () => hooks.delete(name); } };
  return { deps, server, hooks, calls, mutating, jsonl, lines, cwd, stateDir, claimsPy, guard, agentBin };
}

const WT = (h) => ({ worktree: { path: h.cwd, branch: "ws/obs", sourceCheckout: "/src/repo" } });
const OPEN = (h, env = { KEEP: "1" }) => ({ request: { agentId: "agent-1", cwd: h.cwd, env } });

for (const mode of ["observe", "enforce"]) {
  const modeText = mode;
  test(`worktree.create.after [${mode}]`, async () => {
    const h = harness({ modeText });
    registerWorktreeClaimHook(h.server, h.deps);
    await h.hooks.get("worktree.create.after")(WT(h));
    const rec = h.jsonl();
    assert.equal(rec.length, 1);
    assert.equal(rec[0].hook, "worktree.create.after");
    assert.equal(rec[0].mode, mode);
    assert.equal(rec[0].planned.argv[2], "new");
    assert.equal(rec[0].planned.ttlHours, 72);
    assert.equal(rec[0].ids.worktree, h.cwd);
    if (mode === "observe") {
      assert.deepEqual(h.mutating(), []);
      assert.match(h.lines[0], /^ade-claim\[observe\] worktree\.create\.after/);
    } else {
      const m = h.mutating();
      assert.equal(m.length, 2, "new + guard install");
      assert.deepEqual(m[0].args.slice(0, 2), [h.claimsPy, "new"]);
      assert.equal(m[1].cmd, h.guard);
    }
  });

  test(`workspace.archive.after [${mode}]`, async () => {
    const h = harness({ modeText });
    registerWorkspaceArchiveReleaseHook(h.server, h.deps);
    await h.hooks.get("workspace.archive.after")({ workspace: { id: "ws-1", cwd: h.cwd } });
    const rec = h.jsonl();
    assert.equal(rec.length, 1);
    assert.equal(rec[0].mode, mode);
    assert.deepEqual(rec[0].planned.argv.slice(2), ["release", "--id", "wt-test-1"]);
    assert.equal(h.mutating().length, mode === "observe" ? 0 : 1);
  });

  test(`agent.create.after [${mode}]`, async () => {
    const h = harness({ modeText });
    registerAgentClaimOwnerHook(h.server, h.deps);
    await h.hooks.get("agent.create.after")({ agent: { id: "agent-1", cwd: h.cwd } });
    const rec = h.jsonl();
    assert.equal(rec.length, 1);
    assert.equal(rec[0].mode, mode);
    assert.deepEqual(rec[0].planned.argv.slice(2, 4), ["bind-owner", "--id"]);
    assert.equal(h.mutating().length, mode === "observe" ? 0 : 1);
  });

  test(`agent.open.before [${mode}]`, async () => {
    const h = harness({ modeText, env: { PATH: "/usr/bin" } });
    registerAgentClaimEnvHook(h.server, h.deps);
    const input = OPEN(h, { KEEP: "1", ADE_CLAIM_ID: "foreign" });
    const out = await h.hooks.get("agent.open.before")(input);
    const rec = h.jsonl();
    assert.equal(rec.length, 1);
    assert.equal(rec[0].mode, mode);
    assert.equal(rec[0].planned.wouldChange, true);
    assert.deepEqual(rec[0].planned.ADE_CLAIM_ID, { set: "wt-test-1" });
    assert.deepEqual(rec[0].planned.PATH, { prepend: h.agentBin });
    assert.ok(!JSON.stringify(rec[0]).includes("KEEP"), "launch env values never logged");
    assert.equal(h.mutating().length, 0);
    if (mode === "observe") {
      assert.equal(out, undefined, "request untouched: no ADE_CLAIM_ID, no PATH change");
      assert.equal(input.request.env.ADE_CLAIM_ID, "foreign");
    } else {
      assert.equal(out.env.ADE_CLAIM_ID, "wt-test-1");
      assert.equal(out.env.PATH.split(":")[0], h.agentBin);
      assert.equal(out.env.KEEP, "1");
    }
  });
}

test("every hook honours ADE_CLAIM_DRY_RUN over an enforce file, and the file is re-read per call", async () => {
  const h = harness({ modeText: "enforce", env: { ADE_CLAIM_DRY_RUN: "1" } });
  registerAdeClaimHooks(h.server, h.deps);
  await h.hooks.get("worktree.create.after")(WT(h));
  await h.hooks.get("workspace.archive.after")({ workspace: { id: "w", cwd: h.cwd } });
  await h.hooks.get("agent.create.after")({ agent: { id: "agent-1", cwd: h.cwd } });
  assert.equal(await h.hooks.get("agent.open.before")(OPEN(h)), undefined);
  assert.deepEqual(h.mutating(), []);
  assert.deepEqual(h.jsonl().map((r) => r.mode), ["observe", "observe", "observe", "observe"]);

  // No restart: flip the flag file and the very next call enforces.
  const h2 = harness({ modeText: "observe" });
  registerAgentClaimEnvHook(h2.server, h2.deps);
  assert.equal(await h2.hooks.get("agent.open.before")(OPEN(h2)), undefined);
  writeFileSync(join(h2.stateDir, CLAIM_MODE_FILE), "enforce\n");
  const out = await h2.hooks.get("agent.open.before")(OPEN(h2));
  assert.equal(out.env.ADE_CLAIM_ID, "wt-test-1");
  rmModeFile(h2);
  assert.equal(await h2.hooks.get("agent.open.before")(OPEN(h2)), undefined, "deleted flag = observe");
});

function rmModeFile(h) {
  unlinkSync(join(h.stateDir, CLAIM_MODE_FILE)); // deleted flag = observe
}

test("missing mode file = observe for all four hooks (fail safe)", async () => {
  const h = harness(); // no mode file
  registerAdeClaimHooks(h.server, h.deps);
  await h.hooks.get("worktree.create.after")(WT(h));
  await h.hooks.get("workspace.archive.after")({ workspace: { id: "w", cwd: h.cwd } });
  await h.hooks.get("agent.create.after")({ agent: { id: "agent-1", cwd: h.cwd } });
  assert.equal(await h.hooks.get("agent.open.before")(OPEN(h)), undefined);
  assert.deepEqual(h.mutating(), []);
  assert.equal(h.jsonl().length, 4);
});

test("observe never throws on a waiting hook (bad payload, missing trusted helper, bad TTL)", async () => {
  const h = harness({ modeText: "observe", env: { ADE_CLAIM_TTL: "nope" } });
  registerAdeClaimHooks(h.server, h.deps);
  await h.hooks.get("worktree.create.after")(WT(h)); // bad ADE_CLAIM_TTL
  await h.hooks.get("worktree.create.after")({ worktree: null });
  assert.equal(await h.hooks.get("agent.open.before")({ request: { agentId: "" } }), undefined);
  const rec = h.jsonl();
  assert.equal(rec.length, 3);
  assert.ok(rec.every((r) => typeof r.error === "string" && r.mode === "observe"));
  assert.deepEqual(h.mutating(), []);
  // ...while enforce still fails loudly (abort creation) as before
  const e = harness({ modeText: "enforce", env: { ADE_CLAIM_TTL: "nope" } });
  registerWorktreeClaimHook(e.server, e.deps);
  await assert.rejects(() => e.hooks.get("worktree.create.after")(WT(e)), /ADE_CLAIM_TTL/);
});

test("observe lookup is read-only: only git rev-parse/config and ade_claims.py list run", async () => {
  const h = harness({ modeText: "observe" });
  registerAdeClaimHooks(h.server, h.deps);
  await h.hooks.get("worktree.create.after")(WT(h));
  await h.hooks.get("workspace.archive.after")({ workspace: { id: "w", cwd: h.cwd } });
  await h.hooks.get("agent.create.after")({ agent: { id: "agent-1", cwd: h.cwd } });
  await h.hooks.get("agent.open.before")(OPEN(h));
  for (const c of h.calls) {
    const ok = (c.cmd === "git" && ["rev-parse", "config"].includes(c.args[2]))
      || (c.cmd === "python3" && c.args[1] === "list");
    assert.ok(ok, `unexpected spawn in observe: ${c.cmd} ${c.args.join(" ")}`);
  }
});

test("a credential in the remote URL never reaches the JSONL or the stderr line (both modes)", async () => {
  const token = "ghp_SECRETTOKEN123";
  for (const modeText of ["observe", "enforce"]) {
    const h = harness({ modeText });
    const spawn = h.deps.spawn;
    h.deps.spawn = (cmd, args) => (cmd === "git" && args.slice(2).join(" ") === "config --get remote.origin.url")
      ? { status: 0, stdout: `https://x-access-token:${token}@github.com/o/r.git\n`, stderr: "" }
      : spawn(cmd, args);
    registerWorktreeClaimHook(h.server, h.deps);
    await h.hooks.get("worktree.create.after")(WT(h));
    const logged = JSON.stringify(h.jsonl()) + h.lines.join("\n");
    assert.ok(!logged.includes(token), `${modeText}: token leaked`);
    assert.ok(logged.includes("https://<redacted>@github.com/o/r.git"), `${modeText}: host kept`);
    // the real argv (enforce) still carries the URL: only the log is redacted
    if (modeText === "enforce") {
      const run = h.calls.find((c) => c.cmd === "python3" && c.args[1] === "new");
      assert.ok(run.args.join(" ").includes(token));
    }
  }
  assert.equal(redactUrlUserinfo("git@example.com:o/r.git"), "git@example.com:o/r.git");
  assert.equal(redactUrlUserinfo("ssh://git@h/x https://u:p@h2/y"), "ssh://<redacted>@h/x https://<redacted>@h2/y");
});

test("enforce records the ade-git-guard install outcome", async () => {
  const h = harness({ modeText: "enforce" });
  const spawn = h.deps.spawn;
  h.deps.spawn = (cmd, args) => (cmd === h.guard ? { status: 73, stdout: "", stderr: "busy" } : spawn(cmd, args));
  registerWorktreeClaimHook(h.server, h.deps);
  await h.hooks.get("worktree.create.after")(WT(h));
  assert.equal(h.jsonl()[0].planned.install, "failed (exit 73) (soft)");
});

// #638 D2: Paseo bundles index.server.ts to CJS and eval()s it, so import.meta.url is undefined in the
// daemon; hook.mjs threw at load ("path" argument must be of type string ... Received undefined).
test("resolvePluginRoot uses a real file: URL (plain Node ESM, tests)", () => {
  const r = resolvePluginRoot({ metaUrl: "file:///opt/ade/plugins/ade-claim/server/hook.mjs", home: "/nonexistent" });
  assert.deepEqual(r, { root: "/opt/ade/plugins/ade-claim", source: "file-url" });
});

test("resolvePluginRoot prefers Paseo's install record, then the shared checkout, when import.meta.url is undefined", () => {
  const home = mkdtempSync(join(tmpdir(), "ade-claim-home-"));
  for (const metaUrl of [undefined, null, "", "data:text/javascript,1", 42]) {
    assert.deepEqual(resolvePluginRoot({ metaUrl, home }), {
      root: join(home, "src", "djbclark-ade", "plugins", "ade-claim"),
      source: "home-fallback",
    });
  }
  mkdirSync(join(home, ".paseo"));
  const cfg = join(home, ".paseo", "config.json");
  writeFileSync(cfg, JSON.stringify({ plugins: { "ade-claim": { source: "directory", path: "/opt/x/plugins/ade-claim" } } }));
  assert.deepEqual(resolvePluginRoot({ home }), { root: "/opt/x/plugins/ade-claim", source: "paseo-install-record" });
  // relative, non-string or corrupt records are ignored, never trusted
  for (const bad of [JSON.stringify({ plugins: { "ade-claim": { path: "rel/dir" } } }), JSON.stringify({ plugins: { "ade-claim": { path: 7 } } }), "{not json"]) {
    writeFileSync(cfg, bad);
    assert.equal(resolvePluginRoot({ home }).source, "home-fallback");
  }
});

test("hook.mjs loads when import.meta is empty, as in Paseo's CJS bundle (esbuild turns it into {})", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ade-claim-cjs-"));
  const src = new URL(".", import.meta.url);
  for (const name of ["hook.mjs", "claim-lib.mjs", "snapshot-binding.mjs"]) {
    const text = readFileSync(new URL(name, src), "utf8").replaceAll("import.meta", "({})");
    assert.ok(text.length > 0);
    writeFileSync(join(dir, name), text);
  }
  const mod = await import(join(dir, "hook.mjs"));
  assert.equal(mod.PLUGIN_ROOT_RESOLVED, undefined);
  assert.equal(typeof mod.registerAdeClaimHooks, "function");
});

// ---- Q4 (2026-11-20): a claim whose owner agent is archived or gone passes to the next created agent ----

const OLD = "11111111-aaaa-bbbb-cccc-000000000001";
const NEW = "22222222-aaaa-bbbb-cccc-000000000002";

/** A harness whose claim is owned by OLD and whose SDK lookup answers `inspect(...)`. */
function rebindHarness({ modeText = "enforce", rowsFor, inspect, signal, sdk = true, rebindStatus = 0 } = {}) {
  const h = harness({ modeText });
  const rows = rowsFor
    ? rowsFor(h.cwd)
    : [{ id: "wt-test-1", path: h.cwd, shown_state: "active", owner: { agent: OLD, record: OLD } }];
  const base = h.deps.spawn;
  h.deps.spawn = (cmd, args, opts) => {
    if (cmd === "python3" && args[1] === "list") {
      h.calls.push({ cmd, args });
      return { status: 0, stdout: JSON.stringify(rows), stderr: "" };
    }
    if (cmd === "python3" && args[1] === "rebind-owner") {
      h.calls.push({ cmd, args });
      return { status: rebindStatus, stdout: "", stderr: rebindStatus ? "refused" : "" };
    }
    return base(cmd, args, opts);
  };
  registerAgentClaimOwnerHook(h.server, h.deps);
  const inspected = [];
  const context = sdk ? { signal, paseo: { agents: { ref: (id) => ({
    refresh: async () => {
      inspected.push(id);
      return inspect();
    },
  }) } } } : undefined;
  const create = () => h.hooks.get("agent.create.after")({ agent: { id: NEW, cwd: h.cwd } }, context);
  const rebinds = () => h.calls.filter((c) => c.cmd === "python3" && c.args[1] === "rebind-owner");
  const binds = () => h.calls.filter((c) => c.cmd === "python3" && c.args[1] === "bind-owner");
  const inspects = () => inspected;
  return { h, create, rebinds, binds, inspects };
}

const archived = (id = OLD) => ({ agent: { id, archivedAt: "2026-11-24T00:00:00Z" } });
const live = (id = OLD) => ({ agent: { id, archivedAt: null } });
const notFound = () => null;

test("Q4: a live owner is never rebound away", async () => {
  const t = rebindHarness({ inspect: () => live() });
  await t.create();
  assert.equal(t.rebinds().length, 0);
  assert.equal(t.binds().length, 0);
  assert.equal(t.h.mutating().length, 0);
  const rec = t.h.jsonl();
  assert.equal(rec.length, 1);
  assert.equal(rec[0].planned.action, "none");
});

test("Q4: an archived owner is rebound to the new agent, with one log line", async () => {
  const t = rebindHarness({ inspect: () => archived() });
  await t.create();
  assert.deepEqual(t.inspects(), [OLD]);
  assert.ok(t.h.calls.every(({ cmd, args }) =>
    (cmd === "git" && ["rev-parse", "config"].includes(args[2]))
    || (cmd === "python3" && ["list", "rebind-owner"].includes(args[1]))),
  "only existing registry and git calls; no Paseo CLI subprocess");
  assert.equal(t.rebinds().length, 1);
  assert.deepEqual(t.rebinds()[0].args.slice(1), ["rebind-owner", "--id", "wt-test-1", "--from-agent", OLD, "--owner-agent", NEW, "--owner-state", "archived"]);
  assert.equal(t.binds().length, 0, "the plain bind-owner path is not also run");
  const rec = t.h.jsonl();
  assert.equal(rec.length, 1, "one line per rebind");
  assert.equal(rec[0].error, undefined);
  assert.equal(rec[0].planned.action, "rebind-owner");
  assert.equal(rec[0].planned.from, OLD);
  assert.equal(rec[0].planned.to, NEW);
  assert.equal(rec[0].planned.claim, "wt-test-1");
  assert.equal(rec[0].planned.workspace, t.h.cwd);
  assert.equal(t.h.lines.length, 1);
  assert.ok(t.h.lines[0].includes(OLD) && t.h.lines[0].includes(NEW) && t.h.lines[0].includes("wt-test-1"));
});

test("Q4: an owner the SDK reports missing is rebound", async () => {
  const t = rebindHarness({ inspect: () => notFound() });
  await t.create();
  assert.equal(t.rebinds().length, 1);
  assert.equal(t.h.jsonl()[0].planned.owner_state, "gone");
});

test("Q4: observe mode logs the planned rebind and writes nothing", async () => {
  const t = rebindHarness({ modeText: "observe", inspect: () => archived() });
  await t.create();
  assert.equal(t.rebinds().length, 0);
  assert.equal(t.h.mutating().length, 0);
  const rec = t.h.jsonl();
  assert.equal(rec.length, 1);
  assert.equal(rec[0].mode, "observe");
  assert.equal(rec[0].planned.action, "rebind-owner");
});

test("Q4: a released claim is untouched (no active claim: no inspect, no rebind)", async () => {
  const t = rebindHarness({
    rowsFor: (cwd) => [{ id: "wt-test-1", path: cwd, shown_state: "released", owner: { agent: OLD, record: OLD } }],
    inspect: () => archived(),
  });
  await t.create();
  assert.equal(t.rebinds().length, 0);
  assert.equal(t.inspects().length, 0);
  assert.equal(t.h.jsonl()[0].planned.why, "no active claim for cwd");
});

test("Q4: an owner lookup failure fails closed (no rebind)", async () => {
  const failures = {
    "daemon error": () => { throw new Error("daemon down"); },
    "denied": () => { throw new Error("unauthorized"); },
    "timeout": () => { throw new Error("timed out"); },
    "another agent answered (prefix match)": () => archived("99999999-0000-0000-0000-000000000009"),
    "missing archive flag": () => ({ agent: { id: OLD } }),
    "invalid archive flag": () => ({ agent: { id: OLD, archivedAt: false } }),
    "missing result": () => undefined,
    "malformed result": () => ({ agent: null }),
  };
  for (const [name, inspect] of Object.entries(failures)) {
    const t = rebindHarness({ inspect });
    await t.create();
    assert.equal(t.rebinds().length, 0, name);
    assert.equal(t.h.mutating().length, 0, name);
    const rec = t.h.jsonl();
    assert.equal(rec.length, 1, name);
    assert.match(String(rec[0].error), /no rebind/, name);
  }
});

test("Q4: a missing SDK or a cancelled hook fails closed", async () => {
  const missing = rebindHarness({ sdk: false });
  await missing.create();
  assert.equal(missing.h.mutating().length, 0);
  assert.match(missing.h.jsonl()[0].error, /no rebind/);

  const controller = new AbortController();
  const cancelled = rebindHarness({ signal: controller.signal, inspect: () => {
    controller.abort();
    return archived();
  } });
  await cancelled.create();
  assert.deepEqual(cancelled.inspects(), [OLD]);
  assert.equal(cancelled.h.mutating().length, 0);
  assert.match(cancelled.h.jsonl()[0].error, /no rebind/);
});

test("Q4: a failed rebind-owner (claim changed owner meanwhile) is logged, never thrown", async () => {
  const t = rebindHarness({ inspect: () => archived(), rebindStatus: 2 });
  await t.create();
  assert.equal(t.rebinds().length, 1);
  assert.match(String(t.h.jsonl()[0].error), /rebind-owner failed \(exit 2\)/);
});

test("Q4: a harness-label owner with a session key is never rebound, even for a missing agent (adversary H1)", async () => {
  for (const owner of [
    { agent: "codex", record: "codex", session: "s1" },
    { agent: "codex", session: "s1" },
    { agent: "codex" },
    { agent: OLD, record: OLD, session: "s1" },
    { agent: OLD, record: "other" },
  ]) {
    const t = rebindHarness({
      rowsFor: (cwd) => [{ id: "wt-test-1", path: cwd, shown_state: "active", owner }],
      inspect: () => notFound(),
    });
    await t.create();
    assert.equal(t.rebinds().length, 0, JSON.stringify(owner));
    assert.equal(t.inspects().length, 0, "no lookup for a shape that is never taken");
    assert.equal(t.h.mutating().length, 0);
  }
});

test("Q4: a claim owned only by a record key (no owner.agent) is not rebound", async () => {
  const t = rebindHarness({
    rowsFor: (cwd) => [{ id: "wt-test-1", path: cwd, shown_state: "active", owner: { record: OLD } }],
    inspect: () => archived(),
  });
  await t.create();
  assert.equal(t.rebinds().length, 0);
  assert.equal(t.inspects().length, 0);
});

test("classifyOwnerAgent and buildAdeClaimsRebindOwnerArgv", () => {
  assert.equal(classifyOwnerAgent("a", archived("a")), "archived");
  assert.equal(classifyOwnerAgent("a", live("a")), "live");
  assert.equal(classifyOwnerAgent("a", notFound()), "gone");
  assert.equal(classifyOwnerAgent("a", {}), "unknown");
  assert.equal(classifyOwnerAgent("a", undefined), "unknown");
  assert.deepEqual(
    buildAdeClaimsRebindOwnerArgv({ adeClaimsScript: "/x/ade_claims.py", claimId: "wt-1", fromAgent: "a", ownerAgent: "b", ownerState: "gone" }).argv,
    ["rebind-owner", "--id", "wt-1", "--from-agent", "a", "--owner-agent", "b", "--owner-state", "gone"],
  );
  assert.throws(() => buildAdeClaimsRebindOwnerArgv({ adeClaimsScript: "/x", claimId: "wt-1", fromAgent: "a", ownerAgent: "a", ownerState: "gone" }));
  assert.throws(() => buildAdeClaimsRebindOwnerArgv({ adeClaimsScript: "/x", claimId: "bad id", fromAgent: "a", ownerAgent: "b", ownerState: "gone" }));
  assert.throws(() => buildAdeClaimsRebindOwnerArgv({ adeClaimsScript: "/x", claimId: "wt-1", fromAgent: "a", ownerAgent: "b" }));
});

// ---- 0.4.1: async spawns, agent.open.before deadline, registry coalescing (Paseo's hook RPC budget is 10 s) ----

const listCalls = (h) => h.calls.filter((c) => c.cmd === "python3" && c.args[1] === "list");

for (const mode of ["observe", "enforce"]) {
  test(`agent.open.before [${mode}] resolves within its deadline when the registry read hangs`, async () => {
    const h = harness({ modeText: mode, env: { PATH: "/usr/bin" } });
    const base = h.deps.spawn;
    h.deps.spawn = (cmd, args, opts) => (cmd === "python3" && args[1] === "list"
      ? (h.calls.push({ cmd, args }), new Promise(() => {}))
      : base(cmd, args, opts));
    h.deps.openBeforeDeadlineMs = 50;
    registerAgentClaimEnvHook(h.server, h.deps);
    const t0 = Date.now();
    const out = await h.hooks.get("agent.open.before")(OPEN(h));
    assert.ok(Date.now() - t0 < 2000, "returned near the deadline, not after the hang");
    const rec = h.jsonl();
    assert.equal(rec.length, 1);
    assert.match(rec[0].error, /claim lookup timed out after 50ms/);
    assert.equal(rec[0].planned.ADE_CLAIM_ID, "unchanged");
    if (mode === "observe") assert.equal(out, undefined);
    else {
      assert.equal(out.env.ADE_CLAIM_ID, undefined, "no claim id after a deadline");
      assert.equal(out.env.PATH.split(":")[0], h.agentBin, "PATH shim still prepended");
      assert.equal(out.env.KEEP, "1");
    }
  });
}

test("a slow async spawn is awaited by the other hooks too (async spawner contract)", async () => {
  const h = harness({ modeText: "enforce" });
  const base = h.deps.spawn;
  h.deps.spawn = async (cmd, args, opts) => { await new Promise((r) => setTimeout(r, 5)); return base(cmd, args, opts); };
  registerAdeClaimHooks(h.server, h.deps);
  await h.hooks.get("worktree.create.after")(WT(h));
  await h.hooks.get("agent.create.after")({ agent: { id: "agent-1", cwd: h.cwd } });
  assert.equal(h.mutating().length, 3, "new + guard install + bind-owner");
});

test("concurrent agent.open.before calls share ONE ade_claims.py list spawn; TTL reuse; failures not cached", async () => {
  let t = Date.parse("2026-11-13T00:00:00.000Z");
  const h = harness({ modeText: "enforce" });
  h.deps.now = () => new Date(t);
  const base = h.deps.spawn;
  let release;
  const gate = new Promise((r) => { release = r; });
  let failNext = false;
  // The common path: no claim for this cwd, so the coalesced read decides and no confirming read runs.
  h.deps.spawn = async (cmd, args, opts) => {
    if (cmd === "python3" && args[1] === "list") {
      h.calls.push({ cmd, args });
      await gate;
      return failNext ? { status: 1, stdout: "", stderr: "boom" } : { status: 0, stdout: "[]", stderr: "" };
    }
    return base(cmd, args, opts);
  };
  registerAgentClaimEnvHook(h.server, h.deps);
  const open = () => h.hooks.get("agent.open.before")(OPEN(h));
  const burst = Array.from({ length: 6 }, open);
  await new Promise((r) => setTimeout(r, 20));
  release();
  const outs = await Promise.all(burst);
  assert.ok(outs.every((o) => o.env.ADE_CLAIM_ID === undefined && o.env.PATH.split(":")[0] === h.agentBin));
  assert.equal(listCalls(h).length, 1, "six concurrent opens, one registry read");
  t += 1500;
  await open();
  assert.equal(listCalls(h).length, 1, "within the TTL the result is reused");
  t += 1000; // 2.5 s after the read: expired
  failNext = true;
  const failed = await open();
  assert.equal(listCalls(h).length, 2, "after the TTL a fresh read runs");
  assert.equal(failed.env.ADE_CLAIM_ID, undefined, "failed read: no claim id, PATH still set");
  failNext = false;
  await open();
  assert.equal(listCalls(h).length, 3, "the failure was not cached");
});

test("agent.open.before confirms an exporting claim with its own fresh read (cached data never exports)", async () => {
  const h = harness({ modeText: "enforce" });
  registerAgentClaimEnvHook(h.server, h.deps);
  const open = () => h.hooks.get("agent.open.before")(OPEN(h));
  const out = await open();
  assert.equal(out.env.ADE_CLAIM_ID, "wt-test-1");
  assert.equal(listCalls(h).length, 2, "cached read + confirming read");
  const out2 = await open(); // the first read is now cached (TTL); the confirm is still fresh
  assert.equal(out2.env.ADE_CLAIM_ID, "wt-test-1");
  assert.equal(listCalls(h).length, 3, "TTL hit for the first read, one more fresh confirm");
});

test("regression (adversary 9fa0ae2b): B opening within the TTL after A was bound does not get A's claim id", async () => {
  let t = Date.parse("2026-11-13T00:00:00.000Z");
  const h = harness({ modeText: "enforce" });
  h.deps.now = () => new Date(t);
  const base = h.deps.spawn;
  let owner = {};
  h.deps.spawn = async (cmd, args, opts) => {
    if (cmd === "python3" && args[1] === "list") {
      h.calls.push({ cmd, args });
      return { status: 0, stdout: JSON.stringify([{ id: "wt-c-1", path: h.cwd, shown_state: "active", owner: { ...owner } }]), stderr: "" };
    }
    return base(cmd, args, opts);
  };
  registerAgentClaimEnvHook(h.server, h.deps);
  const A = "aaaaaaaa-0000-4000-8000-000000000001";
  const B = "bbbbbbbb-0000-4000-8000-000000000002";
  const open = (id) => h.hooks.get("agent.open.before")({ request: { agentId: id, cwd: h.cwd, env: {} } });
  const a = await open(A);
  assert.equal(a.env.ADE_CLAIM_ID, "wt-c-1", "A opens while the claim is unowned");
  owner = { agent: A, record: A }; // agent.create.after(A) bound A
  t += 1000; // inside the 2 s TTL: the cached list still shows no owner
  const b = await open(B);
  assert.equal(b.env.ADE_CLAIM_ID, undefined, "B must not get A's claim id");
  assert.equal(b.env.PATH.split(":")[0], h.agentBin, "PATH shim still prepended for B");
});

test("agent.open.before: the confirming read shares the deadline", async () => {
  const h = harness({ modeText: "enforce" });
  const base = h.deps.spawn;
  let n = 0;
  h.deps.spawn = (cmd, args, opts) => {
    if (cmd === "python3" && args[1] === "list" && ++n === 2) { h.calls.push({ cmd, args }); return new Promise(() => {}); }
    return base(cmd, args, opts);
  };
  h.deps.openBeforeDeadlineMs = 50;
  registerAgentClaimEnvHook(h.server, h.deps);
  const out = await h.hooks.get("agent.open.before")(OPEN(h));
  assert.equal(out.env.ADE_CLAIM_ID, undefined, "unconfirmed claim is never exported");
  assert.match(h.jsonl()[0].error, /claim lookup timed out after 50ms/);
});

test("mutating hooks read the registry fresh (a cached read cannot make them act on a stale claim)", async () => {
  let t = Date.parse("2026-11-13T00:00:00.000Z");
  const h = harness({ modeText: "enforce" });
  h.deps.now = () => new Date(t);
  registerAdeClaimHooks(h.server, h.deps);
  await h.hooks.get("agent.open.before")(OPEN(h)); // primes the open.before reader
  const before = listCalls(h).length;
  await h.hooks.get("agent.create.after")({ agent: { id: "agent-1", cwd: h.cwd } });
  await h.hooks.get("agent.create.after")({ agent: { id: "agent-1", cwd: h.cwd } });
  await h.hooks.get("workspace.archive.after")({ workspace: { id: "ws-1", cwd: h.cwd } });
  assert.equal(listCalls(h).length - before, 3, "each mutating hook call did its own read");
});

// ---- spawnAsync: process-group kill, output cap ----

test("spawnAsync resolves near the timeout when a grandchild holds the pipes open", async () => {
  const t0 = Date.now();
  const r = await spawnAsync("sh", ["-c", "sleep 30 & wait"], { timeoutMs: 300 });
  const dt = Date.now() - t0;
  assert.equal(r.status, null);
  assert.match(r.stderr, /^sh timed out after 300ms$/);
  assert.ok(dt < 5000, `resolved in ${dt} ms, not after the 30 s grandchild`);
});

test("spawnAsync returns spawnSync-shaped results for exit codes and output", async () => {
  const ok = await spawnAsync("sh", ["-c", "printf out; printf err >&2"], { timeoutMs: 5000 });
  assert.deepEqual(ok, { status: 0, stdout: "out", stderr: "err" });
  const bad = await spawnAsync("sh", ["-c", "echo no >&2; exit 7"], { timeoutMs: 5000 });
  assert.equal(bad.status, 7);
  assert.equal(bad.stderr, "no\n");
  const missing = await spawnAsync("/nonexistent/ade-claim-test-binary", [], { timeoutMs: 5000 });
  assert.equal(missing.status, null);
  assert.match(missing.stderr, /ENOENT/);
});

test("spawnAsync kills the group past the output cap and says so (not 'timed out')", async () => {
  const r = await spawnAsync("sh", ["-c", "yes | head -c 5000000; sleep 30 & wait"], { timeoutMs: 20000, maxBuffer: 1000 });
  assert.equal(r.status, null);
  assert.match(r.stderr, /output exceeded 1000 bytes/);
  assert.doesNotMatch(r.stderr, /timed out/);
});
