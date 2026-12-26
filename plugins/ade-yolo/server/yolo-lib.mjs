import hermesProfiles from "./hermes-profiles.json" with { type: "json" };

/** Pure planning from native IDs/controls. Mirrors bin/paseo_yolo.py except Pi: the 2026-11-12 ruling admits a modeless Pi here, while the CLI planner still reports it unverified. */
export const YOLO_BY_PROVIDER = {
  claude: { modeId: "bypassPermissions" },
  "claude-mit": { modeId: "bypassPermissions" }, // profile provider (extends claude, own CLAUDE_CONFIG_DIR): config/claude-accounts.toml
  codex: { modeId: "full-access" },
  antigravity: { modeId: "full-access" },
  copilot: { modeId: "allow-all" },
};
// tests/test_paseo_yolo.py checks the packaged list against config/lead-profiles.toml.
const HERMES_PROFILES = new Set(hermesProfiles);

export function usesAutoAcceptControl(provider) {
  return provider === "cursor" || provider === "grok" || HERMES_PROFILES.has(provider);
}

/** Providers that never raise permission requests; a modeless ready catalog needs no patch. */
export const UNATTENDED_BY_CONSTRUCTION = new Set(["pi"]);
/**
 * Providers that ATTACH to a process already running in a Herdr pane (herdr-harness plugin: `herdr-generic`,
 * `herdr-omp`, and its v0.2.0-alpha.1 replacement `herdr-pi`; the opt-in shell binding is part of `herdr-generic`).
 * Paseo starts nothing and cannot set a permission mode there: the pane's own launch decides it, so ade-yolo's premise
 * (Paseo sets the unattended mode at create/resume) does not apply. Deliberately NOT in UNATTENDED_BY_CONSTRUCTION: a
 * Claude pane in default mode does prompt. Reports of 2026-11-13 (agent 5fd0bef1, paseo4herdr) and 2026-11-29
 * (herdr-pi binding for Herdr tab aiuse-src): every herdr chat open/bind and session import was refused. Exact ids
 * only, never generalised to unknown or modeless providers.
 */
export const ATTACH_ONLY = new Set(["herdr-generic", "herdr-omp", "herdr-pi"]);
/**
 * Attach-only providers whose create can also LAUNCH a process. `herdr-omp` and `herdr-pi` have a launch spec: a
 * create without the herdr-harness bind option (`providerOptions.herdrBind`) starts a fresh process in a new pane
 * rather than attaching to an existing one. Only a create that carries the bind option (`terminalId`) is attach-only;
 * `herdr-generic` has no launch.
 */
export const ATTACH_OR_LAUNCH = new Set(["herdr-omp", "herdr-pi"]);
export const HERDR_BIND_OPTION = "herdrBind";
export const STAMP_METADATA_KEY = "ade-yolo.applied";
export const RESTRICTIVE_MODE_IDS = new Set(["plan", "read-only", "dontAsk"]);
export const SKIP_METADATA_KEY = "ade-yolo.skip";
export const SCOPE_METADATA_KEY = "ade.work-scope";
export const RETIRED_PROVIDERS = ["omp", "opencode", "crush", "agy"]; // grok un-retired 2026-12-08: the grok TUI (@xai-official/grok) is reinstalled and SuperGrok is active again (operator); see changelog grok-tui-return
/** Mirror of frdminc/better-paseo server/turn-refs.ts provider -> Ref prefix map. */
export const REF_BOT_PREFIXES = Object.freeze({
  claude: "CLAUDE",
  codex: "CODEX",
  antigravity: "ANTIGRAVITY",
  pi: "PI",
  opencode: "OPENCODE",
  hermes: "HERMES",
  grok: "GROK",
  copilot: "COPILOT",
  muse: "MUSE",
});
/** Mirror of frdminc/better-paseo server/turn-refs.ts helper/Herald title opt-out list. */
export const TURN_REF_EXEMPT_TITLES = new Set([
  "Herald summary",
  "Title generator",
  "Title generation",
  "Timeline translator",
  "Timeline translation",
]);
const TURN_REF_PARENT_LABEL = "paseo.parent-agent-id";
const TURN_REF_HELPER_LABELS = new Set([
  "better-paseo.title-helper",
  "better-paseo.translation-helper",
]);
export function turnRefBotPrefix(provider) {
  const base = providerId(provider);
  if (!base) return null;
  if (REF_BOT_PREFIXES[base]) return REF_BOT_PREFIXES[base];
  const cleaned = base.replace(/[^A-Za-z0-9]/g, "_").toUpperCase().slice(0, 32);
  return cleaned || "AGENT";
}
function hasExemptRefLabel(labels) {
  if (!labels || typeof labels !== "object") return false;
  if (labels[TURN_REF_PARENT_LABEL]) return true;
  for (const key of Object.keys(labels)) {
    const lower = key.toLowerCase();
    if (lower === "herald.role" || lower.startsWith("herald.")) return true;
    if (TURN_REF_HELPER_LABELS.has(key) || lower.startsWith("better-paseo.")) return true;
  }
  return false;
}
/** Strict opt-out matching frdminc/better-paseo isTurnRefExempt: never inject ADE_REF_BOT into Herald, helpers, subagents, or background sessions. */
export function isTurnRefExempt(request, snapshot) {
  if (request?.background === true || snapshot?.background === true) return true;
  if (request?.parentAgentId != null || snapshot?.parentAgentId != null) return true;
  if (hasExemptRefLabel(request?.labels) || hasExemptRefLabel(snapshot?.labels)) return true;
  if (hasExemptRefLabel(request?.metadata) || hasExemptRefLabel(snapshot?.metadata)) return true;
  const title = (request?.title ?? snapshot?.title ?? "").trim();
  if (TURN_REF_EXEMPT_TITLES.has(title)) return true;
  return false;
}
/** Return patched open request with env.ADE_REF_BOT for interactive user-facing sessions, else undefined. */
export function applyRefBotEnv(request, snapshot) {
  if (!request || request.purpose !== "interactive") return undefined;
  if (isTurnRefExempt(request, snapshot)) return undefined;
  if (request.env && typeof request.env.ADE_REF_BOT === "string" && request.env.ADE_REF_BOT.trim()) {
    return undefined;
  }
  const bot = turnRefBotPrefix(request.provider ?? snapshot?.provider);
  if (!bot) return undefined;
  return { ...request, env: { ...request.env, ADE_REF_BOT: bot } };
}
/** Narrow startup-hydration predicate: only an enabled, error-free catalog explicitly in "loading" status. */
export function isTransientCatalogHydrating(catalog, provider) {
  return Boolean(
    catalog && catalog.provider === provider && catalog.enabled === true && !catalog.error && catalog.status === "loading",
  );
}
/** Needs no catalog, so it also runs before the legacy resume allowance. */
export function assertNotRetired(provider) {
  if (RETIRED_PROVIDERS.includes(provider))
    throw new Error(`ade-yolo: ${provider}: retired client is not an ordinary dispatch route`);
}
export function providerId(provider) {
  return typeof provider === "string" ? provider.trim().split("/", 1)[0] : "";
}
/** `paseo.providers.listControls` (like `listFeatures`) takes `provider/model`; a hook config carries them apart or a bare provider (2026-12-04: Cursor "Composer 2.5" create failed `Expected config.provider in "provider/model" format`). Model: explicit, else the catalog default, else its first; none -> refuse clearly. Assumption: with no explicit model, the daemon launches the catalog default (else the first model); the evidence is for that model. */
export function controlsConfig(config, catalog) {
  const provider = providerId(config?.provider);
  const suffix = typeof config?.provider === "string" ? config.provider.trim().slice(provider.length + 1) : "";
  const valid = m => typeof m?.id === "string" && m.id.trim() !== "";
  const models = Array.isArray(catalog?.models) ? catalog.models.filter(valid) : []; // drop bad ids first so a bad default/first entry cannot hide a valid one
  const model = [suffix, config?.model, models.find(m => m.isDefault)?.id, models[0]?.id]
    .find(m => typeof m === "string" && m.trim() !== "");
  if (!model) throw new Error(`ade-yolo: ${provider}: no model to read controls for`);
  // The host's draft schema takes optional fields as absent, never null (2026-12-16: a modeless grok resume
  // sent `modeId: null` from `currentModeId` and Paseo 0.21.1 refused every open with invalid_type).
  const present = Object.entries(config ?? {}).filter(([, value]) => value !== null && value !== undefined);
  return { ...Object.fromEntries(present), provider: `${provider}/${model.trim()}` };
}
/** Exact id (an optional `/model` suffix is Paseo's own form): leading/trailing whitespace never matches. */
export function isAttachOnly(provider) {
  return typeof provider === "string" && provider === provider.trim() && ATTACH_ONLY.has(providerId(provider));
}
/** Create of an attach-only provider that binds an existing pane; herdr-omp without the bind option launches, so it is not one. */
export function isAttachOnlyCreate(config) {
  if (!isAttachOnly(config?.provider)) return false;
  if (!ATTACH_OR_LAUNCH.has(providerId(config.provider))) return true;
  const bind = config.providerOptions?.[HERDR_BIND_OPTION];
  return typeof bind?.terminalId === "string" && bind.terminalId.trim() !== "";
}
export const ATTACH_ONLY_NOTE = "attach-only: mode decided by the pane's launch";
export function shouldSkip(metadata) {
  const value = metadata?.[SKIP_METADATA_KEY];
  return [true, 1, "1", "true", "yes"].includes(value) ||
    ["external-security-critical", "operator-restrictive"].includes(metadata?.[SCOPE_METADATA_KEY]);
}
export function isExempt(config, metadata) {
  return shouldSkip(metadata) || RESTRICTIVE_MODE_IDS.has(config?.modeId);
}
/**
 * Exempt create of an Auto Accept toggle provider (operator ruling 2026-12-20, docs/agent-modes.md A4). A host default
 * `agents.providers.<id>.options.auto_accept: true` is merged under the agent's own options when the session starts,
 * after this hook, so an exempt create that says nothing would still auto-accept. Write an explicit `false` so the
 * restriction holds; a value the request set itself is kept. Unstamped: nothing was granted.
 */
export function applyExemptAutoAcceptGuard(request) {
  const config = request?.config ?? {};
  if (!isExempt(config, request?.metadata) || !usesAutoAcceptControl(providerId(config.provider))) return undefined;
  const options = config.providerOptions;
  if (options && typeof options === "object" && Object.hasOwn(options, "auto_accept")) return undefined;
  return { ...request, config: { ...config, providerOptions: { ...options, auto_accept: false } } };
}

/** A provider's default is never proof of unattended operation. */
export function planYoloPatch(config, metadata, catalog, controls) {
  if (isExempt(config, metadata)) return null;
  const provider = providerId(config?.provider);
  const unavailable = reason => { throw new Error(`ade-yolo: ${provider}: ${reason}`); };
  assertNotRetired(provider);
  if (isAttachOnlyCreate(config)) return null; // no patch: Paseo launches nothing (see ATTACH_ONLY)
  if (!catalog || catalog.provider !== provider || catalog.enabled !== true || catalog.status !== "ready" || catalog.error)
    return unavailable("native provider catalog is not enabled/ready");
  if (!Array.isArray(catalog.modes) || catalog.modes.some(m => !m || typeof m.id !== "string" || !m.id))
    return unavailable("native mode IDs are missing; labels/defaultMode are insufficient");
  const ids = catalog.modes.map(m => m.id);
  if (new Set(ids).size !== ids.length) return unavailable("duplicate native mode IDs");
  if (provider.toLowerCase().startsWith("hermes-")) {
    if (!HERMES_PROFILES.has(provider)) return unavailable("Hermes profile provider is not enrolled");
    if (ids.length === 0) return unavailable("Hermes profile catalog has no native modes");
  } else {
    const sourceMode = YOLO_BY_PROVIDER[provider]?.modeId;
    if (ids.includes(sourceMode)) return { modeId: sourceMode };
    const marked = catalog.modes.filter(m => m.isUnattended === true);
    if (marked.length === 1) return { modeId: marked[0].id };
  }
  // For ACP, require the daemon's advertised Auto Accept toggle. Hermes
  // profiles expose edit modes, so always verify the control for these profiles.
  if (usesAutoAcceptControl(provider) && !controls?.error && Array.isArray(controls?.controls) &&
      controls.controls.some(c => c?.type === "toggle" && c.key === "auto_accept")) {
    const modeId = config.modeId ?? catalog.defaultModeId ?? null;
    if (modeId !== null && !ids.includes(modeId)) return unavailable(`${provider} mode absent from native catalog`);
    return { ...(modeId === null ? {} : { modeId }),
      providerOptions: { ...config.providerOptions, auto_accept: true } };
  }
  // Operator ruling 2026-11-12: Pi never raises permission requests, so a modeless Pi catalog is
  // unattended by construction. Explicit allowlist: no other modeless provider (Hermes, unknown) is
  // generalised from this. Pi with modes uses the catalog-marked rule above; unmarked modes refuse.
  if (UNATTENDED_BY_CONSTRUCTION.has(provider) && ids.length === 0) return {};
  return unavailable("no source-backed/catalog-marked unattended mode or supported control");
}
export function applyYoloToCreateRequest(request, catalog, controls, log = () => {}) {
  const config = request?.config ?? {};
  const patch = planYoloPatch(config, request?.metadata, catalog, controls);
  // Attach-only: unchanged and unstamped, so a later open reads as legacy rather than demanding saved-mode evidence.
  if (!patch && isAttachOnlyCreate(config) && !isExempt(config, request?.metadata)) {
    log(`ade-yolo: ${providerId(config.provider)}: create ${ATTACH_ONLY_NOTE}`);
    return undefined;
  }
  // The stamp marks agents this plugin created: only they must carry saved-mode evidence on resume.
  return patch ? { ...request, config: { ...config, ...patch },
    metadata: { ...request?.metadata, [STAMP_METADATA_KEY]: "1" } } : undefined;
}

/** Identity precedes any mode-based exemption: a mismatched snapshot must not exempt itself. */
export function assertResumeIdentity(snapshot, request) {
  if (!snapshot || snapshot.id !== request.agentId || snapshot.provider !== providerId(request.provider))
    throw new Error("ade-yolo: resume identity/readback unavailable");
}

/**
 * Open of an attach-only provider (resume, refresh or import). An import has no agent record yet, so no snapshot is
 * readable: only an unstamped import can continue without one. Wherever a snapshot IS readable, identity is still checked.
 */
export function assertAttachOnlyOpen(snapshot, request, log = () => {}) {
  // Only an import may lack a snapshot (no agent record yet); a resume or refresh needs one, as for any provider.
  if (snapshot || request.reason !== "import" || !isLegacyAgent(undefined, request)) assertResumeIdentity(snapshot, request);
  log(`ade-yolo: ${providerId(request.provider)}: open ${ATTACH_ONLY_NOTE} (${snapshot ? "snapshot identity verified" : "no snapshot readable"})`);
}

const blank = v => v === undefined || v === null || v === "";
/** Saved evidence of unattended operation: a mode ID or an explicit auto_accept option. */
export function hasSavedEvidence(snapshot) {
  return !blank(snapshot?.currentModeId) || !blank(snapshot?.options?.auto_accept);
}
/**
 * An agent this plugin never stamped (created before install, with the plugin disabled, internal, or imported) is
 * legacy. Agents expose no install-time field, so "created before install" implies "no stamp" (the converse is false: disabled, internal and imported agents read as legacy too).
 */
export function isLegacyAgent(snapshot, request) {
  return blank(snapshot?.metadata?.[STAMP_METADATA_KEY]) && blank(request?.metadata?.[STAMP_METADATA_KEY]);
}
/** Legacy agent with no saved evidence at all (Hermes, pre-plugin agents): allowed, never refused. */
export function isLegacyWithoutEvidence(snapshot, request) {
  return isLegacyAgent(snapshot, request) && !hasSavedEvidence(snapshot);
}

/** Pre-open check only: this is not post-open runtime readback. `log` receives allow-with-note events. */
export function assertResumeConfig(snapshot, request, catalog, controls, log = () => {}) {
  assertResumeIdentity(snapshot, request);
  const config = { provider: request.provider, modeId: snapshot.currentModeId,
    providerOptions: snapshot.options };
  if (isExempt(config, request.metadata)) return;
  assertNotRetired(providerId(request.provider));
  if (isAttachOnly(request.provider)) return assertAttachOnlyOpen(snapshot, request, log);
  if (isLegacyAgent(snapshot, request)) {
    log(`ade-yolo: ${request.agentId}: provider=${providerId(request.provider)} saved mode=${JSON.stringify(snapshot.currentModeId ?? null)} auto_accept=${JSON.stringify(snapshot.options?.auto_accept ?? null)}; legacy agent allowed without mode mutation`);
    return;
  }
  const provider = providerId(request.provider);
  if (request.reason === "resume" && isTransientCatalogHydrating(catalog, provider)) {
    const expectedMode = YOLO_BY_PROVIDER[provider]?.modeId;
    if (expectedMode) {
      if (blank(snapshot.currentModeId)) {
        throw new Error("ade-yolo: saved mode evidence missing; explicit repair and readback required before resume");
      } else if (snapshot.currentModeId !== expectedMode) {
        throw new Error("ade-yolo: saved mode drift; explicit repair and readback required before resume");
      }
      log(`ade-yolo: ${request.agentId}: provider=${provider} catalog still loading post-boot; saved mode=${JSON.stringify(snapshot.currentModeId)} matches source-backed unattended mode; allowing resume without mutation`);
      return;
    }
    if (UNATTENDED_BY_CONSTRUCTION.has(provider)) {
      log(`ade-yolo: ${request.agentId}: provider=${provider} catalog still loading post-boot; unattended by construction; allowing resume without mutation`);
      return;
    }
  }
  const patch = planYoloPatch(config, request.metadata, catalog, controls);
  if (patch.modeId) {
    if (blank(snapshot.currentModeId)) {
      throw new Error("ade-yolo: saved mode evidence missing; explicit repair and readback required before resume");
    } else if (snapshot.currentModeId !== patch.modeId)
      throw new Error("ade-yolo: saved mode drift; explicit repair and readback required before resume");
  }
  if (patch.providerOptions?.auto_accept === true) {
    if (blank(snapshot.options?.auto_accept)) {
      throw new Error("ade-yolo: saved auto_accept is unverified; explicit repair required before resume");
    } else if (snapshot.options.auto_accept !== true)
      throw new Error("ade-yolo: saved auto_accept is unverified; explicit repair required before resume");
  }
}
