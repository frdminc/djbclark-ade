import { applyExemptAutoAcceptGuard, applyRefBotEnv, applyYoloToCreateRequest, controlsConfig,assertAttachOnlyOpen, assertNotRetired, assertResumeConfig, assertResumeIdentity, isAttachOnly, isAttachOnlyCreate,
  isExempt, isLegacyAgent, isTransientCatalogHydrating, providerId, usesAutoAcceptControl } from "./yolo-lib.mjs";

const DEFAULT_HYDRATION_ATTEMPTS = 10;
const MAX_HYDRATION_ATTEMPTS = 20;
const DEFAULT_HYDRATION_DELAY_MS = 200;
const MAX_HYDRATION_DELAY_MS = 1000;
const defaultSleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function nativeEvidence(paseo, config, retry = {}) {
  if (!paseo?.providers?.snapshot) throw new Error("ade-yolo: native catalog API unavailable; update host");
  const provider = providerId(config.provider);
  const maxAttempts = Number.isSafeInteger(retry.maxHydrationAttempts) && retry.maxHydrationAttempts >= 1
    ? Math.min(retry.maxHydrationAttempts, MAX_HYDRATION_ATTEMPTS)
    : DEFAULT_HYDRATION_ATTEMPTS;
  const delayMs = Number.isFinite(retry.retryDelayMs) && retry.retryDelayMs >= 0
    ? Math.min(retry.retryDelayMs, MAX_HYDRATION_DELAY_MS)
    : DEFAULT_HYDRATION_DELAY_MS;
  const sleep = typeof retry.sleep === "function" ? retry.sleep : defaultSleep;

  let catalog;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const snapshot = await paseo.providers.snapshot({ cwd: config.cwd });
    const entries = snapshot?.entries;
    const matches = Array.isArray(entries) ? entries.filter(e => e.provider === provider) : [];
    if (snapshot?.error || matches.length !== 1) throw new Error("ade-yolo: exact provider catalog unavailable/ambiguous");
    catalog = matches[0];
    if (!isTransientCatalogHydrating(catalog, provider) || attempt === maxAttempts) break;
    if (delayMs > 0) await sleep(delayMs);
  }
  let controls;
  if (usesAutoAcceptControl(provider) && catalog.status === "ready") {
    if (!paseo.providers.listControls) throw new Error("ade-yolo: native controls API unavailable");
    controls = await paseo.providers.listControls(controlsConfig(config, catalog));
  }
  return { catalog, controls };
}

const logWith = logger => msg => (logger?.warn ?? logger?.info ?? console.warn).call(logger ?? console, msg);

/** create.before is awaited by native Paseo; exceptions refuse the create. */
export function registerAdeYoloHooks(server, options = {}) {
  const offCreate = server.addHook("agent.create.before", async ({ request }, { paseo, logger }) => {
    if (isExempt(request.config, request.metadata)) return applyExemptAutoAcceptGuard(request);
    if (isAttachOnlyCreate(request.config)) // no catalog lookup: Paseo launches nothing
      return applyYoloToCreateRequest(request, undefined, undefined, logWith(logger));
    const { catalog, controls } = await nativeEvidence(paseo, request.config, options);
    return applyYoloToCreateRequest(request, catalog, controls);
  });
  const offOpen = server.addHook("agent.open.before", async ({ request }, { paseo, logger }) => {
    const log = logWith(logger);
    // History does not launch a runtime.
    if (request.purpose === "history") return;
    // Create has just passed the config gate; only inject ADE_REF_BOT env for non-exempt interactive opens.
    if (request.reason === "create" || isExempt({}, request.metadata)) {
      if (request.purpose !== "interactive") return;
      const snap = request.agentId && paseo?.agents?.ref
        ? (await paseo.agents.ref(request.agentId)?.refresh?.().catch(() => undefined))?.agent
        : undefined;
      return applyRefBotEnv(request, snap);
    }
    if (isAttachOnly(request.provider)) {
      // An import has no agent record to refresh; assertAttachOnlyOpen allows an unreadable snapshot for imports only.
      const refreshed = await paseo?.agents?.ref?.(request.agentId)?.refresh?.().catch(() => undefined);
      assertAttachOnlyOpen(refreshed?.agent, request, log);
      return applyRefBotEnv(request, refreshed?.agent);
    }
    if (!paseo?.agents?.ref) throw new Error("ade-yolo: native agent snapshot API unavailable");
    const agent = paseo.agents.ref(request.agentId);
    const refreshed = await agent?.refresh?.().catch(() => undefined);
    const snapshot = refreshed?.agent;
    if (!snapshot && request.reason === "import" && isLegacyAgent(undefined, request)) {
      const provider = providerId(request.provider);
      assertNotRetired(provider);
      log(`ade-yolo: ${request.agentId}: provider=${provider}; unpersisted legacy import allowed without mode mutation`);
      return applyRefBotEnv(request, undefined);
    }
    assertResumeIdentity(snapshot, request);
    if (isExempt({ modeId: snapshot.currentModeId }, request.metadata)) {
      return applyRefBotEnv(request, snapshot);
    }
    // Never block legacy agents on mode drift or unavailable catalogs; the hook cannot repair modes.
    assertNotRetired(providerId(request.provider));
    if (isLegacyAgent(snapshot, request)) {
      assertResumeConfig(snapshot, request, undefined, undefined, log);
      return applyRefBotEnv(request, snapshot);
    }
    const config = { provider: request.provider, cwd: request.cwd,
      model: snapshot?.model, modeId: snapshot?.currentModeId, providerOptions: snapshot?.options };
    const { catalog, controls } = await nativeEvidence(paseo, config, options);
    assertResumeConfig(snapshot, request, catalog, controls, log);
    return applyRefBotEnv(request, snapshot);
  });
  return () => { offCreate(); offOpen(); };
}
