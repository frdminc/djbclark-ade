import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { BROKER_TIMEOUT_MS, createSecretspecApiKeyAuth } from "../_shared/secretspec.mjs";

const exec = promisify(execFile);
export { BROKER_TIMEOUT_MS };
export const ACCOUNTS = Object.freeze([
  ["djbclark", "OPENCODE_GO_API_KEY_DJBCLARK"],
  ["dclark", "OPENCODE_GO_API_KEY_DCLARKUS"],
  ["t-e", "OPENCODE_GO_API_KEY_TECHNOEUPHORA"],
]);

// Each provider identity owns exactly one credential; no global switch/failover.
export function accountProviders(native, run = exec, catalog = () => undefined) {
  const accountModels = (id, all) => {
    const staticModels = all ? native.getAllModels?.() ?? native.getModels() : native.getModels();
    let refreshed;
    try {
      const source = catalog();
      refreshed = all ? source?.getAllModels?.() ?? source?.getModels() : source?.getModels();
    } catch {
      // Model enumeration still works when Pi's refreshed catalog is unavailable.
    }
    return (refreshed?.length ? refreshed : staticModels).flatMap(model => {
      // Retain the native transport even if models.json customized the source.
      const transport = staticModels.find(entry => entry.id === model.id && entry.api === model.api)
        ?? staticModels.find(entry => entry.api === model.api);
      if (!transport) return [];
      const { baseUrl, headers } = transport;
      return [{ ...model, provider: id, baseUrl, headers }];
    });
  };
  return ACCOUNTS.map(([label, secret]) => {
    const id = `opencode-go-${label}`;
    return {
      ...native,
      id,
      name: `OpenCode Go (${label}, manual)`,
      getModels: () => accountModels(id, false),
      getAllModels: () => accountModels(id, true),
      refreshModels: undefined,
      auth: {
        apiKey: createSecretspecApiKeyAuth({
          name: `Managed Go key (${label})`,
          label,
          secret,
          reason: "pi-go-account-request",
          errorPrefix: "Managed Go credential unavailable",
          timeoutMs: BROKER_TIMEOUT_MS,
          run,
        }),
      },
    };
  });
}
