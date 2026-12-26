import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { BATON_WRITER_TITLE, isBatonWriter, quotaVerdict, targetProvider } from "./quota-lib.mjs";

const execFileP = promisify(execFile);
const AIUSE_TIMEOUT_MS = 20_000;

/**
 * Registers the agent.create.before gate. Deps are injectable for tests:
 * runAiuse() must resolve the parsed aiuse JSON and reject on any failure.
 */
export function registerAdeBatonQuotaGate(server, deps = {}) {
  const runAiuse =
    deps.runAiuse ??
    (async () => {
      const { stdout } = await execFileP("aiuse", ["--available", "--json"], {
        timeout: AIUSE_TIMEOUT_MS,
        encoding: "utf8",
      });
      return JSON.parse(stdout);
    });

  return server.addHook("agent.create.before", async (payload) => {
    // The hook's result is the REQUEST object (docs/plugins.md agent.create.before:
    // a throw, invalid result, or timeout fails creation). Returning the outer
    // { request } wrapper would fail every creation once installed.
    const request = payload?.request;
    const env = deps.env ?? process.env;
    if (!request || env.ADE_BATON_QUOTA_GATE === "off") return request;
    if (!isBatonWriter(request)) return request;

    const provider = targetProvider(request.config);
    if (!provider) {
      throw new Error(
        `ade-baton-quota-gate: refusing ${BATON_WRITER_TITLE} launch: no provider in the request config`,
      );
    }
    let aiuse;
    try {
      aiuse = await runAiuse();
    } catch (err) {
      throw new Error(
        `ade-baton-quota-gate: refusing ${BATON_WRITER_TITLE} launch on ${provider}: ` +
          `aiuse reading unavailable (${err?.message ?? err})`,
      );
    }
    if (!aiuse || typeof aiuse !== "object" || !Array.isArray(aiuse.available)) {
      throw new Error(
        `ade-baton-quota-gate: refusing ${BATON_WRITER_TITLE} launch on ${provider}: ` +
          "aiuse output has no available[] array",
      );
    }
    const verdict = quotaVerdict({ payload: aiuse, provider });
    if (!verdict.allow) {
      throw new Error(
        `ade-baton-quota-gate: refusing ${BATON_WRITER_TITLE} launch on ${provider}: ${verdict.reason}`,
      );
    }
    return request;
  });
}
