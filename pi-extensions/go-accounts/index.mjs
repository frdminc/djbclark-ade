import { ModelRuntime } from "@earendil-works/pi-coding-agent";
import { findPackageJSON } from "node:module";
import { readFileSync, realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { accountProviders } from "./providers.mjs";

export default async function goAccounts(pi) {
  // Pi aliases SDK roots but not provider subpaths. Resolve the import-only
  // public export relative to its running host, with no extra SDK installation.
  const manifest = findPackageJSON("@earendil-works/pi-ai", pathToFileURL(realpathSync(process.argv[1])));
  const pkg = JSON.parse(readFileSync(manifest, "utf8"));
  const target = pkg.exports["./providers/*"].import.replace("*", "opencode-go");
  const { opencodeGoProvider } = await import(new URL(target, pathToFileURL(manifest)).href);
  const { InMemoryCredentialStore } = await import(new URL(pkg.exports["."].import, pathToFileURL(manifest)).href);
  const native = opencodeGoProvider();

  // Pi lists and selects models before session_start. Restore only Go's saved
  // catalog through the SDK, with no credential-file or network access.
  let startup;
  try {
    startup = await ModelRuntime.create({
      credentials: new InMemoryCredentialStore(),
      refreshOnCreate: false,
    });
    await startup.refresh({
      providers: [native.id],
      allowNetwork: false,
      signal: AbortSignal.timeout(2_000),
    });
  } catch {
    startup = undefined;
  }

  // In a running session use Pi's active provider, so later refreshes are visible.
  let registry;
  pi.on("session_start", (_event, ctx) => { registry = ctx.modelRegistry; });
  const catalog = () => (registry ?? startup)?.getProvider(native.id);
  for (const provider of accountProviders(native, undefined, catalog)) pi.registerProvider(provider);
}
