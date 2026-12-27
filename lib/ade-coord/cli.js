#!/usr/bin/env node
import { lstatSync, readFileSync } from "node:fs";
import net from "node:net";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { getSystemErrorMap } from "node:util";
import { ConnectionError, NoRespondersError, RequestError, TimeoutError } from "@nats-io/nats-core";
import { connect } from "@nats-io/transport-node";
import { JetStreamApiError, JetStreamApiCodes } from "@nats-io/jetstream";
import { Coordination, streamConfig, CoordError, LocalState, Delivery, Artifacts, decodeBase64Bytes, safeToken } from "./index.js";
import { executeOnlineCommand } from "./registry.js";
import { clipDoctor, clipRuntimeCommands, provisionClip, requireClipConfirmation } from "./clip.js";
import { FleetConflict, fleetDoctor, fleetRuntimeCommands, fleetSocketRequest, provisionFleet, requireFleetConfirmation } from "./fleet.js";

function readStaticConfigSafe() {
  try {
    let file = process.env.ADE_COORD_CONFIG;
    if (!file) {
      const marker = process.env.ADE_COORD_ENROLLMENT_MARKER || join(homedir(), ".local/state/ade-coord/enrollment.json");
      file = JSON.parse(readFileSync(marker, "utf8")).config;
    }
    if (typeof file === "string" && isAbsolute(file)) {
      return JSON.parse(readFileSync(file, "utf8"));
    }
  } catch {}
  return null;
}

function socketStats(stateDir, input) {
  return new Promise(resolve => {
    const sock = join(stateDir, "coord.sock");
    try {
      const st = lstatSync(sock);
      if (st.isSymbolicLink() || !st.isSocket()) { resolve({ running: false, untrusted_socket: true }); return; }
    } catch { resolve({ running: false }); return; }
    const conn = net.createConnection(sock);
    let out = "";
    const done = val => { conn.destroy(); resolve(val); };
    conn.setTimeout(3000, () => done({ running: false, timeout: true }));
    conn.on("error", () => done({ running: false }));
    conn.on("data", chunk => {
      out += chunk.toString("utf8");
      const nl = out.indexOf("\n");
      if (nl !== -1) {
        try {
          const msg = JSON.parse(out.slice(0, nl));
          done(msg?.ok ? msg.result : { running: false });
        } catch { done({ running: false }); }
      }
    });
    conn.write(JSON.stringify({ command: "daemon stats", input: input ?? {} }) + "\n");
  });
}

function safeFailureCause(error) {
  for (let cause = error, depth = 0; cause instanceof Error && depth < 4; cause = cause.cause, depth++) {
    if (cause instanceof JetStreamApiError) {
      return Number.isSafeInteger(cause.code) ? { kind: "jetstream", code: cause.code } : { kind: "jetstream" };
    }
    if (cause.code === "ERR_SQLITE_ERROR" && Number.isInteger(cause.errcode) && cause.errcode >= 0 && cause.errcode <= 0xffff) {
      return { kind: "sqlite", code: cause.errcode };
    }
    const systemCode = getSystemErrorMap().get(cause.errno)?.[0];
    if (systemCode && systemCode === cause.code) return { kind: "system", code: systemCode };
    if (cause instanceof NoRespondersError) return { kind: "nats-no-responders" };
    if (cause instanceof TimeoutError) return { kind: "nats-timeout" };
    if (cause instanceof ConnectionError || cause instanceof RequestError) {
      if (cause.cause instanceof Error && depth < 3) continue;
      return { kind: cause instanceof ConnectionError ? "nats-connection" : "nats-request" };
    }
  }
  return { kind: "unclassified" };
}

let nc, state;
try {
  const args = process.argv.slice(2); const index = args.indexOf("--state-dir");
  let stateDir;
  if (index >= 0) { stateDir = args[index + 1]; if (!stateDir) throw new CoordError("INVALID", "Missing state directory"); args.splice(index, 2); }
  const command = args.join(" ");
  if (args.length !== 2 && !fleetRuntimeCommands.has(command)) {
    throw new CoordError("INVALID", "Expected documented command");
  }
  const commands = [
    "role get", "role create", "role transition", "role transfer", "role recover-transfer", "role retire",
    "role enroll", "role update-policy", "role assign-worker", "role bind-resources",
    "alias get", "alias bind", "assignment get", "assignment bind", "assignment rounds", "assignment unresolved", "receipt status", "claim get", "claim bind",
    "report publish", "report buffer", "report flush", "report status",
    "inbox list", "inbox read", "inbox dispose", "inbox intake", "inbox pull", "inbox ack",
    "outbox status", "outbox reconcile",
    "operation intent", "operation inspect", "operation reconcile",
    "doctor check", "broker provision", "artifact read", "artifact upload",
    "shared-operation intent", "shared-operation inspect", "shared-operation reconcile", "shared-operation list",
    "daemon stats", "fleet doctor", "broker provision-fleet", ...fleetRuntimeCommands,
    "clip doctor", "broker provision-clip", ...clipRuntimeCommands,
  ];
  if (!commands.includes(command)) throw new CoordError("INVALID", "Unsupported command");
  let text = ""; for await (const chunk of process.stdin) { text += chunk; if (text.length > 16 * 1024 * 1024) throw new CoordError("INVALID", "Input too large"); }
  let input; try { input = JSON.parse(text || "{}"); } catch { throw new CoordError("INVALID", "Expected JSON input"); }
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new CoordError("INVALID", "Expected JSON object");
  if (command === "daemon stats") {
    const statsDir = stateDir ?? join(process.env.HOME ?? "", ".local/state/ade-coord");
    const result = await socketStats(statsDir, input);
    process.stdout.write(JSON.stringify({ ok: true, result }) + "\n");
    process.exit(0);
  }
  if (command === "broker provision-fleet") requireFleetConfirmation(input);
  if (command === "broker provision-clip") requireClipConfirmation(input);
  if (fleetRuntimeCommands.has(command) || command === "fleet doctor" || clipRuntimeCommands.has(command) || command === "clip doctor") {
    const cfg = readStaticConfigSafe();
    try {
      const result = await fleetSocketRequest(stateDir ?? cfg?.state_dir, command, {
        ...input, generation: input.generation ?? cfg?.generation,
      });
      process.stdout.write(JSON.stringify({ ok: true, result }) + "\n");
      process.exit(0);
    } catch (error) {
      if ((command !== "fleet doctor" && command !== "clip doctor") || error.code !== "DAEMON_UNAVAILABLE") throw error;
    }
  }
  const fleetAdmin = command === "broker provision-fleet" || command === "fleet doctor" || command === "broker provision-clip" || command === "clip doctor";
  if (!fleetAdmin) state = new LocalState(stateDir);
  let result, pending;
  if (command === "report publish" || command === "report buffer") {
    const artifacts = (input.artifacts ?? []).map(a => ({ bytes: decodeBase64Bytes(a.base64), media_type: a.media_type }));
    const staticCfg = readStaticConfigSafe();
    const gen = staticCfg?.generation ?? (typeof input.generation === "string" && input.generation ? safeToken(input.generation) : null);
    pending = state.enqueue(input.report, artifacts, { generation: gen }); // Before connection/auth/network.
  }
  if (command === "report buffer") result = pending;
  else if (command === "outbox status") result = state.outbox();
  else if (command === "operation intent") result = state.operationIntent(input.id, input.intent);
  else if (command === "operation inspect") result = state.operationInspect(input.id);
  else if (command === "operation reconcile") result = state.operationReconcile(input.id, input);
  else {
    let url;
    try { url = new URL(process.env.ADE_NATS_URL); } catch { throw new CoordError("INVALID", "ADE_NATS_URL must be a valid broker URL"); }
    if (!["nats:", "tls:"].includes(url.protocol) || url.username || url.password || url.search || url.hash || (url.pathname && url.pathname !== "/")) throw new CoordError("INVALID", "Broker URL must not contain authentication, query or path");
    safeToken(input.generation);
    nc = await connect({ servers: url.toString(), token: process.env.ADE_NATS_TOKEN, timeout: 5000, maxReconnectAttempts: 0 });
    const core = await Coordination.connect(nc, { generation: input.generation });
    if (command === "broker provision-fleet") {
      result = await provisionFleet(core.manager.streams, input);
    } else if (command === "fleet doctor") {
      result = await fleetDoctor(core.manager.streams);
    } else if (command === "broker provision-clip") {
      result = await provisionClip(core.manager.streams, input);
    } else if (command === "clip doctor") {
      result = await clipDoctor(core.manager.streams);
    } else if (command === "broker provision") {
      if (input.confirm !== "ADE_COORD_V1") throw new CoordError("INVALID", "Explicit provisioning confirmation required");
      try { await core.manager.streams.info("ADE_COORD_V1"); }
      catch (error) {
        // Maintained nats.js wraps missing streams in a JetStreamApiError
        // subtype; arbitrary/auth/transport failures never authorize creation.
        if (!(error instanceof JetStreamApiError) || error.code !== JetStreamApiCodes.StreamNotFound) throw error;
        await core.manager.streams.add(streamConfig());
      }
      await core.doctor(); // Refuse unsafe existing authority before provisioning artifacts.
      const { Objm } = await import("@nats-io/obj");
      await new Objm(nc).create("ADE_ARTIFACTS_V1", { storage: "file", ttl: 0 });
      const object = await core.manager.streams.info("OBJ_ADE_ARTIFACTS_V1");
      if (object.config.storage !== "file" || object.config.max_age !== 0 || object.config.discard !== "new") throw new CoordError("UNSUPPORTED", "Object Store storage or retention unsafe");
      result = { ...(await core.doctor()), object_store: "ADE_ARTIFACTS_V1", implicit: false };
    } else {
      const artifacts = new Artifacts(nc), delivery = new Delivery(core, state, artifacts);
      result = await executeOnlineCommand({
        core,
        delivery,
        artifacts,
        localState: state,
        stateDir,
        staticCfg: readStaticConfigSafe(),
      }, command, input);
    }
  }
  process.stdout.write(JSON.stringify({ ok: true, result }) + "\n");
} catch (error) {
  // Never echo arbitrary server errors, input, URLs, tokens, paths or stack traces.
  const code = error instanceof CoordError ? error.code : "UNKNOWN";
  const message = "Coordination command failed; inspect safe status and reconcile stable IDs";
  const detail = error instanceof FleetConflict ? { current: error.current }
    : code === "UNKNOWN" ? { cause: safeFailureCause(error) } : {};
  process.stdout.write(JSON.stringify({ ok: false, error: { code, message, ...detail } }) + "\n");
  process.exitCode = code === "INVALID" ? 2 : 1;
} finally { await nc?.close(); state?.close(); }
