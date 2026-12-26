/** Refuse a bash call that would hold a Pi turn in a foreground wait (claude/hooks/bash_habits_gate.py --pi). */
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const GATE = fileURLToPath(new URL("../../claude/hooks/bash_habits_gate.py", import.meta.url));
const MAY_WAIT = /sleep|watch|gh-pr-wait|\bwait\b|listen|tail\s/;

export function waitDenial(command, run = spawnSync) {
  if (typeof command !== "string" || !MAY_WAIT.test(command) || process.env.BASH_HABITS_GATE_OFF) return null;
  const result = run("python3", [GATE, "--pi"], {
    input: JSON.stringify({ tool_name: "Bash", tool_input: { command } }),
    encoding: "utf8",
    timeout: 15000,
  });
  // Exit 2 is a denial; any other outcome (including a broken gate) lets the call through.
  return result.status === 2 ? result.stderr.trim() : null;
}

export default function waitGuard(pi) {
  pi.on("tool_call", (event) => {
    if (event.toolName !== "bash") return;
    const reason = waitDenial(event.input?.command);
    if (reason) return { block: true, reason };
  });
}
