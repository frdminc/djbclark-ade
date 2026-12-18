#!/usr/bin/env python3
"""Collect the Scholar7 key without echoing it, then notify the requesting agent."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from uuid import UUID


SECRET = "CSPAPER_API_KEY"
DESCRIPTION = "CSPaper Scholar7 personal API key for manuscript review"
REASON = "enroll the CSPaper manuscript review key"
URLS = (
    "CSPaper personal API key: https://cspaper.org/platform/settings",
    "arXiv author registration: https://arxiv.org/user/register",
    "arXiv author sign-in: https://arxiv.org/user",
    "arXiv endorsement: https://info.arxiv.org/help/endorsement.html",
)


def verified(broker):
    env = os.environ.copy()
    env.pop(SECRET, None)
    return subprocess.run([
        broker, "run", "--reason", "verify CSPaper key enrollment", "--", sys.executable,
        "-I", "-c",
        'import os, re, sys; sys.exit(not bool(re.fullmatch(r"csp_live_[A-Za-z0-9_-]+", '
        'os.environ.get("CSPAPER_API_KEY", ""))))',
    ], env=env, check=False).returncode == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--notify-agent", type=UUID, help="Paseo agent that requested enrollment")
    parser.add_argument("--links", action="store_true", help="print account links and exit")
    args = parser.parse_args()
    print("\n".join(URLS), flush=True)
    if args.links:
        return 0
    if not sys.stdin.isatty():
        parser.error("run in an interactive terminal for hidden key entry")

    broker = shutil.which("sudo-secretspec")
    collector = Path.home() / "src/sudo-secretspec/skills/sudo-secretspec/scripts/secrets-collect.py"
    if not broker or not collector.is_file():
        parser.error("the installed sudo-secretspec client and its secrets-collect.py are required")
    if not verified(broker):
        result = subprocess.run([
            sys.executable, "-I", str(collector), "--declare", "--reason", REASON,
            "--secret", f"{SECRET}={DESCRIPTION}",
        ], check=False)
        if result.returncode:
            return result.returncode
        if not verified(broker):
            print("The broker did not return a key with CSPaper's documented csp_live_ prefix.", file=sys.stderr)
            return 1
    print("CSPaper key is present. Sign in to arXiv separately in your browser.")

    if args.notify_agent:
        paseo = shutil.which("paseo")
        if not paseo:
            print("Key is stored. The Paseo CLI is unavailable for notification.", file=sys.stderr)
            return 1
        env = os.environ.copy()
        for name in ("PASEO_AGENT_ID", "PASEO_AGENT_CWD", "PASEO_WORKSPACE_ID", SECRET):
            env.pop(name, None)
        target = str(args.notify_agent)
        result = subprocess.run([
            paseo, "send", "--no-wait", "--json", "--behavior", "queue", target,
            "CSPAPER_API_KEY is enrolled in sudo-secretspec and its format was verified. "
            "Continue the CSPaper review when ready.",
        ], env=env, stdout=subprocess.PIPE, text=True, check=False)
        print(result.stdout, end="")
        try:
            receipt = json.loads(result.stdout)
            resolved = receipt.get("agentId") if isinstance(receipt, dict) else None
            # The send guard may have redirected the wake to a successor.
            valid_recipient = isinstance(resolved, str) and str(UUID(resolved)) == resolved
        except ValueError:
            return result.returncode or 1
        if (result.returncode in (0, 5) and valid_recipient
                and receipt.get("status") in ("queued", "sent", "completed")):
            return 0
        return result.returncode or 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
