"""Checks for the user environment a Paseo transfer needs on its destination."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import tomllib

PROVIDERS = ("claude", "codex", "pi")
TOOLS = ("git-commit-own", "bgrun", "ade-self-session", "python3", "rg", "gsed")
CLAUDE_HOOKS = {
    "context_size_nudge.py",
    "agent_footer_gate.py",
    "archived_send_gate.py",
    "bash_habits_gate.py",
}
CODEX_HOOKS = {"secret_read_gate.py", "upstream_review_gate.py", "post-edit-check"}
PI_EXTENSIONS = ("dynamic-defaults", "service-context")
SCHEMA = 1
MAX_REPORT_AGE = 15 * 60


def instructions_path(home: Path) -> Path:
    return home / "ops/site-public-djbclark/home-agents.md"


def _load(path: Path):
    try:
        with path.open("rb") as stream:
            return tomllib.load(stream) if path.suffix == ".toml" else json.load(stream)
    except (OSError, ValueError, TypeError):
        return {}


def _targets(path: Path, source: Path) -> bool:
    try:
        return source.is_file() and path.is_file() and path.samefile(source)
    except OSError:
        return False


def _hook_names(data) -> set[str]:
    """Find script tokens in command hooks without returning configuration or commands."""
    hooks = data.get("hooks") if isinstance(data, dict) else None
    names = set()
    if isinstance(hooks, dict):
        for groups in hooks.values():
            for group in groups if isinstance(groups, list) else ():
                if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                    continue
                for hook in group["hooks"]:
                    if isinstance(hook, dict) and hook.get("type") == "command":
                        command = hook.get("command")
                        if isinstance(command, str):
                            names.update(re.findall(r"(?<![\w.-])([\w-]+(?:\.py)?)(?![\w.-])", command))
    return names


def _pi_extensions(home: Path, repo: Path, pi_home: Path) -> set[str]:
    settings = _load(pi_home / "settings.json")
    paths = settings.get("extensions", []) if isinstance(settings, dict) else []
    available = set()
    for name in PI_EXTENSIONS:
        source = repo / "pi-extensions" / name / "index.mjs"
        candidates = [pi_home / "extensions" / name, pi_home / "extensions" / f"{name}.mjs"]
        for value in paths if isinstance(paths, list) else ():
            if isinstance(value, str) and value:
                path = home / value[2:] if value.startswith("~/") else pi_home / value
                candidates.append(path)
        if any(_targets(path / "index.mjs" if path.is_dir() else path, source) for path in candidates):
            available.add(name)
    return available


def check(server_id: str, providers, *, home: Path | None = None,
          repo: Path | None = None, instructions: Path | None = None,
          claude_dirs=(), pi_home: Path | None = None, path: str | None = None,
          clock=time.time) -> dict:
    """Check the destination user and PATH. Return finding names only."""
    home = home or Path.home()
    repo = repo or Path(__file__).resolve().parents[1]
    instructions = instructions or instructions_path(home)
    providers = sorted(set(providers) & set(PROVIDERS))
    missing = {f"instructions:{name}" for name in ("AGENTS.md", "CLAUDE.md")
               if not _targets(home / name, instructions)}
    missing.update(f"path:{name}" for name in TOOLS if not shutil.which(name, path=path))
    gsed = shutil.which("gsed", path=path)
    if gsed:
        try:
            version = subprocess.run([gsed, "--version"], capture_output=True, text=True, timeout=3)
            if version.returncode or "GNU sed" not in version.stdout:
                missing.add("path:gsed-not-gnu")
        except (OSError, subprocess.TimeoutExpired):
            missing.add("path:gsed-not-gnu")
    if "claude" in providers:
        default_dir = home / ".claude"
        # Shared hook commands reference the default directory even from a named profile.
        for name in CLAUDE_HOOKS:
            if not _targets(default_dir / "hooks" / name, repo / "claude/hooks" / name):
                missing.add(f"claude:hook-file:{name}")
        # Named accounts can have their own settings and instruction discovery.
        for directory in dict.fromkeys([default_dir, *(p.expanduser() for p in claude_dirs)]):
            label = directory.name.lstrip(".") if directory != default_dir else "claude"
            if not _targets(directory / "CLAUDE.md", instructions):
                missing.add(f"{label}:instructions")
            hooks = _hook_names(_load(directory / "settings.json"))
            missing.update(f"{label}:registered-hook:{name}" for name in CLAUDE_HOOKS - hooks)
            if not _targets(directory / "agents/adversary.md", repo / "claude/agents/adversary.md"):
                missing.add(f"{label}:agent:adversary")
    if "codex" in providers:
        codex = home / ".codex"
        hooks = _hook_names(_load(codex / "config.toml")) | _hook_names(_load(codex / "hooks.json"))
        missing.update(f"codex:registered-hook:{name}" for name in CODEX_HOOKS - hooks)
        if not (codex / "AGENTS.md").is_file():
            missing.add("codex:instructions")
    if "pi" in providers:
        available = _pi_extensions(home, repo, pi_home or home / ".pi/agent")
        missing.update(f"pi:extension:{name}" for name in set(PI_EXTENSIONS) - available)
    return {"schema": SCHEMA, "server_id": server_id, "observed_at": int(clock()),
            "providers": providers, "ok": not missing, "missing": sorted(missing)}


def validate_report(report, destination, providers, *, clock=time.time) -> str | None:
    """Return a transfer blocker for absent, stale, mismatched, or failed parity evidence."""
    if (not isinstance(report, dict) or type(report.get("schema")) is not int or report["schema"] != SCHEMA
            or report.get("server_id") != destination):
        return "missing_or_mismatched_destination_parity_report"
    observed = report.get("observed_at")
    if type(observed) is not int or not -30 <= clock() - observed <= MAX_REPORT_AGE:
        return "stale_destination_parity_report"
    covered = report.get("providers")
    if (not isinstance(covered, list) or any(p not in PROVIDERS for p in covered)
            or not set(providers) <= set(covered)):
        return "destination_parity_report_missing_providers"
    if report.get("ok") is not True or report.get("missing") != []:
        return "destination_parity_failed"
    return None


def check_destination(expected: str, providers, **kwargs) -> dict:
    """Bind evidence to the local daemon and its execution PATH on Linux."""
    env = {k: v for k, v in os.environ.items() if k != "PASEO_HOST"}
    status = subprocess.run(["paseo", "status", "--json"], env=env,
                            capture_output=True, text=True, timeout=8)
    if status.returncode:
        raise ValueError("local Paseo status failed")
    daemon = json.loads(status.stdout)
    if not isinstance(daemon, dict) or daemon.get("serverId") != expected:
        raise ValueError("local Paseo daemon does not match the expected server")
    path = None
    if sys.platform.startswith("linux"):
        pid = daemon.get("workerPid") or daemon.get("pid")
        if type(pid) is not int or pid < 2:
            raise ValueError("cannot verify the Linux Paseo daemon's process")
        process = Path("/proc") / str(pid)
        if process.stat().st_uid != os.getuid():
            raise ValueError("local Paseo daemon runs as a different user")
        entries = (process / "environ").read_bytes().split(b"\0")
        path = next((os.fsdecode(entry[5:]) for entry in entries if entry.startswith(b"PATH=")), "")
        if not path:
            raise ValueError("local Paseo daemon PATH is unavailable")
    return check(expected, providers, path=path, **kwargs)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expect-server", required=True)
    parser.add_argument("--provider", action="append", choices=PROVIDERS)
    parser.add_argument("--instructions", type=Path)
    parser.add_argument("--claude-config-dir", action="append", type=Path, default=[])
    args = parser.parse_args(argv)
    try:
        report = check_destination(
            args.expect_server, args.provider or PROVIDERS, instructions=args.instructions,
            claude_dirs=args.claude_config_dir,
            pi_home=Path(os.environ["PI_CODING_AGENT_DIR"]).expanduser()
            if os.environ.get("PI_CODING_AGENT_DIR") else None,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"ade-host-parity: destination check failed ({type(exc).__name__})", file=sys.stderr)
        return 2
    print(json.dumps(report))
    return 0 if report["ok"] else 2
