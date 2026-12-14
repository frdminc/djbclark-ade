#!/usr/bin/env python3
"""Generate Paseo ACP provider entries for the named Hermes repo leads."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import stat
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "hermes-"
REPO_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,59}")
MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*:[A-Za-z0-9][A-Za-z0-9_.:/@+-]*")


def _normalize_provider(provider: str | None) -> str:
    if not isinstance(provider, str):
        return ""
    return provider.replace("\ufeff", " ").strip().lower()


def is_hermes_profile(provider: str | None) -> bool:
    return _normalize_provider(provider).startswith(PREFIX)


def is_hermes_provider(provider: str | None) -> bool:
    name = _normalize_provider(provider)
    return name == "hermes" or name.startswith(PREFIX)


def profile_launch(repo: str, *, root: Path | None = None) -> dict[str, str] | None:
    """Return the provider ID and optional model override for an enrolled repo."""
    path = (root if root is not None else ROOT) / "config/lead-profiles.toml"
    try:
        registry = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    rows = registry.get("lead_profiles")
    if set(registry) != {"lead_profiles"} or not isinstance(rows, dict):
        raise ValueError("expected a [lead_profiles] table in config/lead-profiles.toml")
    for slug, row in rows.items():
        if not REPO_SLUG.fullmatch(slug) or not isinstance(row, dict) or set(row) - {"model"}:
            raise ValueError(f"invalid lead profile row for {slug!r}")
        if "model" in row and (not isinstance(row["model"], str) or not MODEL_ID.fullmatch(row["model"])):
            raise ValueError(f"lead profile {slug!r} needs a provider-qualified model ID")
    if repo not in rows:
        return None
    return {"provider": f"{PREFIX}{repo}", **rows[repo]}


def provider_entry(repo: str) -> dict:
    if not isinstance(repo, str) or not REPO_SLUG.fullmatch(repo):
        raise ValueError("invalid repo slug for Hermes lead profile")
    # The current Hermes provider is a Paseo plugin. A derived plugin provider
    # has no built-in client factory. Use generic ACP's auto_accept control for
    # unattended tools. --profile refuses a missing profile before starting ACP.
    return {
        "extends": "acp",
        "label": f"Hermes ({repo} lead)",
        "command": ["hermes", "--profile", f"ade-{repo}", "acp"],
        "options": {"auto_accept": True},
    }


def write_provider(path: Path, provider: str, entry: dict) -> bool:
    """Add one entry atomically, preserving other settings and refusing collisions."""
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Paseo config must be a regular JSON file")
    before = path.read_bytes()
    try:
        config = json.loads(before)
    except (ValueError, UnicodeError):
        raise ValueError("cannot parse Paseo config JSON") from None
    if not isinstance(config, dict):
        raise ValueError("Paseo config must be a JSON object")
    agents = config.setdefault("agents", {})
    providers = agents.setdefault("providers", {}) if isinstance(agents, dict) else None
    if not isinstance(providers, dict):
        raise ValueError("Paseo config agents.providers must be an object")
    if provider in providers:
        if providers[provider] == entry:
            return False
        raise ValueError(f"Paseo config already has a different {provider} entry")
    providers[provider] = entry
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".lead-provider-", delete=False) as output:
        temp = Path(output.name)
        try:
            os.fchmod(output.fileno(), stat.S_IMODE(info.st_mode))
            output.write((json.dumps(config, indent=2, ensure_ascii=False) + "\n").encode())
            output.flush()
            os.fsync(output.fileno())
            current = path.lstat()
            if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino) or path.read_bytes() != before:
                raise ValueError("Paseo config changed during generation; retry with a fresh copy")
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)
    return True


def main() -> int:
    from ade_lead_of import EnsureError, check_hermes_host, load_lead_launch, local_host_name

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--dry-run", action="store_true", help="Print commands and provider JSON without writing")
    action.add_argument("--write-provider", type=Path, help="Add the provider to the specified Paseo config file")
    args = parser.parse_args()
    try:
        profile = profile_launch(args.repo)
        if profile is None:
            raise ValueError(f"{args.repo!r} has no enrolled lead profile")
        provider = profile["provider"]
        entry = provider_entry(args.repo)
        if args.dry_run:
            model = profile.get("model") or load_lead_launch()["model"]
            upstream, separator, model_name = model.partition(":")
            if not separator or not MODEL_ID.fullmatch(model):
                raise ValueError("Hermes lead model must be a provider-qualified model ID")
            name = f"ade-{args.repo}"
            commands = [
                ["hermes", "profile", "create", name, "--no-skills", "--no-alias", "--no-credentials"],
                ["hermes", "--profile", name, "config", "set", "model.provider", upstream],
                ["hermes", "--profile", name, "config", "set", "model.default", model_name],
            ]
            print(json.dumps({"agents": {"providers": {provider: entry}},
                              "commands": [shlex.join(command) for command in commands]}, indent=2))
        else:
            check_hermes_host(provider, local_host_name())
            changed = write_provider(args.write_provider.expanduser(), provider, entry)
            print(f"{provider}: {'added' if changed else 'already configured'}")
    except (EnsureError, OSError, ValueError) as exc:
        parser.exit(1, f"lead profiles: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
