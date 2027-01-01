#!/usr/bin/env python3
"""Generate Paseo ACP provider entries for the named Hermes repo leads."""

from __future__ import annotations

import argparse
import errno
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
_MAX_TOML_BYTES = 1024 * 1024
_MAX_CONFIG_BYTES = 2 * 1024 * 1024
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _clean_text(value: object) -> str:
    cleaned = "".join(
        " " if ch in "\t\n\r\x0b\x0c\x85" else ("" if ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F else ch)
        for ch in str(value)
    )
    return " ".join(cleaned.split())


def _validate_path(path: object, label: str, *, expand_user: bool = False) -> Path:
    if isinstance(path, bytes) or not isinstance(path, (str, os.PathLike)):
        raise ValueError(f"{label} path must be a str or PathLike")
    try:
        raw = os.fspath(path)
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be a valid path") from None
    if not isinstance(raw, str):
        raise ValueError(f"{label} path must be a str or PathLike")
    if not raw or not raw.strip():
        raise ValueError(f"{label} path must not be empty")
    if "\x00" in raw:
        raise ValueError(f"{label} path must not contain NUL bytes")
    result = Path(raw)
    if expand_user:
        raw_text = raw.lstrip()
        if raw_text.startswith("~") and not raw.startswith("~"):
            raise ValueError(f"{label} path must not have leading whitespace before '~'")
        if (raw == "~" or raw.startswith("~/")) and not os.environ.get("HOME", "").strip():
            raise ValueError(f"{label} cannot expand '~'")
        try:
            result = result.expanduser()
        except RuntimeError as exc:
            raise ValueError(f"cannot expand {label} path: {_clean_text(exc)}") from None
        expanded = os.fspath(result)
        if expanded == "~" or expanded.startswith("~/") or (raw.startswith("~") and expanded.startswith("~")):
            raise ValueError(f"{label} path could not expand '~'")
    return result


def _read_regular_bounded(
    path: Path,
    *,
    max_bytes: int,
    label: str,
    follow_symlinks: bool,
) -> tuple[bytes, os.stat_result]:
    flags = os.O_RDONLY | _O_NONBLOCK | _O_CLOEXEC
    if not follow_symlinks:
        flags |= _O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{label} must be a regular file")
        if info.st_size > max_bytes:
            raise ValueError(f"{label} exceeds {max_bytes} byte limit")
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"{label} exceeds {max_bytes} byte limit")
        return b"".join(chunks), info
    finally:
        os.close(fd)


def _read_config_file(path: Path) -> tuple[bytes, os.stat_result]:
    try:
        return _read_regular_bounded(
            path,
            max_bytes=_MAX_CONFIG_BYTES,
            label="Paseo config",
            follow_symlinks=False,
        )
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("Paseo config must be a regular JSON file") from None
        raise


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
    base_root = _validate_path(root, "root") if root is not None else ROOT
    path = base_root / "config/lead-profiles.toml"
    try:
        raw, _ = _read_regular_bounded(
            path,
            max_bytes=_MAX_TOML_BYTES,
            label="config/lead-profiles.toml",
            follow_symlinks=True,
        )
    except FileNotFoundError:
        return None
    try:
        registry = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError):
        raise ValueError("invalid lead-profiles.toml") from None
    rows = registry.get("lead_profiles")
    if set(registry) != {"lead_profiles"} or not isinstance(rows, dict):
        raise ValueError("expected a [lead_profiles] table in config/lead-profiles.toml")
    for slug, row in rows.items():
        if not REPO_SLUG.fullmatch(slug) or not isinstance(row, dict) or set(row) - {"model"}:
            raise ValueError(f"invalid lead profile row for {slug!r}")
        if "model" in row and (not isinstance(row["model"], str) or not MODEL_ID.fullmatch(row["model"])):
            raise ValueError(f"lead profile {slug!r} needs a provider-qualified model ID")
    if not isinstance(repo, str) or repo not in rows:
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
    path = _validate_path(path, "Paseo config")
    if (
        not isinstance(provider, str)
        or not provider.strip()
        or provider != provider.strip()
        or _has_control_chars(provider)
    ):
        raise ValueError("invalid provider name")
    if not isinstance(entry, dict):
        raise ValueError("provider entry must be a dict")
    before, info = _read_config_file(path)
    try:
        config = json.loads(before)
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("cannot parse Paseo config JSON") from None
    if not isinstance(config, dict):
        raise ValueError("Paseo config must be a JSON object")
    agents = config.setdefault("agents", {})
    providers = agents.setdefault("providers", {}) if isinstance(agents, dict) else None
    if not isinstance(providers, dict):
        raise ValueError("Paseo config agents.providers must be an object")
    if provider in providers:
        try:
            json.dumps(config, indent=2, ensure_ascii=False, allow_nan=False)
            matches = providers[provider] == entry
        except RecursionError:
            raise ValueError("cannot parse Paseo config JSON") from None
        if matches:
            return False
        raise ValueError(f"Paseo config already has a different {provider} entry")
    providers[provider] = entry
    try:
        payload = (json.dumps(config, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    except RecursionError:
        raise ValueError("cannot parse Paseo config JSON") from None
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".lead-provider-", delete=False) as output:
        temp = Path(output.name)
        try:
            os.fchmod(output.fileno(), stat.S_IMODE(info.st_mode))
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
            current_bytes, current_info = _read_config_file(path)
            if (current_info.st_dev, current_info.st_ino) != (info.st_dev, info.st_ino) or current_bytes != before:
                raise ValueError("Paseo config changed during generation; retry with a fresh copy")
            os.replace(temp, path)
        finally:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass
    return True


def main(argv: list[str] | None = None) -> int:
    try:
        from ade_lead_of import EnsureError, check_hermes_host, load_lead_launch, local_host_name

        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--repo", required=True)
        action = parser.add_mutually_exclusive_group(required=True)
        action.add_argument("--dry-run", action="store_true", help="Print commands and provider JSON without writing")
        action.add_argument("--write-provider", help="Add the provider to the specified Paseo config file")
        args = parser.parse_args(argv)
        try:
            if not isinstance(args.repo, str) or not args.repo.strip():
                raise ValueError("repo must be a non-empty string")
            profile = profile_launch(args.repo)
            if profile is None:
                raise ValueError(f"{args.repo!r} has no enrolled lead profile")
            provider = profile["provider"]
            entry = provider_entry(args.repo)
            if args.dry_run:
                model = profile.get("model")
                if not model:
                    launch = load_lead_launch()
                    if not isinstance(launch, dict) or not isinstance(launch.get("model"), str):
                        raise ValueError("lead launch config must be a dict with a string model")
                    model = launch["model"]
                if not isinstance(model, str):
                    raise ValueError("Hermes lead model must be a provider-qualified model ID")
                upstream, separator, model_name = model.partition(":")
                if not separator or not MODEL_ID.fullmatch(model):
                    raise ValueError("Hermes lead model must be a provider-qualified model ID")
                name = f"ade-{args.repo}"
                commands = [
                    ["hermes", "profile", "create", name, "--no-skills", "--no-alias", "--no-credentials"],
                    ["hermes", "--profile", name, "config", "set", "model.provider", upstream],
                    ["hermes", "--profile", name, "config", "set", "model.default", model_name],
                ]
                print(
                    json.dumps(
                        {
                            "agents": {"providers": {provider: entry}},
                            "commands": [shlex.join(command) for command in commands],
                        },
                        indent=2,
                        allow_nan=False,
                    )
                )
            else:
                check_hermes_host(provider, local_host_name())
                target = _validate_path(args.write_provider, "Paseo config", expand_user=True)
                changed = write_provider(target, provider, entry)
                print(f"{provider}: {'added' if changed else 'already configured'}")
        except (EnsureError, OSError, ValueError) as exc:
            parser.exit(1, f"lead profiles: {_clean_text(exc)}\n")
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
