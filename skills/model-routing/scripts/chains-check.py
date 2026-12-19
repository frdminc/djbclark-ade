#!/usr/bin/env python3
"""Print live fallback layers and fail on known-bad shapes.

Exit 0 only when every checked layer is linear, consecutive hops use different
vendors, an enabled MoA default preset exists when MoA is on, and
ai-model-switch cannot write the Hermes chain. Prints provider, model, and
host only. Does not print secrets.

Hermes runs on the Hermes host (not every host). Override the local root with
`--hermes-home` / `HERMES_HOME` (and `--litellm-config` / `LITELLM_CONFIG`),
or read from the Hermes host over SSH with `--hermes-host HOST` / `HERMES_HOST`.
Local path overrides check the copied files and `ai-model-switch.py` only and
report launchd status as `unknown` (skipped) because `launchctl` is host-local;
use `--hermes-host` / `HERMES_HOST` to check live launchd on the Hermes host.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

HOME = Path.home()
HERMES_CONFIG = HOME / ".hermes/config.yaml"
JOBS = HOME / ".hermes/cron/jobs.json"
LITELLM = HOME / ".litellm/config.yaml"
SWITCH = HOME / ".hermes/scripts/ai-model-switch.py"

_SAFE_HOST_RE = re.compile(r"^(?:[A-Za-z0-9_][A-Za-z0-9._-]{0,63}@)?[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SSH_TIMEOUT_S = 20


def _parse_yaml(text: str) -> dict[str, Any]:
    data = yaml.safe_load(text)
    return data if isinstance(data, dict) else {}


def _load_yaml(path: Path) -> dict[str, Any]:
    return _parse_yaml(path.read_text(encoding="utf-8"))


def _host(url: str) -> str:
    if not url:
        return ""
    return urlparse(url).hostname or ""


def _litellm_vendor(model: str, host: str) -> str:
    model = model or ""
    if model.startswith("clinepass/"):
        return "clinepass"
    if model.startswith("gemini/"):
        return "gemini"
    if "grok" in model:
        return "xai-oauth"
    if host == "opencode.ai":
        return "opencode-go"
    if model.startswith("openai/") and host == "opencode.ai":
        return "opencode-go"
    return host or model.split("/", 1)[0] or "unknown"


def _one_cycle(graph: dict[str, list[str]]) -> list[str]:
    color: dict[str, int] = {}
    example: list[str] = []

    def walk(node: str, stack: list[str]) -> bool:
        color[node] = 1
        stack.append(node)
        for nxt in graph.get(node, []):
            if color.get(nxt, 0) == 1:
                example.extend(stack[stack.index(nxt):] + [nxt])
                return True
            if color.get(nxt, 0) == 0 and walk(nxt, stack):
                return True
        stack.pop()
        color[node] = 2
        return False

    for node in list(graph):
        if color.get(node, 0) == 0 and walk(node, []):
            return example
    return []


def _same_vendor_pairs(hops: list[tuple[str, str]]) -> list[str]:
    bad = []
    for (v1, n1), (v2, n2) in zip(hops, hops[1:], strict=False):
        if v1 and v1 == v2:
            bad.append(f"{v1}/{n1} -> {v2}/{n2}")
    return bad


def _ssh_argv(host: str, *remote_cmd: str) -> list[str]:
    return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "--", host, *remote_cmd]


def _validate_ssh_host(host: str) -> str:
    if not _SAFE_HOST_RE.fullmatch(host):
        raise ValueError(f"unsafe SSH host {host!r}")
    return host


def _ssh_read_text(host: str, rel_path: str, *, required: bool = True) -> str:
    try:
        r = subprocess.run(
            _ssh_argv(host, "cat", "--", rel_path),
            check=False,
            capture_output=True,
            text=True,
            timeout=_SSH_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise OSError(None, f"ssh read failed for {host}:{rel_path}: {exc}", f"{host}:{rel_path}") from exc
    if r.returncode == 0:
        return r.stdout
    if not required and r.returncode != 255:
        return ""
    detail = (r.stderr or "").strip().splitlines()[0] if (r.stderr or "").strip() else f"exit {r.returncode}"
    raise OSError(None, f"ssh cat failed ({detail})", f"{host}:{rel_path}")


def _launchd_loaded(label: str, host: str | None = None) -> bool | None:
    """Whether `launchctl list` names LABEL. False on a host with no launchctl; None when it could not answer."""
    argv = _ssh_argv(host, "launchctl", "list") if host else ["launchctl", "list"]
    try:
        r = subprocess.run(
            argv,
            check=False,
            capture_output=True,
            text=True,
            timeout=_SSH_TIMEOUT_S if host else 15,
        )
    except FileNotFoundError:
        return False
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return any(line.split()[-1:] == [label] for line in r.stdout.splitlines())


def _switch_refuses(text: str | None = None, switch_path: Path | None = None) -> bool:
    if text is None:
        path = switch_path if switch_path is not None else SWITCH
        text = path.read_text(encoding="utf-8") if path.exists() else ""
    return "refuses to write" in text and "os.replace" not in text.split("def write_config", 1)[-1].split("def main", 1)[0]


def _resolve_paths(
    hermes_home_arg: str | None,
    litellm_arg: str | None,
) -> tuple[Path, Path, Path, Path]:
    home = Path.home()
    raw_hermes = hermes_home_arg if hermes_home_arg is not None else os.environ.get("HERMES_HOME")
    hermes_home = Path(raw_hermes).expanduser() if raw_hermes else home / ".hermes"
    raw_litellm = litellm_arg if litellm_arg is not None else os.environ.get("LITELLM_CONFIG")
    litellm_path = Path(raw_litellm).expanduser() if raw_litellm else home / ".litellm/config.yaml"
    return (
        hermes_home / "config.yaml",
        hermes_home / "cron/jobs.json",
        litellm_path,
        hermes_home / "scripts/ai-model-switch.py",
    )


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="chains-check.py", description=__doc__.splitlines()[0])
    ap.add_argument(
        "--hermes-home",
        default=None,
        help="path to the Hermes home directory (default: $HERMES_HOME or ~/.hermes)",
    )
    ap.add_argument(
        "--litellm-config",
        default=None,
        help="path to LiteLLM config.yaml (default: $LITELLM_CONFIG or ~/.litellm/config.yaml)",
    )
    ap.add_argument(
        "--hermes-host",
        default=None,
        help="SSH host running Hermes (default: $HERMES_HOST; reads ~/.hermes and ~/.litellm over SSH)",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = _build_parser()
    args = ap.parse_args(argv)

    remote_host = args.hermes_host if args.hermes_host is not None else os.environ.get("HERMES_HOST")
    if remote_host is not None:
        try:
            remote_host = _validate_ssh_host(remote_host)
        except ValueError as exc:
            ap.error(str(exc))

    violations: list[str] = []
    local_override = False
    if remote_host is not None:
        hermes_text = _ssh_read_text(remote_host, ".hermes/config.yaml", required=True)
        jobs_text = _ssh_read_text(remote_host, ".hermes/cron/jobs.json", required=True)
        litellm_text = _ssh_read_text(remote_host, ".litellm/config.yaml", required=True)
        switch_text: str | None = _ssh_read_text(remote_host, ".hermes/scripts/ai-model-switch.py", required=False)
        hermes = _parse_yaml(hermes_text)
        jobs_doc = json.loads(jobs_text)
        litellm = _parse_yaml(litellm_text)
        switch_path: Path | None = None
    else:
        local_override = args.hermes_home is not None or bool(os.environ.get("HERMES_HOME"))
        hermes_cfg, jobs_path, litellm_path, switch_path = _resolve_paths(args.hermes_home, args.litellm_config)
        hermes = _load_yaml(hermes_cfg)
        jobs_doc = json.loads(jobs_path.read_text(encoding="utf-8"))
        litellm = _load_yaml(litellm_path)
        switch_text = None

    model = hermes.get("model") or {}
    primary = (str(model.get("provider") or ""), str(model.get("default") or ""))
    fallbacks = [
        (str(item.get("provider") or ""), str(item.get("model") or ""))
        for item in hermes.get("fallback_providers") or []
        if isinstance(item, dict)
    ]
    hermes_hops = [primary, *fallbacks]
    print("a. Hermes interactive")
    for i, (vendor, name) in enumerate(hermes_hops):
        label = "primary" if i == 0 else f"fallback {i}"
        print(f"  {label}: {vendor} / {name}")
    for pair in _same_vendor_pairs(hermes_hops):
        violations.append(f"hermes same-vendor pair: {pair}")
    seen = set()
    for vendor, name in hermes_hops:
        key = (vendor, name)
        if key in seen:
            violations.append(f"hermes cycle: {vendor} / {name}")
        seen.add(key)

    raw_jobs = jobs_doc.get("jobs") if isinstance(jobs_doc, dict) else jobs_doc
    jobs = [job for job in raw_jobs if isinstance(job, dict)] if isinstance(raw_jobs, list) else []
    script_pins = [
        job.get("name")
        for job in jobs
        if job.get("no_agent") and (job.get("model") or job.get("provider"))
    ]
    agent_pins = [
        f"{job.get('name')}: {job.get('provider')} / {job.get('model')}"
        for job in jobs
        if not job.get("no_agent") and (job.get("model") or job.get("provider"))
    ]
    print("b. Cron pins that still name a model")
    print(f"  no_agent with a model id: {len(script_pins)}")
    for name in agent_pins:
        print(f"  agent: {name}")
    if script_pins:
        violations.append(f"no_agent jobs still store a model pin: {len(script_pins)}")

    moa_raw = hermes.get("moa")
    moa: dict[str, Any] = moa_raw if isinstance(moa_raw, dict) else {}
    presets_raw = moa.get("presets")
    presets: dict[str, Any] = presets_raw if isinstance(presets_raw, dict) else {}
    enabled_presets = [
        name
        for name, preset in presets.items()
        if isinstance(preset, dict) and preset.get("enabled", True) is not False
    ]
    moa_on = primary[0] == "moa" or bool(enabled_presets) or moa.get("enabled") is True
    default_preset = str(moa.get("default_preset") or "")
    print("c. MoA")
    print(f"  provider is moa: {primary[0] == 'moa'}")
    print(f"  enabled presets: {enabled_presets or 'none'}")
    print(f"  default_preset: {default_preset or '(empty)'} exists={default_preset in presets}")
    if moa_on and default_preset not in presets:
        violations.append(f"MoA is on and default_preset {default_preset!r} does not exist")

    aliases: dict[str, tuple[str, str]] = {}
    for item in litellm.get("model_list") or []:
        if not isinstance(item, dict):
            continue
        params = item.get("litellm_params") or {}
        name = str(item.get("model_name") or "")
        model_id = str(params.get("model") or "")
        aliases[name] = (_litellm_vendor(model_id, _host(str(params.get("api_base") or ""))), model_id)
    graph: dict[str, list[str]] = {}
    print("d. LiteLLM fallbacks")
    router = litellm.get("router_settings")
    fallback_entries = router.get("fallbacks") if isinstance(router, dict) else None
    for entry in fallback_entries or []:
        if not isinstance(entry, dict) or len(entry) != 1:
            continue
        alias, hops = next(iter(entry.items()))
        hop_names = [str(h) for h in hops or []]
        graph[str(alias)] = hop_names
        print(f"  {alias} -> {', '.join(hop_names)}")
        resolved = [aliases.get(h, ("unknown", h)) for h in hop_names]
        for pair in _same_vendor_pairs(resolved):
            violations.append(f"litellm same-vendor pair: {pair}")
    cycle = _one_cycle(graph)
    if cycle:
        violations.append("litellm cycle: " + " -> ".join(cycle))

    refuses = _switch_refuses(text=switch_text, switch_path=switch_path)
    print("f. Second writer")
    if local_override:
        print(
            "  ai-model-switch loaded: unknown "
            "(local --hermes-home/HERMES_HOME override; launchd not queried — use --hermes-host to check the Hermes host)"
        )
    else:
        loaded = _launchd_loaded("com.djbclark.ai-model-switch", host=remote_host)
        print(f"  ai-model-switch loaded: {'unknown' if loaded is None else loaded}")
        if loaded:
            violations.append("ai-model-switch is loaded in launchd")
        elif loaded is None:
            violations.append("`launchctl list` failed: whether ai-model-switch is loaded is unknown")
    print(f"  write_config refuses: {refuses}")
    if not refuses:
        violations.append("ai-model-switch write_config can still write the Hermes chain")

    print("g. Violations")
    unique: list[str] = []
    for item in violations:
        if item not in unique:
            unique.append(item)
    if not unique:
        print("  none")
        return 0
    for i, item in enumerate(unique, 1):
        print(f"  {i}. {item}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:      # a missing ~/.hermes/config.yaml, cron/jobs.json or ~/.litellm/config.yaml: a report, not a traceback
        hint = (
            " (Hermes runs on the Hermes host only; set HERMES_HOME / --hermes-home or pass --hermes-host <host> / HERMES_HOST)"
            if isinstance(exc, FileNotFoundError)
            else ""
        )
        print(f"chains-check: cannot read {exc.filename or 'a chain source'}: {exc.strerror or exc}{hint}", file=sys.stderr)
        sys.exit(1)
    except (yaml.YAMLError, ValueError) as exc:
        print(f"chains-check: a chain source does not parse ({exc.__class__.__name__}: {str(exc)[:160]})", file=sys.stderr)
        sys.exit(1)
