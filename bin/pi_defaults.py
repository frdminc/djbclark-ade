"""Per-task Pi choices from the existing ADE router; no model calls or credentials."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
import re
from pathlib import Path
import shlex
import sys
import tempfile

import ade_pi_pools
from ade_paseo_client import DaemonError, PaseoClient
import route_agent as router


def choose(kind: str, models: list[str], *, native_tools: bool = False,
           excluded: set[str] | None = None, quota: dict | None = None,
           age: float | None = None, repo: str | None = None, scope_repo: str | None = None,
           role: str | None = None) -> dict:
    """Return a qualified physical Pi route, or a visible no-route result."""
    if kind not in router.KINDS:
        raise ValueError("unknown task kind")
    if quota is None:
        quota, age = router.load_snapshot(bypass_memo=True)
    available = set(models)
    unaccepted = ade_pi_pools.unaccepted_auto_services(role=role)
    skip = set(excluded or ()) | router.operator_disabled() | unaccepted
    for svc in router.discover(quota):
        spec = shlex.split(svc.models.get(kind, ""))
        if svc.acp_agent == "pi" and svc.name in router.PI_ACCOUNT_POOLS and spec:
            continue  # the router checks each account-qualified model against the catalog
        if (svc.acp_agent != "pi" or not spec or spec[0] not in available
                or router.pi_excluded(spec[0])
                or (native_tools and spec[0].startswith("cursor/"))):
            skip.add(svc.name)
    picked = router.route(kind, quota=quota, exclude=skip, repo=repo, scope_repo=scope_repo, role=role,
                          pi_models=available)
    if picked is None:
        reason = "No qualified Pi route with fresh quota and the required tools/model"
        if unaccepted:
            reason += ("; auto-routing refuses unaccepted pool(s): "
                       + ", ".join(sorted(unaccepted))
                       + " (flip accepted=true in config/pi-pool-acceptance.toml)")
        return {"schema_version": 1, "kind": kind, "service": None, "reason": reason}
    parts = shlex.split(picked.model)
    if len(parts) not in (1, 3) or (len(parts) == 3 and parts[1] != "--effort"):
        raise ValueError("invalid configured model profile")
    full = parts[0]
    provider, separator, model = full.partition("/")
    if not separator or not provider or not model or provider == "ade":
        raise ValueError("a physical namespaced model is required")
    return {"schema_version": 1, "kind": kind, "service": picked.service.name,
            "account_bound": picked.service.name in router.PI_ACCOUNT_POOLS,
            "provider": provider, "model": model, "model_id": full,
            "thinking": parts[2] if len(parts) == 3 else "off",
            "reason": picked.why, "quota_age_seconds": age,
            "alternatives": picked.alternatives}


@contextmanager
def block_lock(path: Path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = path.with_name(path.name + ".lock")
    fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def update_block(service: str, reason: str | None) -> dict:
    """Latch confirmed runtime failures until an explicit clear; never guess a reset."""
    if service not in {s.name for s in router.SERVICES if s.acp_agent == "pi"}:
        raise ValueError("not a configured Pi service")
    path = router.pi_block_state_path()
    with block_lock(path):
        try:
            data = json.loads(path.read_text())
        except FileNotFoundError:
            data = {"schema_version": 1, "blocked": {}}
        if (not isinstance(data, dict) or data.get("schema_version") != 1
                or not isinstance(data.get("blocked"), dict)):
            raise ValueError("invalid block state; preserve it for inspection")
        if reason is None:
            data["blocked"].pop(service, None)
        else:
            if reason not in ("quota", "billing"):
                raise ValueError("unknown failure class")
            if service in data["blocked"]:
                if not isinstance(data["blocked"][service], dict) or data["blocked"][service].get("reason") not in ("quota", "billing"):
                    raise ValueError("invalid block state; preserve it for inspection")
                return {"schema_version": 1, "service": service, "blocked": True}
            data["blocked"][service] = {
                "reason": reason, "at": datetime.now(timezone.utc).isoformat()}
        fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
        try:
            with os.fdopen(fd, "w") as out:
                json.dump(data, out, sort_keys=True)
                out.write("\n")
                out.flush()
                os.fsync(out.fileno())
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    return {"schema_version": 1, "service": service, "blocked": reason is not None}


# Paseo's Pi adapter frames the SDK error as HTTP status + JSON, optionally
# followed by its stop reason and the physical model that made the request.
_HTTP_ERROR = re.compile(r"(?:HTTP )?(\d{3})\s+")
_PI_ERROR_SUFFIX = re.compile(r"\s*\(stopReason=error, model=([^\s)]+)\)")
_BILLING = re.compile(
    r"\b(?:(?:reached|exceeded|hit) (?:your |the )?(?:monthly )?spend(?:ing)? (?:limit|cap)|"
    r"spend(?:ing)? (?:limit|cap) (?:has been )?(?:reached|exceeded)|credit balance (?:is )?too low|"
    r"out of credits|insufficient[_ ](?:credits|funds|balance)|billing[_ ](?:hard[_ ]limit|quota|limit))\b",
    re.IGNORECASE,
)
_QUOTA = re.compile(
    r"\b(?:insufficient_quota|quota (?:has been )?(?:exceeded|exhausted)|"
    r"(?:exceeded|exhausted) (?:your |the )?(?:(?:usage|current) )?quota|"
    r"(?:usage|weekly|monthly|daily) limit (?:has been )?(?:exceeded|reached|exhausted))\b",
    re.IGNORECASE,
)


def classify_cap(raw: object, model: str) -> str | None:
    """Classify a provider envelope from the daemon's own lastError field."""
    if not isinstance(raw, str):
        return None
    match = _HTTP_ERROR.match(raw)
    if not match:
        return None
    status = int(match[1])
    try:
        body, end = json.JSONDecoder().raw_decode(raw, match.end())
    except (ValueError, RecursionError):
        return None
    suffix = raw[end:].strip()
    if suffix:
        metadata = _PI_ERROR_SUFFIX.fullmatch(suffix)
        if not metadata or metadata[1] != model:
            return None
    error = body.get("error") if isinstance(body, dict) else None
    if not isinstance(error, dict) or not isinstance(error.get("message"), str):
        return None
    kind, message = error.get("type"), error["message"]
    if (model.startswith("anthropic/") and status == 400 and kind == "invalid_request_error"
            and message.startswith("You have reached your specified API usage limits.")):
        return "billing"
    if status in (402, 429) and kind == "billing_error" and _BILLING.search(message):
        return "billing"
    if status in (402, 429) and kind == "insufficient_quota" and _QUOTA.search(message):
        return "quota"
    return None


def latch_from_snapshot(snapshot: dict, agent_id: str, *, dry_run: bool) -> dict:
    """Evaluate an authoritative agent snapshot without examining its conversation."""
    result = {"schema_version": 1, "outcome": "unknown"}
    if not isinstance(snapshot, dict) or snapshot.get("id") != agent_id:
        return result
    provider, status = snapshot.get("provider"), snapshot.get("status")
    if not isinstance(provider, str) or not provider or status not in ("initializing", "idle", "running", "error", "closed"):
        return result
    if provider != "pi":
        return dict(result, outcome="not_pi")
    if status != "error":
        return dict(result, outcome="no_cap")
    model = snapshot.get("model")
    if not isinstance(model, str) or not re.fullmatch(r"[^/\s]+/\S+", model):
        return result
    namespace = model.partition("/")[0].lower()
    account_providers = (router.POLICY.get("routing") or {}).get("account_providers") or {}
    for account_service, primary in router.PI_ACCOUNT_POOLS.items():
        if namespace.startswith(primary + "-"):
            return result
        if namespace == primary:
            providers = account_providers.get(account_service)
            if not isinstance(providers, dict) or providers.get("primary") != primary:
                return result
            service = account_service
            break
    else:
        service = router.dispatch_service_name(provider, model)
    if service not in {s.name for s in router.SERVICES if s.acp_agent == "pi"}:
        return result
    raw = snapshot.get("lastError")
    if not isinstance(raw, str) or not raw:
        return result
    reason = classify_cap(raw, model)
    if reason is None:
        return dict(result, outcome="no_cap")
    if not dry_run:
        update_block(service, reason)
    return dict(result, outcome="would_latch" if dry_run else "latched", service=service, reason=reason)

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kind", default="code", choices=router.KINDS)
    p.add_argument("--native-tools", action="store_true",
                   help="require the direct Pi tool loop; exclude vendor-CLI bridges")
    p.add_argument("--exclude-service", action="append", default=[])
    p.add_argument("--models-json", metavar="FILE",
                   help="available physical model IDs as a JSON array; - reads stdin")
    p.add_argument("--repo", help="repository name for the existing router's quota floors (default: the repo of --cwd)")
    p.add_argument("--cwd", help="directory the slice works in: its repository scopes never_route / [routing.repo_scoped] pools "
                   "(default: the caller's cwd; a name is never read)")
    p.add_argument("--role", default=None,
                   help="optional agent role label for per-role Pi pool grants and substrate constraints (config/pi-pool-acceptance.toml)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--block-service", metavar="SERVICE")
    mode.add_argument("--clear-block", metavar="SERVICE")
    mode.add_argument("--check-service", metavar="SERVICE",
                      help="read the confirmed-failure latch without refreshing quota")
    mode.add_argument("--latch-from-agent", metavar="AGENT_ID")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--reason", choices=("quota", "billing"))
    a = p.parse_args(argv)
    if a.dry_run and a.latch_from_agent is None:
        p.error("--dry-run requires --latch-from-agent")
    if a.latch_from_agent is not None:
        if a.reason or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]*", a.latch_from_agent):
            p.error("--latch-from-agent requires an agent ID and takes no --reason")
        try:
            snapshot = PaseoClient(timeout=10).inspect_agent(a.latch_from_agent, cli_shape=False)
            result = latch_from_snapshot(snapshot, a.latch_from_agent, dry_run=a.dry_run)
        except (DaemonError, OSError, ValueError):
            result = {"schema_version": 1, "outcome": "unknown"}
        print(json.dumps(result))
        return 3 if result["outcome"] == "unknown" else 0
    try:
        if a.check_service:
            if a.reason or a.check_service not in {s.name for s in router.SERVICES if s.acp_agent == "pi"}:
                raise ValueError("invalid latch query")
            result = {"schema_version": 1, "service": a.check_service,
                      "blocked": a.check_service in router.pi_blocked_services()}
        elif a.block_service:
            if not a.reason:
                p.error("--block-service requires --reason")
            result = update_block(a.block_service, a.reason)
        elif a.clear_block:
            if a.reason:
                p.error("--reason requires --block-service")
            result = update_block(a.clear_block, None)
        else:
            if a.reason:
                p.error("--reason requires --block-service")
            if a.models_json:
                text = sys.stdin.read(1_048_577) if a.models_json == "-" else Path(a.models_json).read_text()
                if len(text) > 1_048_576:
                    raise ValueError("model list too large")
                models = json.loads(text)
                if not isinstance(models, list) or any(not isinstance(x, str) for x in models):
                    raise ValueError("model list must be an array of IDs")
            else:
                models = router.provider_models("pi")
                if models is None:
                    raise ValueError("Pi model catalog unavailable")
            result = choose(a.kind, models, native_tools=a.native_tools,
                            excluded=set(a.exclude_service), repo=router.override_repo_of(a),
                            scope_repo=router.scope_repo_of(a), role=a.role)
        print(json.dumps(result, allow_nan=False))
        return 0 if result.get("service") is not None else 1
    except (OSError, ValueError, TypeError):
        print(json.dumps({"schema_version": 1, "service": None,
                          "reason": "Pi defaults unavailable; inspect configuration/quota metadata"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
