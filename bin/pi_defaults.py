"""Per-task Pi choices from the existing ADE router; no model calls or credentials."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
import json
import logging
import os
import re
from pathlib import Path
import shlex
import sys
import tempfile

import ade_coord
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
        eff_agent, eff_models, _ = router.effective_transport(svc, kind=kind, prefer_fallback=True)
        if eff_agent != "pi":
            skip.add(svc.name)
            continue
        resolved, _ = router.resolve_spec(eff_agent, eff_models.get(kind, ""), catalog=available)
        spec = shlex.split(resolved)
        model = spec[0] if spec else ""
        if svc.name in router.PI_ACCOUNT_POOLS and model:
            continue  # the router checks each account-qualified model against the catalog
        if (model not in available or router.pi_excluded(model)
                or (native_tools and model.startswith("cursor/"))):
            skip.add(svc.name)
    picked = router.route(kind, quota=quota, exclude=skip, repo=repo, scope_repo=scope_repo, role=role,
                          pi_models=available, prefer_fallback=True)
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


FLEET_LATCH_KEY = "quota.latches"


def latch_time(value: object) -> datetime | None:
    if isinstance(value, str):
        try:
            stamp = datetime.fromisoformat(value)
        except ValueError:
            return None
        if stamp.tzinfo is not None:
            return stamp
    return None


def parse_latches(blocked: object) -> tuple[dict, set[str], int]:
    """Return normalized records, uncertain known keys, and an unknown-key count."""
    if not isinstance(blocked, dict):
        raise ValueError("invalid Pi latch records")
    keys = router.pi_latch_keys()
    records = {}
    uncertain = set()
    unknown = 0
    for key, record in blocked.items():
        if key not in keys:
            unknown += 1
            continue
        if (not isinstance(record, dict) or record.get("reason") not in ("quota", "billing")
                or latch_time(record.get("at")) is None
                or ("until" in record and latch_time(record["until"]) is None)):
            uncertain.add(key)
            continue
        records[key] = {field: record[field] for field in ("reason", "at", "until") if field in record}
    return records, uncertain, unknown


def read_block_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {"schema_version": 1, "blocked": {}}
    if not isinstance(data, dict):
        raise ValueError("invalid Pi latch state")
    cleared = data.get("cleared", {})
    if (data.get("schema_version") != 1
            or not isinstance(data.get("blocked"), dict)
            or not isinstance(cleared, dict)
            or any(latch_time(value) is None for value in cleared.values())):
        raise ValueError("invalid Pi latch state")
    return data


def local_latch_records() -> dict:
    return read_block_state(router.pi_block_state_path())["blocked"]


def fleet_latch_records() -> tuple[int, dict]:
    result = ade_coord.call("fleet state get", {"key": FLEET_LATCH_KEY})
    if (not isinstance(result, dict) or result.get("key") != FLEET_LATCH_KEY
            or type(result.get("seq")) is not int or result["seq"] < 0):
        raise ValueError("invalid fleet latch receipt")
    record = result.get("record")
    if result["seq"] == 0 and record is None:
        return 0, {}
    if (not isinstance(record, dict) or record.get("schema_version") != 1 or not result["seq"]
            or not isinstance(record.get("blocked"), dict)):
        raise ValueError("invalid fleet latch record")
    return result["seq"], record["blocked"]


def publish_latch_records(records: dict) -> bool:
    """Merge active observations without shortening an existing block."""
    try:
        valid, uncertain, unknown = parse_latches(records)
        if uncertain or unknown:
            raise ValueError("invalid outgoing Pi latch records")
        records = {key: value for key, value in valid.items() if router.pi_latch_active(value)}
        if not records:
            return True
        for _ in range(3):
            seq, prior = fleet_latch_records()
            known, _, _ = parse_latches(prior)
            merged = dict(prior)  # Overwrite only published keys; keep every other row verbatim.
            for key, value in records.items():
                current = known.get(key)
                if (current is None or not router.pi_latch_active(current)
                        or ("until" in current and ("until" not in value
                            or datetime.fromisoformat(value["until"]) > datetime.fromisoformat(current["until"])))):
                    merged[key] = value
            if merged == prior:
                return True
            try:
                reply = ade_coord.call("fleet state cas", {
                    "key": FLEET_LATCH_KEY, "expected_seq": seq,
                    "record": {"schema_version": 1, "blocked": merged},
                })
            except ade_coord.FleetConflict:
                continue
            return (isinstance(reply, dict) and reply.get("key") == FLEET_LATCH_KEY
                    and type(reply.get("seq")) is int and reply["seq"] > seq)
    except (ade_coord.CoordinationError, OSError, TypeError, ValueError):
        pass
    return False


# A stated provider reset can name a date weeks away. Clamp it so a cutoff can be
# dropped once every pre-clear observation's cap has expired.
STATED_RESET_HORIZON = timedelta(days=31)


def latch_ttl() -> timedelta | None:
    config = (router.POLICY.get("routing") or {}).get("pi_last_error") or {}
    seconds = config.get("latch_ttl_seconds", 3600)
    if type(seconds) is not int or not 1 <= seconds <= 86400:
        return None
    return timedelta(seconds=seconds)


def clear_retention() -> timedelta | None:
    """How long a cutoff must survive so an older stated reset cannot relatch."""
    ttl = latch_ttl()
    if ttl is None:
        return None
    return max(ttl, STATED_RESET_HORIZON)


def prune_cleared(data: dict, now: datetime) -> bool:
    """Drop cutoffs older than the stated-reset horizon. An invalid TTL keeps them."""
    cleared = data.get("cleared")
    retention = clear_retention()
    if not cleared or retention is None:
        return False
    changed = False
    for key, value in list(cleared.items()):
        stamp = latch_time(value)
        if stamp is not None and stamp < now - retention:
            del cleared[key]
            changed = True
    return changed


def write_block_state(path: Path, data: dict) -> None:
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


def update_block(service: str, reason: str | None, *, until: datetime | None = None,
                 observed_at: datetime | None = None, inferred: bool = False) -> dict:
    """Latch confirmed failures until a stated reset or an explicit clear."""
    if service not in router.pi_latch_keys():
        raise ValueError("not a configured Pi service")
    path = router.pi_block_state_path()
    with block_lock(path):
        data = read_block_state(path)
        result = {"schema_version": 1, "service": service, "blocked": reason is not None}
        now = datetime.now(timezone.utc)
        if reason is not None and reason not in ("quota", "billing"):
            raise ValueError("unknown failure class")
        pruned = prune_cleared(data, now)
        if reason is None:
            data["blocked"].pop(service, None)
            data.setdefault("cleared", {})[service] = now.isoformat()
            write_block_state(path, data)
        else:
            if observed_at is not None and (until is None or until <= now or not observation_available(
                    data, service, observed_at, now, inferred=inferred)):
                if pruned:
                    write_block_state(path, data)
                return result | {"blocked": service in data["blocked"], "observation_ignored": True}
            if service in data["blocked"]:
                if not isinstance(data["blocked"][service], dict) or data["blocked"][service].get("reason") not in ("quota", "billing"):
                    raise ValueError("invalid block state; preserve it for inspection")
                if router.pi_latch_active(data["blocked"][service]):
                    if pruned:
                        write_block_state(path, data)
                    return result
            data["blocked"][service] = {"reason": reason, "at": (observed_at or now).isoformat()}
            if until is not None:
                data["blocked"][service]["until"] = until.isoformat()
            write_block_state(path, data)
    return result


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


def cap_reset(raw: str, model: str) -> datetime | None:
    """Extract the stated UTC expiry of the Anthropic Console spend cap."""
    if not model.startswith("anthropic/") or classify_cap(raw, model) != "billing":
        return None
    match = re.search(r"regain access on (\d{4}-\d{2}-\d{2}) at (\d{2}:\d{2}) UTC\b", raw)
    if match:
        try:
            return datetime.fromisoformat(f"{match[1]}T{match[2]}+00:00")
        except ValueError:
            pass
    return None


def agent_cap(
    raw: object, model: str, updated_at: object, *, use_observation_time: bool = False,
) -> tuple[str | None, datetime | None]:
    """Return the active cap and expiry, or just the expiry for an expired cap."""
    reason = classify_cap(raw, model)
    if reason is None:
        return None, None
    now = datetime.now(timezone.utc)
    until = cap_reset(raw, model)
    observed = None
    try:
        if updated_at is None and use_observation_time:
            observed = now
        elif isinstance(updated_at, str):
            observed = datetime.fromisoformat(updated_at)
            if observed.tzinfo is None:
                observed = None
    except (ValueError, OverflowError):
        observed = None
    if until is None:
        ttl = latch_ttl()
        if ttl is None:
            logging.getLogger(__name__).warning("routing.pi_last_error.latch_ttl_seconds must be an integer from 1 to 86400")
            return None, None
        if observed is None:
            return None, None
        until = observed + ttl
    elif observed is not None and until > observed + STATED_RESET_HORIZON:
        until = observed + STATED_RESET_HORIZON
    if until <= now:
        return None, until
    return reason, until


def observation_available(data: dict, service: str, observed: datetime, now: datetime, *, inferred: bool) -> bool:
    raw = data.get("cleared", {}).get(service) if isinstance(data.get("cleared"), dict) else None
    cleared = None if raw is None else latch_time(raw)
    if raw is not None and cleared is None:
        raise ValueError("invalid Pi latch state")
    if inferred and cleared is not None:
        ttl = latch_ttl()
        if not (ttl is not None and cleared < now - ttl):
            return False
        cleared = None
    return observed <= now + timedelta(seconds=30) and (cleared is None or observed > cleared)


def latch_from_snapshot(snapshot: dict, agent_id: str, *, dry_run: bool, allow_idle: bool = False,
                        allow_observation_time: bool = True) -> dict:
    """Evaluate an authoritative agent snapshot without examining its conversation."""
    result = {"schema_version": 1, "outcome": "unknown"}
    if not isinstance(snapshot, dict) or snapshot.get("id") != agent_id:
        return result
    provider, status = snapshot.get("provider"), snapshot.get("status")
    if not isinstance(provider, str) or not provider or status not in ("initializing", "idle", "running", "error", "closed"):
        return result
    if provider != "pi":
        return dict(result, outcome="not_pi")
    if status != "error" and not (allow_idle and status == "idle"):
        return dict(result, outcome="no_cap")
    model = snapshot.get("model")
    if not isinstance(model, str) or not re.fullmatch(r"[^/\s]+/\S+", model):
        return result
    namespace = model.partition("/")[0].lower()
    service = namespace if namespace in router.pi_account_providers() else router.dispatch_service_name(provider, model)
    if namespace in router.PI_ACCOUNT_POOLS.values() and namespace not in router.pi_account_providers():
        return result  # unqualified account
    if service in router.PI_ACCOUNT_POOLS and namespace not in router.pi_account_providers():
        return result  # unknown account namespace
    if service not in router.pi_latch_keys():
        return result
    raw = snapshot.get("lastError")
    if not isinstance(raw, str) or not raw:
        return result
    raw_timestamp = snapshot.get("updatedAt")
    observed = latch_time(raw_timestamp)
    inferred = raw_timestamp is None and status == "error" and not allow_idle and allow_observation_time
    now = datetime.now(timezone.utc)
    reason, expiry = agent_cap(raw, model, raw_timestamp, use_observation_time=inferred)
    if reason is None:
        return dict(result, outcome="expired_cap" if expiry is not None else "no_cap")
    if inferred:
        observed = now
    if observed is None or not observation_available(
            read_block_state(router.pi_block_state_path()), service, observed, now, inferred=inferred):
        return dict(result, outcome="no_cap")
    if not dry_run:
        status = update_block(service, reason, until=expiry, observed_at=observed, inferred=inferred)
        if status.get("observation_ignored"):
            return dict(result, outcome="no_cap")
        stored = local_latch_records().get(service)
        if isinstance(stored, dict) and router.pi_latch_active(stored):
            result["fleet_published"] = publish_latch_records({service: stored})
        else:
            result["fleet_published"] = False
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
    mode.add_argument("--list-local-blocks", action="store_true")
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
        if a.list_local_blocks:
            if a.reason:
                raise ValueError("invalid latch query")
            result = {"schema_version": 1, "blocked": local_latch_records()}
        elif a.check_service:
            if a.reason or a.check_service not in router.pi_latch_keys():
                raise ValueError("invalid latch query")
            result = {"schema_version": 1, "service": a.check_service,
                      "blocked": a.check_service in router.pi_blocked_services()}
        elif a.block_service:
            if not a.reason:
                p.error("--block-service requires --reason")
            result = update_block(a.block_service, a.reason)
            record = local_latch_records().get(a.block_service)
            result["fleet_published"] = bool(record) and publish_latch_records({a.block_service: record})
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
