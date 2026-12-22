"""Automatic `/loose` and LEAD lifecycle decision engine + per-handoff route evaluator (#1143).

Implements operator requirements (2026-12-01, Issue #1143):
1. Automatic lifecycle choice (`keep_working`, `keep_working_context_unknown`, `handoff`,
   `finish_archive`, or `compact`) without routine operator prompting.
2. Pre-compaction evaluation using actual context utilization/headroom, growth, expected next
   work, compaction vs cold-start/checkpoint/working-knowledge costs, active transactions, and
   standing role guards (`~81%` is an illustrative transfer zone, never a blind cutoff).
3. Per-handoff evaluation of the best available eligible provider/model/reasoning effort for the
   remaining work profile and fresh quota/cost — preferring cheaper qualified leads for watch and
   external-wait tails, escalating only for complex code/security decisions, surfacing the
   effective router floor (not merely aiuse's display floor), and NEVER inheriting frontier
   `astra`, `fable` or `mythos` automatically.
4. Safety invariants: preserve unattended (`yolo`) mode, standing watcher roles, and never force
   or archive before explicit successor acknowledgement.
5. Observable structured decision records persisted atomically (`0600`, `O_NOFOLLOW`, bounded size).
"""
from __future__ import annotations

import contextlib
import datetime
import fcntl
import json
import math
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

VALID_WORK_PROFILES = (
    "done",
    "external_waits",
    "coordination",
    "routine_code",
    "complex_code",
    "security_review",
)

# Ordered route_agent.py kinds to evaluate per remaining work profile.
WORK_PROFILE_ROUTE_KINDS: dict[str, tuple[str, ...]] = {
    "done": (),
    "external_waits": ("bulk", "code", "judgment"),
    "coordination": ("code", "bulk", "judgment"),
    "routine_code": ("code", "judgment"),
    "complex_code": ("judgment", "code"),
    "security_review": ("judgment",),
}

# Expected additional context utilization percentage for the next wave of work.
WORK_PROFILE_GROWTH_PCT: dict[str, float] = {
    "done": 0.0,
    "external_waits": 4.0,
    "coordination": 8.0,
    "routine_code": 12.0,
    "complex_code": 18.0,
    "security_review": 15.0,
}

# Estimated token-equivalent cost of losing warm in-session working knowledge on transfer.
WORK_PROFILE_KNOWLEDGE_LOSS_TOKENS: dict[str, int] = {
    "done": 0,
    "external_waits": 10_000,
    "coordination": 25_000,
    "routine_code": 45_000,
    "complex_code": 140_000,
    "security_review": 110_000,
}

# Desired ceiling reasoning effort per remaining work profile when auto-routing a successor.
WORK_PROFILE_MAX_EFFORT: dict[str, str] = {
    "external_waits": "low",
    "coordination": "medium",
    "routine_code": "medium",
    "complex_code": "high",
    "security_review": "high",
}

EFFORT_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "max": 4, "ultracode": 4}
LEAD_MIN_EFFORT = "high"
JUDGMENT_EFFORTS = frozenset({LEAD_MIN_EFFORT, "xhigh", "max", "ultracode"})
JUDGMENT_PROFILES = frozenset({"complex_code", "security_review"})


def is_lead_role(role: str | None) -> bool:
    """True when `role` designates a session lead (`lead`, `*-lead`, `*_lead`, `lead-*`, `lead_*`)."""
    if not isinstance(role, str):
        return False
    cleaned = role.strip().lower()
    if not cleaned:
        return False
    tokens = [t for t in re.split(r"[-_]+", cleaned) if t]
    return bool(tokens and (tokens[0] == "lead" or tokens[-1] == "lead"))

# Frontier-only model markers that MUST NEVER be automatically selected or inherited on handoff.
FRONTIER_MODEL_MARKERS = ("astra", "fable", "mythos")

DEFAULT_QUOTA_FLOOR = 15.0
DEFAULT_COMPACTION_COST_TOKENS = 150_000
DEFAULT_COLD_START_COST_TOKENS = 35_000
DEFAULT_CHECKPOINT_OVERHEAD_TOKENS = 12_000
DEFAULT_AUTO_COMPACT_WALL_PCT = 88.0
DEFAULT_PRECOMPACT_ZONE_PCT = 78.0
DEFAULT_MODERATE_ZONE_PCT = 65.0
DEFAULT_FRESH_SUCCESSOR_MAX_PCT = 60.0
DEFAULT_LOW_HEADROOM_TOKENS = 60_000
DEFAULT_HIGH_GROWTH_TOKENS = 140_000  # aligns with feedback_self_compact compact tier
MAX_ROUTE_CANDIDATE_ATTEMPTS = 6
MAX_DECISION_LOG_BYTES = 1024 * 1024

_SAFE_POOL_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")
_PROVIDER_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_MODEL_SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$")
_THINKING_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
_MAX_PI_MODEL_SEGMENTS = 4
_MAX_PI_MODEL_LEN = 256
_RETIRED_PROVIDERS = frozenset({"opencode", "omp", "kiro", "crush", "cline", "goose", "qwen", "aider"})
_QUOTA_ENV_KEYS = (
    "ROUTE_AGENT_AIUSE_JSON",
    "ROUTE_AGENT_AIUSE",
    "ROUTE_AGENT_PASEO_USAGE",
    "AIUSE_SNAPSHOT",
    "AIUSE_BIN",
    "PASEO_HOME",
)


def _finite(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    try:
        f = float(val)
    except OverflowError:
        return None
    return f if math.isfinite(f) else None


def _require_int(val: Any, name: str, *, allow_none: bool = False) -> int | None:
    if val is None and allow_none:
        return None
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{name} must be an integer, got {val!r}")
    return val


def _require_nonneg_int(val: Any, name: str, *, allow_none: bool = False, min_value: int = 0) -> int | None:
    if val is None and allow_none:
        return None
    if isinstance(val, bool) or not isinstance(val, int) or val < min_value:
        raise ValueError(f"{name} must be an integer >= {min_value}, got {val!r}")
    return val


def _require_finite_float(
    val: Any,
    name: str,
    *,
    allow_none: bool = False,
    min_value: float = 0.0,
    max_value: float | None = None,
    strict_min: bool = False,
) -> float | None:
    if val is None and allow_none:
        return None
    f = _finite(val)
    if f is None:
        raise ValueError(f"{name} must be a finite number, got {val!r}")
    if (f <= min_value if strict_min else f < min_value) or (max_value is not None and f > max_value):
        bound = f">{min_value}" if strict_min else f">={min_value}"
        hi = f" and <={max_value}" if max_value is not None else ""
        raise ValueError(f"{name} must be {bound}{hi}, got {val!r}")
    return f


def is_frontier_model(model: str | None) -> bool:
    """True when `model` names a frontier-only model (`astra`, `fable`, `mythos`) barred from automatic handoff."""
    if not isinstance(model, str) or not model.strip():
        return False
    low = model.strip().lower()
    return any(marker in low for marker in FRONTIER_MODEL_MARKERS)


def model_cost_tier(provider: str | None, model: str | None, thinking: str | None = None) -> str:
    """Coarse observable cost tier (`frontier`, `high`, `standard`, `economy`, `unknown`)."""
    low_m = (model or "").strip().lower()
    low_p = (provider or "").strip().lower()
    low_t = (thinking or "").strip().lower()
    if not low_m and not low_p:
        return "unknown"
    if is_frontier_model(low_m):
        return "frontier"
    if any(tok in low_m for tok in ("carbon", "haiku", "flash", "mini", "nano", "lite", "small", "luna")):
        return "economy"
    if "opus" in low_m or ("neon" in low_m and low_t == "high") or (low_p == "codex" and low_t == "high"):
        return "high"
    return "standard"


COST_TIER_RANK: dict[str, int] = {
    "economy": 1,
    "standard": 2,
    "high": 3,
    "frontier": 4,
    "unknown": 2,
}


def cap_thinking_for_profile(
    thinking: str | None,
    work_profile: str,
    *,
    role: str | None = None,
    require_judgment: bool = False,
) -> str | None:
    """Bound an explicit router reasoning effort for `work_profile` (enforcing `high` floor for leads).

    Never fabricates effort when omitted (`thinking is None`, e.g. modeless Pi providers).
    """
    if thinking is None or not isinstance(thinking, str) or not _THINKING_RE.fullmatch(thinking):
        return None
    if is_lead_role(role) or require_judgment:
        cur_r = EFFORT_RANK.get(thinking.lower())
        min_r = EFFORT_RANK[LEAD_MIN_EFFORT]
        if cur_r is not None and cur_r < min_r:
            return LEAD_MIN_EFFORT
        return thinking
    max_eff = WORK_PROFILE_MAX_EFFORT.get(work_profile)
    if not max_eff:
        return thinking
    cur_r = EFFORT_RANK.get(thinking.lower())
    cap_r = EFFORT_RANK.get(max_eff.lower())
    if cur_r is not None and cap_r is not None and cur_r > cap_r:
        return max_eff
    return thinking


def effective_pool_floor(
    pool: str,
    kind: str,
    *,
    cwd: str | Path,
    quota_info: Mapping[str, Any] | None = None,
    route_mod: Any = None,
    default_floor: float = DEFAULT_QUOTA_FLOOR,
) -> dict[str, Any]:
    """Compute the binding effective router floor for `(pool, kind, cwd)` and explain its source.

    Surfaces why a pool may appear above `aiuse`'s 5% display floor yet be ineligible under the
    handoff router (e.g. `codex` at 20% remaining vs `estimate_floor(codex:judgment)=25%`), and
    fails closed (`eligible=False`) when a pool requiring a measurement has `remaining is None`.
    """
    info = dict(quota_info) if isinstance(quota_info, Mapping) else {}
    components: dict[str, float] = {"default_floor": float(default_floor)}
    floor = float(default_floor)
    source = f"default_floor({default_floor:g}%)"
    requires_measurement = False

    if route_mod is None:
        try:
            here = str(Path(__file__).resolve().parent)
            if here not in sys.path:
                sys.path.insert(0, here)
            import route_agent as route_mod  # type: ignore[no-redef]
        except Exception:  # noqa: BLE001 - standalone copy fallback
            route_mod = None

    if route_mod is not None and isinstance(pool, str) and pool:
        svc = getattr(route_mod, "BY_NAME", {}).get(pool)
        if svc is not None:
            res = _finite(getattr(svc, "reserve_floor", 0.0)) or 0.0
            if res > 0:
                requires_measurement = True
                components["reserve_floor"] = res
                if res > floor:
                    floor, source = res, f"reserve_floor({pool})={res:g}%"
            plenty_kinds = getattr(svc, "plenty_kinds", ()) or ()
            if kind in plenty_kinds:
                requires_measurement = True
                plenty = _finite(getattr(route_mod, "PLENTY_MIN", 20.0)) or 20.0
                components["plenty_min"] = plenty
                if plenty > floor:
                    floor, source = plenty, f"plenty_min({pool}:{kind})={plenty:g}%"
            if getattr(svc, "fallback_after", ()):
                requires_measurement = True
            try:
                repo = route_mod.repo_of(str(cwd))
                est_floor, _cap = route_mod.estimate_floor(svc, kind, info, repo)
                est_val = _finite(est_floor) or 0.0
                if est_val > 0:
                    components["estimate_floor"] = est_val
                    if est_val > floor:
                        floor, source = est_val, f"estimate_floor({pool}:{kind})={est_val:g}%"
            except Exception:  # noqa: BLE001
                pass
        repo_scoped = getattr(route_mod, "REPO_SCOPED", {}) or {}
        scope = repo_scoped.get(pool)
        if scope is not None:
            requires_measurement = True
            sc_floor = _finite(getattr(scope, "min_headroom", 0.0)) or 0.0
            if sc_floor > 0:
                components["repo_scope_floor"] = sc_floor
                if sc_floor > floor:
                    floor, source = sc_floor, f"repo_scope_floor({pool})={sc_floor:g}%"

    remaining = _finite(info.get("remaining"))
    display_floor = _finite(info.get("display_floor"))
    below_floor = remaining is not None and remaining < floor
    unmeasured_fail_closed = remaining is None and requires_measurement
    return {
        "pool": pool,
        "kind": kind,
        "remaining_pct": remaining,
        "effective_floor_pct": floor,
        "floor_source": source,
        "floor_components": components,
        "display_floor_pct": display_floor,
        "below_floor": below_floor,
        "unmeasured_fail_closed": unmeasured_fail_closed,
        "eligible": (not below_floor and not unmeasured_fail_closed),
    }


def _parse_routed_model_spec(agent: str, raw_model: str) -> tuple[str, str, str | None] | None:
    """Validate routed `(agent, model [--effort LEVEL])` with concrete provider/model/thinking rules."""
    if not isinstance(agent, str) or not agent.strip() or not isinstance(raw_model, str) or not raw_model.strip():
        return None
    provider = agent.strip()
    if not _PROVIDER_RE.fullmatch(provider) or provider in _RETIRED_PROVIDERS:
        return None
    try:
        spec = shlex.split(raw_model)
    except ValueError:
        return None
    if not spec or len(spec) not in (1, 3):
        return None
    if len(spec) == 3 and spec[1] != "--effort":
        return None
    model = spec[0].strip()
    effort = spec[2].strip() if len(spec) == 3 else None
    if not model or model.lower() in ("default", "auto", "-") or "*" in model or "?" in model:
        return None
    if provider == "pi":
        segs = model.split("/")
        if (
            len(model) > _MAX_PI_MODEL_LEN
            or not (1 <= len(segs) <= _MAX_PI_MODEL_SEGMENTS)
            or any(not _MODEL_SEG_RE.fullmatch(seg) for seg in segs)
            or segs[-1].lower() in ("default", "auto", "-")
        ):
            return None
    else:
        if "/" in model or not _MODEL_SEG_RE.fullmatch(model):
            return None
    if effort is not None and not _THINKING_RE.fullmatch(effort):
        return None
    return provider, model, effort


def _load_snapshot_with_env(route_mod: Any, run_env: Mapping[str, str]) -> dict[str, Any]:
    saved: dict[str, str | None] = {}
    try:
        for key in _QUOTA_ENV_KEYS:
            if key in run_env:
                if os.environ.get(key) != run_env[key]:
                    saved[key] = os.environ.get(key)
                    os.environ[key] = run_env[key]
            elif key in os.environ:
                saved[key] = os.environ[key]
                os.environ.pop(key, None)
        loaded, _age = route_mod.load_snapshot(bypass_memo=True)
        return loaded if isinstance(loaded, dict) else {}
    except Exception:  # noqa: BLE001
        return {}
    finally:
        for key, old in saved.items():
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old


def evaluate_handoff_route(
    work_profile: str,
    *,
    cwd: str | Path,
    lead_id: str,
    current_provider: str | None = None,
    current_model: str | None = None,
    current_thinking: str | None = None,
    role: str | None = None,
    require_judgment: bool = False,
    excluded_pools: Sequence[str] = (),
    runner: Callable[..., Any] | None = None,
    env: Mapping[str, str] | None = None,
    route_planner: Callable[[str, list[str]], dict[str, Any] | None] | None = None,
    mode_verifier: Callable[[str, str], dict[str, Any] | None] | None = None,
    quota_snapshot: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate the best available eligible successor route for `work_profile` on a handoff.

    Never selects `astra`, `fable` or `mythos`. Enforces effective router floors, fresh quota, role pool
    constraints, and unattended mode verification (`mode_verifier` when provided).
    """
    if work_profile not in VALID_WORK_PROFILES:
        raise ValueError(f"unsupported work_profile: {work_profile!r}")
    lead_floor = is_lead_role(role)
    kinds = WORK_PROFILE_ROUTE_KINDS[work_profile]
    if not kinds:
        return {
            "work_profile": work_profile,
            "eligible": False,
            "selected": None,
            "stepped_down_cost": False,
            "lead_floor_applied": lead_floor,
            "candidates_evaluated": [],
            "reason": "no-route-needed-for-done-profile",
        }
    if lead_floor or require_judgment:
        # Operator ruling (2026-12-01, home rule 32): a lead makes merge, adversary, and install
        # judgments and must never step down below judgment / high effort regardless of work_profile.
        kinds = ("judgment",)

    route_script = str(Path(__file__).resolve().with_name("route_agent.py"))
    run_fn = runner or subprocess.run
    run_env = dict(os.environ if env is None else env)
    base_excluded = {p for p in excluded_pools if isinstance(p, str) and _SAFE_POOL_RE.fullmatch(p)}

    route_mod = None
    snapshot: Mapping[str, Any] = quota_snapshot if isinstance(quota_snapshot, Mapping) else {}
    role_allowed: set[str] | None = None
    try:
        here = str(Path(__file__).resolve().parent)
        if here not in sys.path:
            sys.path.insert(0, here)
        import route_agent as route_mod  # type: ignore[no-redef]
        if not snapshot and route_planner is None:
            snapshot = _load_snapshot_with_env(route_mod, run_env)
        if role:
            role_allowed = route_mod.role_allowed_pools(role)
    except Exception:  # noqa: BLE001
        route_mod = None
        if role:
            role_allowed = set()

    if role_allowed is not None and not role_allowed:
        return {
            "work_profile": work_profile,
            "eligible": False,
            "selected": None,
            "stepped_down_cost": False,
            "lead_floor_applied": lead_floor,
            "candidates_evaluated": [],
            "reason": f"role-{role}-has-no-accepted-pools",
        }

    def _call_planner(kind: str, excluded: list[str]) -> dict[str, Any] | None:
        if route_planner is not None:
            return route_planner(kind, excluded)
        argv = [
            sys.executable,
            route_script,
            "plan",
            "--kinds",
            kind,
            "--json",
            "--lead",
            lead_id or "self-handoff",
            "--slice",
            f"handoff-{work_profile}",
            "--cwd",
            str(cwd),
        ]
        if role:
            argv.extend(("--role", role))
        for pool in excluded:
            argv.extend(("--exclude", pool))
        res = run_fn(argv, env=run_env, capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            raise OSError("router plan failed")
        return json.loads(res.stdout)

    evaluated: list[dict[str, Any]] = []
    for kind in kinds:
        excluded = set(base_excluded)
        for _ in range(MAX_ROUTE_CANDIDATE_ATTEMPTS):
            refusal = None
            try:
                data = _call_planner(kind, sorted(excluded))
            except (OSError, subprocess.TimeoutExpired):
                refusal = "router-unavailable"
            except (ValueError, TypeError):
                refusal = "router-invalid-plan"
            else:
                if not isinstance(data, dict) or type(data.get("stale")) is not bool:
                    refusal = "router-invalid-plan"
                elif data["stale"]:
                    refusal = "quota-snapshot-stale"
                else:
                    slices = data.get("slices")
                    if not isinstance(slices, list) or len(slices) != 1 or not isinstance(slices[0], dict):
                        refusal = "router-invalid-plan"
            if refusal:
                evaluated.append({
                    "kind": kind,
                    "service": None,
                    "accepted": False,
                    "reject_reason": refusal,
                })
                break
            row = slices[0]
            svc_name = row.get("service")
            if not isinstance(svc_name, str) or not svc_name or not _SAFE_POOL_RE.fullmatch(svc_name):
                unrouted = all(key in row and row[key] is None for key in ("service", "agent", "model", "dispatch"))
                why = row.get("why")
                evaluated.append({
                    "kind": kind,
                    "service": None,
                    "accepted": False,
                    "reject_reason": "no-eligible-pool" if unrouted else "router-invalid-plan",
                    "detail": " ".join(why.split())[:240] if unrouted and isinstance(why, str) else None,
                    "barred": row.get("barred") if isinstance(row.get("barred"), list) else [],
                })
                break
            if svc_name in excluded:
                break

            q_info = dict(snapshot.get(svc_name) or {}) if isinstance(snapshot.get(svc_name), Mapping) else {}
            row_rem = _finite(row.get("remaining"))
            if row_rem is not None:
                q_info["remaining"] = row_rem
            floor_info = effective_pool_floor(svc_name, kind, cwd=cwd, quota_info=q_info, route_mod=route_mod)

            parsed = _parse_routed_model_spec(str(row.get("agent") or ""), str(row.get("model") or ""))
            if parsed is None:
                evaluated.append({
                    "kind": kind,
                    "service": svc_name,
                    "accepted": False,
                    "reject_reason": "invalid-model-spec",
                    **floor_info,
                })
                excluded.add(svc_name)
                continue
            target_provider, target_model, routed_effort = parsed
            target_thinking = cap_thinking_for_profile(
                routed_effort, work_profile, role=role, require_judgment=require_judgment,
            )
            if (
                (lead_floor or require_judgment)
                and (
                    (target_thinking is None and target_provider != "pi")
                    or (target_thinking is not None and target_thinking.lower() not in JUDGMENT_EFFORTS)
                )
            ):
                evaluated.append({
                    "kind": kind,
                    "service": svc_name,
                    "accepted": False,
                    "reject_reason": "unverified-judgment-effort",
                    **floor_info,
                })
                excluded.add(svc_name)
                continue

            if role_allowed is not None and svc_name not in role_allowed:
                evaluated.append({
                    "kind": kind,
                    "service": svc_name,
                    "provider": target_provider,
                    "model": target_model,
                    "accepted": False,
                    "reject_reason": f"role-{role}-pool-not-allowed",
                    **floor_info,
                })
                excluded.add(svc_name)
                continue

            if is_frontier_model(target_model):
                evaluated.append({
                    "kind": kind,
                    "service": svc_name,
                    "provider": target_provider,
                    "model": target_model,
                    "accepted": False,
                    "reject_reason": "frontier-model-disallowed-on-auto-handoff",
                    **floor_info,
                })
                excluded.add(svc_name)
                continue

            if floor_info["below_floor"] or floor_info["unmeasured_fail_closed"]:
                if floor_info["below_floor"]:
                    rej = (
                        f"below-effective-router-floor("
                        f"{floor_info['remaining_pct']:.0f}%<{floor_info['effective_floor_pct']:.0f}% "
                        f"via {floor_info['floor_source']})"
                    )
                else:
                    rej = f"unmeasured-pool-fail-closed({floor_info['floor_source']})"
                evaluated.append({
                    "kind": kind,
                    "service": svc_name,
                    "provider": target_provider,
                    "model": target_model,
                    "accepted": False,
                    "reject_reason": rej,
                    **floor_info,
                })
                excluded.add(svc_name)
                continue

            mode_plan = None
            if mode_verifier is not None:
                try:
                    mode_plan = mode_verifier(target_provider, target_model)
                except Exception as exc:  # noqa: BLE001
                    evaluated.append({
                        "kind": kind,
                        "service": svc_name,
                        "provider": target_provider,
                        "model": target_model,
                        "accepted": False,
                        "reject_reason": f"mode-verification-failed: {exc}",
                        **floor_info,
                    })
                    excluded.add(svc_name)
                    continue
                if mode_plan is None:
                    evaluated.append({
                        "kind": kind,
                        "service": svc_name,
                        "provider": target_provider,
                        "model": target_model,
                        "accepted": False,
                        "reject_reason": "unattended-mode-unsupported",
                        **floor_info,
                    })
                    excluded.add(svc_name)
                    continue

            selected = {
                "service": svc_name,
                "provider": target_provider,
                "model": target_model,
                "thinking": target_thinking,
                "routed_thinking": routed_effort,
                "kind": kind,
                "remaining_pct": floor_info["remaining_pct"],
                "effective_floor_pct": floor_info["effective_floor_pct"],
                "floor_source": floor_info["floor_source"],
                "floor_components": floor_info["floor_components"],
                "cost_tier": model_cost_tier(target_provider, target_model, target_thinking),
                "why": str(row.get("why") or f"routed {kind} via {svc_name}"),
            }
            if mode_plan is not None:
                selected["mode_plan"] = mode_plan
            evaluated.append({
                "kind": kind,
                "service": svc_name,
                "provider": target_provider,
                "model": target_model,
                "thinking": target_thinking,
                "accepted": True,
                "reject_reason": None,
                **floor_info,
            })
            stepped_down = (
                COST_TIER_RANK.get(selected["cost_tier"], 2)
                < COST_TIER_RANK.get(model_cost_tier(current_provider, current_model, current_thinking), 2)
            )
            return {
                "work_profile": work_profile,
                "eligible": True,
                "selected": selected,
                "stepped_down_cost": stepped_down,
                "lead_floor_applied": lead_floor,
                "candidates_evaluated": evaluated,
                "reason": (
                    f"selected {target_provider}/{target_model}"
                    + (f" (thinking={target_thinking})" if target_thinking else "")
                    + f" via {svc_name} ({kind}, floor={floor_info['effective_floor_pct']:g}% "
                    + f"{floor_info['floor_source']})"
                ),
            }

    refusals = {candidate["reject_reason"] for candidate in evaluated}
    reason = next((reason for reason in ("quota-snapshot-stale", "router-invalid-plan", "router-unavailable")
                   if reason in refusals), "no-eligible-successor-route")
    return {
        "work_profile": work_profile,
        "eligible": False,
        "selected": None,
        "stepped_down_cost": False,
        "lead_floor_applied": lead_floor,
        "candidates_evaluated": evaluated,
        "reason": reason,
    }


# Conservative default context ceilings for non-Claude Paseo providers when `ContextWindow` is not explicitly reported.
# Antigravity Gemini models expose up to 512k context in Antigravity (`docs/model-routing.md`).
NON_CLAUDE_CONTEXT_WINDOWS: dict[str, int] = {
    "antigravity": 512_000,
}

# Model context windows for Paseo's native `antigravity` provider when Paseo's
# `paseo provider models antigravity --json` list omits explicit contextWindow values.
# Source: https://antigravity.google/docs/models (read 2026-11-21, re-checked 2026-12-21;
# docs/model-routing.md B7/B9a) and `paseo provider models antigravity --json` (2026-12-21).
_ANTIGRAVITY_CONTEXT_WINDOWS: dict[str, int] = {
    "gemini-4-neon": 512_000,
    "gemini-4-carbon": 512_000,
    "gemini-helium": 512_000,
    "gemini-4-hydrogen": 512_000,
    "gemini-pro-orchestrator-neon": 512_000,
    "gemini-pro-orchestrator": 512_000,
    "gemini-pro-orchestrator-argon": 512_000,
    "claude-opus-5-5": 512_000,
    "claude-sonnet-5-5": 512_000,
}
_ANTIGRAVITY_EFFORT_SUFFIXES = ("-xhigh", "-high", "-medium", "-low")


# Exact model IDs from Pi's OpenCode Go catalog (https://pi.dev/models/opencode-go).
# Context windows can differ across providers and versions of the same family.
_PI_GO_CONTEXT_WINDOWS = {
    "claude-haiku-5-5": 1_000_000,
    "deepseek-v4-pro": 1_000_000,
    "deepseek-v4.1-flash": 1_000_000,
    "gemini-4-argon": 1_048_576,
    "glm-5.1": 202_752,
    "glm-5.3": 1_000_000,
    "glm-5.3-flash": 1_000_000,
    "gpt-5.6-luna": 1_050_000,
    "gpt-6-luna": 1_050_000,
    "grok-4.7": 500_000,
    "kimi-k2.7-code": 262_144,
    "kimi-k3": 1_048_576,
    "kimi-k3.1-pro": 1_048_576,
    "minimax-m2.7": 204_800,
    "minimax-m3": 1_000_000,
    "minimax-m3.1-flash": 1_000_000,
    "qwen3.7-plus": 1_000_000,
    "qwen3.8-flash": 1_000_000,
    "qwen3.8-max": 1_000_000,
    "qwen4-max": 1_000_000,
}
_PI_GO_PROVIDERS = {"opencode-go", "opencode-go-dclark", "opencode-go-djbclark", "opencode-go-t-e"}
_PI_CURSOR_PROVIDERS = frozenset({"cursor"})
# Pi provider APIs whose assistant `usage` sums tokens across an internal multi-step tool loop
# rather than reporting a single prompt's context occupancy (issue #1842).
_PI_CUMULATIVE_USAGE_APIS = frozenset({"cursor-cli"})
_PI_AGENT_DIR = Path(".pi/agent")


def _context_window(source: Any) -> int | None:
    if isinstance(source, Mapping):
        for key in ("ContextWindow", "contextWindow", "context_window"):
            raw = source.get(key)
            if type(raw) is int and raw > 0:
                return raw
    return None


def _strip_antigravity_effort(model_id: str) -> str:
    for suffix in _ANTIGRAVITY_EFFORT_SUFFIXES:
        if model_id.endswith(suffix):
            return model_id.removesuffix(suffix)
    return model_id


def _antigravity_model_ceiling(
    model: str | None,
    snapshot: Mapping[str, Any] | None,
    *,
    provider_models: Sequence[Mapping[str, Any]] | None = None,
) -> int | None:
    mod = (model or "").strip()
    if snapshot:
        for key in ("runtimeInfo", "config"):
            block = snapshot.get(key)
            if isinstance(block, dict):
                block_model = block.get("model")
                if not mod and isinstance(block_model, str) and block_model.strip():
                    mod = block_model.strip()
                if not mod or block_model == mod:
                    if (ceiling := _context_window(block)) is not None:
                        return ceiling
    if not mod:
        return NON_CLAUDE_CONTEXT_WINDOWS["antigravity"]
    low = mod.lower()
    base = _strip_antigravity_effort(low)
    if provider_models:
        for entry in provider_models:
            if not isinstance(entry, Mapping):
                continue
            eid = entry.get("id")
            if isinstance(eid, str) and eid.strip().lower() in (low, base):
                if (ceiling := _context_window(entry)) is not None:
                    return ceiling
    if low in _ANTIGRAVITY_CONTEXT_WINDOWS:
        return _ANTIGRAVITY_CONTEXT_WINDOWS[low]
    if base in _ANTIGRAVITY_CONTEXT_WINDOWS:
        return _ANTIGRAVITY_CONTEXT_WINDOWS[base]
    return None


def _pi_configured_ceiling(provider: str, model: str) -> int | None:
    try:
        config = _read_context_json(Path.home(), _PI_AGENT_DIR / "models.json")
    except (OSError, ValueError, RecursionError):
        return None
    providers = config.get("providers")
    entry = providers.get(provider) if isinstance(providers, dict) else None
    if not isinstance(entry, dict):
        return None
    overrides = entry.get("modelOverrides")
    if isinstance(overrides, dict):
        ceiling = _context_window(overrides.get(model))
        if ceiling is not None:
            return ceiling
    models = entry.get("models")
    if isinstance(models, list):
        for item in models:
            if isinstance(item, dict) and item.get("id") == model:
                return _context_window(item)
    return None


def _pi_cursor_cached_ceiling(model_id: str) -> int | None:
    try:
        cache = _read_context_json(Path.home(), _PI_AGENT_DIR / "cursor-models-cache.json")
    except (OSError, ValueError, RecursionError):
        return None
    models = cache.get("models")
    if isinstance(models, list):
        for item in models:
            if isinstance(item, dict) and item.get("id") == model_id:
                return _context_window(item)
    return None


def _pi_model_ceiling(model: str, snapshot: Mapping[str, Any] | None) -> int | None:
    provider, _, model_id = model.partition("/")
    if not model_id:
        return None
    for key in ("runtimeInfo", "config"):
        block = snapshot.get(key) if snapshot else None
        if isinstance(block, dict) and block.get("model") == model:
            if (ceiling := _context_window(block)) is not None:
                return ceiling
    if (ceiling := _pi_configured_ceiling(provider, model_id)) is not None:
        return ceiling
    if provider in _PI_CURSOR_PROVIDERS:
        return _pi_cursor_cached_ceiling(model_id)
    if provider in _PI_GO_PROVIDERS:
        return _PI_GO_CONTEXT_WINDOWS.get(model_id)
    if provider in {"clinepass", "clinepass-t-e", "clinepass-dclark-us"}:
        catalog = Path(__file__).resolve().parents[1] / "pi-extensions" / "clinepass" / "models.json"
        with contextlib.suppress(OSError, ValueError):
            for entry in json.loads(catalog.read_text()):
                if isinstance(entry, dict) and entry.get("id") == model_id:
                    return _context_window(entry)
    return None


def _non_claude_ceiling(
    provider: str | None,
    model: str | None,
    source: Mapping[str, Any] | None,
    *,
    snapshot: Mapping[str, Any] | None = None,
    provider_models: Sequence[Mapping[str, Any]] | None = None,
) -> int | None:
    explicit = _context_window(source) or _context_window(snapshot)
    if explicit is not None:
        return explicit
    prov = (provider or "").strip().lower().split("/", 1)[0]
    mod = (model or "").strip()
    if prov == "antigravity":
        return _antigravity_model_ceiling(mod, snapshot, provider_models=provider_models)
    if prov in NON_CLAUDE_CONTEXT_WINDOWS:
        return NON_CLAUDE_CONTEXT_WINDOWS[prov]
    if prov == "pi" and mod:
        if (ceiling := _pi_model_ceiling(mod, snapshot)) is not None:
            return ceiling
        if mod.partition("/")[0] in (_PI_GO_PROVIDERS | _PI_CURSOR_PROVIDERS):
            return None
        mod = mod.rsplit("/", 1)[-1].lower()
        if mod.startswith("gemini-"):
            return 512_000
        if mod.startswith("claude-"):
            return 200_000
        if mod.startswith("grok-"):
            return 256_000
        if mod.startswith(("gpt-5", "gpt-6")):
            return 272_000
    return None


_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_AGY_TRANSCRIPT_LIMIT = 32 * 1024 * 1024
_AGY_LINE_LIMIT = 2 * 1024 * 1024
_BYTES_PER_TOKEN = 4
_PI_TRANSCRIPT_LIMIT = 32 * 1024 * 1024
_PI_LINE_LIMIT = 2 * 1024 * 1024
# A Pi byte-tail estimate appended after a valid reported usage may legitimately push the total
# slightly past 100% of the window right before compaction; reject totals only when the reported
# usage itself exceeds the ceiling or the combined estimate exceeds this sanity factor.
_PI_ESTIMATE_SANITY_FACTOR = 1.5


@contextlib.contextmanager
def _open_directory_beneath(root: Path, relative: Path):
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("expected a path beneath the trusted root")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(root, flags)
    try:
        for part in relative.parts:
            child = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        yield directory
    finally:
        os.close(directory)


def _subdirectories(root: Path, relative: Path, prefix: str = "") -> list[str]:
    with _open_directory_beneath(root, relative) as directory, os.scandir(directory) as entries:
        return sorted(entry.name for entry in entries
                      if entry.name.startswith(prefix) and entry.is_dir(follow_symlinks=False))


def _open_regular_beneath(root: Path, relative: Path):
    """Open a regular file without following symlinks below the trusted root."""
    with _open_directory_beneath(root, relative.parent) as directory:
        fd = os.open(relative.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("expected a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _read_context_json(root: Path, relative: Path) -> dict[str, Any]:
    limit = 256 * 1024
    with _open_regular_beneath(root, relative) as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("context metadata exceeds the read limit")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("expected a context metadata object")
    return data


def _context_agent_snapshot(
    paseo_home: Path, agent_id: str | None, provider: str,
) -> dict[str, Any] | None:
    if not agent_id or not _UUID.fullmatch(agent_id):
        return None
    agents = Path("agents")
    for workspace in _subdirectories(paseo_home, agents):
        try:
            state = _read_context_json(paseo_home, agents / workspace / f"{agent_id}.json")
        except FileNotFoundError:
            continue
        if state.get("id") == agent_id and state.get("provider") == provider:
            return state
        return None
    return None


def _agy_session_id_from_snapshot(state: Mapping[str, Any] | None) -> str | None:
    if not isinstance(state, Mapping):
        return None
    for key in ("persistence", "runtimeInfo"):
        block = state.get(key)
        session = block.get("sessionId") if isinstance(block, dict) else None
        if isinstance(session, str) and session.startswith("plugin:"):
            envelope = json.loads(session.removeprefix("plugin:"))
            payload = envelope.get("data") if isinstance(envelope, dict) and envelope.get("version") == 1 else None
            session = payload.get("sessionId") if isinstance(payload, dict) else None
        if isinstance(session, str) and _UUID.fullmatch(session):
            return session
    return None


def _agy_session_id(paseo_home: Path, agent_id: str | None) -> str | None:
    return _agy_session_id_from_snapshot(_context_agent_snapshot(paseo_home, agent_id, "antigravity"))


def _pi_prompt_tokens(usage: Any) -> int | None:
    if not isinstance(usage, dict):
        return None
    total = usage.get("totalTokens")
    if type(total) is int and 0 < total <= sys.maxsize:
        return total
    # Pi records uncached input, cache reads, cache writes, and assistant output separately.
    # The assistant's own output remains in active context for the next turn.
    parts = (usage.get("input"), usage.get("cacheRead", 0), usage.get("cacheWrite", 0), usage.get("output", 0))
    if all(type(value) is int and value >= 0 for value in parts):
        total = sum(parts)
        return total if 0 < total <= sys.maxsize else None
    return None


def _read_pi_context_parts(stream, session_id: str) -> tuple[int | None, int | None]:
    """Return `(estimated_total, reported_usage)` from a Pi transcript.

    `reported_usage` is the latest active assistant turn's reported token count when present
    (and `None` when falling back to a pure byte estimate after compaction).
    """
    if os.fstat(stream.fileno()).st_size > _PI_TRANSCRIPT_LIMIT:
        raise ValueError("Pi transcript exceeds the scan limit")
    total_bytes = 0
    leaf = None
    # Keep only the metadata needed to follow Pi's session tree from the last persisted leaf.
    entries: dict[str, tuple[str | None, str, int, int | None, str | None]] = {}
    while line := stream.readline(_PI_LINE_LIMIT + 1):
        first = total_bytes == 0
        total_bytes += len(line)
        if len(line) > _PI_LINE_LIMIT or total_bytes > _PI_TRANSCRIPT_LIMIT:
            raise ValueError("Pi transcript exceeds the scan limit")
        row = json.loads(line)
        if not isinstance(row, dict):
            raise ValueError("expected a Pi transcript object")
        kind = row.get("type")
        if first:
            if kind != "session" or row.get("id") != session_id:
                raise ValueError("Pi session header does not match Paseo's session ID")
            continue
        entry, parent = row.get("id"), row.get("parentId")
        if (not isinstance(kind, str) or not isinstance(entry, str) or entry in entries
                or (parent is not None and (not isinstance(parent, str) or parent not in entries))):
            raise ValueError("invalid Pi session tree")
        message = row.get("message")
        prompt = None
        if kind == "message" and isinstance(message, dict) and message.get("role") == "assistant":
            if message.get("stopReason") in ("aborted", "error"):
                # Aborted/errored assistant turns are not replayed into subsequent prompts.
                kind = "assistant_failed"
            else:
                api = message.get("api")
                if isinstance(api, str) and api in _PI_CUMULATIVE_USAGE_APIS:
                    kind = "assistant_cumulative"
                else:
                    kind = "assistant"
                    prompt = _pi_prompt_tokens(message.get("usage"))
        size = len(line) if kind in (
            "message", "assistant", "assistant_cumulative", "compaction", "branch_summary", "custom_message",
        ) else 0
        kept = row.get("firstKeptEntryId") if kind == "compaction" else None
        entries[entry] = (parent, kind, size, prompt, kept if isinstance(kept, str) else None)
        leaf = entry

    active_bytes = 0
    use_usage = True
    while leaf is not None:
        parent, kind, size, prompt, kept = entries[leaf]
        subsequent_bytes = active_bytes
        active_bytes += size
        if kind == "context_edit":
            # Active context_edit rows replace or omit target entries; byte fallback cannot
            # accurately project them without replaying edits, so fail closed to unknown.
            return None, None
        if kind == "assistant_cumulative" and use_usage:
            # Cumulative multi-step usage (e.g. cursor-cli) is not single-turn context.
            return None, None
        if kind == "assistant" and use_usage:
            if prompt is not None:
                added = math.ceil(subsequent_bytes / _BYTES_PER_TOKEN) if subsequent_bytes else 0
                return prompt + added, prompt
            use_usage = False
        if kind == "compaction":
            # Compaction usage measures summarization. Pi replays the summary and retained suffix.
            retained_bytes = 0
            while kept is not None and parent is not None:
                previous, previous_kind, previous_size, _, _ = entries[parent]
                if previous_kind == "context_edit":
                    return None, None
                if previous_kind != "compaction":
                    retained_bytes += previous_size
                if parent == kept:
                    active_bytes += retained_bytes
                    break
                parent = previous
            break
        leaf = parent
    return (math.ceil(active_bytes / _BYTES_PER_TOKEN), None) if active_bytes else (None, None)


def _read_pi_context(stream, session_id: str) -> int | None:
    measured, _ = _read_pi_context_parts(stream, session_id)
    return measured


def _pi_native_transcript(snapshot: Mapping[str, Any]) -> tuple[Path, str] | None:
    persistence = snapshot.get("persistence")
    if not isinstance(persistence, dict):
        return None
    handle, session = persistence.get("nativeHandle"), persistence.get("sessionId")
    if not isinstance(handle, str) or not isinstance(session, str) or not _UUID.fullmatch(session):
        return None
    relative = Path(handle).relative_to(Path.home())
    sessions = _PI_AGENT_DIR / "sessions"
    if not relative.is_relative_to(sessions) or ".." in relative.parts or relative.suffix != ".jsonl":
        raise ValueError("Pi transcript handle is outside the sessions directory")
    return relative, session


def _pi_transcript_tokens_with_reported(snapshot: Mapping[str, Any]) -> tuple[int | None, int | None]:
    native = _pi_native_transcript(snapshot)
    if native is None:
        return None, None
    relative, session = native
    with _open_regular_beneath(Path.home(), relative) as stream:
        return _read_pi_context_parts(stream, session)


def _pi_transcript_tokens(snapshot: Mapping[str, Any]) -> int | None:
    measured, _ = _pi_transcript_tokens_with_reported(snapshot)
    return measured


_PI_START_TOLERANCE_SECONDS = 120
_PI_TAIL_BLOCK_BYTES = 64 * 1024


def _pi_timestamp(value: Any) -> datetime.datetime | None:
    if isinstance(value, str):
        with contextlib.suppress(ValueError):
            timestamp = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
            if timestamp.tzinfo is not None:
                return timestamp
    return None


def _pi_header(stream) -> dict[str, Any]:
    raw = stream.readline(_PI_TAIL_BLOCK_BYTES + 1)
    if len(raw) > _PI_TAIL_BLOCK_BYTES:
        raise ValueError("Pi transcript header exceeds the read limit")
    row = json.loads(raw)
    if not isinstance(row, dict) or row.get("type") != "session":
        raise ValueError("expected a Pi session header")
    return row


def _pi_nearest_transcript(
    cwd: Any, created_at: Any, session_id: Any,
) -> tuple[Path, str] | None:
    created = _pi_timestamp(created_at)
    if created is None or not isinstance(cwd, str):
        return None
    cwd = os.path.normpath(os.path.expanduser(cwd))
    if not os.path.isabs(cwd):
        return None
    directory = _PI_AGENT_DIR / "sessions" / ("--" + cwd.lstrip("/").replace("/", "-") + "--")
    home = Path.home()
    best = None
    with _open_directory_beneath(home, directory) as fd, os.scandir(fd) as entries:
        for entry in entries:
            session = entry.name.removesuffix(".jsonl").rpartition("_")[2]
            if (not entry.name.endswith(".jsonl") or not _UUID.fullmatch(session)
                    or (isinstance(session_id, str) and _UUID.fullmatch(session_id) and session != session_id)):
                continue
            relative = directory / entry.name
            try:
                with _open_regular_beneath(home, relative) as stream:
                    header = _pi_header(stream)
                    mtime = os.fstat(stream.fileno()).st_mtime_ns
            except (OSError, ValueError, RecursionError):
                continue
            start = _pi_timestamp(header.get("timestamp"))
            # The slash-to-dash slug can collide across distinct working directories.
            if start is None or header.get("id") != session or header.get("cwd") != cwd:
                continue
            distance = abs((start - created).total_seconds())
            candidate = (distance, -mtime, relative, session)
            if distance <= _PI_START_TOLERANCE_SECONDS and (best is None or candidate < best):
                best = candidate
    return (best[2], best[3]) if best is not None else None


def _pi_tail_records(stream):
    """Yield the last complete records first, with bounded I/O on large transcripts."""
    header_end = stream.tell()
    end = stream.seek(0, os.SEEK_END)
    lower = max(header_end, end - _PI_TRANSCRIPT_LIMIT)
    carry = b""
    last_line = True
    while end > lower:
        start = max(lower, end - _PI_TAIL_BLOCK_BYTES)
        stream.seek(start)
        lines = (stream.read(end - start) + carry).split(b"\n")
        carry = lines.pop(0)
        if len(carry) > _PI_LINE_LIMIT:
            raise ValueError("Pi transcript line exceeds the scan limit")
        if start == header_end:
            lines.insert(0, carry)
        for line in reversed(lines):
            if len(line) > _PI_LINE_LIMIT:
                raise ValueError("Pi transcript line exceeds the scan limit")
            if line:
                try:
                    row = json.loads(line)
                except ValueError:
                    if not last_line:
                        raise
                else:
                    if not isinstance(row, dict):
                        raise ValueError("expected a Pi transcript object")
                    yield row
            last_line = False
        end = start


def _pi_route(provider: Any, model: Any) -> str:
    if isinstance(provider, str) and provider and isinstance(model, str) and model:
        return f"{provider}/{model}"
    return ""


def _pi_latest_usage(stream) -> tuple[int | None, str, str, str | None]:
    parent = None
    first = True
    model = ""
    for row in _pi_tail_records(stream):
        if not first and (parent is None or row.get("id") != parent):
            if parent is None:
                break
            continue
        first = False
        parent = row.get("parentId")
        kind = row.get("type")
        if kind == "compaction":
            return None, model, "compacted", None
        if kind in ("context_edit", "branch_summary"):
            break  # Older usage does not measure the edited or summarized prompt.
        if kind == "model_change" and not model:
            model = _pi_route(row.get("provider"), row.get("modelId"))
        message = row.get("message")
        if kind != "message" or not isinstance(message, dict) or message.get("role") != "assistant":
            continue
        if message.get("stopReason") in ("aborted", "error"):
            continue
        route = model or _pi_route(message.get("provider"), message.get("model"))
        api = message.get("api")
        if isinstance(api, str) and api in _PI_CUMULATIVE_USAGE_APIS:
            return None, route, "cumulative-usage", f"cumulative-usage:{api}"
        total = _pi_prompt_tokens(message.get("usage"))
        if total is not None:
            return total, route, "ok", None
        break
    return None, model, "no-usage", None


def _pi_sample_from_transcript(location: tuple[Path, str]) -> dict[str, Any]:
    relative, session = location
    home = Path.home()
    with _open_regular_beneath(home, relative) as stream:
        if _pi_header(stream).get("id") != session:
            raise ValueError("Pi session header does not match the session ID")
        tokens, model, status, reason = _pi_latest_usage(stream)
    return dict(
        session=session, transcript=str(home / relative), status=status, tokens=tokens, model=model, reason=reason,
    )


def pi_context_sample(agent: Mapping[str, Any], paseo_home: Path) -> dict[str, Any]:
    """Read Pi's last persisted usage and exact model window for the fleet readout."""
    model = agent["provider"].partition("/")[2]
    snapshot: Mapping[str, Any] = {}
    sample: dict[str, Any] = dict(
        session=None, transcript=None, status="no-transcript", tokens=None, transcript_match=None, reason=None,
    )
    try:
        try:
            snapshot = _context_agent_snapshot(paseo_home, agent["id"], "pi") or {}
        except FileNotFoundError:
            pass
        native = None
        with contextlib.suppress(ValueError):
            native = _pi_native_transcript(snapshot)
        if native is not None:
            with contextlib.suppress(FileNotFoundError):
                sample.update(_pi_sample_from_transcript(native), transcript_match="native-handle")
        if sample["transcript"] is None:
            persistence = snapshot.get("persistence")
            known_id = persistence.get("sessionId") if isinstance(persistence, dict) else None
            nearest = _pi_nearest_transcript(
                snapshot.get("cwd") or agent.get("cwd"),
                snapshot.get("createdAt") or agent.get("createdAt"), known_id,
            )
            if nearest is not None:
                sample.update(_pi_sample_from_transcript(nearest), transcript_match="cwd-start")
    except FileNotFoundError:
        pass
    except (OSError, ValueError, RecursionError):
        sample["status"] = "unreadable"
    native_model = sample.pop("model", "")
    model = model or native_model
    if not model:
        for key in ("runtimeInfo", "config"):
            block = snapshot.get(key)
            if isinstance(block, dict) and isinstance(block.get("model"), str) and block["model"]:
                model = block["model"]
                break
    ceiling = _context_window(agent) or _pi_model_ceiling(model, snapshot)
    sample["ceiling"] = ceiling
    if (
        sample["status"] == "ok"
        and isinstance(sample["tokens"], int)
        and ceiling is not None
        and sample["tokens"] > ceiling
    ):
        sample.update(tokens=None, status="over-ceiling", reason="over-ceiling:pi")
    return sample


def _agy_transcript_read(session: str) -> tuple[str | None, int | None]:
    home = Path.home()
    gemini = Path(".gemini")
    measured = None
    transcript_path = None
    found = False
    for variant in _subdirectories(home, gemini, prefix="antigravity"):
        relative = gemini / variant / "brain" / session / ".system_generated/logs/transcript.jsonl"
        try:
            with _open_regular_beneath(home, relative) as stream:
                if found:
                    raise ValueError("multiple Antigravity transcripts for one session")
                found = True
                transcript_path = str(home / relative)
                measured = _read_agy_context(stream)
        except FileNotFoundError:
            continue
    return transcript_path, measured


def antigravity_context_sample(
    agent: Mapping[str, Any],
    paseo_home: Path,
    *,
    provider_models: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Read Antigravity's latest active transcript usage and model context window."""
    model = agent["provider"].partition("/")[2]
    snapshot: Mapping[str, Any] = {}
    sample: dict[str, Any] = dict(
        session=None, transcript=None, status="no-session", tokens=None, ceiling=None, reason=None,
    )
    try:
        try:
            snapshot = _context_agent_snapshot(paseo_home, agent["id"], "antigravity") or {}
        except FileNotFoundError:
            pass
        session = _agy_session_id_from_snapshot(snapshot)
        sample["session"] = session
        if session is not None:
            transcript_path, measured = _agy_transcript_read(session)
            sample["transcript"] = transcript_path
            if transcript_path is None:
                sample["status"] = "no-transcript"
            elif measured is None:
                sample["status"] = "no-usage"
            else:
                sample["status"] = "ok"
                sample["tokens"] = measured
    except FileNotFoundError:
        if sample["session"] is not None:
            sample["status"] = "no-transcript"
    except (OSError, ValueError, RecursionError):
        sample["status"] = "unreadable"
    ceiling = _context_window(agent) or _antigravity_model_ceiling(
        model, snapshot, provider_models=provider_models,
    )
    sample["ceiling"] = ceiling
    if (
        sample["status"] == "ok"
        and isinstance(sample["tokens"], int)
        and ceiling is not None
        and sample["tokens"] > ceiling
    ):
        sample.update(tokens=None, status="over-ceiling", reason="over-ceiling:antigravity")
    return sample


def _read_agy_context(stream) -> int | None:
    if os.fstat(stream.fileno()).st_size > _AGY_TRANSCRIPT_LIMIT:
        raise ValueError("Antigravity transcript exceeds the scan limit")
    total_bytes = active_bytes = 0
    prompt_tokens = None
    while line := stream.readline(_AGY_LINE_LIMIT + 1):
        total_bytes += len(line)
        if len(line) > _AGY_LINE_LIMIT or total_bytes > _AGY_TRANSCRIPT_LIMIT:
            raise ValueError("Antigravity transcript exceeds the scan limit")
        row = json.loads(line)
        if not isinstance(row, dict):
            raise ValueError("expected an Antigravity transcript object")
        content = row.get("content")
        if row.get("source") == "SYSTEM" and row.get("status") == "DONE" and (
            row.get("type") == "CHECKPOINT"
            or (isinstance(content, str) and content.lstrip().startswith("<CONTEXT_SUMMARY>"))
        ):
            # The checkpoint's own usage counts the pre-compaction prompt.
            active_bytes = 0
            prompt_tokens = None
        active_bytes += len(line)
        if (row.get("source"), row.get("type"), row.get("status")) == ("MODEL", "PLANNER_RESPONSE", "DONE"):
            # Each planner response carries its own uncached and cache-read tokens.
            uncached, cached = row.get("input_tokens"), row.get("cache_read_tokens")
            if type(uncached) is int and type(cached) is int and uncached >= 0 and cached >= 0:
                prompt_tokens = uncached + cached
            else:
                prompt_tokens = None
    return prompt_tokens or (math.ceil(active_bytes / _BYTES_PER_TOKEN) if active_bytes else None)


def _agy_transcript_tokens(paseo_home: Path, agent_id: str | None) -> int | None:
    session = _agy_session_id(paseo_home, agent_id)
    if session is None:
        return None
    _, measured = _agy_transcript_read(session)
    return measured


_CODEX_ROLLOUT_TAIL_BYTES = 4 * 1024 * 1024
_CODEX_SESSION_META_BYTES = 256 * 1024


def _codex_rollout_context(stream, session_id: str) -> tuple[int | None, int | None]:
    """Read the newest complete native usage pair for the active Codex thread."""
    header = stream.readline(_CODEX_SESSION_META_BYTES + 1)
    if len(header) > _CODEX_SESSION_META_BYTES:
        raise ValueError("Codex session metadata exceeds the read limit")
    meta = json.loads(header)
    payload = meta.get("payload") if isinstance(meta, dict) else None
    if not isinstance(payload, dict) or meta.get("type") != "session_meta" or payload.get("id") != session_id:
        raise ValueError("Codex rollout does not belong to the requested session")

    size = stream.seek(0, os.SEEK_END)
    offset = max(len(header), size - _CODEX_ROLLOUT_TAIL_BYTES)
    stream.seek(offset)
    tail = stream.read(size - offset)
    if offset > len(header):
        # The first line may start in the middle of a record.
        tail = tail.partition(b"\n")[2]
    # A concurrent writer can leave a truncated final record.
    lines = tail.split(b"\n")[:-1]
    for line in reversed(lines):
        if not any(marker in line for marker in (b'"token_count"', b'"compacted"', b'"context_compacted"')):
            continue
        record = json.loads(line)
        if not isinstance(record, dict):
            continue
        event = record.get("payload")
        if record.get("type") == "compacted" or (
            record.get("type") == "event_msg" and isinstance(event, dict) and event.get("type") == "context_compacted"
        ):
            return None, None
        if record.get("type") != "event_msg" or not isinstance(event, dict) or event.get("type") != "token_count":
            continue
        info = event.get("info")
        if info is None:  # Codex also emits token-count events with no measurement.
            continue
        if not isinstance(info, dict):
            return None, None
        usage = info.get("last_token_usage")
        used = usage.get("total_tokens") if isinstance(usage, dict) else None
        maximum = info.get("model_context_window")
        if type(used) is int and used > 0 and type(maximum) is int and maximum > 0:
            return used, maximum
        return None, None
    return None, None


def _codex_context(
    source: Mapping[str, Any],
    paseo_home: Path,
    agent_id: str | None,
    codex_home: Path,
) -> tuple[int | None, int | None]:
    usage = source.get("LastUsage") or source.get("lastUsage")
    usage = usage if isinstance(usage, Mapping) else {}
    explicit_window = _context_window(source)
    try:
        snapshot = _context_agent_snapshot(paseo_home, agent_id, "codex")
        if snapshot is not None:
            sessions = set()
            for key in ("persistence", "runtimeInfo"):
                block = snapshot.get(key)
                session = block.get("sessionId") if isinstance(block, dict) else None
                if isinstance(session, str) and _UUID.fullmatch(session):
                    sessions.add(session)
            if len(sessions) != 1:
                return None, explicit_window
            session_id = next(iter(sessions))
            # The configured sessions root may be a symlink. The rollout and dated
            # directories under it must be regular entries in that trusted root.
            sessions_root = (codex_home / "sessions").resolve(strict=True)
            rollouts = list(sessions_root.glob(f"????/??/??/rollout-*-{session_id}.jsonl"))
            if len(rollouts) > 1:
                return None, explicit_window
            if rollouts:
                # The daemon may retain lastUsage across compaction. The local
                # rollout can invalidate that pair until the next measurement.
                with _open_regular_beneath(sessions_root, rollouts[0].relative_to(sessions_root)) as stream:
                    return _codex_rollout_context(stream, session_id)
    except FileNotFoundError:
        pass  # No local freshness evidence (e.g. a remote daemon).
    except (OSError, ValueError, RecursionError):
        return None, explicit_window

    used = usage.get("ContextWindowUsedTokens", usage.get("contextWindowUsedTokens"))
    maximum = usage.get("ContextWindowMaxTokens", usage.get("contextWindowMaxTokens"))
    if type(used) is int and used > 0 and type(maximum) is int and maximum > 0:
        return used, maximum

    # Older inspect results expose the last input, with cached tokens already
    # included. Report what is known without inventing a model-wide denominator.
    reported_input = usage.get("InputTokens", usage.get("inputTokens"))
    return (reported_input if type(reported_input) is int and reported_input > 0 else None), explicit_window


def probe_non_claude_context(
    source: Mapping[str, Any] | None,
    *,
    provider: str | None = None,
    model: str | None = None,
    agent_id: str | None = None,
    paseo_home: Path | None = None,
    codex_home: Path | None = None,
    provider_models: Sequence[Mapping[str, Any]] | None = None,
) -> tuple[int | None, int | None]:
    """Return context tokens and ceiling, preferring provider-native measurements."""
    if not isinstance(source, Mapping):
        return None, None
    prov_raw = provider or (source.get("Provider") if isinstance(source.get("Provider"), str) else None)
    prov = (prov_raw or "").strip().lower().split("/", 1)[0]
    if not prov or prov == "claude":
        return None, None
    mod_raw = model or (source.get("Model") if isinstance(source.get("Model"), str) else None)
    state_home = paseo_home or Path(os.environ.get("PASEO_HOME") or Path.home() / ".paseo")
    if prov == "codex":
        native_home = codex_home or Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
        return _codex_context(source, state_home, agent_id, native_home)
    if prov == "pi":
        snapshot = None
        with contextlib.suppress(OSError, ValueError, RecursionError):
            snapshot = _context_agent_snapshot(state_home, agent_id, "pi")
        if snapshot is not None and not model:
            for key in ("runtimeInfo", "config"):
                block = snapshot.get(key)
                if isinstance(block, dict) and isinstance(block.get("model"), str) and block["model"]:
                    mod_raw = block["model"]
                    break
        ceiling = _non_claude_ceiling(prov, mod_raw, source, snapshot=snapshot)
        measured, reported = None, None
        if snapshot is not None:
            with contextlib.suppress(OSError, ValueError, RecursionError):
                measured, reported = _pi_transcript_tokens_with_reported(snapshot)
        if measured is not None and ceiling is not None:
            if (
                (reported is not None and reported > ceiling)
                or measured > ceiling * _PI_ESTIMATE_SANITY_FACTOR
            ):
                measured = None
        # Paseo aggregates Pi usage across calls. The native transcript supplies the measurement.
        return measured, ceiling

    snapshot = None
    if prov == "antigravity":
        with contextlib.suppress(OSError, ValueError, RecursionError):
            snapshot = _context_agent_snapshot(state_home, agent_id, "antigravity")
    ceiling = _non_claude_ceiling(
        prov, mod_raw, source, snapshot=snapshot, provider_models=provider_models,
    )
    if prov == "antigravity":
        try:
            measured = _agy_transcript_tokens(state_home, agent_id)
        except FileNotFoundError:
            measured = None
        except (OSError, ValueError, RecursionError):
            return None, ceiling
        if measured is not None:
            if ceiling is not None and measured > ceiling:
                return None, ceiling
            return measured, ceiling
    usage = source.get("LastUsage") if isinstance(source.get("LastUsage"), Mapping) else source.get("lastUsage")
    if not isinstance(usage, Mapping):
        return None, ceiling if prov == "antigravity" else None
    if prov == "antigravity":
        # ACP reports uncached input and cache reads aggregated across the turn.
        cached = usage.get("CachedTokens", usage.get("cachedTokens", 0))
        if type(cached) is not int or cached != 0:
            return None, ceiling
    raw_in = usage.get("InputTokens") if "InputTokens" in usage else usage.get("inputTokens")
    if not isinstance(raw_in, int) or isinstance(raw_in, bool) or raw_in <= 0:
        return None, ceiling if prov == "antigravity" else None
    if ceiling is not None and raw_in > ceiling:
        return None, ceiling if prov == "antigravity" else None
    return raw_in, ceiling


def evaluate_lifecycle(
    *,
    work_profile: str = "coordination",
    context_pct: float | None = None,
    context_tokens: int | None = None,
    context_ceiling: int | None = None,
    headroom_tokens: int | None = None,
    growth_tokens: int | None = None,
    fresh_successor: bool = False,
    active_transactions: bool = False,
    open_items_count: int = 0,
    active_claims_count: int = 0,
    claims_unreadable: bool = False,
    standing_role: str | None = None,
    is_top_level: bool = True,
    current_provider: str | None = None,
    current_model: str | None = None,
    current_thinking: str | None = None,
    cwd: str | Path = ".",
    lead_id: str = "",
    role: str | None = None,
    require_judgment: bool = False,
    excluded_pools: Sequence[str] = (),
    compaction_cost_tokens: int = DEFAULT_COMPACTION_COST_TOKENS,
    cold_start_cost_tokens: int = DEFAULT_COLD_START_COST_TOKENS,
    checkpoint_overhead_tokens: int = DEFAULT_CHECKPOINT_OVERHEAD_TOKENS,
    auto_compact_wall_pct: float = DEFAULT_AUTO_COMPACT_WALL_PCT,
    route_evaluator: Callable[..., dict[str, Any]] | None = None,
    route_planner: Callable[[str, list[str]], dict[str, Any] | None] | None = None,
    mode_verifier: Callable[[str, str], dict[str, Any] | None] | None = None,
    quota_snapshot: Mapping[str, Any] | None = None,
    runner: Callable[..., Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Choose the lifecycle action, distinguishing unmeasured from healthy context.

    Never asks the operator for a routine lifecycle choice; returns full observable decision
    telemetry, cost comparison, effective router floors, and safety invariants.
    """
    if work_profile not in VALID_WORK_PROFILES:
        raise ValueError(f"unsupported work_profile: {work_profile!r}")

    pct = _require_finite_float(context_pct, "context_pct", allow_none=True, min_value=0.0)
    toks = _require_nonneg_int(context_tokens, "context_tokens", allow_none=True, min_value=0)
    ceil = _require_nonneg_int(context_ceiling, "context_ceiling", allow_none=True, min_value=1)
    # Over-ceiling sessions from `context-watch --json` legitimately report `pct > 100.0` and `headroom < 0`.
    headroom = _require_int(headroom_tokens, "headroom_tokens", allow_none=True)
    growth = _require_nonneg_int(growth_tokens, "growth_tokens", allow_none=True, min_value=0)
    open_items = _require_nonneg_int(open_items_count, "open_items_count", min_value=0)
    active_claims = _require_nonneg_int(active_claims_count, "active_claims_count", min_value=0)
    comp_cost = _require_nonneg_int(compaction_cost_tokens, "compaction_cost_tokens", min_value=0)
    cold_cost = _require_nonneg_int(cold_start_cost_tokens, "cold_start_cost_tokens", min_value=0)
    chk_cost = _require_nonneg_int(checkpoint_overhead_tokens, "checkpoint_overhead_tokens", min_value=0)
    wall_pct = _require_finite_float(
        auto_compact_wall_pct, "auto_compact_wall_pct", min_value=0.0, max_value=100.0, strict_min=True
    )
    assert open_items is not None and active_claims is not None
    assert comp_cost is not None and cold_cost is not None and chk_cost is not None and wall_pct is not None

    if pct is None and toks is not None and ceil is not None:
        pct = round((toks / ceil) * 100.0, 1)
    if headroom is None and toks is not None and ceil is not None:
        headroom = ceil - toks

    growth_est_pct = WORK_PROFILE_GROWTH_PCT[work_profile]
    projected_pct = round(pct + growth_est_pct, 1) if pct is not None else None
    high_growth = growth is not None and growth >= DEFAULT_HIGH_GROWTH_TOKENS

    if pct is None:
        compaction_risk = "moderate" if high_growth else "unknown"
    elif (
        pct >= DEFAULT_PRECOMPACT_ZONE_PCT
        or (projected_pct is not None and projected_pct >= wall_pct)
        or (headroom is not None and headroom <= DEFAULT_LOW_HEADROOM_TOKENS)
    ):
        compaction_risk = "high"
    elif pct >= DEFAULT_MODERATE_ZONE_PCT or (projected_pct is not None and projected_pct >= DEFAULT_PRECOMPACT_ZONE_PCT) or high_growth:
        compaction_risk = "moderate"
    else:
        compaction_risk = "low"

    knowledge_loss = WORK_PROFILE_KNOWLEDGE_LOSS_TOKENS[work_profile]
    transfer_cost = cold_cost + chk_cost + knowledge_loss
    current_tier = model_cost_tier(current_provider, current_model, current_thinking)
    expensive_lead = current_tier in ("frontier", "high")

    cost_comparison = {
        "compaction_cost_tokens": comp_cost,
        "cold_start_cost_tokens": cold_cost,
        "checkpoint_overhead_tokens": chk_cost,
        "working_knowledge_loss_tokens": knowledge_loss,
        "transfer_total_tokens": transfer_cost,
        "transfer_cheaper_than_compaction": transfer_cost < comp_cost,
        "current_cost_tier": current_tier,
        "projected_context_pct": projected_pct,
        "compaction_risk": compaction_risk,
    }

    standing = standing_role.strip() if isinstance(standing_role, str) and standing_role.strip() else None
    safety_invariants = {
        "unattended_mode_preserved": True,
        "require_ack_before_archive": True,
        "no_force_archive": True,
        "standing_role_preserved": standing is not None,
        "claims_verified": not claims_unreadable,
        "never_auto_astra": True,
        "operator_prompt_required": False,
    }

    base: dict[str, Any] = {
        "schema_version": 1,
        "evaluated_at": datetime.datetime.now(datetime.UTC).isoformat(),
        "work_profile": work_profile,
        "context": {
            "pct": pct,
            "tokens": toks,
            "ceiling": ceil,
            "headroom_tokens": headroom,
            "growth_tokens": growth,
            "projected_pct": projected_pct,
            "auto_compact_wall_pct": wall_pct,
            "compaction_risk": compaction_risk,
        },
        "state": {
            "fresh_successor": bool(fresh_successor),
            "active_transactions": bool(active_transactions),
            "open_items_count": open_items,
            "active_claims_count": active_claims,
            "claims_unreadable": bool(claims_unreadable),
            "standing_role": standing,
            "is_top_level": bool(is_top_level),
            "current_provider": current_provider,
            "current_model": current_model,
            "current_thinking": current_thinking,
            "current_cost_tier": current_tier,
        },
        "cost_comparison": cost_comparison,
        "safety_invariants": safety_invariants,
        "recommended_route": None,
        "route_evaluation": None,
    }

    # 1. Sub-agents / non-top-level slices never perform whole-session handoff or finish.
    if not is_top_level:
        return {
            **base,
            "decision": "keep_working",
            "reason_code": "non-top-level-session",
            "reason": "sub-agent or dispatched slice stays document-only; never auto-handoffs or archives parent",
        }

    # 2. Eligible finish when work is genuinely done, claims verified empty, no active transactions,
    #    and no standing role.
    if (
        work_profile == "done"
        and open_items == 0
        and active_claims == 0
        and not claims_unreadable
        and not active_transactions
        and standing is None
    ):
        return {
            **base,
            "decision": "finish_archive",
            "reason_code": "work-complete-clean-finish",
            "reason": "all work complete, zero open items/claims, no standing role; request clean idle archive via bin/ade-request-archive",
        }

    # 3. Fresh successor guard: never immediately bounce a newly-accepted successor with low context.
    if fresh_successor and (pct is None or pct < DEFAULT_FRESH_SUCCESSOR_MAX_PCT):
        if pct is None:
            # Unmeasured is not healthy: report it as such, never as verified-healthy context.
            return {
                **base,
                "decision": "keep_working_context_unknown",
                "reason_code": "fresh-successor-context-unknown",
                "reason": (
                    f"fresh successor; context unmeasured (risk={compaction_risk}); keep working, "
                    "hand off manually via /self-handoff if the session runs long"
                ),
            }
        return {
            **base,
            "decision": "keep_working",
            "reason_code": "fresh-successor-healthy-context",
            "reason": "fresh successor with healthy context; continue directly without redundant transfer",
        }

    # 4. Active transaction protection: never transfer mid-transaction; compact only if at wall.
    if active_transactions:
        if pct is not None and pct >= wall_pct:
            return {
                **base,
                "decision": "compact",
                "reason_code": "active-transactions-at-compaction-wall",
                "reason": (
                    f"context at {pct:.1f}% (>= {wall_pct:.0f}% wall) with active in-flight transactions; "
                    "compact safely instead of transferring mid-transaction"
                ),
            }
        return {
            **base,
            "decision": "keep_working",
            "reason_code": "active-transactions-in-flight",
            "reason": "active transactions/unquiesced writes in flight; finish current transaction before transferring",
        }

    # Effective transfer profile when `work_profile == "done"` cannot finish (standing role, claims, or open items).
    route_profile = work_profile
    if route_profile == "done":
        route_profile = "external_waits" if (standing is not None and open_items == 0) else "coordination"

    def _eval_route() -> dict[str, Any]:
        if route_evaluator is not None:
            return route_evaluator(
                route_profile,
                cwd=cwd,
                lead_id=lead_id,
                current_provider=current_provider,
                current_model=current_model,
                current_thinking=current_thinking,
                role=role,
                excluded_pools=excluded_pools,
            )
        return evaluate_handoff_route(
            route_profile,
            cwd=cwd,
            lead_id=lead_id,
            current_provider=current_provider,
            current_model=current_model,
            current_thinking=current_thinking,
            role=role,
            require_judgment=require_judgment,
            excluded_pools=excluded_pools,
            runner=runner,
            env=env,
            route_planner=route_planner,
            mode_verifier=mode_verifier,
            quota_snapshot=quota_snapshot,
        )

    # 5. Evaluate whether a pre-compaction or cost-downsizing transfer is warranted.
    want_transfer = False
    transfer_trigger = ""

    if compaction_risk == "high":
        if transfer_cost < comp_cost:
            want_transfer = True
            transfer_trigger = (
                f"pre-compaction transfer favored (context={pct:.1f}%, risk=high, "
                f"transfer_cost={transfer_cost} < compaction_cost={comp_cost})"
            )
        elif pct is not None and pct >= wall_pct:
            want_transfer = True
            transfer_trigger = (
                f"context at compaction wall ({pct:.1f}% >= {wall_pct:.0f}%) with quiesced state; "
                "clean transfer beats unplanned auto-compaction"
            )
        else:
            return {
                **base,
                "decision": "keep_working",
                "reason_code": "preserve-complex-working-knowledge",
                "reason": (
                    f"context at {pct:.1f}% for {work_profile} (working-knowledge transfer cost {transfer_cost} "
                    f">= compaction cost {comp_cost} and below {wall_pct:.0f}% wall); "
                    "keep working to finish the current milestone before handing off"
                ),
            }
    elif (
        compaction_risk == "moderate"
        and expensive_lead
        and route_profile in ("external_waits", "coordination")
    ):
        want_transfer = True
        pct_str = "unknown" if pct is None else f"{pct:.1f}%"
        transfer_trigger = (
            f"costly {current_tier} lead ({current_provider}/{current_model}) on {route_profile} "
            f"at {pct_str} context; evaluate step-down to cheaper qualified lead"
        )

    if not want_transfer:
        extra = ""
        if work_profile == "done" and claims_unreadable:
            extra = " (finish_archive blocked: ade_claims unreadable)"
        elif work_profile == "done" and standing is not None:
            extra = f" (finish_archive blocked: standing role {standing!r})"
        if pct is None:
            return {
                **base,
                "decision": "keep_working_context_unknown",
                "reason_code": "context-unknown-keep-working",
                "reason": (
                    f"context unknown (risk={compaction_risk}) "
                    f"for {work_profile}{extra}; keep working"
                ),
            }
        return {
            **base,
            "decision": "keep_working",
            "reason_code": "healthy-context-keep-working",
            "reason": (
                f"context healthy ({pct:.1f}%, risk={compaction_risk}) "
                f"for {work_profile}{extra}; keep working"
            ),
        }

    # 6. Evaluate concrete successor route BEFORE committing to `handoff` (fail closed if unavailable).
    route_eval = _eval_route()
    base["route_evaluation"] = route_eval
    selected = route_eval.get("selected") if route_eval.get("eligible") else None
    base["recommended_route"] = selected

    if not selected:
        if pct is not None and pct >= wall_pct:
            return {
                **base,
                "decision": "compact",
                "reason_code": f"fallback-compact-{route_eval.get('reason', 'no-eligible-route')}",
                "reason": (
                    f"context at {pct:.1f}% wall and no eligible successor route available "
                    f"({route_eval.get('reason')}); compact locally and keep working"
                ),
            }
        return {
            **base,
            "decision": "keep_working",
            "reason_code": str(route_eval.get("reason") or "no-eligible-successor-route"),
            "reason": (
                f"transfer deferred ({route_eval.get('reason')}): no eligible successor with fresh quota "
                "above its effective router floor; keep working rather than spawning an unqualified lead"
            ),
        }

    # For moderate-risk cost step-down only transfer if the chosen route is actually cheaper.
    if compaction_risk == "moderate" and not route_eval.get("stepped_down_cost"):
        pct_str = "unknown" if pct is None else f"{pct:.1f}%"
        return {
            **base,
            "decision": "keep_working",
            "reason_code": "no-cheaper-qualified-successor",
            "reason": (
                f"moderate context ({pct_str}) and best available successor ({selected['provider']}/{selected['model']}, "
                f"tier={selected['cost_tier']}) is not cheaper than current {current_tier} lead; keep working"
            ),
        }

    return {
        **base,
        "decision": "handoff",
        "reason_code": "auto-handoff-precompaction-or-cost",
        "reason": f"{transfer_trigger}; {route_eval['reason']}",
        "recommended_handoff_args": [
            "--work-profile",
            route_profile,
            "--quiesced",
        ],
    }


def _read_regular_tail_lines(path: Path, max_bytes: int) -> list[bytes]:
    """Read existing regular file without following symlinks, returning bounded complete tail lines."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(os.fspath(path), flags)
    except FileNotFoundError:
        return []
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"lifecycle decision log is not a regular file: {path}")
        if st.st_size > max_bytes:
            os.lseek(fd, st.st_size - max_bytes, os.SEEK_SET)
            raw = b""
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                raw += chunk
            # Drop potentially partial first line after seek.
            nl = raw.find(b"\n")
            raw = raw[nl + 1 :] if nl != -1 else b""
        else:
            raw = b""
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                raw += chunk
    finally:
        os.close(fd)
    return [ln + b"\n" for ln in raw.splitlines() if ln.strip()]


def record_lifecycle_decision(state_dir: Path, decision: Mapping[str, Any]) -> Path:
    """Append one observable lifecycle decision JSONL line atomically under `flock` (`0600`, `O_NOFOLLOW`, bounded)."""
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    log_path = state_dir / "lifecycle-decisions.jsonl"
    lock_path = state_dir / "lifecycle-decisions.lock"
    line_bytes = (json.dumps(dict(decision), sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")

    lock_flags = (
        os.O_CREAT
        | os.O_RDWR
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    lock_fd = os.open(os.fspath(lock_path), lock_flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
            raise OSError(f"lifecycle decision lock is not a regular file: {lock_path}")
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        try:
            keep_budget = max(0, MAX_DECISION_LOG_BYTES - len(line_bytes))
            tail_lines = _read_regular_tail_lines(log_path, keep_budget) if keep_budget > 0 else []
            # Trim oldest lines if total exceeds budget.
            total = sum(len(x) for x in tail_lines)
            while tail_lines and total > keep_budget:
                total -= len(tail_lines.pop(0))
            fd, tmp = tempfile.mkstemp(prefix=".lifecycle-decisions.", dir=str(state_dir))
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    for existing_ln in tail_lines:
                        handle.write(existing_ln)
                    handle.write(line_bytes)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp, log_path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
    finally:
        os.close(lock_fd)
    return log_path
