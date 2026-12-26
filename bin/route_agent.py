#!/usr/bin/env python3
"""Pick which vendor should run a piece of work, from capability and headroom.

Routing here has been manual, which means it defaults to whatever is familiar.
Measured on 2026-08-23: antigravity, opencode-go, zai and devin (all since retired from this
router, 2026-11-06) were all at
roughly 0% used while claude carried the entire session. That is paid capacity
expiring unused every cycle, and it repeats.

Two inputs decide a route:

1. **Capability** — what each service is actually good at, from
   `docs/model-routing.md`'s judgment section, made machine-readable below.
2. **Headroom** — live quota from `aiuse`, and from `paseo usage ls --json` as a second source
   (slim-down E7, 2026-11-07).

The headroom half has a hard constraint: a full `aiuse --json` probe takes
**~46 seconds** (measured). Nothing that slow can sit inside a routing
decision — so this never runs it. `aiuse` already persists every run as JSON
under `~/.cache/aiuse/snapshots/`, keeping `latest.json` current, and a
launchd job (`com.djbclark.aiuse`, StartInterval 900) refreshes it every 15
minutes. Since 2026-10-20 routing asks `aiuse --available --json` instead (argv list,
20 s timeout; it reads that same cache in well under a second), because aiuse applies
the operator credits override (`aiuse set-credits`), Admin API readings and grant
expiry at read time and the file never carries them. A pool the snapshot knows that
a fresh `--available` leaves out reads 0% left (exhausted, excluded or hidden). If aiuse
is missing, fails, times out or prints malformed JSON, routing logs that on stderr,
falls back to the snapshot file (surfaced as `quota_source` in plan/route JSON and a
WARNING in plan text) and a stale or missing snapshot degrades to capability-only routing
rather than hanging. Env: `ROUTE_AGENT_AIUSE_JSON=<path>` feeds canned output (tests; reported
as source `canned`, logged on stderr each use, and it takes precedence over
`ROUTE_AGENT_AIUSE=off` and `AIUSE_SNAPSHOT`), `ROUTE_AGENT_AIUSE=off` or `AIUSE_SNAPSHOT`
pins the file-only read, `ROUTE_AGENT_AIUSE_BIN` names the binary,
`ROUTE_AGENT_AIUSE_TIMEOUT` is seconds in (0, 60] (default 20). The spawn is memoised for 30 s;
`load_snapshot(bypass_memo=True)` skips the memo (the deleted acp-dispatch's post-wait plenty-gate looked).

**Paseo is the second quota source and the registry (2026-11-07, slim-down E7).** `paseo usage ls --json`
(`usage_from_paseo`) gives one report per `sourceId`: a report whose `status` is `available` contributes its
windows (`usedPct`/`remainingPct`/`resetsAt`) and `balances` (as percentages of `limit`); any other status is
**unknown**, never a pass. Its pools are folded into the aiuse reading with the same `_merge_pool` rule (the
tightest known reading wins; an unknown never loosens one), and `quota_source_info()["pools"]` says which source
each pool came from. Env: `ROUTE_AGENT_PASEO=off` drops both Paseo reads (the test suite sets it),
`ROUTE_AGENT_PASEO_BIN` names the binary, `ROUTE_AGENT_PASEO_TIMEOUT` is seconds in (0, 60] (default 15),
`ROUTE_AGENT_PASEO_USAGE_JSON=<path>` feeds canned `usage ls` output (tests). The usage read is memoised for 30 s.
The Claude reading of that merged snapshot (`claude_quota_state`) is what the frontier allowance judges
(bin/ade_gates.py; it read the deleted quota guard's state file until 2026-11-07).

**Services are discovered, not hardcoded.** The roster changes: providers appear in Paseo and in aiuse,
plans lapse. So the service list is built at call time from the curated profiles in config/routing.toml plus:

1. `paseo provider ls --json` (`paseo_providers`): the rows whose `enabled` is `"Enabled"` and whose
   `status` is `available`; a row still `loading` (right after the daemon starts) is re-read twice over 6 s
   and then treated as absent, with a note on stderr. `paseo provider models <p> --json` gives a provider's
   model ids (`provider_models`, cached per process) for `services --check-models`.
2. whatever providers the quota snapshot reports.

Every name passes through `ALIASES` before it becomes a service (Paseo's `opencode` provider is the
`opencode-go` pool), and the curated capability profiles are applied as an *overlay*. A provider nobody has
profiled still routes (conservatively) instead of being invisible, unless `never_route` names it.

The operator's standing routing rules are encoded as hard constraints, not
preferences, because they encode consequences a score cannot see:

- free and chronically-unused pools first for bulk work;
- judgment goes to claude's Opus 5.5 at high first, omp's Opus next, and (2026-10-25) codex's gpt-*-sol
  at high only while every window has plenty_min left; the two frontier models, Claude
  Fable 5.2 and codex's newest gpt-*-astra, are reached ONLY through the explicit
  `frontier` kind, subject to quota headroom and the floors in docs/gates.md, for work that really
  needs them (operator 2026-10-18: a wave of four astra slices emptied
  codex's 5-hour window and every one stopped; Fable at xhigh should almost
  never run). Everyday work goes to the other pools, and ALSO to codex's
  everyday models (gpt-*-sol for judgment and code, gpt-6-luna for bulk and mechanical;
  never astra) while its quota is plentiful (operator 2026-10-25: "if we have
  lots of codex quota and it is the best of available options we can use it for
  non-frontier"): a service's `plenty_kinds` are eligible only while its binding
  headroom (the tightest window, 5-hour and weekly alike) is at least
  `PLENTY_MIN` ([routing].plenty_min, 20), and with no fresh reading they are
  not, so below it codex is frontier-only again; inside that gate it competes
  on the normal ranking, it is not forced first;
- Fable is a sublimit (at most 50%) of the SAME Claude weekly window, not a
  separate allowance: a Fable run bills the shared window too;
- there is no reserve pool now (copilot, the one reserve with a hard floor, retired from the router
  2026-11-06: Paseo's Copilot provider replaces the CLI; the grok CLI's SuperGrok pool, a reserve until
  2026-10-18, retired 2026-11-07; grok-bot is Cursor-billed and never a slice target);
- hermes is never a delegation target (gated, never discovered as a routable
  service here); omp is an ordinary tier since 2026-10-19 (operator): its Claude
  API credits are an expiring grant, first for `api-only` work (rank 1) and otherwise for `code`/`bulk` slices, so they are spent
  before each monthly reset; `grant_days` gives it the burn-first bonus while the
  balance is far above an even spend over the month;
- **never** route a slice to clinepass (NEVER_ROUTE) — it is the Hindsight/hermes
  lifeline and stays only in `hermes_chain`;
- the prepaid tier (opencode-zen) is retired until an
  explicit operator top-up.

Every route comes with a `--model [--effort]` suggestion and the native
`paseo run --provider …` launch line (`cursor-cloud launch` for the Cursor Cloud row;
the Wave 6 `acp-dispatch` shim was deleted 2026-11-14);
the context window is the caller's choice (the agent's default unless the slice reads a whole corpus or a
long log).

Usage:
    route_agent.py route --kind bulk
    route_agent.py route --kind judgment --json
    aiuse --available --live --json # (not route_agent) force a fresh quota collect; this script only reads aiuse's snapshot
    route_agent.py show             # cache age, headroom, pace, expected waste, source per pool
    route_agent.py services [--check-models]   # the roster; --check-models: every suggested model in its
                                    # provider's `paseo provider models` list (exit 1 when one is not)
    route_agent.py models [--json]  # every model family in the roster (`gpt-*-astra`) with its newest catalog id, holds, changes
    route_agent.py calibrate [--since DAYS] [--json] [--min N]
    route_agent.py adjust --kinds code,bulk [--dry-run] [--json]   # plan with hold/restore hysteresis (W8)
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import glob
import json
import math
import os
import re
import shlex
import shutil
import statistics
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field, fields, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

sys.path.insert(0, str(Path(__file__).resolve().parent))

try:
    import ade_config  # versioned config and isolated legacy routing override
    from ade_mcp_on_demand import is_task_profile
    import ade_gates  # the frontier gate: config/gates.toml [frontier], docs/gates.md
    import ade_frontier_reservations as _ledger  # the machine-wide frontier reservation ledger (docs/gates.md)
    import ade_ws_names
    import model_family as _family  # model families (gpt-*-astra) → the newest catalog id
    import model_tiers as _model_tiers  # config/model-tiers.toml roles → ids
except ImportError as _ade_missing:
    # Not optional: routing is these modules plus config/ (a copy of this file alone, such as pr-radar's
    # examples/route_agent.py, has neither). Run as a script that is one stderr line and exit 2, not a traceback;
    # imported by another module the ImportError stays (a caller can catch it). ONLY "a sibling module is absent"
    # gets the line: an ImportError raised inside our own modules (a renamed name, a broken import in the repo copy)
    # is a bug and surfaces with its traceback.
    _here = Path(__file__).resolve().parent
    if (__name__ != "__main__" or not isinstance(_ade_missing, ModuleNotFoundError)
            or _ade_missing.name not in ("ade_config", "ade_gates", "ade_frontier_reservations", "ade_mcp_on_demand", "ade_ws_names", "model_family", "model_tiers")
            or (_here / f"{_ade_missing.name}.py").is_file()):
        raise
    sys.stderr.write("route_agent.py: cannot route standalone, the djbclark-ade modules (ade_config, ade_gates, ade_frontier_reservations, "
                     f"model_family, model_tiers) and config/ are not beside this file ({_ade_missing})\n")
    raise SystemExit(2) from None

DEFAULT_SNAPSHOT = Path.home() / ".cache" / "aiuse" / "snapshots" / "latest.json"
SNAPSHOT = Path(os.environ.get("AIUSE_SNAPSHOT") or DEFAULT_SNAPSHOT)
STALE_HARD = 6 * 3600      # beyond this, treat headroom as unknown
STALE_SOFT = 25 * 60       # aiuse's own `fresh` threshold; older = re-collect before a wave
# A pool aiuse names in `stale_pools` only because its reused reading passed that pool's SHORTER fresh limit
# (antigravity: 600 s fresh, one query per 900 s, so a reused reading is stale ~1/3 of the time and `--live`
# cannot refresh it inside the gate) keeps its reading when ALL of these hold (2026-11-21; adversary M1 of PR 864,
# the 2026-11-12 burst drain): the provider is in STALE_REUSE_PROVIDERS (the gated one, not every provider with a
# custom limit); the row's own age is within STALE_REUSE_MAX_AGE (the 900 s gate plus the 180 s sampler step,
# rounded up); it shows at least STALE_REUSE_MIN_LEFT percent; and NO Paseo agent on that provider is live or was
# created since the reading (`_provider_busy_since`; an unreadable agent list counts as busy). Nothing else
# reserves pool room for a slice already dispatched, so a reading that predates a dispatch cannot be trusted.
STALE_REUSE_MAX_AGE = 20 * 60
STALE_REUSE_MIN_LEFT = 50.0
STALE_REUSE_PROVIDERS = frozenset({"antigravity"})

# KINDS, BURN_FIRST_* and the curated SERVICES rows are
# loaded from effective config (see load_policy / load_effective_policy / apply_policy below).


@dataclass(frozen=True)
class Service:
    name: str                       # aiuse provider key
    cli: str                        # how it is actually invoked
    # kind -> fitness rank, lower is better. Per-kind rather than one number
    # because fitness is not a single axis: one pool is the best home for
    # bulk and the wrong home for careful coding, and a flat rank cannot say
    # both.
    good_at: dict[str, int]
    billing: str                    # subscription | free | prepaid
    note: str = ""
    never_bulk: bool = False        # infrastructure lifeline
    retired: bool = False           # excluded until an operator decision
    judgment_tier: bool = False     # trusted for high-stakes calls
    # How this service may LEGITIMATELY be reached. Researched 2026-08-24;
    # this is a licensing constraint, not a preference, so it gates hard.
    #   "api"      - we hold credentials whose terms permit programmatic use,
    #                so Hermes may call it directly as a provider.
    #   "cli-only" - the subscription covers use through the vendor's OWN
    #                client. Shelling out to that CLI is fine; wiring the
    #                endpoint into Hermes as a generic provider is not.
    #   "forbidden"- third-party clients explicitly violate the terms.
    access: str = "cli-only"
    # True when the only way to reach this is as a Hermes provider, with no
    # command Claude Code can invoke. Nothing currently sets it: opencode-zen
    # (free and paid) is reachable from Claude through the `opencode` TUI, so
    # the earlier assumption that it was Hermes-only was wrong. Kept because
    # a genuinely Hermes-only provider would otherwise silently win Claude
    # routing decisions it cannot serve.
    hermes_only: bool = False
    # Static fallback for burn-first when expected waste at reset is unknown.
    # Prefer computed waste ≥ burn_first_waste_min (2026-10-18). When waste is
    # known this flag is ignored; when unknown, `route` still applies
    # BURN_FIRST_BONUS above BURN_FIRST_MIN.
    burn_first: bool = False
    # Set when this service is ONE of several independent model-family pools
    # that a single aiuse provider reports: (aiuse provider, window
    # `pool_family`). Windows of that family are measured for this service
    # alone; the provider's other windows stay with the provider's own
    # service. Add a row with `pool=` to give any provider's second pool its
    # own routing entry (cursor, ...) once aiuse reports it. Do NOT
    # use it for a model sublimit of a shared pool (Claude's `fable`): that
    # one is bounded by the parent windows and must stay with them.
    pool: tuple[str, str] | None = None
    # Primary family for the provider-named service; absent metadata never matches.
    pool_family: str | None = None
    # Most slices one bigteam wave should put on this service at once. Pools
    # with a burst limit or a dependant get a low cap so `plan` spreads a wave
    # over several pools instead of drowning the best-ranked one.
    # The Paseo provider (the acp-dispatch agent name) when it differs from the pool name
    # (opencode-go -> opencode, cursor-auto -> cursor, ...).
    agent: str = ""
    # kind -> "<model> [--effort LEVEL]" to pass to the launcher (`paseo run`; acp-dispatch, which took it, was deleted 2026-11-14).
    # Ids as `paseo provider models <agent> --json` lists them (`route_agent.py services --check-models`).
    models: dict[str, str] = field(default_factory=dict)
    # Optional fallback Paseo provider + per-kind models used only when the primary native provider
    # (`agent`) is not available in `paseo provider ls` and `fallback_agent` is available (2026-12-21:
    # Cursor prefers native `cursor/*` and falls back to `pi/cursor/*` with a dispatch warning).
    fallback_agent: str = ""
    fallback_models: dict[str, str] = field(default_factory=dict)
    # Explicit opt-in for Pi `ade/auto` (`bin/pi_defaults.py`) to select this service via its
    # `fallback_agent = "pi"` path (keeps `cursor-auto` out of `ade/auto` while `cursor` Composer 2.5 stays eligible).
    pi_auto_fallback: bool = False
    # A reserve pool's hard floor: never route to it with less than this much
    # of its binding window left, whatever `min_headroom` says (none now;
    # copilot was one, grok was one until 2026-10-18).
    reserve_floor: float = 0.0
    # True when `reserve_floor` only makes the pool fail closed without a measured reading (pi,
    # 2026-11-03, retired 2026-11-06): it is a normal pool, not a reserve, so route() omits the RESERVE advice.
    measured_only: bool = False
    # Days in the grant period when this pool is an expiring dollar grant rather than a
    # rolling window (omp's Claude API credits, 2026-10-19): aiuse reports an expiry
    # (`resets_at`) but no `window_minutes` or pace, so expected_waste() cannot compute
    # waste and the pool would never earn the burn-first bonus. With grant_days set,
    # grant_waste() measures the balance against an even spend over the period instead.
    grant_days: int = 0
    # Name of a readiness probe in READY_PROBES. A service whose probe fails is skipped by
    # route() for every kind that goes through `paseo run` (not `api-only`, which is the
    # caller's own API call), so the router never hands out a slice that cannot start.
    ready_probe: str = ""
    # Name of another service whose aiuse row this one draws on (cursor-cloud bills at API
    # price against the Cursor pool, 2026-10-20): load_snapshot copies that row's reading
    # to this name unless aiuse reports one of its own.
    shares_pool: str = ""
    # Kinds that need a plentiful quota: eligible only while the pool's tightest window holds at
    # least PLENTY_MIN percent ([routing].plenty_min). Codex's everyday kinds (operator 2026-10-25).
    plenty_kinds: tuple[str, ...] = ()
    # Services this one is a FALLBACK behind (formerly Gemini 4 Argon behind codex and claude, 2026-10-31; retired 2026-11-30): it is used
    # only while at least ONE named service is short (not usable: see pool_usable), never while all of them could take
    # the kind, whatever its score. route() applies this predicate (`fallback_block`); acp-dispatch, deleted 2026-11-14, once applied it too, so no launcher re-checks it now. A per-wave
    # cap or an `exclude` does not make a named service short. A fallback with no fresh reading fails closed.
    fallback_after: tuple[str, ...] = ()
    # Kinds this service may take ONLY when no other eligible candidate can: a
    # structural last resort, like fallback_after but scoped to kinds rather than
    # to named pools. A rank alone cannot express this: the winner is chosen by
    # rank + headroom pressure + pace penalty, so a "weak" rank still wins against
    # a usable pool that is merely penalised (2026-11-16, r5 A6).
    fallback_kinds: tuple[str, ...] = ()
    # Optional aiuse window label that bounds this pool, named in a refusal when its reading is missing.
    window: str = ""

    @property
    def acp_agent(self) -> str:
        return self.agent or self.name

    def eligible(self, kind: str, quota: dict[str, Any] | None = None, *,
                 any_headroom: bool = False, role_allowed: set[str] | frozenset[str] | None = None) -> bool:
        """Can this service take `kind`?  `plenty_kinds` also need a fresh reading of at least
        PLENTY_MIN in `quota[name]["remaining"]` (the tightest window) AND a reading for every
        window the pool lists (`plenty_remaining`: one unknown window means the gate cannot
        say every window has PLENTY_MIN left, 2026-10-25), else they are not eligible; no
        `quota` means no reading, so those kinds fail closed.  `any_headroom` skips that gate,
        for questions about the profile alone (calibrate's history)."""
        if self.retired or self.hermes_only:
            return False
        if ((self.pool or self.pool_family or self.shares_pool) and not any_headroom
                and plenty_remaining((quota or {}).get(self.name)) is None):
            return False
        if self.measured_only and not any_headroom:
            info = (quota or {}).get(self.name) or {}
            left, age = plenty_remaining(info), _clean_age(info.get("age_s"))
            if (isinstance(left, bool) or _pct(left) is None or age is None
                    or age > STALE_SOFT or info.get("requires_operator_approval") is True):
                return False
        if kind in ("bulk", "mechanical") and self.never_bulk:
            return False
        if kind in ("judgment", "frontier") and not self.judgment_tier:
            # Operator ruling 2026-11-30 (/steps 2/4): a role-constrained caller (e.g.
            # techno-euphora-lead) may route `judgment` onto a pool explicitly allowed for
            # that role (if profiled in good_at), without granting global `judgment_tier`
            # or opening `frontier`.
            if not (kind == "judgment" and role_allowed is not None and self.name in role_allowed):
                return False
        if kind not in self.good_at:
            return False
        if kind in self.plenty_kinds and not any_headroom:
            remaining = plenty_remaining((quota or {}).get(self.name))
            return remaining is not None and remaining >= PLENTY_MIN
        return True

    def rank_for(self, kind: str) -> int:
        return self.good_at[kind]


def plenty_remaining(info: dict[str, Any] | None) -> float | None:
    """A pool's binding remaining percent for the `plenty_kinds` gate, or None when it is not
    known for every window: no reading, or any window the reading lists as null (an aiuse
    window with `remaining_percent: null` is a window nobody measured; the pool's `remaining`
    is then only the tightest of the KNOWN ones, which cannot show every window is plentiful)."""
    info = info or {}
    remaining = info.get("remaining")
    if remaining is None or any(v is None for v in (info.get("windows") or {}).values()):
        return None
    return remaining


# Legacy policy path for explicit reads. Runtime initialization uses load_effective_policy.
def resolve_policy_path() -> Path:
    return Path(os.environ.get("ROUTING_POLICY") or
                (Path(__file__).resolve().parent.parent / "config" / "routing.toml"))


POLICY_PATH = resolve_policy_path()
POLICY: dict[str, Any] = {}
POLICY_PROVENANCE: dict[str, Any] = {}
MODEL_TIERS: _model_tiers.Tiers
# Model caps share their provider's subscription windows; refreshed with tiers on reload.
SUBLIMIT_FAMILIES: tuple[str, ...]
SERVICE_KEYS = {f.name for f in fields(Service)} | {"max_parallel"}  # legacy key, ignored
_SERVICE_REQUIRED = ("name", "cli", "good_at", "billing")
# The orchestrating session's own model, [lead] in the policy file (2026-10-23).  LEAD_KEYS are
# required; `pipeline_effort` (djbclark 2026-10-23: a pipeline-only lead runs Sonnet at medium) is
# optional and defaults to LEAD_PIPELINE_EFFORT_DEFAULT so an older policy file still loads.
LEAD_KEYS = ("model", "effort", "pipeline_model")
LEAD_PIPELINE_EFFORT_DEFAULT = "high"
# The effort levels a Claude lead can be set to: Paseo's CLAUDE_EFFORT_LEVELS (its `xhigh` list,
# Paseo.app app.asar, 2026-10-23) and Claude Code's `/effort` / SDK `effort` type.  Not acp-run's
# wider list (none, minimal, ultra, default): no Claude surface takes those.
CLAUDE_EFFORT_LEVELS = ("low", "medium", "high", "xhigh", "max")
LEAD_ALL_KEYS = LEAD_KEYS + ("pipeline_effort",)
# `fable_lead` (operator 2026-11-07: "Fable leads are allowed for now, with an easy way to turn them off later"): the one
# switch for a lead session on Fable. Optional and read with .get: absent means false, the 2026-10-23 "never a Fable lead"
# rule, so an older policy file keeps it. LEAD_FABLE_ALLOWED is the loaded value; context_size_nudge.py reads the same key.
LEAD_SWITCHES = ("fable_lead",)
LEAD_FABLE_ALLOWED = False

# Populated by apply_policy from the TOML; names and types match the former
# module-level literals so every caller and test keeps working.
SERVICES: tuple[Service, ...]
BY_NAME: dict[str, Service]
KINDS: tuple[str, ...]
BURN_FIRST_MIN: float
BURN_FIRST_BONUS: float
BURN_FIRST_WASTE_MIN: float
PACE_PENALTY_ABOVE: float
PACE_PENALTY: float
PACE_PENALTY_JUDGMENT_FACTOR: float
PLENTY_MIN: float
QUALITY_MAX_RANK_GAP: dict[str, int]
DEFAULT_PROFILE: dict[str, int]
NEVER_ROUTE: frozenset[str]
REPO_SCOPED: dict[str, RepoScope]
OPERATOR_GATED: frozenset[str]
ALIASES: dict[str, str]
DISPATCH_EXTRA: dict[str, str]
DISPATCH_MODES: dict[str, str]
HERMES_MODELS: dict[str, list[str]]
HERMES_PROVIDER_NAME: dict[str, str]
SUBSTRATE_LIFELINE: frozenset[str]
CALIBRATE_MIN_OUTCOMES: int
CALIBRATE_MIN_PEERS: int
CALIBRATE_SUGGEST_WORSE_BELOW: float
CALIBRATE_SUGGEST_WORSE_DELTA: int
CALIBRATE_SUGGEST_BETTER_ABOVE: float
CALIBRATE_SUGGEST_BETTER_DELTA: int


@dataclass(frozen=True)
class RepoScope:
    """`[routing.repo_scoped.NAME]`: pool NAME is a candidate only for a slice whose --cwd resolves to one of `repos`
    (lower case repository names, `repo_of`) and while its tightest window reads at least `min_headroom` percent
    (operator 2026-11-02; operator 2026-10-23 keeps the rest of the world out through `never_route`)."""
    repos: frozenset[str]
    min_headroom: float = 0.0


def _parse_repo_scoped(routing: dict[str, Any]) -> dict[str, RepoScope]:
    """Validate `[routing.repo_scoped]` and return it. A malformed table fails the load: a typo must not widen a scope. A scope
    that names no `[[service]]` is inert (a local override may replace the service array), and a `never_route` name with no
    scope row stays out everywhere."""
    raw = routing.get("repo_scoped") or {}
    if not isinstance(raw, dict):
        raise ValueError("routing.repo_scoped must be a table of [routing.repo_scoped.SERVICE] tables")  # noqa: TRY004  (ValueError is the loader's documented error)
    out: dict[str, RepoScope] = {}
    for name, row in raw.items():
        where = f"routing.repo_scoped.{name}"
        if not isinstance(row, dict) or set(row) - {"repos", "min_headroom"}:
            raise ValueError(f"{where} must be a table with only the keys repos and min_headroom")
        repos = row.get("repos")
        if not (isinstance(repos, list) and repos and all(isinstance(x, str) and x for x in repos)):
            raise ValueError(f"{where}.repos must be a non-empty array of repository names")
        if any(x != x.lower() for x in repos):
            raise ValueError(f"{where}.repos: repository names are lower case (the lookup lower-cases the cwd's repository)")
        floor = row.get("min_headroom", 0.0)
        if isinstance(floor, bool) or not isinstance(floor, (int, float)) or not 0.0 <= float(floor) <= 100.0:
            raise ValueError(f"{where}.min_headroom must be a number from 0 to 100, got {floor!r}")
        out[str(name)] = RepoScope(frozenset(repos), float(floor))
    return out


@dataclass(frozen=True)
class KeeperReserve:
    pools: frozenset[str]
    min_headroom: float
    model_families: tuple[str, ...]
    separate_roles: frozenset[str]


def _parse_keeper_reserve(routing: dict[str, Any]) -> KeeperReserve | None:
    reserved = routing.get("reserved_pools", {})
    if not isinstance(reserved, dict) or reserved.keys() - {"keeper"}:
        raise ValueError("routing.reserved_pools must be a table with only the keeper key")
    pools = reserved.get("keeper", [])
    if not isinstance(pools, list) or not all(isinstance(p, str) and p.strip() for p in pools):
        raise ValueError("routing.reserved_pools.keeper must be a list of non-empty pool names")
    if not pools:
        return None
    cap = routing.get("keeper_low_bid", {})
    if not isinstance(cap, dict) or cap.keys() - {"min_headroom", "model_families", "separate_roles"}:
        raise ValueError("invalid routing.keeper_low_bid keys")
    floor = cap.get("min_headroom", 60.0)
    if isinstance(floor, bool) or not isinstance(floor, (int, float)) or not 15 < floor <= 100:
        raise ValueError("routing.keeper_low_bid.min_headroom must be above 15 and at most 100")
    families = cap.get("model_families", ["sonnet", "haiku"])
    if not isinstance(families, list) or not all(f in ("sonnet", "haiku") for f in families):
        raise ValueError("routing.keeper_low_bid.model_families may only contain sonnet and haiku")
    roles = cap.get("separate_roles", ["techno-euphora-lead"])
    if not isinstance(roles, list) or not all(
            isinstance(role, str) and role.strip() and role != "keeper" for role in roles):
        raise ValueError("routing.keeper_low_bid.separate_roles must contain non-keeper role names")
    return KeeperReserve(frozenset(pools), float(floor), tuple(families),
                         frozenset(roles) | {"thought-thread"})


DEFAULT_API_PRICES_USD_PER_MTOK: dict[str, float] = {
    "claude-opus-5-5": 4.0,
    "claude-sonnet-5-5": 2.0,
    "claude-haiku-5-5": 0.1,
    "claude-fable-5-2": 8.0,
}


@dataclass(frozen=True)
class ApiFailoverConfig:
    enabled: bool = True
    max_window_spend_usd: float = 50.0
    max_window_spend_pct: float = 25.0
    min_balance_usd: float = 20.0
    prices_usd_per_mtok: dict[str, float] = field(
        default_factory=lambda: dict(DEFAULT_API_PRICES_USD_PER_MTOK)
    )


def _parse_api_failover(routing: dict[str, Any]) -> ApiFailoverConfig:
    raw = routing.get("api_failover")
    if raw is None:
        return ApiFailoverConfig()
    if not isinstance(raw, dict):
        raise ValueError("routing.api_failover must be a table")
    allowed = {"enabled", "max_window_spend_usd", "max_window_spend_pct",
               "min_balance_usd", "prices_usd_per_mtok"}
    unknown = set(raw) - allowed
    if unknown:
        raise ValueError(f"invalid routing.api_failover keys: {sorted(unknown)}")
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError("routing.api_failover.enabled must be a bool")
    max_usd = raw.get("max_window_spend_usd", 50.0)
    if isinstance(max_usd, bool) or not isinstance(max_usd, (int, float)) or not math.isfinite(max_usd) or max_usd < 0:
        raise ValueError("routing.api_failover.max_window_spend_usd must be a finite number >= 0")
    max_pct = raw.get("max_window_spend_pct", 25.0)
    if isinstance(max_pct, bool) or not isinstance(max_pct, (int, float)) or not math.isfinite(max_pct) or not 0 <= max_pct <= 100:
        raise ValueError("routing.api_failover.max_window_spend_pct must be between 0 and 100")
    min_bal = raw.get("min_balance_usd", 20.0)
    if isinstance(min_bal, bool) or not isinstance(min_bal, (int, float)) or not math.isfinite(min_bal) or min_bal < 0:
        raise ValueError("routing.api_failover.min_balance_usd must be a finite number >= 0")
    raw_prices = raw.get("prices_usd_per_mtok")
    prices = dict(DEFAULT_API_PRICES_USD_PER_MTOK)
    if raw_prices is not None:
        if not isinstance(raw_prices, dict):
            raise ValueError("routing.api_failover.prices_usd_per_mtok must be a table")
        for model_key, price in raw_prices.items():
            if not isinstance(model_key, str) or not model_key.strip():
                raise ValueError("routing.api_failover.prices_usd_per_mtok keys must be non-empty strings")
            if isinstance(price, bool) or not isinstance(price, (int, float)) or not math.isfinite(price) or price < 0:
                raise ValueError(
                    f"routing.api_failover.prices_usd_per_mtok.{model_key} must be a finite number >= 0"
                )
            prices[model_key.strip().lower()] = float(price)
    return ApiFailoverConfig(
        enabled=enabled,
        max_window_spend_usd=float(max_usd),
        max_window_spend_pct=float(max_pct),
        min_balance_usd=float(min_bal),
        prices_usd_per_mtok=prices,
    )


def load_policy(path: Path | str) -> dict[str, Any]:
    """Parse and validate config/routing.toml (or ROUTING_POLICY).

    Each [[service]] may only use Service field names; name/cli/good_at/billing
    are required. Raises ValueError naming the file and the entry on bad input.
    """
    path = Path(path)
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except OSError as e:
        raise ValueError(f"routing policy {path}: {e}") from e
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"routing policy {path}: {e}") from e

    services = data.get("service")
    if services is None:
        raise ValueError(f"routing policy {path}: missing [[service]] entries")
    if not isinstance(services, list):
        raise ValueError(f"routing policy {path}: 'service' must be an array of tables")  # noqa: TRY004  (ValueError is the loader's documented error)

    for i, entry in enumerate(services):
        label = entry.get("name") if isinstance(entry, dict) else i
        if not isinstance(entry, dict):
            raise ValueError(f"routing policy {path}: [[service]] entry {i} is not a table")  # noqa: TRY004  (ValueError is the loader's documented error)
        unknown = set(entry) - SERVICE_KEYS
        if unknown:
            raise ValueError(
                f"routing policy {path}: [[service]] {label!r}: "
                f"unknown key(s) {sorted(unknown)}")
        missing = [k for k in _SERVICE_REQUIRED if k not in entry]
        if missing:
            raise ValueError(
                f"routing policy {path}: [[service]] {label!r}: "
                f"missing required key(s) {missing}")
        if entry.get("pool_family") is not None and not (
                isinstance(entry["pool_family"], str) and entry["pool_family"]):
            raise ValueError(f"routing policy {path}: invalid pool_family for {label!r}")
        pool = entry.get("pool")
        if pool is not None and not (isinstance(pool, list) and len(pool) == 2
                                       and all(isinstance(x, str) for x in pool)):
            raise ValueError(
                f"routing policy {path}: [[service]] {label!r}: "
                f"pool must be a 2-element string array, got {pool!r}")
    for section in ("routing", "dispatch", "hermes", "calibrate"):
        if section not in data or not isinstance(data[section], dict):
            raise ValueError(f"routing policy {path}: missing [{section}] table")
    substrate = data.get("substrate")
    if substrate is not None:
        lifeline = substrate.get("lifeline", []) if isinstance(substrate, dict) else None
        if not (isinstance(lifeline, list) and all(isinstance(x, str) for x in lifeline)):
            raise ValueError(f"routing policy {path}: [substrate] must be a table whose "
                             "lifeline is an array of service names")
    lead = data.get("lead")
    if lead is not None:
        if not isinstance(lead, dict):
            raise ValueError(f"routing policy {path}: [lead] must be a table")
        unknown = set(lead) - set(LEAD_ALL_KEYS) - set(LEAD_SWITCHES)
        if unknown:
            raise ValueError(f"routing policy {path}: [lead] unknown key(s) {sorted(unknown)}")
        if not all(isinstance(lead.get(k), str) and lead[k] for k in LEAD_KEYS):
            raise ValueError(f"routing policy {path}: [lead] must be a table with non-empty string keys "
                             + ", ".join(LEAD_KEYS))
        lead.setdefault("pipeline_effort", LEAD_PIPELINE_EFFORT_DEFAULT)
        if not isinstance(lead.get("fable_lead", False), bool):
            raise ValueError(f"routing policy {path}: [lead] fable_lead must be true or false, "
                             f"got {lead.get('fable_lead')!r}")
        for key in ("effort", "pipeline_effort"):
            if lead[key] not in CLAUDE_EFFORT_LEVELS:
                raise ValueError(f"routing policy {path}: [lead] {key} {lead[key]!r} must be one of "
                                 + ", ".join(CLAUDE_EFFORT_LEVELS))
    _check_frontier_orders(path, data)
    return data


def _check_frontier_orders(path: Path, data: dict[str, Any]) -> None:
    """`[dispatch.repo_overrides.REPO] frontier_order` (a repo's declared frontier reviewer order, rt-01 2026-11-14) is a
    list of distinct [[service]] names. A name that matches no service fails the load: a typo must not silently drop a
    reviewer from the order a repository's rule names. The pure legacy file read only; the runtime config is checked by
    `ade_config.validate_frontier_orders` (same rules and messages, tests/test_ade_config.py pins the parity)."""
    names = {e.get("name") for e in data.get("service") or [] if isinstance(e, dict)}
    overrides = (data.get("dispatch") or {}).get("repo_overrides") or {}
    if not isinstance(overrides, dict):
        raise ValueError(f"routing policy {path}: [dispatch.repo_overrides] must be a table")
    for repo, table in overrides.items():
        order = table.get("frontier_order") if isinstance(table, dict) else None
        if order is None:
            continue
        if repo != str(repo).lower():
            raise ValueError(f"routing policy {path}: [dispatch.repo_overrides.{repo}] frontier_order: repo keys are "
                             "lower case (the lookup lower-cases the repository name)")
        if not (isinstance(order, list) and order and all(isinstance(x, str) for x in order)):
            raise ValueError(f"routing policy {path}: [dispatch.repo_overrides.{repo}] frontier_order must be a "
                             f"non-empty array of service names, got {order!r}")
        unknown = [x for x in order if x not in names]
        if unknown:
            raise ValueError(f"routing policy {path}: [dispatch.repo_overrides.{repo}] frontier_order names "
                             f"no known service: {unknown} (known: {sorted(n for n in names if n)})")
        if len(set(order)) != len(order):
            raise ValueError(f"routing policy {path}: [dispatch.repo_overrides.{repo}] frontier_order repeats a service: {order}")


def _service_from_entry(entry: dict[str, Any]) -> Service:
    kwargs = dict(entry)
    kwargs.pop("max_parallel", None)
    if kwargs.get("pool") is not None:
        a, b = kwargs["pool"]
        kwargs["pool"] = (a, b)
    kwargs["good_at"] = {str(k): int(v) for k, v in kwargs["good_at"].items()}
    kwargs["plenty_kinds"] = tuple(str(k) for k in kwargs.get("plenty_kinds") or ())
    kwargs["fallback_after"] = tuple(str(k) for k in kwargs.get("fallback_after") or ())
    kwargs["fallback_kinds"] = tuple(str(k) for k in kwargs.get("fallback_kinds") or ())
    if "models" in kwargs and kwargs["models"] is not None:
        kwargs["models"] = {str(k): str(v) for k, v in kwargs["models"].items()}
    if "fallback_models" in kwargs and kwargs["fallback_models"] is not None:
        kwargs["fallback_models"] = {str(k): str(v) for k, v in kwargs["fallback_models"].items()}
    return Service(**kwargs)


def apply_policy(data: dict[str, Any]) -> None:
    """Install a loaded policy dict as this module's routing constants."""
    global POLICY, SERVICES, BY_NAME, KINDS, BURN_FIRST_MIN, BURN_FIRST_BONUS
    global BURN_FIRST_WASTE_MIN, PACE_PENALTY_ABOVE, PACE_PENALTY
    global PACE_PENALTY_JUDGMENT_FACTOR, QUALITY_MAX_RANK_GAP
    global PLENTY_MIN, DEFAULT_PROFILE, NEVER_ROUTE, OPERATOR_GATED, REPO_SCOPED
    global ALIASES, DISPATCH_EXTRA, DISPATCH_MODES, HERMES_MODELS
    global HERMES_PROVIDER_NAME
    global SUBSTRATE_LIFELINE
    global CALIBRATE_MIN_OUTCOMES, CALIBRATE_MIN_PEERS
    global CALIBRATE_SUGGEST_WORSE_BELOW
    global CALIBRATE_SUGGEST_WORSE_DELTA, CALIBRATE_SUGGEST_BETTER_ABOVE
    global CALIBRATE_SUGGEST_BETTER_DELTA
    global LEAD_FABLE_ALLOWED, KEEPER_RESERVE, API_FAILOVER

    POLICY = data
    try:
        routing = data["routing"]
        dispatch = data["dispatch"]
        hermes = data["hermes"]
        calibrate = data["calibrate"]

        KINDS = tuple(routing["kinds"])
        KEEPER_RESERVE = _parse_keeper_reserve(routing)
        API_FAILOVER = _parse_api_failover(routing)
        BURN_FIRST_MIN = float(routing["burn_first_min"])
        BURN_FIRST_BONUS = float(routing["burn_first_bonus"])
        BURN_FIRST_WASTE_MIN = float(routing["burn_first_waste_min"])
        PACE_PENALTY_ABOVE = float(routing["pace_penalty_above"])
        PACE_PENALTY = float(routing["pace_penalty"])
        PACE_PENALTY_JUDGMENT_FACTOR = float(routing["pace_penalty_judgment_factor"])
        PLENTY_MIN = float(routing["plenty_min"])
        QUALITY_MAX_RANK_GAP = {str(k): int(v) for k, v in
                                (routing.get("quality_max_rank_gap") or {}).items()}
        DEFAULT_PROFILE = {str(k): int(v) for k, v in routing["default_profile"].items()}

        # [routing].never_route / aliases (the [discovery] table until 2026-11-07); a name the dispatch gate
        # holds for operator approval is never discovered either.
        NEVER_ROUTE = frozenset(str(x) for x in routing.get("never_route") or [])
        OPERATOR_GATED = frozenset(str(x) for x in dispatch["operator_gated"])
        REPO_SCOPED = _parse_repo_scoped(routing)
        ALIASES = {str(k): str(v) for k, v in (routing.get("aliases") or {}).items()}

        DISPATCH_EXTRA = {str(k): str(v) for k, v in (dispatch.get("extra") or {}).items()}
        modes = dispatch.get("unattended_modes", {})
        if not isinstance(modes, dict) or not all(
                isinstance(k, str) and k and isinstance(v, str) and v
                for k, v in modes.items()):
            raise ValueError("dispatch.unattended_modes must map providers to non-empty mode IDs")
        DISPATCH_MODES = dict(modes)
        HERMES_MODELS = {str(k): [str(m) for m in v]
                          for k, v in (hermes.get("models") or {}).items()}
        HERMES_PROVIDER_NAME = {str(k): str(v)
                                for k, v in (hermes.get("provider_name") or {}).items()}
        SUBSTRATE_LIFELINE = frozenset(
            str(x) for x in ((data.get("substrate") or {}).get("lifeline") or []))

        CALIBRATE_MIN_OUTCOMES = int(calibrate["min_outcomes"])
        CALIBRATE_MIN_PEERS = int(calibrate["min_peers"])
        CALIBRATE_SUGGEST_WORSE_BELOW = float(calibrate["suggest_worse_below"])
        CALIBRATE_SUGGEST_WORSE_DELTA = int(calibrate["suggest_worse_delta"])
        CALIBRATE_SUGGEST_BETTER_ABOVE = float(calibrate["suggest_better_above"])
        CALIBRATE_SUGGEST_BETTER_DELTA = int(calibrate["suggest_better_delta"])
    except KeyError as e:
        raise ValueError(
            f"routing policy {POLICY_PATH}: missing key {e.args[0]!r}"
        ) from e

    SERVICES = tuple(_service_from_entry(e) for e in data["service"])
    BY_NAME = {s.name: s for s in SERVICES}
    LEAD_FABLE_ALLOWED = (data.get("lead") or {}).get("fable_lead", False) is True


def _load_runtime_config(
    *, root: Path | None = None, home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], _model_tiers.Tiers]:
    """Validate routing and model tiers from one effective-config snapshot.

    The effective schema deliberately leaves routing leaves open. Apply the
    pure legacy reader's shape/default contract after all overlays as well;
    importing this reader never imports live routing back through ade_config.
    Explicit load_policy(path) remains an isolated legacy-format file read.
    """
    effective = ade_config.load_effective(root=root, home=home, environ=environ,
                                          domains=ade_config.ROUTER_DOMAINS)
    data = ade_config.project_routing_domain(effective.data)
    source = Path(effective.provenance["routing_source"])
    ade_config.validate_legacy_routing_shape(data, source)
    ade_config.validate_frontier_orders(data, ade_config.routing_label(effective.provenance))   # overlays included, named
    provenance = {key: effective.provenance[key]
                  for key in ("routing_source", "new_config", "local_config")}
    info = effective.provenance["model_tiers_info"]
    tiers = _model_tiers.from_dict(
        effective.data["model_tiers"],
        path=Path(effective.provenance["model_tiers_source"]),
        source=info["source"], error=info["error"],
    )
    if any(entry["name"] == "claude" for entry in data["service"]):
        # A structurally valid tier table may omit a vendor. Validate the
        # configured Claude service's fallback helpers before publishing state.
        _model_tiers.pool("claude", "frontier", tiers)
        _model_tiers.resolve("claude", "judgment", "claude", tiers)
    return data, provenance, tiers


def load_effective_policy(
    *, root: Path | None = None, home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Read validated runtime routing; leave explicit legacy reads isolated."""
    data, provenance, _ = _load_runtime_config(root=root, home=home, environ=environ)
    return data, provenance


def reload_policy(path: Path | str | None = None) -> dict[str, Any]:
    """Reload effective runtime config, or only the explicit legacy `path`."""
    global POLICY_PATH, POLICY_PROVENANCE, MODEL_TIERS, SUBLIMIT_FAMILIES
    if path is None:
        data, provenance, tiers = _load_runtime_config()
    else:
        data = load_policy(path)
        provenance = {"routing_source": str(path), "new_config": None, "local_config": None}
        tiers = _model_tiers.load(use_cache=False)
    # Complete tier derivation before apply_policy can publish routing constants.
    _model_tiers.frontier_tokens(tiers)
    families = _model_tiers.sublimit_families(tiers) or ("fable",)
    POLICY_PATH = Path(provenance["routing_source"])
    POLICY_PROVENANCE = provenance
    apply_policy(data)
    MODEL_TIERS = tiers
    SUBLIMIT_FAMILIES = families
    return data


def policy_public() -> dict[str, Any]:
    """Effective policy as a JSON-serialisable dict (services expanded)."""
    def svc_row(s: Service) -> dict[str, Any]:
        return {
            "name": s.name, "cli": s.cli, "good_at": dict(s.good_at),
            "billing": s.billing, "note": s.note, "never_bulk": s.never_bulk,
            "retired": s.retired, "judgment_tier": s.judgment_tier,
            "access": s.access, "hermes_only": s.hermes_only,
            "burn_first": s.burn_first,
            "pool": list(s.pool) if s.pool else None, "pool_family": s.pool_family,
            "agent": s.agent, "models": dict(s.models),
            "fallback_agent": s.fallback_agent, "fallback_models": dict(s.fallback_models),
            "pi_auto_fallback": s.pi_auto_fallback,
            "reserve_floor": s.reserve_floor,
            "grant_days": s.grant_days, "ready_probe": s.ready_probe,
            "shares_pool": s.shares_pool, "plenty_kinds": list(s.plenty_kinds),
            "fallback_after": list(s.fallback_after), "window": s.window,
            "fallback_kinds": list(s.fallback_kinds),
        }
    return {
        "path": str(POLICY_PATH),
        "provenance": dict(POLICY_PROVENANCE),
        "frontier_gate": frontier_gate(),
        "routing": {
            "kinds": list(KINDS),
            "burn_first_min": BURN_FIRST_MIN,
            "burn_first_bonus": BURN_FIRST_BONUS,
            "burn_first_waste_min": BURN_FIRST_WASTE_MIN,
            "pace_penalty_above": PACE_PENALTY_ABOVE,
            "pace_penalty": PACE_PENALTY,
            "pace_penalty_judgment_factor": PACE_PENALTY_JUDGMENT_FACTOR,
            "plenty_min": PLENTY_MIN,
            "default_profile": dict(DEFAULT_PROFILE),
            "never_route": sorted(NEVER_ROUTE),
            "repo_scoped": {n: {"repos": sorted(v.repos), "min_headroom": v.min_headroom}
                            for n, v in sorted(REPO_SCOPED.items())},
            "aliases": dict(ALIASES),
            **({"reserved_pools": {"keeper": sorted(KEEPER_RESERVE.pools)},
                "keeper_low_bid": {"min_headroom": KEEPER_RESERVE.min_headroom,
                                   "model_families": list(KEEPER_RESERVE.model_families),
                                   "separate_roles": sorted(KEEPER_RESERVE.separate_roles)}}
               if KEEPER_RESERVE else {}),
            "api_failover": {
                "enabled": API_FAILOVER.enabled,
                "max_window_spend_usd": API_FAILOVER.max_window_spend_usd,
                "max_window_spend_pct": API_FAILOVER.max_window_spend_pct,
                "min_balance_usd": API_FAILOVER.min_balance_usd,
                "prices_usd_per_mtok": dict(sorted(API_FAILOVER.prices_usd_per_mtok.items())),
            },
        },
        "calibrate": {
            "min_outcomes": CALIBRATE_MIN_OUTCOMES,
            "min_peers": CALIBRATE_MIN_PEERS,
            "suggest_worse_below": CALIBRATE_SUGGEST_WORSE_BELOW,
            "suggest_worse_delta": CALIBRATE_SUGGEST_WORSE_DELTA,
            "suggest_better_above": CALIBRATE_SUGGEST_BETTER_ABOVE,
            "suggest_better_delta": CALIBRATE_SUGGEST_BETTER_DELTA,
        },
        "dispatch": {
            "operator_gated": list(POLICY["dispatch"]["operator_gated"]),
            "fable_gated_efforts": list(POLICY["dispatch"]["fable_gated_efforts"]),
            "frontier_models": list(POLICY["dispatch"].get("frontier_models") or []),
            "frontier_slice_models": list(POLICY["dispatch"].get("frontier_slice_models") or []),
            "estimate_floor": {str(k): float(v)
                               for k, v in (POLICY["dispatch"].get("estimate_floor") or {}).items()},
            "extra": dict(DISPATCH_EXTRA),
        },
        "hermes": {
            "models": {k: list(v) for k, v in HERMES_MODELS.items()},
            "provider_name": dict(HERMES_PROVIDER_NAME),
        },
        "services": [svc_row(s) for s in SERVICES],
        "opencode_go": json.loads((Path(__file__).resolve().parents[1] / "config/go-model-policy.json").read_text()),
        "lead": dict(POLICY["lead"]) if POLICY.get("lead") else None,
        # Roles → concrete ids (config/model-tiers.toml); promote shifts these without a code change.
        "model_tiers": _model_tiers.public_dict(MODEL_TIERS),
    }


def policy_markdown() -> str:
    """Markdown tables: services × kinds (rank, model), gates, caps."""
    lines = ["# Routing policy", "", f"Source: `{POLICY_PATH}`", ""]
    if POLICY_PROVENANCE.get("local_config"):
        lines += [f"Local override: `{POLICY_PROVENANCE['local_config']}`", ""]
    lines += ["## Services × kinds", ""]
    header = "| service | " + " | ".join(KINDS) + " |"
    sep = "|---|" + "|".join("---" for _ in KINDS) + "|"
    lines += [header, sep]
    for s in SERVICES:
        cells = []
        for k in KINDS:
            if k not in s.good_at:
                cells.append("—")
            else:
                model = s.models.get(k, "")
                cell = f"r{s.good_at[k]}"
                if model:
                    cell += f" `{model}`"
                cells.append(cell)
        lines.append(f"| {s.name} | " + " | ".join(cells) + " |")
    lines += ["", "## Pools", "", "| service | Paseo provider (agent) | billing | note |", "|---|---|---|---|"]
    for s in SERVICES:
        agent = "`cursor-cloud launch` (not a Paseo provider)" if s.acp_agent == "cursor-cloud" else (
            "none (API pool)" if s.access == "api" else (
                f"{s.acp_agent} (fallback: {s.fallback_agent})" if s.fallback_agent else s.acp_agent))
        state = " (retired)" if s.retired else ""
        lines.append(f"| {s.name}{state} | {agent} | {s.billing} | {s.note.replace('|', '/')} |")
    lines += ["", "## Gates and caps", ""]
    lines.append("| key | value |")
    lines.append("|---|---|")
    if KEEPER_RESERVE:
        lines.append(f"| keeper reserved pools | {', '.join(sorted(KEEPER_RESERVE.pools))} |")
        lines.append(f"| keeper low-bid floor | {KEEPER_RESERVE.min_headroom:g}% |")
        lines.append(f"| keeper low-bid families | {', '.join(KEEPER_RESERVE.model_families)} |")
    lines.append(f"| routing.api_failover.enabled | {'true' if API_FAILOVER.enabled else 'false'} |")
    lines.append(
        f"| routing.api_failover spend ceiling | ${API_FAILOVER.max_window_spend_usd:g}/window "
        f"(fallback {API_FAILOVER.max_window_spend_pct:g}%), min balance ${API_FAILOVER.min_balance_usd:g} |"
    )
    prices_str = ", ".join(
        f"{m}={format_mtok_price(p)}" for m, p in sorted(API_FAILOVER.prices_usd_per_mtok.items())
    )
    lines.append(f"| routing.api_failover.prices_usd_per_mtok | {prices_str} |")
    d = POLICY["dispatch"]
    lines.append(f"| routing.never_route | {', '.join(sorted(NEVER_ROUTE))} |")
    scoped = "; ".join(f"{n}: {', '.join(sorted(v.repos))} only" + (f", >= {v.min_headroom:g}% left" if v.min_headroom else "")
                       for n, v in sorted(REPO_SCOPED.items())) or "(none)"
    lines.append(f"| routing.repo_scoped (overrides never_route for that repo) | {scoped} |")
    lines.append(f"| dispatch.operator_gated | {', '.join(d['operator_gated'])} |")
    lines.append(f"| dispatch.fable_gated_efforts | {', '.join(d['fable_gated_efforts'])} |")
    floors = ", ".join(f"{k}={v}" for k, v in (d.get("estimate_floor") or {}).items()) or "(none)"
    lines.append(f"| dispatch.estimate_floor | {floors} |")
    frontiers = ", ".join(d.get("frontier_models") or []) or "(none)"
    lines.append(f"| dispatch.frontier_models | {frontiers} |")
    slice_models = ", ".join(d.get("frontier_slice_models") or []) or "(none)"
    lines.append(f"| dispatch.frontier_slice_models | {slice_models} |")
    fg = frontier_gate()
    lines.append(f"| routing.plenty_min | {PLENTY_MIN:g} |")
    lines.append(f"| gates.frontier1_min_left | {fg['frontier1_min_left']:g} |")
    lines.append(f"| gates.frontier1_window_min_left | {fg['frontier1_window_min_left']:g} |")
    lines.append(f"| gates.frontier2_min_left | {fg['frontier2_min_left']:g} |")
    lines.append(f"| routing.burn_first_min | {BURN_FIRST_MIN} |")
    lines.append(f"| routing.burn_first_waste_min | {BURN_FIRST_WASTE_MIN} |")
    lines.append(f"| routing.pace_penalty_above | {PACE_PENALTY_ABOVE} |")
    lines.append(f"| routing.pace_penalty | {PACE_PENALTY} |")
    lines.append(f"| routing.pace_penalty_judgment_factor | {PACE_PENALTY_JUDGMENT_FACTOR} |")
    failover_rows: list[str] = []
    live_svcs = [s for s in SERVICES if not s.retired and not is_never_routed(s.name)]
    for kind in KINDS:
        for svc in live_svcs:
            if kind not in svc.good_at or not is_api_route(svc):
                continue
            peers = api_failover_plan_peers(svc, kind, live_svcs)
            if not peers:
                continue
            model = canonical_model_id(svc.models.get(kind))
            cost = route_marginal_cost_usd_per_mtok(svc, kind)
            price_label = format_mtok_price(cost) if cost is not None else "unknown"
            route_label = f"{svc.acp_agent}/{svc.name}" if svc.acp_agent == "pi" else svc.name
            plan_names = ", ".join(p.name for p in peers)
            failover_rows.append(
                f"| {kind} | `{model}` | {plan_names} ($0/MTok) | {route_label} ({price_label}) |"
            )
    if failover_rows:
        lines += [
            "",
            "## Value failover (plan -> API)",
            "",
            ("Routes sharing one canonical model rank by marginal cost: a healthy plan route ($0/MTok) wins; "
             "when below reserve or keeper-blocked, an accepted, fresh, unlatched API route within "
             f"`[routing.api_failover]` (${API_FAILOVER.max_window_spend_usd:g} / "
             f"{API_FAILOVER.max_window_spend_pct:g}% window cap, ${API_FAILOVER.min_balance_usd:g} min balance) "
             "takes the slice with a `dispatch_warnings` entry."),
            "",
            "| kind | model | plan route(s) | API failover route |",
            "|---|---|---|---|",
            *failover_rows,
        ]
    lead = POLICY.get("lead")
    if lead:
        lines += ["", "## Lead / orchestrator session", "",
                  ("The session that dispatches slices runs on this; a Fable 5.2 lead is allowed "
                   "(`[lead].fable_lead = true`, operator 2026-11-07; set it to false for the 2026-10-23 "
                   "never-a-Fable-lead rule)." if LEAD_FABLE_ALLOWED else
                   "The session that dispatches slices runs on this, not on Fable "
                   "(Fable only through the `fable-deep` sub-agent or a `frontier` slice; `[lead].fable_lead` is false)."),
                  "", "| key | value |", "|---|---|"]
        lines += [f"| lead.{k} | {lead[k]} |" for k in LEAD_ALL_KEYS]
        lines.append(f"| lead.fable_lead | {'true' if LEAD_FABLE_ALLOWED else 'false'} |")
        lines += ["", (f"pipeline lead: {lead['pipeline_model']} at {lead['pipeline_effort']}; "
                       "high for judgment turns (`/effort high`, or the Paseo `--thinking` setting; "
                       "back to the pipeline effort afterwards).")]
    return "\n".join(lines) + "\n"


reload_policy()


# -- quota snapshot + service discovery ----------------------------------

def pool_service(provider: str, family: str | None) -> str | None:
    """Match an explicit quota family; never credit an unrelated provider window."""
    if (provider, family) in {("pi", "codex_api"), ("openai", "openai_api"), ("codex", "codex_api")}:
        return "pi"  # measured OpenAI API credits, never a dispatch service
    for svc in SERVICES:
        if svc.pool == (provider, family):
            return svc.name
    primary = next((s for s in SERVICES if s.name == provider), None)
    if primary and primary.pool is not None:
        return None
    if primary and primary.pool_family is not None:
        if family == primary.pool_family:
            return provider
        # Claude model caps constrain the shared allowance, never add headroom.
        if provider == "claude" and family in SUBLIMIT_FAMILIES:
            return provider
        return None
    # Providers without family metadata retain their single unnamed pool. Once
    # any family is declared, a missing or unclaimed family is unknown.
    if family is None and not any(s.pool and s.pool[0] == provider for s in SERVICES):
        return provider
    return None


AIUSE_CONFIG = Path(os.environ.get("AIUSE_CONFIG", "~/.config/aiuse/config.toml")).expanduser()


def reported_pool_family(provider: str, row: dict[str, Any], parent: dict[str, Any] | None = None) -> str | None:
    """Honor Schema 1.6's explicit Codex subscription ID without funding API models.

    aiuse intentionally leaves the residual subscription family unnamed. Its
    canonical vendor/pool ID identifies that allowance. A parent account may
    identify an unnamed window, but cannot override an explicitly labeled API
    window. Missing IDs and contradictory metadata never create this bridge.
    """
    family = row.get("pool_family")
    if provider != "codex":
        return family
    if "provider" in row and row["provider"] != provider:
        return None
    source = row
    if family is None and "pool_id" not in row and parent is not None:
        if parent.get("pool_family") not in (None, "default"):
            return None
        if "vendor" in row and row["vendor"] != parent.get("vendor"):
            return None
        source = parent
    pool_id, vendor = source.get("pool_id"), source.get("vendor")
    if pool_id == "openai:openai_api" and vendor == "openai" and family in (None, "openai_api"):
        return "codex_api"
    if pool_id == "openai:codex":
        return "default" if vendor == "openai" and family in (None, "default") else None
    if family == "default" and pool_id is not None:
        return None
    return family


def pi_block_state_path() -> Path:
    """Operational failure latches; no credentials or provider error text."""
    return Path(os.environ.get("ADE_PI_DEFAULTS_BLOCKS") or
                "~/.local/state/ade/pi-defaults/blocks.json").expanduser()


def pi_account_providers() -> dict[str, tuple[str, str]]:
    """Physical Pi namespace to (router service, measured account)."""
    return {namespace: (service, account)
            for service, accounts in ((POLICY.get("routing") or {}).get("account_providers") or {}).items()
            if service in PI_ACCOUNT_POOLS
            for account, namespace in accounts.items()}


def pi_acceptance_pool(svc: Service) -> str:
    """Acceptance-file pool key (`config/pi-pool-acceptance.toml`) governing `svc` when it routes via Pi."""
    if svc.acp_agent == "pi":
        return svc.name
    return svc.pool[0] if svc.pool else svc.name


def effective_transport(
    svc: Service, *, kind: str | None = None, prefer_fallback: bool = False,
) -> tuple[str, dict[str, str], str]:
    """Resolve `(agent, models, fallback_warning)` for `svc` from live `paseo provider ls` availability.

    Prefers the primary native provider (`svc.acp_agent`, `svc.models`). Falls back to
    `svc.fallback_agent` / `svc.fallback_models` only when `prefer_fallback` is True (e.g.
    `pi_defaults.choose` inside an existing Pi session) or when `svc.acp_agent` is unavailable in
    `paseo_providers()` and `svc.fallback_agent` is available (returning a dispatch warning).
    """
    if not svc.fallback_agent:
        return svc.acp_agent, svc.models, ""
    fb_models = svc.fallback_models or svc.models
    if prefer_fallback:
        if svc.fallback_agent == "pi" and not svc.pi_auto_fallback:
            return svc.acp_agent, svc.models, ""
        return svc.fallback_agent, fb_models, ""
    avail = paseo_providers()
    if svc.acp_agent in avail:
        return svc.acp_agent, svc.models, ""
    if svc.fallback_agent in avail:
        status_detail = ""
        for row in paseo_provider_rows():
            if row.get("provider") == svc.acp_agent:
                st = row.get("status")
                en = row.get("enabled")
                if en and en != "Enabled":
                    status_detail = f" ({st}, {en.lower()})" if st else f" ({en.lower()})"
                elif st:
                    status_detail = f" (status: {st})"
                break
        spec = fb_models.get(kind, "").split()[0] if kind else ""
        target = f"{svc.fallback_agent}/{spec}" if spec else svc.fallback_agent
        warning = (
            f"native {svc.acp_agent} provider is unavailable{status_detail}; "
            f"falling back to {target}"
        )
        return svc.fallback_agent, fb_models, warning
    return svc.acp_agent, svc.models, ""


def pi_latch_keys() -> set[str]:
    return ({pi_acceptance_pool(s) for s in SERVICES if s.acp_agent == "pi" or s.fallback_agent == "pi"}
            | set(pi_account_providers()) | {"pi"})


def pi_latch_active(record: dict[str, Any]) -> bool:
    try:
        until = datetime.fromisoformat(record["until"])
        return until > datetime.now(UTC)
    except (KeyError, TypeError, ValueError):
        return True  # indefinite legacy latch or unusable expiry


def pi_blocked_services() -> set[str]:
    pi_services = pi_latch_keys()
    try:
        data = json.loads(pi_block_state_path().read_text())
    except FileNotFoundError:
        return set()
    except (OSError, ValueError):
        return pi_services
    if (not isinstance(data, dict) or data.get("schema_version") != 1
            or not isinstance(data.get("blocked"), dict)):
        return pi_services
    return {key for key, record in data["blocked"].items()
            if key in pi_services and (not isinstance(record, dict)
                                       or record.get("reason") not in ("quota", "billing")
                                       or pi_latch_active(record))}


def pi_latch_reason(name: str) -> str | None:
    """Return a non-secret latch reason when `name` is currently latched in `pi_block_state_path()`."""
    if name not in pi_latch_keys():
        return None
    try:
        data = json.loads(pi_block_state_path().read_text())
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return "Pi spend-cap latch state unreadable (failing closed)"
    if (not isinstance(data, dict) or data.get("schema_version") != 1
            or not isinstance(data.get("blocked"), dict)):
        return "Pi spend-cap latch state malformed (failing closed)"
    record = data["blocked"].get(name)
    if record is None:
        return None
    if not isinstance(record, dict):
        return "Pi spend-cap latch active"
    reason = record.get("reason")
    if reason in ("quota", "billing") and not pi_latch_active(record):
        return None
    until = record.get("until")
    detail = f" ({reason}" + (f" until {until}" if isinstance(until, str) and until else "") + ")" if isinstance(reason, str) and reason else ""
    return f"Pi spend-cap latch active{detail}"


def pi_acceptance_path() -> Path:
    """`config/pi-pool-acceptance.toml`, or `$PI_POOL_ACCEPTANCE` (tests, a trial copy)."""
    return Path(os.environ.get("PI_POOL_ACCEPTANCE")
                or Path(__file__).resolve().parent.parent / "config" / "pi-pool-acceptance.toml")


def load_pi_acceptance(path: Path | None = None) -> dict[str, dict[str, Any]]:
    """Return `{pool: {accepted: bool, note: str, accepted_for_roles: list[str]}}` from the Pi pool acceptance file.

    Missing file: {}. Unreadable or malformed: raises (`ValueError`, `tomllib.TOMLDecodeError`, `OSError`).
    `bin/ade_pi_pools.py` reads it through here.
    """
    target = path or pi_acceptance_path()
    try:
        raw = target.read_bytes()
    except FileNotFoundError:
        return {}
    data = tomllib.loads(raw.decode("utf-8"))
    pools = data.get("pools")
    if pools is None:
        return {}
    if not isinstance(pools, dict):
        raise ValueError("pi-pool-acceptance.toml: [pools] must be a table of pool tables")  # noqa: TRY004  (ValueError is the loader's documented error)
    out: dict[str, dict[str, Any]] = {}
    for name, row in pools.items():
        if not isinstance(name, str) or not name.strip():
            raise ValueError("pi-pool-acceptance.toml: pool names must be non-empty strings")
        if not isinstance(row, dict):
            raise ValueError(f"pi-pool-acceptance.toml: pools.{name} must be a table")  # noqa: TRY004  (ValueError is the loader's documented error)
        accepted = row.get("accepted", False)
        if not isinstance(accepted, bool):
            raise ValueError(f"pi-pool-acceptance.toml: pools.{name}.accepted must be a bool")  # noqa: TRY004  (ValueError is the loader's documented error)
        note = row.get("note", "")
        if note is not None and not isinstance(note, str):
            raise ValueError(f"pi-pool-acceptance.toml: pools.{name}.note must be a string")
        raw_roles = row.get("accepted_for_roles", [])
        if not isinstance(raw_roles, list) or any(not isinstance(r, str) or not r.strip() for r in raw_roles):
            raise ValueError(f"pi-pool-acceptance.toml: pools.{name}.accepted_for_roles must be a list of non-empty strings")
        out[name] = {"accepted": accepted, "note": note or "", "accepted_for_roles": list(raw_roles)}
    return out


# Pools that serve open-weights models only (enforced when `[roles.<name>].open_weights_only = true`).
OPEN_WEIGHTS_POOLS: frozenset[str] = frozenset({"go", "clinepass", "zai", "deepseek", "sipb"})


def load_pi_role_policies(path: Path | None = None) -> dict[str, dict[str, Any]]:
    """Return `{role: {allowed_pools: list[str], open_weights_only: bool, note: str}}` from `[roles]` in pi-pool-acceptance.toml."""
    target = path or pi_acceptance_path()
    try:
        raw = target.read_bytes()
    except FileNotFoundError:
        return {}
    data = tomllib.loads(raw.decode("utf-8"))
    roles = data.get("roles")
    if roles is None:
        return {}
    if not isinstance(roles, dict):
        raise ValueError("pi-pool-acceptance.toml: [roles] must be a table of role tables")  # noqa: TRY004
    out: dict[str, dict[str, Any]] = {}
    for name, row in roles.items():
        if not isinstance(name, str) or not name.strip():
            raise ValueError("pi-pool-acceptance.toml: role names must be non-empty strings")
        if not isinstance(row, dict):
            raise ValueError(f"pi-pool-acceptance.toml: roles.{name} must be a table")  # noqa: TRY004
        allowed = row.get("allowed_pools")
        if not isinstance(allowed, list) or not allowed or any(not isinstance(p, str) or not p.strip() for p in allowed):
            raise ValueError(f"pi-pool-acceptance.toml: roles.{name}.allowed_pools must be a non-empty list of strings")
        open_only = row.get("open_weights_only", False)
        if not isinstance(open_only, bool):
            raise ValueError(f"pi-pool-acceptance.toml: roles.{name}.open_weights_only must be a bool")  # noqa: TRY004
        if open_only:
            non_open = [p for p in allowed if p not in OPEN_WEIGHTS_POOLS]
            if non_open:
                raise ValueError(
                    f"pi-pool-acceptance.toml: roles.{name}.allowed_pools contains non-open-weights pool(s) {non_open!r} with open_weights_only=true"
                )
        note = row.get("note", "")
        if note is not None and not isinstance(note, str):
            raise ValueError(f"pi-pool-acceptance.toml: roles.{name}.note must be a string")
        out[name] = {"allowed_pools": list(allowed), "open_weights_only": open_only, "note": note or ""}
    return out


def role_allowed_pools(role: str | None, path: Path | None = None) -> set[str] | None:
    """Return allowed pool names for `role`, None when `role` has no policy, or empty set on unreadable/malformed config (fail closed).

    If `role` is named in any pool's `accepted_for_roles` grant without a matching `[roles.<role>]`
    policy row, fail closed (`set()`) so a typo or deleted role table never silently lifts the role's
    substrate constraint.
    """
    if not role or not isinstance(role, str) or not role.strip():
        return None
    try:
        policies = load_pi_role_policies(path)
        acceptance = load_pi_acceptance(path)
    except (OSError, ValueError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return set()
    row = policies.get(role)
    if row is None:
        if any(role in (meta.get("accepted_for_roles") or ()) for meta in acceptance.values()):
            return set()
        return None
    return set(row["allowed_pools"])


def pi_unaccepted_services(path: Path | None = None, *, role: str | None = None) -> set[str]:
    """Routing Pi services (`agent = "pi"` or `fallback_agent = "pi"`) not accepted for automatic routing
    (globally, or for `role` via `accepted_for_roles`).

    Fail closed: an unreadable or malformed acceptance file leaves every Pi service unaccepted.
    """
    pi = {pi_acceptance_pool(s) for s in SERVICES
          if (s.acp_agent == "pi" or s.fallback_agent == "pi") and not s.retired and not is_never_routed(s.name)}
    try:
        rows = load_pi_acceptance(path)
    except (OSError, ValueError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return pi
    unaccepted: set[str] = set()
    for n in pi:
        row = rows.get(n) or {}
        if row.get("accepted") is True:
            continue
        if role and role in (row.get("accepted_for_roles") or ()):
            continue
        unaccepted.add(n)
    return unaccepted


def is_hermes_lead_provider(name: str) -> bool:
    """Keep the Hermes namespace out of routing even when profiles are discovered live."""
    provider = name.replace("\ufeff", " ").strip().lower()
    return provider == "hermes" or provider.startswith("hermes-")


def is_never_routed(name: str) -> bool:
    """Whether automatic routing excludes the service in every repository."""
    return (is_hermes_lead_provider(name) or is_task_profile(name) or name in OPERATOR_GATED
            or (name in NEVER_ROUTE and name not in REPO_SCOPED))


def candidate_block(svc: Service, quota: dict[str, Any] | None, scope_repo: str | None, *,
                    pi_unaccepted: set[str] | frozenset[str] | None = None,
                    role: str | None = None,
                    role_allowed: set[str] | frozenset[str] | None = None,
                    prefer_fallback: bool = False) -> str | None:
    """Why `svc` may not be handed a slice working in repo `scope_repo` whatever its quota (None when it may), the one predicate
    `route` applies to every candidate, curated or discovered:

    - Per-task MCP provider profiles, which require explicit selection;
    - `[dispatch].operator_gated` (manual only, regardless of repo scope or Pi acceptance);
    - `[roles.<role>].allowed_pools` in `config/pi-pool-acceptance.toml` (when `role` is passed, #1102);
    - `[routing].never_route` (a name the repo scope does not list: never);
    - `[routing.repo_scoped.NAME]` (operator 2026-11-02): only the listed repos, and only while the pool's tightest window
      reads at least `min_headroom`; an unknown repo (`scope_repo` None) or an unmeasured pool is refused (fail closed);
    - a Pi service the operator has not accepted in `config/pi-pool-acceptance.toml` (docs/pi-defaults.md B4).

    `scope_repo` is the repository of the slice's --cwd (`repo_of`), never read from a slice name."""
    if is_task_profile(svc.name) or is_task_profile(svc.acp_agent):
        return f"{svc.name}: per-task MCP provider profile"
    if is_hermes_lead_provider(svc.name) or is_hermes_lead_provider(svc.acp_agent):
        return f"{svc.name}: Hermes is reserved for repo leads"
    if svc.name in OPERATOR_GATED:
        return f"{svc.name}: operator-gated (manual only)"
    if role:
        allowed = role_allowed_pools(role) if role_allowed is None else role_allowed
        if allowed is not None and svc.name not in allowed:
            return f"{svc.name}: outside role {role} allowed pools ({', '.join(sorted(allowed)) or 'none'})"
    scope = REPO_SCOPED.get(svc.name)
    if scope is not None:
        names = ", ".join(sorted(scope.repos))
        if not scope_repo:
            return f"{svc.name}: only for {names} (repo scope, operator 2026-11-02) and the cwd's repository is unknown: refused"
        if scope_repo.lower() not in scope.repos:
            return f"{svc.name}: only for {names} (repo scope, operator 2026-11-02), not {scope_repo}"
        if scope.min_headroom > 0 and not (quota or {}).get(svc.name, {}).get("pi_account_block"):
            left = (quota or {}).get(svc.name, {}).get("remaining")
            if isinstance(left, bool) or not isinstance(left, (int, float)):
                return f"{svc.name}: repo-scope floor {scope.min_headroom:g}% with no reading: refused"
            if left < scope.min_headroom:
                return f"{svc.name}: {left:.0f}% left, under its {scope.min_headroom:g}% repo-scope floor"
    elif svc.name in NEVER_ROUTE:
        return f"{svc.name}: never_route"
    if _is_named_claude_profile(svc.acp_agent):
        if reason := _named_claude_block(svc, (quota or {}).get(svc.name) or {}):
            return reason
    eff_agent, eff_models, _ = effective_transport(svc, prefer_fallback=prefer_fallback)
    if eff_agent == "pi":
        try:
            namespaces = {token.partition("/")[0].lower()
                          for spec in eff_models.values() for token in shlex.split(spec)[:1]}
        except ValueError:
            return f"{svc.name}: malformed Pi model profile"
        if namespaces & OPERATOR_GATED:
            return f"{svc.name}: operator-gated Pi model profile (manual only)"
        excluded_ns = namespaces & set(PI_EXCLUDED_NAMESPACES)
        if excluded_ns:
            return f"{svc.name}: excluded Pi namespace ({', '.join(sorted(excluded_ns))}); use native Paseo provider"
        off = pi_unaccepted_services(role=role) if pi_unaccepted is None else pi_unaccepted
        if pi_acceptance_pool(svc) in off:
            return f"{svc.name}: Pi pool not accepted for automatic routing (config/pi-pool-acceptance.toml)"
        if reason := (quota or {}).get(svc.name, {}).get("pi_account_block"):
            return f"{svc.name}: {reason}"
    return None


def _known_services(quota: dict[str, Any] | None = None) -> tuple[Service, ...]:
    """Live `discover(quota)` services plus any curated `SERVICES` entries `discover` filtered out (e.g. `never_route` parents)."""
    live = list(discover(quota or {}))
    seen = {s.name for s in live}
    missing = [s for s in SERVICES if s.name not in seen]
    return (*live, *missing)


AIUSE_POOL_ID_ALIASES: dict[tuple[str, str], tuple[str, str | None]] = {
    ("google", "gemini"): ("antigravity", "gemini"),
    ("openai", "codex"): ("codex", "default"),
    ("anthropic", "subscription"): ("claude", "default"),
    ("anthropic", "claude_api"): ("omp", "claude"),
    ("opencode", "go"): ("opencode-go", None),
}


def shared_pool_peers(names: set[str] | frozenset[str],
                      services: list[Service] | tuple[Service, ...] | None = None,
                      *, strict: bool = False) -> set[str]:
    """Expand `names` with every `shares_pool` parent and sibling service sharing the same quota pool.

    Accepted spellings: a service name (`antigravity-neon`, `cursor`), a `<service>:<family>` or
    `<provider>:<family>` router pool pair (`antigravity:gemini`, `codex:default`, `claude:default`,
    `cursor:third_party`, `cursor:auto`, or `<service>:default` for single-pool services), a canonical
    `aiuse` `pool_id` (`google:gemini`, `openai:codex`, `anthropic:subscription`, `anthropic:claude_api`,
    `opencode:go`), or an unambiguous single-pool provider/agent name (`antigravity`, `claude`, `codex`, `zai`)."""
    svcs = SERVICES if services is None else tuple(services)
    by_name = {s.name: s for s in svcs}
    if not names:
        return set()
    seed: set[str] = set()
    for raw in sorted(names):
        if raw in by_name:
            seed.add(raw)
            continue
        sep = ":" if ":" in raw else ("/" if "/" in raw else "")
        if sep:
            prov, fam = raw.split(sep, 1)
            prov_norm, fam_norm = AIUSE_POOL_ID_ALIASES.get((prov, fam), (prov, fam))
            matched = [
                s.name for s in svcs
                if (fam_norm is not None and (
                    s.pool == (prov_norm, fam_norm)
                    or (s.name == prov_norm and s.pool_family == fam_norm)
                    or (fam_norm == "default" and s.name == prov_norm and s.pool is None
                        and not s.pool_family and not s.shares_pool)
                ))
                or (fam_norm is None and s.name == prov_norm and s.pool is None
                    and not s.pool_family and not s.shares_pool)
            ]
            if matched:
                seed.update(matched)
                continue
            if strict:
                raise ValueError(f"--exclude-pool: unknown pool {raw!r}")
            seed.add(raw)
            continue
        prov_svcs = [s for s in svcs if not s.retired and ((s.pool and s.pool[0] == raw) or s.acp_agent == raw)]
        prov_roots = {(s.shares_pool or s.name) for s in prov_svcs}
        if len(prov_roots) == 1:
            seed.update(s.name for s in prov_svcs)
            continue
        if strict:
            if len(prov_roots) > 1:
                raise ValueError(
                    f"--exclude-pool: ambiguous provider {raw!r} spans multiple pools "
                    f"({', '.join(sorted(prov_roots))}); name a service or <provider>:<family>"
                )
            raise ValueError(f"--exclude-pool: unknown service or pool {raw!r}")
        seed.add(raw)
    roots = set()
    for n in list(seed):
        svc = by_name.get(n)
        roots.add(svc.shares_pool if svc and svc.shares_pool else n)
    out = set(seed) | {r for r in roots if r in by_name}
    for s in svcs:
        if s.shares_pool and (s.shares_pool in out or s.shares_pool in roots):
            out.add(s.name)
    return out


def operator_disabled(path: Path | None = None) -> set[str]:
    """Services the operator switched off in aiuse's `[disabled_services]`.

    Routing must honour them (2026-10-12: `plan` kept offering copilot and
    cursor, both disabled there, one then reserved for grokbot). Keys are aiuse's
    canonical provider ids, the same names `Service.name` uses.
    """
    import tomllib

    try:
        with (path or AIUSE_CONFIG).open("rb") as fh:
            off = set((tomllib.load(fh).get("disabled_services") or {}).keys())
    except (OSError, tomllib.TOMLDecodeError):
        off = set()
    off |= pi_blocked_services()
    # a service that draws on a disabled provider's pool is off with it (cursor-cloud on cursor)
    return off | {s.name for s in SERVICES if s.shares_pool and s.shares_pool in off}


def _read_snapshot_file() -> tuple[list[Any], float | None]:
    """aiuse's own latest snapshot file as (accounts, age). Never probes; never blocks."""
    path = Path(os.environ.get("AIUSE_SNAPSHOT") or SNAPSHOT)
    if not path.exists():
        if os.environ.get("AIUSE_SNAPSHOT"):
            return [], None
        candidates = sorted(path.parent.glob("20*.json"), reverse=True) if path.parent.is_dir() else []
        if not candidates:
            return [], None
        path = candidates[0]
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return [], None

    collected = data.get("collected_at") or data.get("started_at") or ""
    age = None
    try:
        stamp = datetime.fromisoformat(str(collected))
        age = (datetime.now(UTC) - stamp).total_seconds()
    except (ValueError, TypeError):  # TypeError: a naive timestamp
        age = time.time() - path.stat().st_mtime

    snap = data.get("snapshot", data)
    return list(snap.get("accounts", []) or []), age


def _pct(value: Any) -> float | None:
    """A percentage clamped to [0, 100]; None for anything non-numeric or non-finite
    (NaN and Infinity must never read as headroom)."""
    if value is None or isinstance(value, bool):
        return None
    try:
        x = float(value)
    except (ValueError, TypeError, OverflowError):
        return None
    return min(100.0, max(0.0, x)) if math.isfinite(x) else None


def _clean_age(value: Any) -> float | None:
    """Seconds as a finite, non-negative float, else None (unknown)."""
    if value is None or isinstance(value, bool):
        return None
    try:
        x = float(value)
    except (ValueError, TypeError, OverflowError):
        return None
    return x if math.isfinite(x) and x >= 0 else None


def _merge_caps(a: dict[str, Any] | None, b: dict[str, Any] | None) -> dict[str, Any]:
    """Per-key tighter of two sublimit/window maps (a cap never loosens by merge order). A known reading beats an unknown
    (None) one, as `remaining` does when accounts are folded: an unmeasured account adds no headroom to the pool figure."""
    out = dict(a or {})
    for k, v in (b or {}).items():
        out[k] = _tighter(out.get(k), v) if k in out else v
    return out


def _merge_windows(a: dict[str, Any] | None, b: dict[str, Any] | None) -> dict[str, Any]:
    """Per-window fold of two ACCOUNTS of one pool: the tighter known reading, but a window either account could not
    measure stays None (unlike `_merge_caps`, which `_merge_pool` still uses to fold two sources of one pool). `plenty_remaining` reads one None window as "the gate cannot say every
    window has PLENTY_MIN left", so an unmeasured second account keeps the pool closed instead of the measured one
    opening it while Paseo may launch on the unmeasured one (fail closed on unknown quota, 2026-11-14)."""
    out = dict(a or {})
    for k, v in (b or {}).items():
        out[k] = None if k in out and (out[k] is None or v is None) else (_tighter(out[k], v) if k in out else v)
    return out


def _reset_epoch(text: Any) -> float | None:
    try:
        stamp = datetime.fromisoformat(str(text))
    except (ValueError, TypeError):
        return None
    return (stamp if stamp.tzinfo else stamp.replace(tzinfo=UTC)).timestamp()


def _later_resets(a: dict[str, Any] | None, b: dict[str, Any] | None) -> dict[str, Any]:
    """Per model sublimit the later reset wins: a reading taken before a window rolled over must not hide the new reset
    (an unreadable stamp loses to a readable one)."""
    out: dict[str, Any] = dict(a or {})
    for fam, text in (b or {}).items():
        have = _reset_epoch(out.get(fam)) if fam in out else None
        new = _reset_epoch(text)
        if fam not in out or have is None or (new is not None and new > have):
            out[fam] = text
    return out


UNMEASURED_WINDOW = "(unmeasured)"


def _identity(account: Any, family: Any = None) -> tuple[str | None, Any]:
    """Who a quota reading belongs to: (account, pool family). A blank or non-string account is None (unidentified)."""
    return (account.strip() or None) if isinstance(account, str) else None, family


ORG_FIELDS = ("organization_id", "org_id", "organization", "org")   # none is emitted by aiuse today (checked 2026-11-15)


def _aiuse_identity(row: dict[str, Any], family: Any) -> tuple[str | None, Any]:
    """Identity of an aiuse row. The `account` label (an email) alone is no identity: one email can sit in two
    organizations with separate quotas. A row is identified only when it also names its organization (`ORG_FIELDS`);
    aiuse reports none today, so every aiuse row stays unidentified and folds as another account (fail closed)."""
    acct = _identity(row.get("account"), family)
    org = next((o.strip() for o in (row.get(f) for f in ORG_FIELDS) if isinstance(o, str) and o.strip()), None)
    if acct[0] is None or org is None:
        return None, family
    return (acct[0], org), family


CSWAP_SEQUENCE = Path.home() / ".claude-swap-backup" / "sequence.json"


def _email(value: Any) -> str | None:
    return value.strip().lower() or None if isinstance(value, str) else None


def _live_claude_login() -> str | None:
    """The email of the LIVE default Claude login (`oauthAccount.emailAddress` of `~/.claude.json`;
    `ROUTE_AGENT_CLAUDE_JSON` overrides the path), the identity a Paseo-launched worker runs as. cswap reads the same
    field (`_get_current_identity_triple`). `$CLAUDE_CONFIG_DIR` is ignored on purpose: the daemon launches workers on the
    default login, whatever per-terminal `cswap run N` profile the planner itself runs in. Only that one field is read;
    anything unreadable is None."""
    path = os.environ.get("ROUTE_AGENT_CLAUDE_JSON") or str(Path.home() / ".claude.json")
    try:
        return _email(json.loads(Path(path).read_text())["oauthAccount"]["emailAddress"])
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None


def _cswap_active_email() -> str | None:
    """cswap's record of its active slot's email (`sequence.json`: `activeAccountNumber` and that slot's `email`
    only; `CSWAP_SEQUENCE_JSON` overrides the path), or None. It is a record of the last SWITCH, not the live login."""
    path = Path(os.environ.get("CSWAP_SEQUENCE_JSON") or CSWAP_SEQUENCE)
    try:
        raw = json.loads(path.read_text())
        return _email(raw["accounts"][str(raw["activeAccountNumber"])]["email"])
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None


def active_claude_account() -> str | None:
    """The email (lower-cased) of the Claude account a default `claude` launch uses now, or None when unknown.

    The LIVE login (`_live_claude_login`) is the truth: an in-session `/login` re-points it without a cswap switch, so
    cswap's `sequence.json` record can be stale. The record is only a cross-check: when it names another account than the
    live login the answer is None (unknown, the old fail-closed fold), never either account. No readable live login is
    None as well. `ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT`, when SET, overrides both (fixtures and tests; an empty value means
    unknown; never export it in a long-lived shell, it would outlive the next switch or `/login`). 2026-12-05, two Claude
    accounts."""
    env = os.environ.get("ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT")
    if env is not None:
        return _email(env)
    live = _live_claude_login()
    if live is None:
        return None
    seen = _cswap_active_email()
    return live if seen in (None, live) else None


def _price(value: Any) -> float | None:
    """A plan price in USD: a finite, non-negative number (not a percentage, so never clamped to 100)."""
    return float(value) if type(value) in (int, float) and math.isfinite(value) and value >= 0 else None


def _active_claude_rows(rows: list[Any], active: str | None) -> tuple[list[Any], list[dict[str, Any]]]:
    """Split `aiuse --available` rows into (rows that feed the `claude` pool, other Claude accounts' readings).

    Two Claude subscriptions share one aiuse `pool_id`/family and differ only by `account`; a default `claude` launch runs
    as the LIVE login (`active_claude_account`), so only that account's rows may fund the pool. Another account's row is kept aside as
    information (`other_accounts` on the pool entry), never as headroom: the Pro account's 5-hour window must not read as the
    Max account's quota, nor the reverse. `active` None (unknown) or no row naming an account changes nothing: the
    existing fail-closed fold stays. A row without an `account` is kept (it cannot be shown to be another account)."""
    if active is None:
        return rows, []
    kept: list[Any] = []
    others: list[dict[str, Any]] = []
    for row in rows:
        acct = row.get("account") if isinstance(row, dict) and row.get("provider") == "claude" else None
        if isinstance(acct, str) and acct.strip() and acct.strip().lower() != active:
            if row.get("pool_family") in (None, "default"):
                usable = row.get("usable_now") is not False and row.get("state") != "blocked"
                others.append({"account": acct.strip(),
                               "remaining": _pct(row.get("headroom_percent")) if usable else 0.0,
                               "binding_window": row.get("binding_window"), "usable_now": row.get("usable_now"),
                               "floor_percent": _pct(row.get("floor_percent")),
                               "monthly_price": _price(row.get("monthly_price")),
                               "launchable": False})
            continue
        kept.append(row)
    return kept, others


def _folds_as_accounts(seen: list[tuple[str | None, Any]], who: tuple[str | None, Any]) -> bool:
    """Whether a reading folds into a pool key as ANOTHER account (`_merge_pool(accounts=True)`, fail closed).

    `seen` lists the identities already folded under the key. Only a reading of an identified account and family that is
    the SAME as every one already folded is a repeat of the same quota (known beats unknown); nothing folded yet is no
    merge at all, and an unidentified account (no `account`/`id`, or an aiuse `account` with no organization field: `_aiuse_identity`) cannot be shown to be the same, so it counts as another
    one (rt-01 D1 behaviour, kept)."""
    return bool(seen) and not (who[0] is not None and all(s == who for s in seen))


# per-account metadata an aiuse row attaches to its pool entry (`_providers_from_available`); `_merge_pool` keeps it across a fold
PI_ACCOUNT_POOLS = {"clinepass": "clinepass", "go": "opencode-go"}

ACCOUNT_FIELDS = (
    "pi_account_readings", "account", "floor_percent", "headroom_above_floor_percent",
    "monthly_price", "other_accounts", "balance_usd", "spent_usd", "refill_capacity_usd",
    "exhausted_reason",
)


def _entry_own_age(entry: dict[str, Any]) -> float | None:
    return _clean_age(entry.get("age_s")) if entry.get("age_own") is True else None


def _merge_window_ages(prior_wins: dict[str, Any] | None, prior_age_for: Callable[[str], float | None],
                       entry_wins: dict[str, Any] | None, entry_age_for: Callable[[str], float | None],
                       merged_wins: dict[str, Any]) -> dict[str, float | None]:
    """Per-window own capture age for a merged pool reading: each measured window keeps the own age of the source that
    produced its tighter value (if both produced the exact same value, the fresher known own age applies)."""
    out: dict[str, float | None] = {}
    pw = prior_wins or {}
    ew = entry_wins or {}
    for k, v in merged_wins.items():
        if v is None:
            continue
        p_match = pw.get(k) is not None and pw.get(k) == v
        e_match = ew.get(k) is not None and ew.get(k) == v
        if p_match and e_match:
            known = [a for a in (prior_age_for(k), entry_age_for(k)) if a is not None]
            out[k] = min(known) if known else None
        elif e_match:
            out[k] = entry_age_for(k)
        else:
            out[k] = prior_age_for(k)
    return out


def _win_age_lookup(entry: dict[str, Any]) -> Callable[[str], float | None]:
    ages = entry.get("window_ages")
    fallback = _entry_own_age(entry)
    if isinstance(ages, dict):
        return lambda k: _clean_age(ages[k]) if k in ages else fallback
    return lambda _k: fallback


def _sublimit_age_lookup(entry: dict[str, Any]) -> Callable[[str], float | None]:
    """Per-sublimit own capture age lookup: never borrows parent pool age when sublimit age is absent (Round-4 MEDIUM-6)."""
    ages = entry.get("sublimit_ages")
    if isinstance(ages, dict):
        return lambda k: _clean_age(ages.get(k))
    return lambda _k: None


def _merge_pool(into: dict[str, Any], key: str, entry: dict[str, Any], *, accounts: bool = False) -> None:
    """Fold one pool entry into `into`: the tightest known remaining wins and carries its bind.

    `accounts=False` (several readings of the SAME quota: aiuse + Paseo, a repeated report of one account): windows
    fold with `_merge_caps`, the tighter KNOWN reading. `accounts=True` (two ACCOUNTS of one pool, or readings that
    cannot be shown to be one: `_folds_as_accounts`): windows fold with `_merge_windows`, a window
    either account cannot measure stays None, and when either row's `remaining` is unknown the pool also gets one
    `UNMEASURED_WINDOW` None window, so the measured account cannot open the plenty gate alone while Paseo may launch on
    the unmeasured one (D1 of the PR 698 review, 2026-11-14)."""
    prior = into.get(key)
    if prior is None:
        into[key] = entry
        return
    p_rem, e_rem = prior.get("remaining"), entry.get("remaining")
    take_new = e_rem is not None and (p_rem is None or e_rem < p_rem)
    merged = dict(entry if take_new else prior)
    if accounts:
        merged["windows"] = _merge_windows(prior.get("windows"), entry.get("windows"))
        if p_rem is None or e_rem is None:
            merged["windows"] = {**merged["windows"], UNMEASURED_WINDOW: None}
    else:
        merged["windows"] = _merge_caps(prior.get("windows"), entry.get("windows"))   # per window, the tighter known reading
    merged["window_ages"] = _merge_window_ages(
        prior.get("windows"), _win_age_lookup(prior),
        entry.get("windows"), _win_age_lookup(entry),
        merged["windows"],
    )
    merged["sublimits"] = _merge_caps(prior.get("sublimits"), entry.get("sublimits"))
    merged["sublimit_ages"] = _merge_window_ages(
        prior.get("sublimits"), _sublimit_age_lookup(prior),
        entry.get("sublimits"), _sublimit_age_lookup(entry),
        merged["sublimits"],
    )
    resets = _later_resets(prior.get("sublimit_resets"), entry.get("sublimit_resets"))
    if resets:
        merged["sublimit_resets"] = resets      # when each model sublimit (`fable`) next resets, for the wait message
    merged["remaining"] = e_rem if take_new else p_rem
    # Merge USD balance/spend fields conservatively across sources/accounts: highest spend and lowest balance win.
    p_spent, e_spent = _price(prior.get("spent_usd")), _price(entry.get("spent_usd"))
    if p_spent is not None and e_spent is not None:
        merged["spent_usd"] = max(p_spent, e_spent)
    elif p_spent is not None or e_spent is not None:
        merged["spent_usd"] = p_spent if p_spent is not None else e_spent
    p_bal, e_bal = _price(prior.get("balance_usd")), _price(entry.get("balance_usd"))
    if p_bal is not None and e_bal is not None:
        merged["balance_usd"] = min(p_bal, e_bal)
    elif p_bal is not None or e_bal is not None:
        merged["balance_usd"] = p_bal if p_bal is not None else e_bal
    p_cap, e_cap = _price(prior.get("refill_capacity_usd")), _price(entry.get("refill_capacity_usd"))
    if p_cap is not None and e_cap is not None:
        merged["refill_capacity_usd"] = min(p_cap, e_cap)
    elif p_cap is not None or e_cap is not None:
        merged["refill_capacity_usd"] = p_cap if p_cap is not None else e_cap
    if not merged.get("exhausted_reason"):
        merged["exhausted_reason"] = prior.get("exhausted_reason") or entry.get("exhausted_reason")
    if not accounts:
        # the account metadata (`ACCOUNT_FIELDS`) belongs to the quota, not to whichever reading is tighter: a Paseo reading
        # carries none, so a tighter one must not strip the aiuse row's floor, identity and other accounts (PR 1313 review)
        for field_name in ACCOUNT_FIELDS:
            if merged.get(field_name) is None:
                kept = (prior if take_new else entry).get(field_name)
                if kept is not None:
                    merged[field_name] = kept
    into[key] = merged


def _tighter(a: float | None, b: float | None) -> float | None:
    vals = [v for v in (a, b) if v is not None]
    return min(vals) if vals else None


def _tighten_pi_accounts(info: dict[str, Any], cap: dict[str, Any]) -> None:
    """Apply a reading shared by the pool without conflating individual account quotas."""
    readings = info.get("pi_account_readings")
    if not readings:
        return
    windows = cap.get("windows") or {}
    tightened = {}
    for account, reading in readings.items():
        adjusted = dict(reading)
        if reading.get("remaining") is not None:
            adjusted["remaining"] = _tighter(reading["remaining"], cap.get("remaining"))
        # Preserve unknown windows from either source. A shared reading cannot
        # fill in account-specific data that the collector could not measure.
        adjusted["windows"] = _merge_windows(reading.get("windows"), windows)
        tightened[account] = adjusted
    info["pi_account_readings"] = tightened


def _providers_from_available(rows: list[Any], age: float | None, *, claude_account: str | None = None) -> dict[str, Any]:
    """Fold `aiuse --available --json` rows into per-service pools.

    The row's own top-level fields are the contract (`aiuse schema`): `provider`,
    `pool_family`, `usable_now`, `headroom_percent` (the least applicable headroom),
    `binding_window`, `available_at`, plus 3.8's `reading_expired` and
    `requires_operator_approval`. `windows[]` is optional detail (3.7.2 attaches it): when
    present it fills `windows`, `sublimits` and the bind fields and can only tighten the
    row's `remaining`, never loosen it. Malformed rows raise (the caller falls back)."""
    pools: dict[str, Any] = {}
    rows, other_claude = _active_claude_rows(rows, claude_account or active_claude_account())
    pi_readings: dict[str, dict[str, Any]] = {}
    foreign: list[tuple[str, float]] = []
    errored: set[str] = set()                       # providers with an error row: an account whose quota is unknown
    key_provider: dict[str, str] = {}               # pool key -> the provider whose rows built it
    seen: dict[str, list[tuple[str | None, Any]]] = {}   # pool key -> (account+organization, family) of each non-cap row folded in
    for row in rows:
        name = row.get("provider")
        if not name:
            continue
        if row.get("error"):
            errored.add(name)                       # an error says nothing about the quota; Paseo may still launch on it (D2)
            continue
        family = reported_pool_family(name, row)
        key = pool_service(name, family)
        if key is None:
            continue
        key_provider[key] = name
        row_age = _clean_age(row.get("age_seconds"))
        # the row's age is its OWN reading's only when it carried one and the caller did not mark it copied (age_own False)
        row_age_own = row_age is not None and row.get("age_own") is not False
        if row_age is None:
            row_age = age
        stale = ((row_age is None or row_age > STALE_SOFT)
                 or row.get("reading_expired") is True)
        head = _pct(row.get("headroom_percent"))
        row_reset_passed = _reset_passed(row.get("available_at")) or any(
            _reset_passed(w.get("resets_at")) for w in (row.get("windows") or []) if isinstance(w, dict))
        if row.get("state") == "blocked":
            top: float | None = 0.0
        elif ("usable_now" in row and row["usable_now"] is not True) or head == 0:
            if row_reset_passed:
                # a 0% reading whose window already refilled is stale, not exhausted: re-probe (2026-11-20).
                top = None
                stale = True
            else:
                top = 0.0
        elif stale:
            top = None
        else:
            top = None if head is None else round(head, 1)
        entry: dict[str, Any] = {
            "remaining": top, "windows": {}, "sublimits": {}, "age_s": row_age, "age_own": row_age_own,
            "billing_kind": row.get("billing_kind"),
            "vendor": row.get("vendor"), "pool_id": row.get("pool_id"),
            "transports": row.get("transports"),
            "pace_ratio": None, "resets_at": row.get("available_at"), "window_minutes": None,
            "binding_window": row.get("binding_window"),
            "available_at": row.get("available_at"),
            "requires_operator_approval": row.get("requires_operator_approval"),
            # the account's own price-scaled floor (aiuse json-contract 'Headroom floors'): `quota_nudge` derives its
            # per-account wrap-up lines from it (2026-12-05)
            "account": row.get("account") if isinstance(row.get("account"), str) else None,
            "floor_percent": _pct(row.get("floor_percent")),
            "headroom_above_floor_percent": _pct(row.get("headroom_above_floor_percent")),
            "monthly_price": _price(row.get("monthly_price")),
            "balance_usd": _price(row.get("balance_usd")),
            "spent_usd": _price(row.get("spent_usd")),
            "refill_capacity_usd": (
                _price(row.get("refill_capacity"))
                if str(row.get("refill_capacity_unit") or "").lower() == "usd"
                else None
            ),
        }
        if row.get("binding_window"):
            entry["windows"][row["binding_window"]] = None if top is None else round(top, 1)
        folded: dict[str, Any] = {}
        if row.get("windows"):
            folded = _providers_from_accounts([row], age)
        for fkey, finfo in folded.items():
            if fkey == key:
                entry["windows"].update(finfo.get("windows") or {})
                prev_subs = dict(entry["sublimits"])
                prev_sub_ages = _sublimit_age_lookup(entry)
                entry["sublimits"] = _merge_caps(entry["sublimits"], finfo.get("sublimits"))
                if entry["sublimits"]:
                    entry["sublimit_ages"] = _merge_window_ages(
                        prev_subs, prev_sub_ages,
                        finfo.get("sublimits"), _sublimit_age_lookup(finfo),
                        entry["sublimits"],
                    )
                if finfo.get("sublimit_resets"):
                    entry["sublimit_resets"] = {**(entry.get("sublimit_resets") or {}), **finfo["sublimit_resets"]}
                for k in ("pace_ratio", "resets_at", "window_minutes", "balance_usd",
                          "spent_usd", "refill_capacity_usd", "exhausted_reason"):
                    if finfo.get(k) is not None and entry.get(k) is None:
                        entry[k] = finfo[k]
                if top is None and not stale:
                    entry["remaining"] = finfo.get("remaining")   # row gave no headroom
                elif top is not None:
                    entry["remaining"] = _tighter(top, finfo.get("remaining"))
                elif finfo.get("remaining") == 0.0:
                    entry["remaining"] = 0.0      # a stale row's exhausted window still binds
            elif finfo.get("remaining") is not None:
                # another family's window inside this row: never creates or loosens that pool
                foreign.append((fkey, finfo["remaining"]))
        cap_row = family in SUBLIMIT_FAMILIES and key == name
        if cap_row:
            # a model cap inside the shared pool: bounds that model only (sublimits), and
            # must not drag the whole account down
            cap = _tighter(entry["remaining"], entry["sublimits"].get(family))
            entry = {**entry, "remaining": None, "windows": {},
                     "sublimits": {family: cap},
                     "sublimit_ages": {family: (row_age if row_age_own else None)}}
        for cap in row.get("model_sublimits") or []:
            if name == "claude" and cap.get("pool_family") in SUBLIMIT_FAMILIES:
                value = (0.0 if cap.get("usable_now") is False
                         else _pct(cap.get("headroom_percent")))
                cap_fam = cap["pool_family"]
                cap_age = _clean_age(cap.get("age_seconds"))
                cap_age_own = cap_age is not None and cap.get("age_own") is not False
                # Never borrow parent pool age when a nested sublimit lacks its own verified age_own (Round-4 MEDIUM-6).
                cap_own_age = cap_age if cap_age_own else None
                prev_subs = dict(entry["sublimits"])
                prev_sub_ages = _sublimit_age_lookup(entry)
                entry["sublimits"] = _merge_caps(
                    entry["sublimits"], {cap_fam: value})
                entry["sublimit_ages"] = _merge_window_ages(
                    prev_subs, prev_sub_ages,
                    {cap_fam: value}, lambda _k, _a=cap_own_age: _a,
                    entry["sublimits"],
                )
                if cap.get("available_at"):
                    entry["sublimit_resets"] = {**(entry.get("sublimit_resets") or {}),
                                                cap_fam: cap["available_at"]}
        # a model-cap row is no account (it has no reading of its own); every other row is one, told apart by `account` AND an organization field (`_aiuse_identity`)
        if cap_row:
            _merge_pool(pools, key, entry)
        else:
            who = _aiuse_identity(row, family)
            _merge_pool(pools, key, entry, accounts=_folds_as_accounts(seen.setdefault(key, []), who))
            seen[key].append(who)
            account = entry["account"]
            if (key in PI_ACCOUNT_POOLS.values() and account and not stale
                    and row.get("requires_operator_approval") is not True):
                readings = pi_readings.setdefault(key, {})
                _merge_pool(readings, account, entry)
    for key, readings in pi_readings.items():
        pools[key] = dict(pools[key], pi_account_readings=readings)
    for fkey, rem in foreign:
        cur = pools.get(fkey)
        if cur is not None:
            _tighten_pi_accounts(cur, {"remaining": rem})
            if cur.get("remaining") is not None and rem < cur["remaining"]:
                cur["remaining"] = rem
    if other_claude and "claude" in pools:
        pools["claude"]["other_accounts"] = other_claude      # information only: a default launch cannot use them
    for key, entry in pools.items():
        if key_provider.get(key) in errored:
            # the error row's pool family is unknown, so every pool its provider built stays unknown for the plenty gate
            entry["windows"] = {**entry["windows"], UNMEASURED_WINDOW: None}
            _tighten_pi_accounts(entry, {"windows": {UNMEASURED_WINDOW: None}})
    return pools


def _providers_from_accounts(accounts: list[Any], age: float | None) -> dict[str, Any]:
    """Fold aiuse account rows (snapshot accounts or `--available` rows) into per-service pools."""
    providers: dict[str, Any] = {}
    unmeasured: set[str] = set()                    # providers with an account that lists no applicable window
    n_accounts: dict[str, int] = {}
    key_provider: dict[str, str] = {}               # pool key -> the provider whose accounts built it
    for acct in accounts:
        name = acct.get("provider")
        if not name:
            continue
        n_accounts[name] = n_accounts.get(name, 0) + 1
        if acct.get("error"):
            # a collection or auth error says nothing about the account's quota, and Paseo may still launch on it: it is an
            # unmeasured account, never a skipped one (D2 of the PR 698 review, 2026-11-14)
            unmeasured.add(name)
            continue

        # Account freshness: use account's age_seconds or collected_at
        acct_age = None
        acct_age = _clean_age(acct.get("age_seconds"))
        if acct_age is None and acct.get("collected_at"):
            try:
                acct_stamp = datetime.fromisoformat(str(acct["collected_at"]))
                acct_age = (datetime.now(UTC) - acct_stamp).total_seconds()
            except (ValueError, TypeError):
                pass
        acct_age_own = acct_age is not None         # the account's own stamp; the file's age below is no proof of its reading
        if acct_age is None:
            acct_age = age
        is_old = ((acct_age is not None and acct_age > STALE_SOFT)
                  or acct.get("reading_expired") is True)

        # One account can hold several independent model-family pools; agy's
        # Claude/GPT pool is its own service, so its windows must not drag
        # the Gemini pool's headroom down (or the reverse). Binding-window
        # pace/reset fields ride with the least-remaining window (2026-10-18).
        per_key: dict[str, tuple[Any, dict[str, float | None],
                                 dict[str, float | None], dict[str, Any]]] = {}
        sub_resets: dict[str, dict[str, Any]] = {}      # pool key -> {model sublimit family: its resets_at}
        acct_balance_usd = _price(acct.get("balance_usd"))
        acct_spent_usd = _price(acct.get("spent_usd"))
        key_refill_usd: dict[str, float] = {}
        key_exhausted_reason: dict[str, str] = {}
        for w in acct.get("windows") or []:
            family = reported_pool_family(name, w, acct)
            key = pool_service(name, family)
            if key is None:
                continue
            worst, detail, sublimits, bind = per_key.get(key, (None, {}, {}, {}))
            label = w.get("label") or "?"
            if str(w.get("refill_capacity_unit") or "").lower() == "usd":
                cap_usd = _price(w.get("refill_capacity"))
                if cap_usd is not None:
                    prev_cap = key_refill_usd.get(key)
                    key_refill_usd[key] = cap_usd if prev_cap is None else min(prev_cap, cap_usd)

            state = w.get("state")
            headroom = _pct(w.get("headroom_percent"))
            if w.get("measurement_frozen") is True:
                # a frozen window (flat while acp-run spent the pool, aiuse "not trusted for routing") reads exhausted,
                # as aiuse's own `--available` does (2026-10-31, adversary F3)
                remaining = 0.0
            elif state == "exhausted" or (headroom is not None and headroom == 0):
                # a 0% window whose reset already passed refilled: read unknown, re-probe (2026-11-20).
                if _reset_passed(w.get("resets_at")):
                    remaining = None
                else:
                    remaining = 0.0
                    agent_rep = w.get("agent_reported") if isinstance(w.get("agent_reported"), dict) else {}
                    rep_reason = agent_rep.get("reason")
                    if isinstance(rep_reason, str) and rep_reason.strip() and key not in key_exhausted_reason:
                        key_exhausted_reason[key] = rep_reason.strip()
            elif is_old:
                remaining = None
            else:
                # headroom_percent is the least applicable headroom (a model
                # sublimit's ceiling included); remaining_percent is the
                # window's own share. Prefer the ceiling-aware one.
                remaining = headroom if headroom is not None else _pct(w.get("remaining_percent"))

            rem_val = None if remaining is None else round(float(remaining), 1)
            detail[label] = rem_val
            is_cap = (w.get("quota_scope") == "model_sublimit"
                      and w.get("max_share_of_parent_percent") is not None)
            if (is_cap or family in SUBLIMIT_FAMILIES) and key == name:
                # A model cap inside the shared pool (Claude's `fable`, at most
                # 50% of the weekly): it bounds that model only and must not
                # drag the whole account down. Kept for the model suggestion.
                # Cursor's auto/third-party rows are breakdowns without a cap
                # and stay binding for the service that owns them.
                sublimits[family or label] = rem_val
                if w.get("resets_at"):
                    sub_resets.setdefault(key, {})[family or label] = w["resets_at"]
            elif rem_val is not None and (worst is None or rem_val < worst):
                worst = rem_val
                bind = {
                    "pace_ratio": w.get("pace_ratio"),
                    "resets_at": w.get("resets_at"),
                    "window_minutes": w.get("window_minutes"),
                }
            elif rem_val is None and worst is None and not bind.get("resets_at") and _reset_passed(w.get("resets_at")):
                # keep the passed reset timestamp so `quota_nudge.py --reset` still sees which pool refilled (Carried 83)
                bind = {
                    "pace_ratio": w.get("pace_ratio"),
                    "resets_at": w.get("resets_at"),
                    "window_minutes": w.get("window_minutes"),
                }
            per_key[key] = (worst, detail, sublimits, bind)

        if not per_key:
            # an account that lists no window for any pool of its provider is unmeasured; once a second account of the
            # provider exists the pools get one None window below, so the measured one cannot open them alone
            unmeasured.add(name)
            per_key[name] = (None, {}, {}, {})
        # Shared parent windows can tighten a matched child, never create one.
        for w in acct.get("windows") or []:
            parent = w.get("shared_pool_family")
            key = pool_service(name, w.get("pool_family"))
            if not parent or key not in per_key:
                continue
            parents = [p for p in acct.get("windows") or [] if p.get("pool_family") == parent]
            worst, detail, sublimits, bind = per_key[key]
            if not parents:
                detail[parent] = None  # declared parent is required, never inferred
            for pw in parents:
                rem = _pct(pw.get("headroom_percent"))
                if rem is None:
                    rem = _pct(pw.get("remaining_percent"))
                if pw.get("measurement_frozen") is True:
                    rem = 0.0
                elif pw.get("state") == "exhausted" or (rem is not None and rem == 0):
                    rem = None if _reset_passed(pw.get("resets_at")) else 0.0
                elif is_old:
                    rem = None
                detail[pw.get("label") or parent] = rem
                if rem is not None:
                    worst = _tighter(worst, rem)
            per_key[key] = (worst, detail, sublimits, bind)
        for key, (worst, detail, sublimits, bind) in per_key.items():
            prior = providers.get(key) or {}
            prior_rem = prior.get("remaining")
            acct_worst = worst
            # the age belongs to the entry whose reading `remaining` and the bind fields come from
            entry_age, entry_age_own = acct_age, acct_age_own
            if key in providers and (prior_rem is None) != (acct_worst is None):
                # one account has no usable reading (stale, expired or windowless): keep the pool's oldest age
                # whichever account was folded first, and preserve UNMEASURED_WINDOW: None below so `plenty_remaining`
                # and `claude_quota_state` fail closed across all multi-account mixes (Carried 84).
                ages = [a for a in (prior.get("age_s"), acct_age) if a is not None]
                entry_age = max(ages) if ages else None
                entry_age_own = acct_age_own and prior.get("age_own") is True
            if prior_rem is not None and acct_worst is not None:
                if prior_rem < acct_worst:
                    # several accounts: the tightest wins, keep its bind fields and its age
                    worst = prior_rem
                    bind = {k: prior.get(k) for k in ("pace_ratio", "resets_at",
                                                      "window_minutes")}
                    entry_age, entry_age_own = prior.get("age_s"), prior.get("age_own") is True
                # else keep this account's bind (already set for `worst`)
            elif prior_rem is not None and acct_worst is None:
                worst = prior_rem
                bind = {k: prior.get(k) for k in ("pace_ratio", "resets_at",
                                                  "window_minutes")}
            elif prior_rem is None and acct_worst is None and not bind.get("resets_at") and prior.get("resets_at"):
                bind = {k: prior.get(k) for k in ("pace_ratio", "resets_at",
                                                  "window_minutes")}
            key_provider[key] = name
            merged_windows = _merge_windows(prior.get("windows"), detail)
            if key in providers and (
                prior_rem is None or acct_worst is None
                or any(v is None for v in (prior.get("windows") or {}).values())
                or any(v is None for v in detail.values())
            ):
                # Several accounts of one pool where at least one account/window has no usable reading:
                # mark UNMEASURED_WINDOW: None so `_fold_paseo`'s `_merge_caps` cannot overwrite a
                # named window back to a number and re-open the frontier/plenty gate (Carried 84).
                merged_windows = {**merged_windows, UNMEASURED_WINDOW: None}
            merged_win_ages = (
                _merge_window_ages(
                    prior.get("windows"), _win_age_lookup(prior),
                    detail, lambda _k, _a=(acct_age if acct_age_own else None): _a,
                    merged_windows,
                )
                if key in providers else None
            )
            merged_sublimits = _merge_caps(prior.get("sublimits"), sublimits)
            merged_sub_ages = (
                _merge_window_ages(
                    prior.get("sublimits"), _sublimit_age_lookup(prior),
                    sublimits, lambda _k, _a=(acct_age if acct_age_own else None): _a,
                    merged_sublimits,
                )
                if merged_sublimits else None
            )
            prior_bal, prior_spent, prior_cap = (
                _price(prior.get("balance_usd")),
                _price(prior.get("spent_usd")),
                _price(prior.get("refill_capacity_usd")),
            )
            cur_bal = None if is_old else acct_balance_usd
            cur_spent = None if is_old else acct_spent_usd
            cur_cap = None if is_old else key_refill_usd.get(key)
            merged_bal = min(v for v in (prior_bal, cur_bal) if v is not None) if (prior_bal is not None or cur_bal is not None) else None
            merged_spent = max(v for v in (prior_spent, cur_spent) if v is not None) if (prior_spent is not None or cur_spent is not None) else None
            merged_cap = min(v for v in (prior_cap, cur_cap) if v is not None) if (prior_cap is not None or cur_cap is not None) else None
            merged_ex_reason = prior.get("exhausted_reason") or key_exhausted_reason.get(key)
            providers[key] = {
                "remaining": None if worst is None else round(float(worst), 1),
                # several accounts: every account's windows and model sublimits survive; per window the tighter known
                # reading, a window either account could not measure stays None (`_merge_windows`); sublimits keep
                # known-beats-unknown
                "windows": merged_windows,
                **({"window_ages": merged_win_ages} if merged_win_ages is not None else {}),
                "sublimits": merged_sublimits,
                **({"sublimit_ages": merged_sub_ages} if merged_sub_ages is not None else {}),
                "age_s": entry_age,
                "age_own": entry_age_own,
                "billing_kind": acct.get("billing_kind"),
                "pace_ratio": bind.get("pace_ratio"),
                "resets_at": bind.get("resets_at"),
                "window_minutes": bind.get("window_minutes"),
                **({"balance_usd": merged_bal} if merged_bal is not None else {}),
                **({"spent_usd": merged_spent} if merged_spent is not None else {}),
                **({"refill_capacity_usd": merged_cap} if merged_cap is not None else {}),
                **({"exhausted_reason": merged_ex_reason} if merged_ex_reason else {}),
            }
            resets = _later_resets(prior.get("sublimit_resets"), sub_resets.get(key))
            if resets:
                providers[key]["sublimit_resets"] = resets
    for key, entry in providers.items():
        # Two or more accounts of a provider and one of them lists no window: that account is unmeasured, so its
        # provider's pools stay unknown for the plenty gate (`plenty_remaining`) instead of opening on the other account
        # alone. A single such account needs nothing (its `remaining` is None); the pool keys of a family the other
        # account lacks are not marked.
        if key_provider.get(key) in unmeasured and n_accounts[key_provider[key]] >= 2:
            entry["windows"] = {**entry["windows"], "(no window)": None}
    return providers


class QuotaSource:
    """Where the last load_snapshot() got its pool state (surfaced by plan/show/route)."""
    kind = "snapshot"          # "aiuse" | "canned" | "snapshot" | "paseo" (Paseo usage alone)
    detail = ""
    fallback_reason = ""
    paseo = ""                 # "paseo usage ls --json" (or the canned path) when it was read, else why not
    pools: ClassVar[dict[str, str]] = {}  # service -> "aiuse" | "canned" | "snapshot" | "paseo" | "<aiuse source>+paseo"


def _log(msg: str) -> None:
    print(f"route_agent: {msg}", file=sys.stderr)


def _aiuse_wanted() -> bool:
    """Ask aiuse itself, not the snapshot file, unless something pins the file.

    AIUSE_SNAPSHOT (tests, a replayed snapshot), a patched SNAPSHOT, or
    ROUTE_AGENT_AIUSE=off keep the old file-only read (ROUTE_AGENT_AIUSE_JSON, canned
    output, overrides all three; load_snapshot checks it first)."""
    if os.environ.get("ROUTE_AGENT_AIUSE", "").strip().lower() in ("off", "0", "no", "false"):
        return False
    return not (os.environ.get("AIUSE_SNAPSHOT") or SNAPSHOT != DEFAULT_SNAPSHOT)


AIUSE_MEMO_TTL = 30.0   # seconds a spawn result is reused (a blocking dispatch re-reads at finalize)
_AIUSE_MEMO: dict[tuple[Any, ...], tuple[float, tuple[dict[str, Any] | None, str]]] = {}


def _aged_copy(result: tuple[dict[str, Any] | None, str],
               elapsed: float) -> tuple[dict[str, Any] | None, str]:
    """A memoised result as it reads now: deep copy with `elapsed` added to every age_seconds
    (top level and per row), so staleness keeps advancing. Never mutates the cached object."""
    import copy
    payload, label = result
    if payload is None:
        return result
    out = copy.deepcopy(payload)
    avail_rows = [row for row in out.get("available", []) if isinstance(row, dict)]
    sublimit_rows = [
        cap for row in avail_rows
        if isinstance(row.get("model_sublimits"), list)
        for cap in row["model_sublimits"]
        if isinstance(cap, dict)
    ]
    holders = [out] + avail_rows + sublimit_rows
    for holder in holders:
        age = _clean_age(holder.get("age_seconds"))
        if age is not None:
            holder["age_seconds"] = age + elapsed
    return out, label


def _reset_aiuse_cache() -> None:
    """Forget memoised `aiuse --available --json` results (tests; one spawn per process otherwise)."""
    _AIUSE_MEMO.clear()


def _aiuse_timeout() -> float:
    try:
        t = float(os.environ.get("ROUTE_AGENT_AIUSE_TIMEOUT") or 20)
    except ValueError:
        return 20.0
    return t if math.isfinite(t) and 0 < t <= 60 else 20.0


def _parse_available(raw: bytes, label: str) -> tuple[dict[str, Any] | None, str]:
    try:
        text = raw.decode("utf-8")        # strict: invalid bytes are malformed output
        # --json can follow preamble lines on some builds: start at the first brace
        payload = json.loads(text[text.index("{"):])
    except ValueError:                    # includes UnicodeDecodeError and a missing brace
        return None, f"{label}: malformed JSON"
    if not isinstance(payload, dict) or not isinstance(payload.get("available"), list):
        return None, f"{label}: no `available` array"
    return payload, label


def aiuse_available(bypass_memo: bool = False) -> tuple[dict[str, Any] | None, str]:
    """`aiuse --available --json` as (payload, source label); (None, reason) on any failure.

    Applies aiuse's own read-time overlays (operator credits override, Admin API readings,
    grant expiry) that the snapshot file never carries (2026-10-20, aiuse PRs 38 and 40).
    ROUTE_AGENT_AIUSE_JSON=<path> reads canned output instead (tests) and takes precedence
    over ROUTE_AGENT_AIUSE=off and AIUSE_SNAPSHOT; ROUTE_AGENT_AIUSE_BIN names the binary;
    ROUTE_AGENT_AIUSE_TIMEOUT is in seconds, (0, 60], default 20 (the cache read is well
    under one second). Exit 3 means nothing is usable and still prints the JSON. The
    subprocess result (success or failure) is memoised for AIUSE_MEMO_TTL = 30 s, with elapsed
    seconds added to its ages on reuse (`_reset_aiuse_cache` clears it). `bypass_memo=True` skips the
    memo read and spawns anyway (still storing the result): the admission boundaries that judge a
    reading after a wait pass it (2026-10-25, Codex review of PR 73); every other caller keeps the memo."""
    canned = os.environ.get("ROUTE_AGENT_AIUSE_JSON")
    if canned:
        try:
            raw = Path(canned).read_bytes()
        except OSError as exc:
            return None, f"ROUTE_AGENT_AIUSE_JSON unreadable ({exc.__class__.__name__})"
        return _parse_available(raw, f"ROUTE_AGENT_AIUSE_JSON={canned}")
    exe = os.environ.get("ROUTE_AGENT_AIUSE_BIN") or shutil.which("aiuse")
    if not exe:
        return None, "aiuse not on PATH"
    timeout = _aiuse_timeout()
    key = (exe, timeout)
    hit = None if bypass_memo else _AIUSE_MEMO.get(key)
    if hit is not None:
        elapsed = time.monotonic() - hit[0]
        if 0 <= elapsed < AIUSE_MEMO_TTL:
            return _aged_copy(hit[1], elapsed)
    label = "aiuse --available --json"
    started = time.monotonic()
    try:
        proc = subprocess.run([exe, "--available", "--json"], capture_output=True,
                              timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        result: tuple[dict[str, Any] | None, str] = (
            None, f"{label} timed out after {timeout:g}s")
    except OSError as exc:
        result = (None, f"aiuse could not start ({exc.__class__.__name__})")
    else:
        if proc.returncode not in (0, 3):
            result = (None, f"{label} exited {proc.returncode}")
        else:
            result = _parse_available(proc.stdout, label)
    _AIUSE_MEMO[key] = (started, result)
    return result


def _payload_age(payload: dict[str, Any]) -> float | None:
    age = _clean_age(payload.get("age_seconds"))
    if age is not None:
        return age
    try:
        return _clean_age((datetime.now(UTC) - datetime.fromisoformat(
            str(payload.get("generated_at")))).total_seconds())
    except (ValueError, TypeError):
        return None


def quota_source_info() -> dict[str, Any]:
    """Where the last load_snapshot() read pool state, for plan/show/route output."""
    return {"source": QuotaSource.kind, "detail": QuotaSource.detail,
            "fallback_reason": QuotaSource.fallback_reason or None,
            "paseo": QuotaSource.paseo or None, "pools": dict(QuotaSource.pools)}


# -- Paseo: the provider registry and `paseo usage ls` (slim-down E7, 2026-11-07) ------------------------

PASEO_MEMO_TTL = 30.0          # seconds a `paseo usage ls` result is reused, like the aiuse spawn
PASEO_LOADING_RETRIES = 2      # `provider ls` rows still `loading`: re-read this many times ...
PASEO_LOADING_WAIT = 3.0       # ... this many seconds apart (6 s in all), then absent
_PASEO_USAGE_MEMO: dict[tuple[Any, ...], tuple[float, tuple[list[Any] | None, str]]] = {}
_PROVIDER_MODELS: dict[str, list[str] | None] = {}
_PROVIDER_THINKING: dict[str, dict[str, tuple[str, ...]]] = {}
_PROVIDER_ROWS: list[list[dict[str, Any]]] = []       # one `provider ls` result per process (empty: not read yet)


def _paseo_wanted() -> bool:
    return os.environ.get("ROUTE_AGENT_PASEO", "").strip().lower() not in ("off", "0", "no", "false")


def _paseo_timeout() -> float:
    try:
        t = float(os.environ.get("ROUTE_AGENT_PASEO_TIMEOUT") or 15)
    except ValueError:
        return 15.0
    return t if math.isfinite(t) and 0 < t <= 60 else 15.0


def _reset_paseo_cache() -> None:
    """Forget memoised Paseo reads (tests; each process reads at most once per TTL otherwise)."""
    _PASEO_USAGE_MEMO.clear()
    _PROVIDER_MODELS.clear()
    _PROVIDER_THINKING.clear()
    _PROVIDER_ROWS.clear()
    _PASEO_LS_MEMO.clear()
    _PASEO_LIVE_LS_MEMO.clear()
    MODEL_RESOLUTIONS.clear()


def _paseo_json(args: list[str], *, env_override: dict[str, str] | None = None) -> tuple[Any, str]:
    """`paseo ARGS --json` parsed, or (None, why). Never raises; bounded by ROUTE_AGENT_PASEO_TIMEOUT (default 15 s)."""
    label = "paseo " + " ".join(args) + " --json"
    if not _paseo_wanted():
        return None, "ROUTE_AGENT_PASEO=off"
    exe = os.environ.get("ROUTE_AGENT_PASEO_BIN") or shutil.which("paseo")
    if not exe:
        return None, "paseo not on PATH"
    timeout = _paseo_timeout()
    sub_env = {**os.environ, **env_override} if env_override else None
    try:
        proc = subprocess.run([exe, *args, "--json"], env=sub_env, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return None, f"{label} timed out after {timeout:g}s"
    except OSError as exc:
        return None, f"paseo could not start ({exc.__class__.__name__})"
    if proc.returncode != 0:
        return None, f"{label} exited {proc.returncode}"
    try:
        return json.loads(proc.stdout.decode("utf-8")), label
    except ValueError:
        return None, f"{label}: malformed JSON"


def paseo_provider_rows() -> list[dict[str, Any]]:
    """`paseo provider ls --json` rows ([] when Paseo cannot be read), read once per process (`_reset_paseo_cache` forgets
    it). A row whose `status` is still `loading` (the daemon just started) is re-read PASEO_LOADING_RETRIES times,
    PASEO_LOADING_WAIT seconds apart; a row loading after that is dropped with a note on stderr (absent, never available)."""
    if not _PROVIDER_ROWS:
        _PROVIDER_ROWS.append(_read_provider_rows())
    return list(_PROVIDER_ROWS[0])


def _read_provider_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for attempt in range(PASEO_LOADING_RETRIES + 1):
        data, why = _paseo_json(["provider", "ls"])
        if not isinstance(data, list):
            if data is not None:
                _log(f"{why}: not a JSON array; no Paseo providers")
            return []
        rows = [r for r in data if isinstance(r, dict) and isinstance(r.get("provider"), str) and r["provider"]]
        if not any(r.get("status") == "loading" for r in rows) or attempt == PASEO_LOADING_RETRIES:
            break
        time.sleep(PASEO_LOADING_WAIT)
    loading = sorted(r["provider"] for r in rows if r.get("status") == "loading")
    if loading:
        _log(f"paseo provider ls: still loading after {PASEO_LOADING_RETRIES * PASEO_LOADING_WAIT:g}s, "
             f"treated as absent: {', '.join(loading)}")
    return [r for r in rows if r.get("status") != "loading"]


def paseo_providers() -> set[str]:
    """The Paseo providers this machine can dispatch to now: enabled ("Enabled") and `available`."""
    return {r["provider"] for r in paseo_provider_rows()
            if r.get("enabled") == "Enabled" and r.get("status") == "available"}


def _pi_agent_dir() -> Path:
    return Path(os.environ.get("PI_CODING_AGENT_DIR") or Path.home() / ".pi" / "agent")


def pi_refreshed_namespaces() -> set[str]:
    """Provider namespaces Pi keeps a refreshed catalog for: the top-level keys of Pi's `models-store.json`
    (`pi update models` and Pi's print-mode start refresh it). Empty when the file cannot be read."""
    try:
        data = json.loads((_pi_agent_dir() / "models-store.json").read_text())
    except (OSError, ValueError):
        return set()
    return {str(k) for k, v in data.items() if isinstance(v, dict)} if isinstance(data, dict) else set()


def pi_catalog_models() -> list[str] | None:
    """`provider/id` of every model `pi --list-models` shows (Pi's own current catalog, authenticated providers only),
    or None when Pi cannot say. ROUTE_AGENT_PASEO=off disables it with the Paseo reads; ROUTE_AGENT_PI_BIN names the binary."""
    if not _paseo_wanted():
        return None
    exe = os.environ.get("ROUTE_AGENT_PI_BIN") or shutil.which("pi")
    if not exe:
        return None
    try:
        # A neutral cwd: Pi loads project-local config and extensions from the directory it starts in.
        proc = subprocess.run([exe, "--list-models"], capture_output=True, text=True, timeout=_paseo_timeout(),
                              stdin=subprocess.DEVNULL, check=False, cwd=os.path.expanduser("~"))
    except (subprocess.TimeoutExpired, OSError):
        return None
    rows = [ln.split() for ln in proc.stdout.splitlines()]
    if proc.returncode != 0 or not rows or rows[0][:2] != ["provider", "model"]:
        return None
    return [f"{r[0]}/{r[1]}" for r in rows[1:] if len(r) >= 2]


def _pi_models(paseo_ids: list[str] | None) -> list[str] | None:
    """Paseo's Pi model list corrected by Pi's own catalog (2026-11-10: Paseo kept listing antigravity/gemini-3.1-pro, gone
    from Pi's catalog, and omitted antigravity/gemini-4-argon, which Pi runs). Where Pi keeps a refreshed catalog for a
    namespace (a `models-store.json` key: antigravity, openai, ...), `pi --list-models` replaces Paseo's entries for it; a
    namespace the extensions supply live (cursor: Paseo lists ~260 while Pi's static list has 15) stays as Paseo lists it.
    Pi unreadable: Paseo's list unchanged. Paseo unreadable: Pi's own list."""
    pi_ids = pi_catalog_models()
    if pi_ids is None:
        return paseo_ids
    if paseo_ids is None:
        return pi_ids                       # Paseo cannot say: Pi's static list (no live cursor models) beats nothing
    refreshed = pi_refreshed_namespaces()
    return ([m for m in paseo_ids if m.partition("/")[0] not in refreshed]
            + [m for m in pi_ids if m.partition("/")[0] in refreshed])


# operator 2026-11-21: no antigravity/* model through Pi; operator 2026-12-21: no xai-oauth/* (pi Grok) through Pi; use native Paseo providers
PI_EXCLUDED_NAMESPACES = ("antigravity", "xai-oauth")


def pi_excluded(model: str) -> bool:
    """Does `model` (`<namespace>/<id> ...`) sit in a namespace Pi must not route? Case-insensitive on the namespace."""
    namespace = model.partition("/")[0].lower()
    return namespace in PI_EXCLUDED_NAMESPACES or namespace in OPERATOR_GATED


def _routable_pi_models(ids: list[str] | None) -> list[str] | None:
    """Pi's catalog for automatic routing, excluding all reserved model namespaces."""
    if ids is None:
        return None
    return [m for m in ids if not pi_excluded(m)]


def provider_models(provider: str) -> list[str] | None:
    """Model ids `paseo provider models <provider> --json` lists, or None when Paseo cannot say. Cached per process.
    The Pi provider's list is corrected by Pi's own catalog (`_pi_models`): Paseo's copy goes stale.
    Also caches `thinkingOptionIds` per model id for `provider_thinking_options`."""
    if provider not in _PROVIDER_MODELS:
        data, _ = _paseo_json(["provider", "models", provider])
        parsed = _family.parse_catalog(data)
        ids: list[str] | None = parsed[0] if parsed is not None else None
        thinking: dict[str, tuple[str, ...]] = parsed[1] if parsed is not None else {}
        if provider == "pi":
            ids = _routable_pi_models(_pi_models(ids))
            allowed = set(ids or ())
            thinking = {m: opts for m, opts in thinking.items() if m in allowed}
        _PROVIDER_MODELS[provider] = ids
        _PROVIDER_THINKING[provider] = thinking
    return _PROVIDER_MODELS[provider]


def provider_thinking_options(provider: str) -> dict[str, tuple[str, ...]]:
    """`{model_id: (thinking_option_ids...)}` from `paseo provider models <provider> --json` (cached with `provider_models`)."""
    provider_models(provider)
    return dict(_PROVIDER_THINKING.get(provider) or {})


MODEL_RESOLUTIONS: dict[tuple[str, str], _family.Resolution] = {}   # (provider, family) -> resolved this process


def family_catalog_info(provider: str) -> tuple[list[str] | None, dict[str, tuple[str, ...]]]:
    """`(ids, thinking_options)` a model family resolves against: `ROUTE_AGENT_MODEL_CATALOG_JSON=<path>` (a JSON object
    mapping provider to a list of id strings and/or `{id, thinkingOptionIds}` dicts; tests, wins over ROUTE_AGENT_PASEO=off)
    or `provider_models` + `provider_thinking_options`. `(None, {})` when the catalog cannot be read."""
    canned = os.environ.get("ROUTE_AGENT_MODEL_CATALOG_JSON")
    if canned:
        try:
            raw = json.loads(Path(canned).read_text()).get(provider)
        except (OSError, ValueError, AttributeError):
            return None, {}
        parsed = _family.parse_catalog(raw)
        return parsed if parsed is not None else (None, {})
    ids = provider_models(provider)
    return ids, (dict(_PROVIDER_THINKING.get(provider) or {}) if ids is not None else {})


def family_catalog(provider: str) -> list[str] | None:
    """The ids a model family resolves against: `ROUTE_AGENT_MODEL_CATALOG_JSON=<path>` (a JSON object {provider: [ids]};
    tests, wins over ROUTE_AGENT_PASEO=off) or `provider_models`. None when the catalog cannot be read."""
    return family_catalog_info(provider)[0]


def _spec_effort(spec: str) -> str | None:
    """Extract the effort level after `--effort` in a model spec (`<model> [--effort L]`), or None."""
    toks = spec.split()
    if "--effort" in toks:
        idx = toks.index("--effort")
        if idx + 1 < len(toks):
            return toks[idx + 1]
    return None


def model_holds() -> dict[str, _family.Hold]:
    """`[routing.model_holds]`: per-family hold {model, until, reason}; empty (the default) means no hold anywhere."""
    return _family.parse_holds((POLICY.get("routing") or {}).get("model_holds"))


def resolve_family(provider: str, family: str, *, effort: str | None = None) -> _family.Resolution:
    """The newest catalog id of `family` for `provider` (operator 2026-11-21: newest version always, no eval gate), once per
    process. A readable catalog's newest id is recorded in state so a change is reported (`route_agent.py models`);
    an unreadable one falls back to the last recorded id and says so. When `effort` is given and the resolved model
    declares non-empty `thinkingOptionIds` that omit `effort`, the returned resolution carries a warning note."""
    key = (provider, family)
    ids, thinking = family_catalog_info(provider)
    if key not in MODEL_RESOLUTIONS:
        last_mid, last_think = _family.last_entry(provider, family)
        res = _family.resolve(family, ids, holds=model_holds(), last=last_mid,
                              thinking_options=thinking, last_thinking=last_think)
        if res.newest:
            _family.record(provider, family, res.newest, thinking=res.newest_thinking)
        MODEL_RESOLUTIONS[key] = res
    base = MODEL_RESOLUTIONS[key]
    if effort:
        warn = _family.check_effort(base.model, effort, thinking)
        if warn and warn not in base.note:
            note = f"{base.note}; {warn}" if base.note else warn
            return replace(base, note=note)
    return base


def resolve_spec(provider: str, spec: str) -> tuple[str, _family.Resolution | None]:
    """`spec` ("<model> [--effort L]") with a family in the model slot replaced by its newest id; (spec, None) for a literal id.
    When a legacy `-<effort>` family suffix is mapped onto a base id via catalog `thinkingOptionIds` and no explicit `--effort`
    is already present, appends `--effort <thinking>` so `Choice.dispatch` emits `--thinking <thinking>`."""
    parts = spec.split(None, 1)
    if not parts or not _family.is_family(parts[0]):
        return spec, None
    effort = _spec_effort(spec)
    res = resolve_family(provider, parts[0], effort=effort)
    tail = parts[1:]
    if res.thinking and effort is None:
        tail = [*tail, "--effort", res.thinking]
    return " ".join([res.model, *tail]), res


def paseo_usage(bypass_memo: bool = False) -> tuple[list[Any] | None, str]:
    """`paseo usage ls --json` as (rows, source label); (None, why) on any failure. ROUTE_AGENT_PASEO_USAGE_JSON=<path> reads
    canned output instead (tests; it wins over ROUTE_AGENT_PASEO=off). Memoised for PASEO_MEMO_TTL; `bypass_memo` skips it."""
    canned = os.environ.get("ROUTE_AGENT_PASEO_USAGE_JSON")
    if canned:
        try:
            data = json.loads(Path(canned).read_text())
        except (OSError, ValueError) as exc:
            return None, f"ROUTE_AGENT_PASEO_USAGE_JSON unreadable ({exc.__class__.__name__})"
        return (data, f"ROUTE_AGENT_PASEO_USAGE_JSON={canned}") if isinstance(data, list) else (
            None, "ROUTE_AGENT_PASEO_USAGE_JSON: not a JSON array")
    key = (os.environ.get("ROUTE_AGENT_PASEO_BIN") or shutil.which("paseo"), _paseo_timeout(), _paseo_wanted())
    hit = None if bypass_memo else _PASEO_USAGE_MEMO.get(key)
    if hit is not None and 0 <= time.monotonic() - hit[0] < PASEO_MEMO_TTL:
        return hit[1]
    data, why = _paseo_json(["usage", "ls"])
    result: tuple[list[Any] | None, str] = (data, why) if isinstance(data, list) else (
        None, why if data is None else f"{why}: not a JSON array")
    _PASEO_USAGE_MEMO[key] = (time.monotonic(), result)
    return result


# Paseo usage `sourceId` -> routing service, where the two names differ (opencode's Paseo source is the Go pool).
PASEO_USAGE_SERVICE = {"opencode": "opencode-go"}


def _usage_service(source: str) -> str:
    base = source.split(":", 1)[0]
    return PASEO_USAGE_SERVICE.get(base) or ALIASES.get(base, base)


def usage_from_paseo(rows: list[Any], now: datetime | None = None) -> dict[str, Any]:
    """Fold `paseo usage ls --json` rows into per-service pools, keyed by each row's `sourceId`.

    A report whose `status` is `available` gives `windows` ({label: percent left}, from `remainingPct`, else
    100 - `usedPct`), `balances` (percent of `limit` left, labelled by unit), `remaining` (the tightest), and the
    binding window's `resetsAt`; a window naming a SUBLIMIT_FAMILIES model (Claude's Fable) is a cap of that model, not
    a window of the pool. A report older than STALE_SOFT (`fetchedAt`) keeps only an exhausted window. Any other status,
    or a row without a report, is UNKNOWN: `remaining` None and `unknown` saying why, never a pass. `icon` (inline SVG)
    and `loginErrors` are dropped.

    Reports of one service are told apart by the row's `id` (`claude:<account>`; `sourceId` is only the provider): a
    repeat of the same `id` re-reads one account (known beats unknown, `_merge_caps`), a different or missing `id` is
    ANOTHER account, folded as one (`_merge_pool(accounts=True)`: the tighter figure, and a report that cannot be read
    leaves an unmeasured window so the measured account cannot open the plenty gate alone, the D1 rule of `--available`)."""
    now = now or datetime.now(UTC)
    out: dict[str, Any] = {}
    seen: dict[str, list[tuple[str | None, Any]]] = {}      # service key -> the account `id` of each report folded in
    for row in rows:
        if not isinstance(row, dict):
            continue
        source = row.get("sourceId") or row.get("id")
        if not isinstance(source, str) or not source:
            continue
        key = _usage_service(source)
        who = _identity(row.get("id"))
        # Paseo's native Claude and Codex reports are each provider's subscription
        # default pool and currently omit family metadata (Claude verified 2026-11-12;
        # Codex verified 2026-11-28). Normalize only those sources; other providers
        # and explicit families stay fail-closed.
        family = row.get("pool_family")
        if key in ("claude", "codex") and family is None:
            family = "default"
        scoped = any((svc.name == key and (svc.pool_family or svc.pool))
                     or (svc.pool and svc.pool[0] == key) for svc in SERVICES)
        if scoped:
            if family in SUBLIMIT_FAMILIES:
                continue  # a standalone model cap cannot fund shared quota
            key = pool_service(key, family)
            if key is None:
                continue
        report = row.get("report") if isinstance(row.get("report"), dict) else {}
        try:
            fetched = datetime.fromisoformat(str(row.get("fetchedAt")).replace("Z", "+00:00"))  # noqa: FURB162  (keeps the exact Z handling for malformed input)
            fetched = fetched if fetched.tzinfo else fetched.replace(tzinfo=UTC)
            age = _clean_age((now - fetched).total_seconds())
        except (ValueError, TypeError):
            age = None
        status = report.get("status")
        entry: dict[str, Any] = {"remaining": None, "windows": {}, "sublimits": {}, "pace_ratio": None,
                                 "resets_at": None, "window_minutes": None, "age_s": age, "age_own": age is not None, "source": "paseo",
                                 "plan": report.get("planLabel")}
        if status != "available":
            problem = report.get("problem") if isinstance(report.get("problem"), dict) else {}
            entry["unknown"] = (f"paseo usage {source}: report {status or 'missing'}"
                                + (f" ({problem.get('kind')})" if problem.get("kind") else ""))
            _note_unknown(out, seen, key, who, entry)
            continue
        windows, balances = report.get("windows") or [], report.get("balances") or []
        if not isinstance(windows, list) or not isinstance(balances, list):
            # a malformed report measures nothing: this pool reads as Paseo "not read", never a pass
            entry["unknown"] = f"paseo usage {source}: not read (windows or balances is not a list)"
            _note_unknown(out, seen, key, who, entry)
            continue
        stale = age is None or age > STALE_SOFT
        worst: float | None = None
        for i, w in enumerate(windows):
            if not isinstance(w, dict):
                continue
            label = str(w.get("label") or w.get("id") or f"window {i + 1}")
            rem = _pct(w.get("remainingPct"))
            if rem is None and _pct(w.get("usedPct")) is not None:
                rem = 100.0 - _pct(w.get("usedPct"))
            if rem is not None and stale and rem > 0:
                rem = None                          # a stale report measures nothing but an exhausted window
            rem = None if rem is None else round(rem, 1)
            family = next((f for f in SUBLIMIT_FAMILIES if f in label.lower()), None)
            if family:
                entry["sublimits"][family] = _tighter(entry["sublimits"].get(family), rem)
                entry.setdefault("sublimit_ages", {})[family] = age if entry["age_own"] else None
                if w.get("resetsAt"):
                    entry.setdefault("sublimit_resets", {})[family] = w["resetsAt"]
                continue
            entry["windows"][label] = rem
            if rem is not None and (worst is None or rem < worst):
                worst, entry["resets_at"] = rem, w.get("resetsAt")
        for b in balances:
            if not isinstance(b, dict):
                continue
            try:
                left, limit = float(b.get("remaining")), float(b.get("limit"))
            except (TypeError, ValueError):
                continue
            if not (math.isfinite(left) and math.isfinite(limit)) or limit <= 0:
                continue
            rem = _pct(100.0 * left / limit)
            if rem is not None and stale and rem > 0:
                rem = None
            label = f"{b.get('unit') or 'balance'} balance"
            entry["windows"][label] = None if rem is None else round(rem, 1)
            if not stale and str(b.get("unit") or "").strip().lower() in ("usd", "dollars", "$"):
                bal_val = round(max(0.0, left), 2)
                cap_val = round(limit, 2)
                spent_val = round(max(0.0, limit - left), 2)
                prev_bal = _price(entry.get("balance_usd"))
                prev_cap = _price(entry.get("refill_capacity_usd"))
                prev_spent = _price(entry.get("spent_usd"))
                entry["balance_usd"] = bal_val if prev_bal is None else min(prev_bal, bal_val)
                entry["refill_capacity_usd"] = cap_val if prev_cap is None else min(prev_cap, cap_val)
                entry["spent_usd"] = spent_val if prev_spent is None else max(prev_spent, spent_val)
            if rem is not None and (worst is None or rem < worst):
                worst, entry["resets_at"] = rem, b.get("resetsAt")
        entry["remaining"] = None if worst is None else round(worst, 1)
        prior = out.get(key)
        another = _folds_as_accounts(seen.setdefault(key, []), who)
        if prior is not None and prior.get("unknown"):
            out[key] = entry                        # one available report of an account beats an unknown one of it
            if another:                             # ...but another account's unknown report keeps the pool closed
                out[key]["windows"] = {**entry["windows"], UNMEASURED_WINDOW: None}
        else:
            _merge_pool(out, key, entry, accounts=another)
        seen[key].append(who)
    return out


def _note_unknown(out: dict[str, Any], seen: dict[str, list[tuple[str | None, Any]]], key: str,
                  who: tuple[str | None, Any], entry: dict[str, Any]) -> None:
    """A Paseo report that cannot be read (`entry` carries `unknown`): it stands alone for a service nothing else read, and
    never loosens or replaces a reading. When the reading beside it is ANOTHER account's, that account is unmeasured, so
    the pool gets one `UNMEASURED_WINDOW` None window (the plenty gate stays closed) instead of the report being dropped."""
    prior = out.get(key)
    if prior is None:
        out[key] = entry
    elif _folds_as_accounts(seen.setdefault(key, []), who):
        prior["windows"] = {**(prior.get("windows") or {}), UNMEASURED_WINDOW: None}
    seen.setdefault(key, []).append(who)


def _fold_paseo(providers: dict[str, Any], paseo: dict[str, Any]) -> None:
    """Merge Paseo's pools into the aiuse reading in place (`_merge_pool`: the tightest known reading wins). An unknown
    Paseo report never loosens or replaces a reading: it is recorded as `paseo_unknown` beside it, or stands alone (as
    unknown) for a pool aiuse does not know."""
    for key, entry in paseo.items():
        prior = providers.get(key)
        if entry.get("remaining") is None and not entry.get("sublimits"):
            if prior is None:
                providers[key] = entry
                QuotaSource.pools[key] = "paseo"
            else:
                prior["paseo_unknown"] = entry.get("unknown") or "paseo usage: no window reading"
                if UNMEASURED_WINDOW in (entry.get("windows") or {}):
                    # Paseo read several accounts and one could not be measured: that holds for the aiuse reading too
                    prior["windows"] = {**(prior.get("windows") or {}), UNMEASURED_WINDOW: None}
                    _tighten_pi_accounts(prior, {"windows": {UNMEASURED_WINDOW: None}})
            continue
        if prior is None or prior.get("unknown"):
            providers[key] = {k: v for k, v in entry.items() if k != "unknown"}
            QuotaSource.pools[key] = "paseo"
            continue
        _merge_pool(providers, key, entry)
        _tighten_pi_accounts(providers[key], entry)
        QuotaSource.pools[key] = f"{QuotaSource.pools.get(key) or QuotaSource.kind}+paseo"


def _apply_unavailable_quota(providers: dict[str, Any], unavailable: Any, age: float) -> None:
    """Retain explicitly exhausted readings omitted from aiuse's available list."""
    if not isinstance(unavailable, list):
        return
    for row in unavailable:
        if not isinstance(row, dict) or _pct(row.get("headroom_percent")) != 0:
            continue
        row_age = _clean_age(row.get("age_seconds")) if "age_seconds" in row else age
        if (row_age is None or row_age > STALE_SOFT or row.get("reading_expired") is True
                or _reset_passed(row.get("available_at"))):
            continue
        provider, account = row.get("provider"), row.get("account")
        if (row.get("pool_id") == "openai:openai_api" and row.get("pool_family") == "openai_api"
                and provider in ("codex", "pi", "openai") and row.get("vendor") in (None, "openai")):
            providers["pi"] = dict(providers.get("pi") or {}, remaining=0.0, age_s=row_age)
        elif provider in PI_ACCOUNT_POOLS.values() and isinstance(account, str) and account:
            pool = providers.setdefault(provider, {})
            readings = pool.setdefault("pi_account_readings", {})
            readings[account] = dict(readings.get(account) or {}, remaining=0.0, age_s=row_age)


def _apply_excluded(providers: dict[str, Any], excluded: Any) -> None:
    """Pools the operator ruled out (`excluded[]`) read 0% left, even with no snapshot row.

    Same conditions as the absent-pool rule (the caller applies it only for a valid, fresh
    payload), and the merge only tightens. An invalid excluded row is ignored rather than a
    fallback trigger: `excluded` is advisory, and one bad entry must not discard a good
    `available` list. An excluded sublimit family (`fable`) caps that model only."""
    if not isinstance(excluded, list):
        return
    for row in excluded:
        if not (isinstance(row, dict) and isinstance(row.get("provider"), str)
                and row["provider"] and isinstance(row.get("pool_family"), (str, type(None)))):
            continue
        name = row["provider"]
        family = reported_pool_family(name, row)
        key = pool_service(name, family)
        if key is None:
            continue
        prior = providers.get(key) or {"windows": {}, "sublimits": {}, "remaining": None}
        entry = dict(prior, excluded=True, reason=row.get("reason"))
        if family in SUBLIMIT_FAMILIES and key == name:
            entry["sublimits"] = _merge_caps(prior.get("sublimits"), {family: 0.0})
        else:
            entry["remaining"] = _tighter(prior.get("remaining"), 0.0)
        providers[key] = entry


_AGENT_AGE_RE = re.compile(r"^\s*(\d+)\s+(second|minute|hour|day|week|month|year)s?\s+ago\s*$")
_AGENT_AGE_UNIT_S = {"second": 1, "minute": 60, "hour": 3600, "day": 86400, "week": 7 * 86400,
                     "month": 30 * 86400, "year": 365 * 86400}
_PASEO_LS_MEMO: list[tuple[float, tuple[list[Any] | None, str]]] = []
_PASEO_LIVE_LS_MEMO: list[tuple[float, tuple[list[Any] | None, str]]] = []


def _agent_age_floor_s(created: Any) -> float:
    """The smallest age in seconds `paseo ls`'s relative `created` ("11 minutes ago") can mean; 0 when it is not that
    shape ("just now", missing): an unreadable age counts as brand new, the cautious side."""
    m = _AGENT_AGE_RE.match(created) if isinstance(created, str) else None
    return float(int(m.group(1)) * _AGENT_AGE_UNIT_S[m.group(2)]) if m else 0.0


def paseo_agent_rows(
    *, include_archived: bool = True, bypass_memo: bool = False, allow_canned: bool = True,
    pin_production_home: bool = False,
) -> tuple[list[Any] | None, str]:
    """`paseo ls [-a] -g --json` rows (`include_archived=True` includes archived agents: a slice that already finished spent
    quota too), memoised for PASEO_MEMO_TTL. ROUTE_AGENT_PASEO_LS_JSON=<path> reads canned output instead when `allow_canned`
    is True (tests; wins over ROUTE_AGENT_PASEO=off). Frontier census sets `allow_canned` only when ADE_FRONTIER_RESERVATIONS
    is explicitly isolated away from the production ledger, and sets `pin_production_home=True` on the production ledger
    so subprocesses always receive the exact canonical `~/.paseo` path."""
    canned = os.environ.get("ROUTE_AGENT_PASEO_LS_JSON")
    if canned:
        if not allow_canned:
            return None, (
                "ROUTE_AGENT_PASEO_LS_JSON cannot substitute for the live Paseo census against the production frontier ledger "
                "(unset ROUTE_AGENT_PASEO_LS_JSON, or set ADE_FRONTIER_RESERVATIONS to an isolated test path)"
            )
        try:
            data = json.loads(Path(canned).read_bytes())
        except (OSError, ValueError) as exc:
            return None, f"ROUTE_AGENT_PASEO_LS_JSON unreadable ({exc.__class__.__name__})"
        return (data, "canned") if isinstance(data, list) else (None, "ROUTE_AGENT_PASEO_LS_JSON: not a JSON array")
    memo = _PASEO_LS_MEMO if include_archived else _PASEO_LIVE_LS_MEMO
    if not bypass_memo and memo and 0 <= time.monotonic() - memo[0][0] < PASEO_MEMO_TTL:
        return memo[0][1]
    cmd = ["ls", "-a", "-g"] if include_archived else ["ls", "--background", "-g"]
    if pin_production_home:
        data, why = _paseo_json(cmd, env_override={"PASEO_HOME": _ledger.canonical_production_paseo_home()})
    else:
        data, why = _paseo_json(cmd)
    result: tuple[list[Any] | None, str] = (data, why) if isinstance(data, list) else (
        None, why if data is None else f"{why}: not a JSON array")
    memo[:] = [(time.monotonic(), result)]
    return result


def _read_live_paseo_rows(*, bypass_memo: bool = False) -> tuple[list[Any] | None, str]:
    """Read live (non-archived) Paseo agent rows via `paseo_agent_rows`. Pins production frontier ledger to the exact
    canonical `~/.paseo` daemon (Round-6 MEDIUM-1) and refuses ROUTE_AGENT_PASEO_LS_JSON on the production ledger.
    Falls back to 0-arg call when tests patch `paseo_agent_rows` with a simple callable."""
    prod_err = _ledger.production_daemon_error()
    if prod_err is not None:
        return None, prod_err
    allow_canned = _ledger.is_isolated_ledger()
    try:
        return paseo_agent_rows(
            include_archived=False, bypass_memo=bypass_memo, allow_canned=allow_canned,
            pin_production_home=not allow_canned,
        )
    except TypeError:
        return paseo_agent_rows()


def _read_all_paseo_rows(*, bypass_memo: bool = False) -> tuple[list[Any] | None, str]:
    """Read ALL Paseo agent rows (live, background, and archived) for launch recovery verification, pinning the
    production frontier ledger to the exact canonical `~/.paseo` daemon (Round-6 MEDIUM-1)."""
    prod_err = _ledger.production_daemon_error()
    if prod_err is not None:
        return None, prod_err
    allow_canned = _ledger.is_isolated_ledger()
    try:
        return paseo_agent_rows(
            include_archived=True, bypass_memo=bypass_memo, allow_canned=allow_canned,
            pin_production_home=not allow_canned,
        )
    except TypeError:
        return paseo_agent_rows()


def _tag_paseo_rows(rows: list[Any], server_id: str) -> list[Any]:
    return [
        {**item, "serverId": item.get("serverId") or server_id} if isinstance(item, dict) else item
        for item in rows
    ]


def _local_paseo_server_id() -> str | None:
    if _ledger.production_daemon_error() is not None:
        return None
    pin_env = {"PASEO_HOME": _ledger.canonical_production_paseo_home()} if not _ledger.is_isolated_ledger() else None
    st_data, _ = _paseo_json(["status"], env_override=pin_env)
    if isinstance(st_data, dict) and isinstance(st_data.get("serverId"), str) and st_data["serverId"].strip():
        return st_data["serverId"].strip()
    return None


def _read_remote_paseo_rows(server_id: str, *, include_archived: bool = False) -> tuple[list[Any] | None, str]:
    """Read Paseo agent rows from a specific `server_id` (local if matching local daemon, else paired peer via
    `paseo host ls --json`). Pins production frontier ledger calls to the exact canonical `~/.paseo` daemon
    (Round-6 MEDIUM-1 / Round-9 MEDIUM-1) and fails closed (`(None, reason)`) whenever `server_id` is offline,
    unpaired, or unreadable (CRITICAL-2 / docs/fleet-load-distribution.md §VIII)."""
    prod_err = _ledger.production_daemon_error()
    if prod_err is not None:
        return None, prod_err
    pin_env = {"PASEO_HOME": _ledger.canonical_production_paseo_home()} if not _ledger.is_isolated_ledger() else None
    st_data, st_why = _paseo_json(["status"], env_override=pin_env)
    if isinstance(st_data, dict) and st_data.get("serverId") == server_id:
        local_rows, local_why = (
            _read_all_paseo_rows(bypass_memo=True)
            if include_archived
            else _read_live_paseo_rows(bypass_memo=True)
        )
        if local_rows is None:
            return None, local_why
        return _tag_paseo_rows(local_rows, server_id), local_why
    hosts_data, hosts_why = _paseo_json(["host", "ls"], env_override=pin_env)
    if not isinstance(hosts_data, list):
        return None, f"cannot list paired Paseo hosts to verify target_server_id {server_id!r} ({hosts_why})"
    peer = next((h for h in hosts_data if isinstance(h, dict) and h.get("serverId") == server_id), None)
    if peer is None:
        return None, f"target_server_id {server_id!r} is not paired in local Paseo host list (failing closed)"
    if peer.get("status") != "online":
        return None, f"target_server_id {server_id!r} is not online (status={peer.get('status')!r}; failing closed)"
    target_url = peer.get("targetDescription")
    if not isinstance(target_url, str) or not target_url:
        return None, f"target_server_id {server_id!r} has no targetDescription endpoint (failing closed)"
    cmd = ["--host", target_url, "ls", "-a", "-g"] if include_archived else ["--host", target_url, "ls", "--background", "-g"]
    rows, why = _paseo_json(cmd, env_override=pin_env)
    if not isinstance(rows, list):
        return None, f"remote Paseo census on {server_id!r} failed ({why}; failing closed)"
    return _tag_paseo_rows(rows, server_id), "remote-paseo"


def _validate_archived_and_status(row: dict[str, Any]) -> tuple[bool, str | None]:
    """Validate `archived`, `archivedAt`, and `status` types BEFORE excluding a census row.

    Returns `(is_live, error)`. Any invalid type or malformed `archivedAt` timestamp returns `(False, error)` so callers
    fail closed instead of silently excluding a malformed entry."""
    raw_arch = row.get("archived")
    if raw_arch is not None and not isinstance(raw_arch, bool):
        return False, f"paseo ls row has non-boolean archived field ({type(raw_arch).__name__})"
    raw_arch_at = row.get("archivedAt")
    archived_by_ts = False
    if raw_arch_at is not None:
        if not isinstance(raw_arch_at, str) or not raw_arch_at.strip():
            return False, "paseo ls row has malformed archivedAt field"
        try:
            ts = datetime.fromisoformat(raw_arch_at.strip().replace("Z", "+00:00"))
        except ValueError:
            return False, f"paseo ls row has unparseable archivedAt timestamp ({raw_arch_at!r})"
        if ts.tzinfo is None:
            return False, f"paseo ls row has timezone-naive archivedAt timestamp ({raw_arch_at!r})"
        archived_by_ts = True
    raw_status = row.get("status")
    if not isinstance(raw_status, str) or not raw_status.strip():
        return False, "paseo ls row has missing or non-string status field"
    if raw_arch is True or archived_by_ts:
        return False, None
    if raw_status.strip().lower() in ("closed", "error"):
        return False, None
    return True, None


def _is_live_agent(row: dict[str, Any]) -> bool:
    """True when a Paseo agent row is live (valid non-archived and status not closed/error)."""
    live, err = _validate_archived_and_status(row)
    return live and err is None


_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_ACTIVITY_FIELDS = ("lastActivityAt", "updatedAt", "lastUserMessageAt", "last_activity_at", "updated_at")


def _row_uses_provider(row: dict[str, Any], provider: str) -> bool:
    """True when a Paseo agent row can spend `provider`: a segment of `provider` (`antigravity/..`,
    `pi/antigravity/..`), or Pi's `pi/ade/auto` dynamic router when checking `antigravity` (Carried 101a)."""
    raw = str(row.get("provider") or "").strip()
    parts = [p for p in raw.split("/") if p]
    if provider in parts:
        return True
    if provider == "antigravity" and (
        (len(parts) >= 3 and parts[0] == "pi" and parts[1] == "ade"
         and (parts[2] == "auto" or parts[2].startswith(("auto:", "auto-"))))
        or (parts == ["pi"] and str(row.get("model") or "").strip().startswith("ade/auto"))
    ):
        return True
    return False


def _parse_activity_age_s(value: Any, *, now: datetime) -> float:
    """Age in seconds of an activity timestamp (ISO-8601 or relative string); 0.0 when unparseable or future (cautious)."""
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return 0.0
        if _AGENT_AGE_RE.match(s):
            return _agent_age_floor_s(s)
        try:
            stamp = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                return 0.0
            age = (now - stamp.astimezone(UTC)).total_seconds()
            return max(0.0, age) if math.isfinite(age) else 0.0
        except (ValueError, TypeError):
            return 0.0
    return 0.0


def _paseo_agent_state_record(agent_id: Any) -> dict[str, Any] | None:
    """Read Paseo's on-disk agent metadata (`$PASEO_HOME/agents/*/<id>.json`) for lastActivityAt/updatedAt."""
    import stat

    if not isinstance(agent_id, str) or not _AGENT_ID_RE.fullmatch(agent_id):
        return None
    if os.environ.get("ROUTE_AGENT_PASEO_LS_JSON") and not os.environ.get("PASEO_HOME"):
        return None
    raw_home = os.environ.get("PASEO_HOME")
    agents_dir = (_ledger.resolve_paseo_home(raw_home) if raw_home else Path.home() / ".paseo") / "agents"
    if not agents_dir.is_dir() or agents_dir.is_symlink():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    for p in sorted(agents_dir.glob(f"*/{agent_id}.json")):
        if p.parent.is_symlink() or p.is_symlink():
            return None
        try:
            fd = os.open(p, flags)
            with os.fdopen(fd, "rb") as fh:
                st = os.fstat(fh.fileno())
                max_bytes = 2 * 1024 * 1024
                if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                    return None
                raw = fh.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    return None
                data = json.loads(raw)
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None
    return None


def _agent_activity_age_s(row: dict[str, Any], *, now: datetime) -> float | None:
    """Smallest (most recent) known activity age in seconds for a Paseo agent row, or None when unavailable.

    Checks activity timestamps on the row itself first, then Paseo's local agent state file. Any present but
    unparseable field reads as 0.0 (fail closed: treat as just active)."""
    ages: list[float] = []
    for key in _ACTIVITY_FIELDS:
        if key in row and row[key] is not None:
            ages.append(_parse_activity_age_s(row[key], now=now))
    if ages:
        return min(ages)
    rec = _paseo_agent_state_record(row.get("id"))
    if rec is None:
        return None
    for key in _ACTIVITY_FIELDS:
        if key in rec and rec[key] is not None:
            ages.append(_parse_activity_age_s(rec[key], now=now))
    return min(ages) if ages else None


def _provider_busy_since(provider: str, age_s: float) -> bool:
    """Is any Paseo agent on `provider` (a segment of its `provider` path: `antigravity/..`, `pi/antigravity/..`,
    plus `pi/ade/auto` for `antigravity`) live, created within `age_s`, or active/re-tasked since the reading?
    True when the list cannot be read, or when an idle agent has no readable activity timestamp (fail closed, Carried 101).
    `created` has only coarse relative units, so it is judged by its smallest possible age (a possible dispatch counts)."""
    rows, _ = paseo_agent_rows()
    if rows is None:
        return True
    now = datetime.now(UTC)
    for row in rows:
        if not isinstance(row, dict):
            return True
        if not _row_uses_provider(row, provider):
            continue
        status = row.get("status")
        if status not in ("closed", "idle") or _agent_age_floor_s(row.get("created")) <= age_s:
            return True
        act_age = _agent_activity_age_s(row, now=now)
        if act_age is not None and act_age <= age_s:
            return True
        if status == "idle" and act_age is None:
            return True
    return False


def _reusable_stale_row(row: dict[str, Any]) -> bool:
    """May a row aiuse blamed in `stale_pools` keep its own reading (see STALE_REUSE_MAX_AGE)?

    Only a usable row of a STALE_REUSE_PROVIDERS provider with no `error`, no blocked `state` and no `reading_expired`,
    a clean own age within STALE_REUSE_MAX_AGE, an explicit headroom of at least STALE_REUSE_MIN_LEFT, and no agent on
    the provider live or created since the reading. Anything else stays unknown (fail closed)."""
    age, head = _clean_age(row.get("age_seconds")), _pct(row.get("headroom_percent"))
    return (row.get("provider") in STALE_REUSE_PROVIDERS and not row.get("error") and row.get("state") != "blocked"
            and row.get("usable_now") is True and row.get("reading_expired") is not True
            and age is not None and age <= STALE_REUSE_MAX_AGE
            and head is not None and head >= STALE_REUSE_MIN_LEFT
            and not _provider_busy_since(str(row["provider"]), age))


def _stale_pool_rows(payload: dict[str, Any], p_age: float | None) -> list[dict[str, Any]] | None:
    """The available rows a `fresh: false` payload blames, or None if attribution is unsafe.

    aiuse's top-level `fresh` is false when ANY usable entry is past its own pool's fresh limit (antigravity
    ships at 600 s and is queried at most every 15 min, so it is stale a third of the time); `stale_pools`
    names those entries, a subset of `available`. A hint without an account covers its whole provider and
    family. A named account must match exactly one row in that family, and every sibling must be identified.
    Invalid or ambiguous hints and snapshots outside STALE_SOFT make the whole payload stale."""
    stale, avail = payload.get("stale_pools"), payload.get("available")
    if (payload.get("fresh") is not False or not isinstance(stale, list) or not stale
            or not isinstance(avail, list) or p_age is None or p_age > STALE_SOFT
            or not all(isinstance(e, dict) and isinstance(e.get("provider"), str) and e["provider"]
                       and "pool_family" in e and isinstance(e["pool_family"], (str, type(None)))
                       for e in stale)):
        return None
    by_pool: dict[tuple[str, str | None], list[dict[str, Any]]] = {}
    for row in avail:
        if (not isinstance(row, dict) or not isinstance(row.get("provider"), str)
                or not isinstance(row.get("pool_family"), (str, type(None)))):
            return None                  # load_snapshot's own "invalid row" fallback decides
        by_pool.setdefault((row["provider"], row.get("pool_family")), []).append(row)
    blamed: list[dict[str, Any]] = []
    for hint in stale:
        rows = by_pool.get((hint["provider"], hint["pool_family"]))
        if not rows:
            return None
        if hint.get("account") is not None:
            account = _email(hint["account"])
            accounts = [_email(row.get("account")) for row in rows]
            if account is None or None in accounts or accounts.count(account) != 1:
                return None
            rows = [rows[accounts.index(account)]]
        blamed.extend(rows)
    return blamed


def _configured_claude_accounts() -> dict[str, Any]:
    """Exact account bindings only for dedicated, independent configured services."""
    try:
        from ade_claude_account import load_accounts

        accounts = load_accounts()
    except (ImportError, OSError, ValueError):
        return {}
    return {
        acct.paseo_provider: acct for acct in accounts
        if (svc := BY_NAME.get(acct.paseo_provider)) is not None
        and svc.acp_agent == acct.paseo_provider and not svc.retired
        and svc.pool is None and not svc.shares_pool and svc.billing == "subscription"
    }


def _is_named_claude_profile(provider: str) -> bool:
    return provider == "claude-mit" or provider in _claude_account_profiles()


def _named_claude_binding_block(acct: Any, *, provider_meta: dict[str, dict[str, Any]] | None = None) -> str | None:
    """Verify the local account and exact native provider binding before routing or admission."""
    from ade_claude_account import status_row

    provider = acct.paseo_provider
    if any(os.environ.get(key) for key in ("PASEO_HOST", "PASEO_DAEMON_URL", "PASEO_TARGET")):
        return f"{provider}: local Claude account binding requires the default Paseo daemon target"
    active = active_claude_account()
    if active is None or active == acct.email:
        return f"{provider}: cannot confirm separate default and named Claude accounts"
    entries = _provider_metadata(provider_meta)
    entry = entries.get(provider)
    catalog_keys = {"label", "models", "additionalModels"}
    if (not isinstance(entry, dict) or entry.get("extends") != "claude"
            or entry.get("env") != {"CLAUDE_CONFIG_DIR": acct.config_dir}
            or entry.keys() - catalog_keys - {"extends", "env"}):
        return f"{provider}: Paseo profile does not prove the configured Claude account binding"
    parent = entries.get("claude", {})
    # A profile inherits its parent's launch command and environment. Permit
    # catalog customizations, but require the native Claude launch and auth.
    if parent.keys() - catalog_keys - {"env"} or parent.get("env", {}) != {}:
        return f"{provider}: base Claude provider overrides the inherited launch or environment"
    raw_home = os.environ.get("PASEO_HOME")
    paseo_home = _ledger.resolve_paseo_home(raw_home) if raw_home else Path.home() / ".paseo"
    if status_row(acct, paseo_config=paseo_home / "config.json").get("ready") is not True:
        return f"{provider}: profile is not ready (ade-claude-account status {acct.id})"
    return None


def _named_claude_block(svc: Service, info: dict[str, Any]) -> str | None:
    """Require the separate login and a fresh, canonical reading for this account."""
    acct = _configured_claude_accounts().get(svc.name)
    if acct is None:
        return f"{svc.name}: no dedicated Claude account binding"
    age = _clean_age(info.get("age_s"))
    windows = info.get("windows")
    if (info.get("account") != acct.email or info.get("vendor") != "anthropic"
            or info.get("pool_id") != "anthropic:subscription" or info.get("age_own") is not True
            or age is None or age > STALE_SOFT or _pct(info.get("remaining")) is None
            or not isinstance(windows, dict) or not windows or any(_pct(value) is None for value in windows.values())):
        return f"{svc.name}: no fresh account-matched Claude subscription reading"
    if acct.paseo_provider not in paseo_providers():
        return f"{svc.name}: named profile is not available in the local Paseo provider catalog"
    return _named_claude_binding_block(acct)


def _partition_claude_accounts(rows: list[Any], active: str | None, profiles: dict[str, Any]) -> tuple[list[Any], dict[str, list[Any]]]:
    """Split authenticated, account-keyed aiuse subscription rows from the default feed."""
    by_email = {acct.email: service for service, acct in profiles.items() if acct.email != active}
    ordinary: list[Any] = []
    named: dict[str, list[Any]] = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("provider") != "claude":
            ordinary.append(row)
            continue
        service = by_email.get(_email(row.get("account")))
        if service is None:
            ordinary.append(row)
            continue
        # A positively identified non-default account cannot contribute to the
        # default pool. It funds its own service only with the canonical ID.
        if active is not None and row.get("vendor") == "anthropic" and row.get("pool_id") == "anthropic:subscription":
            named.setdefault(service, []).append(row)
    return ordinary, named


def _profile_quota(rows: dict[str, list[Any]], profiles: dict[str, Any], age: float | None, *,
                   available: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for service, account_rows in rows.items():
        account = profiles[service].email
        folded = (_providers_from_available(account_rows, age, claude_account=account)
                  if available else _providers_from_accounts(account_rows, age))
        if "claude" in folded:
            out[service] = dict(folded["claude"], account=account, vendor="anthropic", pool_id="anthropic:subscription")
    return out


def load_snapshot(bypass_memo: bool = False) -> tuple[dict[str, Any], float | None]:
    """Pool state per service: `aiuse --available --json`, else the snapshot file.

    Never probes live (the `--available` form reads aiuse's cache, well under a second).
    `--available` lists only usable pools, so a pool the snapshot file knows that is
    missing from a fresh payload is exhausted, excluded or hidden: it reads 0% left rather
    than unknown. Fields 3.8 adds (`expires_at`, `burn_before_reset`, `reading_expired`,
    `source`) are tolerated when absent; the row's own `resets_at` and windows carry them.
    `bypass_memo=True` makes the aiuse read skip its 30 s memo (see aiuse_available)."""
    QuotaSource.kind, QuotaSource.detail, QuotaSource.fallback_reason = "snapshot", "", ""
    QuotaSource.paseo, QuotaSource.pools = "", {}
    accounts, age = _read_snapshot_file()
    profiles = _configured_claude_accounts()
    active = active_claude_account() if profiles else None
    accounts, named_accounts = _partition_claude_accounts(accounts, active, profiles)
    providers = _providers_from_accounts(accounts, age)
    for profile in profiles:
        providers.pop(profile, None)  # Named quota can come only from canonical Claude account rows.
    providers.update(_profile_quota(named_accounts, profiles, age, available=False))
    canned = bool(os.environ.get("ROUTE_AGENT_AIUSE_JSON"))
    if canned or _aiuse_wanted():
        payload, label = aiuse_available(bypass_memo)
        fresh: dict[str, Any] | None = None
        p_age: float | None = None
        marked_stale = False
        if payload is not None:
            p_age = _payload_age(payload)
            # the contract's own staleness signal: `fresh` present and not True means stale
            marked_stale = payload.get("fresh") is not None and payload.get("fresh") is not True
            stale_rows: set[int] = set()
            if marked_stale:
                blamed = _stale_pool_rows(payload, p_age)
                if blamed is not None:
                    # `stale_pools` names the rows: only those read as stale, the rest use their own age
                    stale_rows, marked_stale = {id(row) for row in blamed}, False
                    pools = {f"{row['provider']}/{row['pool_family']}" if row.get("pool_family")
                             else row["provider"] for row in blamed}
                    label = (f"{label} (payload fresh={payload.get('fresh')!r}: stale_pools names "
                             + ", ".join(sorted(pools))
                             + "; stale rows read unknown unless their own reading is reused)")
                else:
                    label = f"{label} (payload fresh={payload.get('fresh')!r}: read as stale)"
                    if p_age is None or p_age <= STALE_SOFT:
                        p_age = STALE_SOFT + 1
            if not all(isinstance(row, dict) and isinstance(row.get("provider"), str)
                       and row["provider"] and isinstance(row.get("pool_family"), (str, type(None)))
                       for row in payload["available"]):
                label = f"{label}: invalid row"
            else:
                try:
                    # a row without a usable age is stale, never fresh
                    reusable = {id(row) for row in payload["available"]
                                if id(row) in stale_rows and _reusable_stale_row(row)}
                    rejected_rows = stale_rows - reusable
                    rows = [dict(row, age_seconds=(
                        STALE_HARD + 1 if marked_stale or id(row) in rejected_rows
                        else _clean_age(row.get("age_seconds"))
                        if _clean_age(row.get("age_seconds")) is not None
                        else (p_age if p_age is not None and not stale_rows else STALE_HARD + 1)),
                        # only a row's own reading age proves when ITS pool was read: the payload age and the stale clamps are copies
                        age_own=(not marked_stale and _clean_age(row.get("age_seconds")) is not None
                                 and id(row) not in rejected_rows))
                        for row in payload["available"]]
                    ordinary, named = _partition_claude_accounts(rows, active, profiles)
                    # Preserve informational other-account rows when the default
                    # login can be identified. Otherwise exclude known named rows.
                    fresh = _providers_from_available(rows if active is not None else ordinary, p_age, claude_account=active)
                    for profile in profiles:
                        fresh.pop(profile, None)
                    fresh.update(_profile_quota(named, profiles, p_age, available=True))
                    kept = sorted({f"{r_['provider']}/{r_['pool_family']}" if r_.get("pool_family") else r_["provider"]
                                   for r_ in payload["available"] if id(r_) in reusable})
                    if kept:
                        label += (f"; reused reading kept for {', '.join(kept)} (age <= {STALE_REUSE_MAX_AGE // 60} min, "
                                  f">= {STALE_REUSE_MIN_LEFT:g}% left, no agent on it since)")
                except (ValueError, TypeError, AttributeError, OverflowError):
                    label = f"{label}: unparseable rows"
        if canned:
            _log(f"quota from canned ROUTE_AGENT_AIUSE_JSON={os.environ['ROUTE_AGENT_AIUSE_JSON']}"
                 " (overrides ROUTE_AGENT_AIUSE=off and AIUSE_SNAPSHOT)")
        if fresh is None:
            QuotaSource.fallback_reason = label
            _log(f"{label}; using the snapshot file {SNAPSHOT}")
        else:
            QuotaSource.kind = "canned" if canned else "aiuse"
            QuotaSource.detail = label
            if p_age is not None and p_age <= STALE_SOFT:
                for key, info in providers.items():
                    if key not in fresh:
                        providers[key] = dict(info, remaining=0.0,
                                              absent_from_available=True)
            providers.update(fresh)
            if p_age is not None and p_age <= STALE_SOFT:
                _apply_unavailable_quota(providers, payload.get("unavailable"), p_age)
                excluded = payload.get("excluded")
                if isinstance(excluded, list):
                    ordinary, named = _partition_claude_accounts(excluded, active, profiles)
                    _apply_excluded(providers, ordinary)
                    for service, rows in named.items():
                        alias = {"claude": providers[service]} if service in providers else {}
                        _apply_excluded(alias, rows)
                        if "claude" in alias:
                            providers[service] = alias["claude"]
            age = p_age if p_age is not None else age
    else:
        QuotaSource.detail = str(os.environ.get("AIUSE_SNAPSHOT") or SNAPSHOT)
    if age is not None and age > STALE_HARD:
        providers = {}                      # a dead collector: aiuse measures nothing (Paseo may still)
    QuotaSource.pools = {k: QuotaSource.kind for k in providers}
    rows, plabel = paseo_usage(bypass_memo)
    if rows is None:
        QuotaSource.paseo = f"not read: {plabel}"
    else:
        QuotaSource.paseo = plabel
        try:
            # A known other-account display label can exclude a default-source
            # report. It cannot approve a profile or supply named-pool quota.
            other_labels = {acct.email for acct in profiles.values() if acct.email != active}
            default_reports = [
                row for row in rows
                if not (isinstance(row, dict) and row.get("sourceId") == "claude"
                        and isinstance(row.get("account"), dict)
                        and _email(row["account"].get("label")) in other_labels)
            ]
            paseo = {key: info for key, info in usage_from_paseo(default_reports).items()
                     if not _is_named_claude_profile(key)}
        except (TypeError, ValueError, AttributeError, OverflowError) as exc:   # belt and braces: the usage path never raises
            QuotaSource.paseo, paseo = f"not read: {plabel}: unparseable ({exc.__class__.__name__})", {}
        if paseo and not providers:
            ages = [a for a in (e.get("age_s") for e in paseo.values() if e.get("remaining") is not None)
                    if a is not None]
            if ages:
                QuotaSource.kind, age = "paseo", max(ages)
        _fold_paseo(providers, paseo)
    for svc in SERVICES:
        if svc.shares_pool and svc.name not in providers and svc.shares_pool in providers:
            providers[svc.name] = dict(providers[svc.shares_pool])
            QuotaSource.pools[svc.name] = QuotaSource.pools.get(svc.shares_pool, QuotaSource.kind)
    return providers, age


def claude_quota_state(now: datetime | None = None) -> dict[str, Any]:
    """The Claude pool's reading for the frontier allowance (ade_gates.read_guard_state, judged_guard_block): the merged
    snapshot's `claude` entry as {checked_at, source, remaining (plenty_remaining: None if any account/window is unmeasured —
    Carried 84), fable_left (the Fable sublimit), windows, unknown}. `checked_at` is now minus that pool's own reading age
    (else the snapshot's age); `unknown` says why there is no reading (nothing reports claude, or only a Paseo report that is
    not `available`): the gate fails closed on it, on a reading older than 30 minutes and on a missing window percentage."""
    now = now or datetime.now(UTC)
    saved = (QuotaSource.kind, QuotaSource.detail, QuotaSource.fallback_reason, QuotaSource.paseo, QuotaSource.pools)
    try:
        quota, age = load_snapshot()
        source, fallback = QuotaSource.pools.get("claude"), QuotaSource.fallback_reason
    finally:        # a caller's quota_source_info() describes its own load, not this one
        (QuotaSource.kind, QuotaSource.detail, QuotaSource.fallback_reason, QuotaSource.paseo,
         QuotaSource.pools) = saved
    info = quota.get("claude")
    if not isinstance(info, dict):
        return {"checked_at": None, "source": None, "remaining": None, "fable_left": None, "windows": {},
                "unknown": "no Claude reading from aiuse or paseo usage" + (f" ({fallback})" if fallback else "")}
    pool_age = _clean_age(info.get("age_s"))
    pool_age = pool_age if pool_age is not None else age
    checked = None if pool_age is None else ade_gates.iso(now - timedelta(seconds=pool_age))
    return {"checked_at": checked, "source": source, "remaining": plenty_remaining(info),
            "fable_left": (info.get("sublimits") or {}).get("fable"), "windows": dict(info.get("windows") or {}),
            "unknown": info.get("unknown"), "paseo_unknown": info.get("paseo_unknown")}


def hours_to_reset(resets_at: Any, *, now: datetime | None = None) -> float | None:
    """Hours until `resets_at` (ISO), or None when unparseable.

    A reset already in the past returns 0.0 (not None), so expected waste
    equals remaining — the window has refilled.
    """
    if not resets_at:
        return None
    try:
        stamp = datetime.fromisoformat(str(resets_at).replace("Z", "+00:00"))  # noqa: FURB162  (keeps the exact Z handling for malformed input)
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=UTC)
        now = now or datetime.now(UTC)
        return max(0.0, (stamp - now).total_seconds() / 3600.0)
    except (ValueError, TypeError):
        return None


def _reset_passed(resets_at: Any, *, now: datetime | None = None) -> bool:
    """True when `resets_at` is parseable and already reached: the window has refilled."""
    return hours_to_reset(resets_at, now=now) == 0.0


def expected_waste(remaining: float | None, pace_ratio: Any,
                   resets_at: Any, window_minutes: Any,
                   *, now: datetime | None = None) -> float | None:
    """Unused share of the binding window at reset if current pace holds.

    projected_use ≈ pace × (100 / W_hours) × t_hours; waste = max(0, r − that).
    Missing pace_ratio assumes p = 1. Missing resets_at or window_minutes →
    unknown (None). Operator /steps 1.6, 2026-10-18.
    """
    if remaining is None or resets_at is None or window_minutes is None:
        return None
    try:
        w_hours = float(window_minutes) / 60.0
        if w_hours <= 0:
            return None
        t = hours_to_reset(resets_at, now=now)
        if t is None:
            return None
        p = 1.0 if pace_ratio is None else float(pace_ratio)
        projected = p * (100.0 / w_hours) * t
        return max(0.0, float(remaining) - projected)
    except (ValueError, TypeError):
        return None


def grant_waste(remaining: float | None, resets_at: Any, grant_days: int,
                *, now: datetime | None = None) -> float | None:
    """Percent points of an expiring grant held above an even spend over its period.

    omp's Claude API credits (operator 2026-10-19: spend them before each monthly reset)
    have an expiry and no window or pace, so expected_waste() returns None for them. An
    even spend leaves 100 x (hours left / period hours) percent; anything above that is
    ahead of schedule and, at the reset, wasted if nothing burns it. Unknown balance or
    expiry, or no grant period, gives None.
    """
    if remaining is None or not grant_days or grant_days <= 0:
        return None
    t = hours_to_reset(resets_at, now=now)
    if t is None:
        return None
    fair_left = 100.0 * min(1.0, t / (grant_days * 24.0))
    return max(0.0, float(remaining) - fair_left)


def omp_anthropic_ready() -> bool:
    """True when omp holds an enabled Anthropic credential (the Claude API credits path).

    omp's agent.db keeps one row per login; a refresh failure sets `disabled_cause` and the
    login needs `omp login` again (2026-10-19: the Anthropic OAuth refresh token had expired
    on 2026-10-13, so every `omp --model anthropic/...` run ended "No API key found for
    anthropic"). Reads only provider and disabled_cause, never the credential. Env
    ROUTE_AGENT_OMP_READY=1/0 forces the answer (tests, a deliberate override)."""
    forced = os.environ.get("ROUTE_AGENT_OMP_READY", "").strip().lower()
    if forced:
        return forced in ("1", "true", "yes")
    base = Path(os.environ.get("PI_CODING_AGENT_DIR") or Path.home() / ".omp" / "agent")
    db = base / "agent.db"
    if not db.is_file():
        return False
    try:
        import sqlite3
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=2)
        try:
            row = con.execute("select count(*) from auth_credentials where "
                              "provider = 'anthropic' and disabled_cause is null").fetchone()
        finally:
            con.close()
        return bool(row and row[0])
    except Exception:  # noqa: BLE001 - an unreadable db means not ready
        return False


READY_PROBES = {"omp-anthropic": omp_anthropic_ready,
                "pi": lambda: "pi" in paseo_providers(),
                "cursor-or-pi": lambda: bool({"cursor", "pi"} & paseo_providers())}


def service_ready(svc: Service) -> bool:
    """False when the service names a readiness probe that fails now."""
    probe = READY_PROBES.get(svc.ready_probe) if svc.ready_probe else None
    return True if probe is None else bool(probe())


# DEFAULT_PROFILE, NEVER_ROUTE and ALIASES come from config/routing.toml [routing], OPERATOR_GATED from
# [dispatch].operator_gated, via apply_policy.


def discover(quota: dict[str, Any] | None = None) -> list[Service]:
    """Build the live service list: curated profiles + whatever exists now."""
    quota = quota or {}
    services = {s.name: s for s in SERVICES}
    known_clis = {s.cli.split()[0] for s in SERVICES} | set(services)

    for name in sorted(set(quota) | paseo_providers()):
        canonical = ALIASES.get(name, name)
        if canonical in services or canonical in known_clis:
            continue                                # same account, already profiled
        if (name in {"codexbar-query-errors", "openai:openai_api"} or name in NEVER_ROUTE
                or is_never_routed(name) or is_never_routed(canonical) or _is_named_claude_profile(name)):
            continue
        services[name] = Service(
            name=name, cli=name, good_at=dict(DEFAULT_PROFILE),
            billing=(quota.get(name, {}).get("billing_kind") or "unknown"),
            note="discovered; no curated profile — bulk/mechanical only",
        )
    # a curated row obeys never_route too (2026-11-22: only discovered services did, so the curated clinepass row was routed)
    return [s for s in services.values() if not is_never_routed(s.name)]


# -- routing --------------------------------------------------------------

def frontier_gate() -> dict[str, float]:
    """The effective `frontier` gate (config/gates.toml [frontier]: the standing allowance since 2026-10-27, all-closed when the file is
    unreadable; bin/ade_gates.py). Re-read per call: the file is tiny."""
    return ade_gates.load_frontier()[0]


# -- frontier reservations (2026-12-05) -----------------------------------------------------------------------------
# The machine-wide ledger (bin/ade_frontier_reservations.py, docs/gates.md "Frontier reservations") makes the per-wave
# frontier cap and the pool headroom count what OTHER leads have already reserved, through their consumers' completion.

def reservation_peers(pool: str, quota: dict[str, Any] | None = None) -> set[str]:
    """Every service name sharing `pool`'s quota (a reservation on antigravity-neon also holds antigravity-carbon)."""
    return set(shared_pool_peers({pool}, _known_services(quota))) | {pool}


def reading_epoch(quota: dict[str, Any] | None, now: float | None = None) -> Callable[[dict[str, Any]], float | None]:
    """`row -> when the quota reading of THAT row's pool was captured` (epoch), from the pool's own `age_s` when `age_own` says it
    is that pool's own reading's age (the payload-level or snapshot-file age is no proof: a fresh payload can carry an old row of
    one pool). `now` is the clock taken BEFORE `load_snapshot` ran (the age is measured inside it, so a later clock would place the
    capture too late); default: now. None when the pool has no reading or no own age: nothing then
    proves the released reservation reconciled, and its estimate keeps counting until the ledger's settle limit."""
    t = time.time() if now is None else now

    def at(row: dict[str, Any]) -> float | None:
        pool = row["pool"]
        info = (quota or {}).get(pool)
        # `age_own` (load_snapshot): the age is the pool's own reading's, not the payload's or the snapshot file's.
        # Require a measured top-level `remaining` (0 still qualifies) so an unavailable report cannot reconcile a release.
        measured = isinstance(info, dict) and info.get("remaining") is not None
        age = _clean_age(info.get("age_s")) if measured and info.get("age_own") is True else None
        if age is None:
            return None
        win_ages = info.get("window_ages")
        if isinstance(win_ages, dict):
            for k, v in (info.get("windows") or {}).items():
                if v is None:
                    continue
                wa = _clean_age(win_ages.get(k))
                if wa is None:
                    return None
                age = max(age, wa)
        if pool == "claude" or _is_named_claude_profile(pool):
            subs = info.get("sublimits")
            fable_val = subs.get("fable") if isinstance(subs, dict) else None
            if not isinstance(fable_val, (int, float)) or isinstance(fable_val, bool) or not math.isfinite(fable_val):
                return None
            sub_ages = info.get("sublimit_ages")
            if not isinstance(sub_ages, dict):
                return None
            fa = _clean_age(sub_ages.get("fable"))
            if fa is None:
                return None
            age = max(age, fa)
        return t - age
    return at


def estimate_shortfall(info: dict[str, Any], estimate: float) -> str | None:
    """Why `estimate` (percent of the pool) does not fit the pool reading `info`: more than its remaining or than a measured window
    (`window_fit`'s own comparison). None when it fits or the pool has no reading (`pool_usable` then decides, failing closed)."""
    left = info.get("remaining")
    if left is not None and estimate > float(left):
        return f"{float(left):.1f}% left"
    for label, rem in sorted((info.get("windows") or {}).items()):
        if rem is not None and estimate > float(rem):
            return f"{float(rem):.1f}% left on {label}"
    return None


def subtract_reservations(quota: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any]:
    """A copy of `quota` with each reservation's `estimate_pct` taken off the remaining and every window of its pool (and of the
    services sharing that pool), floored at 0. `rows` are the ledger rows to count; the caller picks whose."""
    out = copy.deepcopy(quota)
    for row in rows:
        est = float(row["estimate_pct"])
        for name in reservation_peers(row["pool"], quota):
            info = out.get(name)
            if not isinstance(info, dict):
                continue
            _debit_reading(info, est)
            if readings := info.get("pi_account_readings"):
                # The Go alias and its parent can share the original readings.
                info["pi_account_readings"] = {account: dict(reading) for account, reading in readings.items()}
                for reading in info["pi_account_readings"].values():
                    _debit_reading(reading, est)
    return out


def _debit_reading(info: dict[str, Any], est: float) -> None:
    if info.get("remaining") is not None:
        info["remaining"] = max(0.0, float(info["remaining"]) - est)
    wins = info.get("windows")
    if isinstance(wins, dict):
        info["windows"] = {k: (None if v is None else max(0.0, float(v) - est)) for k, v in wins.items()}
    subs = info.get("sublimits")
    if isinstance(subs, dict):
        info["sublimits"] = {
            k: (max(0.0, float(v) - est) if isinstance(v, (int, float)) and not isinstance(v, bool) else v)
            for k, v in subs.items()
        }


_CLAUDE_ACCOUNT_PROFILES_CACHE: set[str] | None = None


def _claude_account_profiles() -> set[str]:
    """Named Claude subscription profile ids declared in `config/claude-accounts.toml` (e.g. `claude-mit`)."""
    global _CLAUDE_ACCOUNT_PROFILES_CACHE
    if _CLAUDE_ACCOUNT_PROFILES_CACHE is not None:
        return _CLAUDE_ACCOUNT_PROFILES_CACHE
    out: set[str] = set()
    cfg = Path(__file__).resolve().parents[1] / "config" / "claude-accounts.toml"
    try:
        if cfg.is_file():
            data = tomllib.loads(cfg.read_text(encoding="utf-8"))
            for ent in data.get("account") or ():
                if isinstance(ent, dict) and isinstance(ent.get("paseo_provider"), str) and ent["paseo_provider"].strip():
                    out.add(ent["paseo_provider"].strip().lower())
    except (OSError, ValueError):
        pass
    _CLAUDE_ACCOUNT_PROFILES_CACHE = out
    return out


def _paseo_config_providers() -> dict[str, dict[str, Any]]:
    """Optional `agents.providers` map from `$PASEO_HOME/config.json` (extends/defaultModel metadata). Skips the host
    default `~/.paseo/config.json` when `ROUTE_AGENT_PASEO_LS_JSON` is set without `PASEO_HOME` (test isolation)."""
    import stat

    if os.environ.get("ROUTE_AGENT_PASEO_LS_JSON") and not os.environ.get("PASEO_HOME"):
        return {}
    raw_home = os.environ.get("PASEO_HOME")
    cfg_path = (_ledger.resolve_paseo_home(raw_home) if raw_home else Path.home() / ".paseo") / "config.json"
    if not cfg_path.is_file() or cfg_path.is_symlink():
        return {}
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(cfg_path, flags)
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > 2 * 1024 * 1024:
                return {}
            data = json.loads(fh.read(2 * 1024 * 1024 + 1))
    except (OSError, ValueError, RecursionError):
        return {}
    agents = data.get("agents") if isinstance(data, dict) else None
    providers = agents.get("providers") if isinstance(agents, dict) else None
    if not isinstance(providers, dict):
        return {}
    return {str(k).strip().lower(): v for k, v in providers.items() if isinstance(k, str) and isinstance(v, dict)}


def _provider_metadata(overrides: dict[str, dict[str, Any]] | None) -> dict[str, dict[str, Any]]:
    entries = _paseo_config_providers()
    return {**entries, **{
        key.strip().lower(): value for key, value in (overrides or {}).items()
        if isinstance(key, str) and isinstance(value, dict)
    }}


_AUTH_ENV_KEYS = frozenset({
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "XAI_API_KEY",
    "CURSOR_API_KEY",
})


def _paseo_entry_default_model(ent: dict[str, Any]) -> tuple[bool, str]:
    """Read Paseo's native `models[].isDefault` / `additionalModels[].isDefault` schema (never raw scalar keys).

    Returns `(decided, default_model_id)` matching Paseo's `mergeModels` / `mergeModelAdditions`:
    * `additionalModels` entries with `isDefault is True` override `models` / runtime defaults (ambiguous if >1 -> `""`).
    * Else a non-empty `models` list replaces parent/runtime models: return the unique `id` with `isDefault is True`, or
      `""` when 0 or >1 are marked default (`decided=True` so parent defaults are not inherited over a replacement list).
    * Else (`models` empty/absent and no `additionalModels` default): `(False, "")` (runtime catalog decides -> unresolved).
    """
    add_models = ent.get("additionalModels")
    if isinstance(add_models, list):
        add_defaults = {
            m["id"].strip()
            for m in add_models
            if isinstance(m, dict) and m.get("isDefault") is True and isinstance(m.get("id"), str) and m["id"].strip()
        }
        if len(add_defaults) == 1:
            return True, next(iter(add_defaults))
        if len(add_defaults) > 1:
            return True, ""
    models = ent.get("models")
    if isinstance(models, list) and models:
        defaults = {
            m["id"].strip()
            for m in models
            if isinstance(m, dict) and m.get("isDefault") is True and isinstance(m.get("id"), str) and m["id"].strip()
        }
        if len(defaults) == 1:
            return True, next(iter(defaults))
        return True, ""
    return False, ""


def _entry_switches_account(ent: dict[str, Any]) -> bool:
    env = ent.get("env")
    if not isinstance(env, dict):
        return False
    return any(isinstance(k, str) and k.strip().upper() in _AUTH_ENV_KEYS for k in env)


def _resolve_provider_ancestry(
    raw_head: str, *, provider_meta: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, str, bool, str]:
    """Resolve `(stem, root_provider, is_named_profile, default_model)` for a provider id (MEDIUM-2).

    * Checks the FULL registered profile in `$PASEO_HOME/config.json` / `provider_meta` and `config/claude-accounts.toml`
      BEFORE stripping any `-mcp-*` suffix, so a registered profile like `codex-mcp-claude` (`extends: "claude"`) resolves
      to its declared parent (`claude`) rather than its textual prefix (`codex`).
    * Treats `-mcp-*` as sharing its parent's billing pool ONLY when the resolved root matches the `-mcp-` prefix, the
      profile is not listed in `config/claude-accounts.toml`, and derived entries do not override auth/account env vars.
    * Resolves default models strictly from Paseo's native `models[].isDefault` / `additionalModels[].isDefault` schema
      (never raw scalar `defaultModel`/`default_model`/`model` keys); empty/absent returns `""` (unresolved).
    """
    head = raw_head.strip().lower()
    meta = _provider_metadata(provider_meta)
    claude_profiles = _claude_account_profiles()

    has_mcp_suffix = "-mcp-" in head
    mcp_prefix = ALIASES.get(head.split("-mcp-", 1)[0], head.split("-mcp-", 1)[0]) if has_mcp_suffix else ""
    head_registered = head in meta or head in claude_profiles

    if head_registered:
        start = head
    elif has_mcp_suffix:
        start = mcp_prefix
    else:
        start = ALIASES.get(head, head)

    cur = start
    seen = {cur}
    chain: list[str] = [cur]
    default_model = ""
    default_decided = False
    for _ in range(8):
        ent = meta.get(cur) or {}
        if not default_decided and ent:
            decided, dmod = _paseo_entry_default_model(ent)
            if decided:
                default_decided = True
                default_model = dmod
        parent = ent.get("extends") if isinstance(ent.get("extends"), str) else ""
        parent = parent.strip().lower()
        if parent == "acp":
            break
        if not parent and cur in claude_profiles:
            parent = "claude"
        if not parent:
            break
        parent = ALIASES.get(parent, parent)
        if parent in seen:
            break
        seen.add(parent)
        chain.append(parent)
        cur = parent

    root = ALIASES.get(cur, cur)
    # Check auth/account env overrides only on derived profile entries (never on the root provider itself).
    derived_switches_account = any(
        _entry_switches_account(meta.get(node) or {})
        for node in chain
        if ALIASES.get(node, node) != root
    )
    if head_registered and has_mcp_suffix:
        benign_mcp = (root == mcp_prefix) and (head not in claude_profiles) and not derived_switches_account
        stem = root if benign_mcp else head
        is_named_profile = (not benign_mcp) and (stem not in BY_NAME)
    elif not head_registered and has_mcp_suffix:
        stem = start
        is_named_profile = ((root != stem) or derived_switches_account or (stem in claude_profiles)) and (stem not in BY_NAME)
    else:
        stem = start
        is_named_profile = ((root != stem) or derived_switches_account or (stem in claude_profiles)) and (stem not in BY_NAME)
    return stem, root, is_named_profile, default_model


def _frontier_model_providers() -> set[str]:
    """Base providers whose `[dispatch].frontier_models` models count as frontier even without `ade.kind=frontier`."""
    return {
        s.acp_agent.lower()
        for s in SERVICES
        if not s.retired and "frontier" in s.good_at and is_frontier_model(s.models.get("frontier", ""))
    }


def _split_provider_model(provider_spec: Any, model_spec: Any = None) -> tuple[str, str]:
    """Extract `(base_provider, model)` from Paseo `provider` (`codex/gpt-6.2-astra`, `claude-mcp-foo/fable`) + optional `model`."""
    raw_prov = str(provider_spec or "").strip()
    raw_model = str(model_spec or "").strip()
    if "/" in raw_prov:
        head, prov_model = raw_prov.split("/", 1)
        model = raw_model or prov_model.strip()
    else:
        head, model = raw_prov, raw_model
    _, root, _, _ = _resolve_provider_ancestry(head)
    return root, model


def classify_frontier_consumer(
    provider_spec: Any,
    model_spec: Any = None,
    *,
    kind: str | None = None,
    provider_meta: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, str | None, str | None]:
    """Classify a Paseo agent or launch as `("frontier", pool, None)`, `("non_frontier", None, None)`, or
    `("indeterminate", None, error)`.

    * Unset/default model on a `frontier_models`-capable provider or profile (`codex`, `claude`, `claude-mit`, or any
      profile extending them) returns `"indeterminate"` (fail closed: effective model could be frontier).
    * Named non-`-mcp-*` profiles extending a frontier-capable provider without a dedicated `BY_NAME` service row (e.g.
      `claude-mit/fable`) return `"indeterminate"` for frontier models / `ade.kind=frontier` (fail closed).
    * Any recognized `frontier_models` model (`gpt-*-astra`, `fable`, ...) or `ade.kind=frontier` that cannot map to a
      known non-retired routing service returns `"indeterminate"` (fail closed).
    * Ordinary non-frontier explicit models (e.g. `codex/gpt-6.2-sol`, `claude-mit/claude-sonnet-5-5`,
      `antigravity/gemini-4-neon` with `ade.kind != "frontier"`) return `"non_frontier"`.
    """
    if provider_spec is not None and not isinstance(provider_spec, str):
        return "indeterminate", None, f"provider must be a string, got {type(provider_spec).__name__}"
    if model_spec is not None and not isinstance(model_spec, str):
        return "indeterminate", None, f"model must be a string, got {type(model_spec).__name__}"
    raw_prov = (provider_spec or "").strip()
    raw_model = (model_spec or "").strip()
    if "/" in raw_prov:
        head, prov_model = raw_prov.split("/", 1)
        head, prov_model = head.strip(), prov_model.strip()
        if not head or not prov_model:
            return "indeterminate", None, f"malformed provider {raw_prov!r} (expected <provider> or <provider>/<model>)"
        if raw_model and raw_model != prov_model:
            return "indeterminate", None, f"conflicting model values: provider specifies {prov_model!r}, model specifies {raw_model!r}"
        model = prov_model
    else:
        head, model = raw_prov, raw_model

    stem, root_prov, is_named_profile, default_model = _resolve_provider_ancestry(head, provider_meta=provider_meta)
    effective_model = model or default_model
    if _is_named_claude_profile(stem) and effective_model.lower() in ("default", "auto", "-"):
        effective_model = ""
    is_frontier_kind = (kind or "").strip().lower() == "frontier"
    is_fmodel = is_frontier_model(effective_model)

    if not effective_model and (_is_named_claude_profile(stem) or root_prov in _frontier_model_providers()):
        return (
            "indeterminate",
            None,
            f"provider {head!r} has no explicit model (effective model on {root_prov!r} could be frontier; "
            f"pass {head}/<model> or --model <model>)",
        )
    if not is_fmodel and not is_frontier_kind:
        return "non_frontier", None, None
    if is_named_profile:
        return (
            "indeterminate",
            None,
            f"frontier selection on named provider profile {head!r} (extends {root_prov!r}) has no mapped routing pool; failing closed",
        )
    if not root_prov:
        return "indeterminate", None, "frontier selection has no provider"

    if _is_named_claude_profile(stem):
        svc = BY_NAME.get(stem)
        if svc is None or not _named_claude_frontier_model(svc, effective_model):
            return "indeterminate", None, f"{stem}: frontier model is not configured and verified for this account"
        acct = _configured_claude_accounts().get(stem)
        if root_prov != "claude" or acct is None:
            return "indeterminate", None, f"{stem}: no dedicated Claude account binding"
        if reason := _named_claude_binding_block(acct, provider_meta=provider_meta):
            return "indeterminate", None, reason
        return "frontier", stem, None

    svc_name: str | None = None
    if root_prov == "cursor" and _slice_token_matches("grok-*", effective_model) and "cursor-grok" in BY_NAME:
        svc_name = "cursor-grok"
    elif root_prov == "antigravity" and not effective_model and is_frontier_kind and "antigravity-neon" in BY_NAME:
        svc_name = "antigravity-neon"
    else:
        mapped = dispatch_service_name(root_prov, effective_model)
        if mapped in BY_NAME:
            svc_name = mapped
    if svc_name is None:
        return (
            "indeterminate",
            None,
            f"frontier selection {raw_prov or '(none)'!r} (model={effective_model or '(unset)'!r}, kind={kind or '(none)'!r}) "
            "does not map to a known routing pool",
        )
    svc = BY_NAME[svc_name]
    if svc.retired:
        return "indeterminate", None, f"frontier selection maps to retired service {svc_name!r}"
    if not is_frontier_kind and "frontier" not in svc.good_at:
        return "non_frontier", None, None
    return "frontier", svc_name, None


def frontier_service_for(
    provider_spec: Any, model_spec: Any = None, *, kind: str | None = None,
    provider_meta: dict[str, dict[str, Any]] | None = None,
) -> str | None:
    """Resolve the frontier pool (service name) a Paseo agent or launch consumes, or None if not a resolved frontier consumer."""
    verdict, pool, _ = classify_frontier_consumer(provider_spec, model_spec, kind=kind, provider_meta=provider_meta)
    return pool if verdict == "frontier" else None


def default_frontier_estimate(pool: str, quota: dict[str, Any] | None = None, repo: str | None = None) -> float:
    """Default frontier slice headroom estimate (percent) for `pool`, matching `reserve` when `--estimate` is omitted."""
    svc = BY_NAME.get(pool)
    if svc is None:
        return 3.0
    return slice_estimate(svc, "frontier", (quota or {}).get(svc.name) or {}, repo)


def slice_estimate(svc: Service, kind: str, info: dict[str, Any], repo: str | None) -> float:
    floor, est_cap = estimate_floor(svc, kind, info, repo)
    hist_rows = kind_rows(svc, kind, info)
    scalar = estimate_from_history(_scalar_pcts(hist_rows), floor, cap=est_cap)
    windows = {label for label, left in (info.get("windows") or {}).items() if left is not None}
    estimates = [scalar, *(value for label, value in estimate_windows_from_rows(
        hist_rows, floor, sorted(windows), est_cap,
    ).items() if label in windows)]
    parent = BY_NAME.get(svc.shares_pool)
    if parent is not None and parent.acp_agent == svc.acp_agent and parent.models.get(kind):
        parent_floor, parent_cap = estimate_floor(parent, kind, info, repo)
        parent_rows = kind_rows(parent, kind, info)
        floor = max(floor, parent_floor)
        cap = est_cap if est_cap is not None else parent_cap
        counts = _window_sample_counts(hist_rows, windows)
        uncalibrated = sorted(label for label in windows if counts.get(label, 0) < 3)
        inherited = [value for label, value in estimate_windows_from_rows(
            parent_rows, floor, uncalibrated, cap,
        ).items() if label in uncalibrated]
        if inherited:
            estimates.extend(inherited)
        elif parent_rows and (not windows or uncalibrated) and len(_scalar_pcts(hist_rows)) < 3:
            estimates.append(estimate_from_history(_scalar_pcts(parent_rows), floor, cap=cap))
    return min(100.0, max(0.0, *estimates))


def unreserved_frontier_consumers(
    paseo_rows: list[Any] | None,
    active_rows: list[dict[str, Any]],
    *,
    quota: dict[str, Any] | None = None,
    pool: str | None = None,
    why: str = "paseo ls unavailable",
) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Live Paseo frontier consumers not covered by a 1-slot budget on an active `held` reservation.

    * Validates native field types (`archived`, `archivedAt`, `status`, `id`, `provider`, `model`, `labels`) BEFORE
      excluding any row; any malformed or indeterminate live frontier row fails closed (`(None, error)`).
    * Enforces single-consumer cardinality per held reservation: each active `held` row covers AT MOST ONE live frontier
      agent on its pool/peers (assigned in deterministic sorted `id` order); any additional live frontier agents listed on
      the same row are counted as unreserved.
    """
    if paseo_rows is None:
        return None, why or "paseo ls unavailable"
    if not isinstance(paseo_rows, list):
        return None, "paseo ls did not return a JSON array"

    # Each active held reservation has a coverage budget of at most 1 live frontier consumer on its pool/peers.
    held_slots: list[tuple[set[str], set[str]]] = []
    for r in active_rows:
        if not isinstance(r, dict) or r.get("state") != "held":
            continue
        rpool = r.get("pool")
        if not isinstance(rpool, str) or not rpool:
            continue
        cids = {cid for cid in (r.get("consumers") or ()) if isinstance(cid, str) and cid}
        if cids:
            held_slots.append((reservation_peers(rpool, quota), cids))

    live_frontier: list[tuple[str, str, dict[str, Any], dict[str, Any], str]] = []
    for item in paseo_rows:
        if not isinstance(item, dict):
            return None, "paseo ls returned a non-object agent entry"
        is_live, row_err = _validate_archived_and_status(item)
        if row_err is not None:
            return None, row_err
        if not is_live:
            continue
        aid = item.get("id")
        if not isinstance(aid, str) or not aid.strip():
            return None, "paseo ls returned a live agent entry without an id"
        raw_prov = item.get("provider")
        if not isinstance(raw_prov, str) or not raw_prov.strip():
            return None, f"paseo ls live agent {aid!r} has missing or non-string provider"
        raw_model = item.get("model")
        if raw_model is not None and not isinstance(raw_model, str):
            return None, f"paseo ls live agent {aid!r} has non-string model"
        raw_labels = item.get("labels")
        if not isinstance(raw_labels, dict) or not all(isinstance(k, str) for k in raw_labels):
            return None, f"paseo ls live agent {aid!r} has missing or malformed labels"
        labels = raw_labels
        if "ade.kind" in labels:
            raw_kind = labels["ade.kind"]
            if not isinstance(raw_kind, str):
                return None, f"paseo ls live agent {aid!r} has non-string ade.kind label"
        else:
            raw_kind = None
        verdict, svc_name, cls_err = classify_frontier_consumer(raw_prov, raw_model, kind=raw_kind)
        if verdict == "indeterminate":
            return None, f"paseo ls live agent {aid!r}: {cls_err}"
        if verdict != "frontier" or svc_name is None:
            continue
        _, model = _split_provider_model(raw_prov, raw_model)
        live_frontier.append((aid, svc_name, item, labels, model))

    live_frontier.sort(key=lambda t: t[0])
    used_slots: set[int] = set()
    pool_filter = reservation_peers(pool, quota) if pool else None
    has_qualified_held = any(":" in c for _, cids in held_slots for c in cids)
    resolved_local_sid: str | None = None
    local_sid_checked = False
    out: list[dict[str, Any]] = []
    for aid, svc_name, item, labels, model in live_frontier:
        row_srv = item.get("serverId") if isinstance(item.get("serverId"), str) and item.get("serverId") else None
        if row_srv is None and has_qualified_held:
            if not local_sid_checked:
                resolved_local_sid = _local_paseo_server_id()
                local_sid_checked = True
            row_srv = resolved_local_sid

        def _matches_consumer(cids: set[str], _aid: str = aid, _srv: str | None = row_srv) -> bool:
            if _aid in cids:
                return True
            if _srv and f"{_srv}:{_aid}" in cids:
                return True
            return False

        matched_slot = next(
            (idx for idx, (peers, cids) in enumerate(held_slots)
             if idx not in used_slots and svc_name in peers and _matches_consumer(cids)),
            None,
        )
        if matched_slot is not None:
            used_slots.add(matched_slot)
            continue
        if pool_filter is not None and svc_name not in pool_filter:
            continue
        repo_label = str(labels.get("ade.repo") or "").strip()
        est_global = default_frontier_estimate(svc_name, quota, None)
        est_repo = default_frontier_estimate(svc_name, quota, repo_label) if repo_label else est_global
        out.append({
            "id": aid,
            "kind": "frontier",
            "pool": svc_name,
            "holder": None,
            "repo": repo_label,
            "slice": str(labels.get("slice") or ""),
            "lead": str(labels.get("ade.lead") or ""),
            "consumers": [aid],
            "estimate_pct": max(est_global, est_repo),
            "state": "unreserved",
            "unreserved": True,
            "provider": str(item.get("provider") or ""),
            "model": model,
            "status": str(item.get("status") or ""),
        })
    return out, None


def _timed_out_settling_reason(pools: list[str], ids: list[str]) -> str:
    return (
        f"unreconciled settling reservation(s) timed out past {int(_ledger.SETTLE_MAX_S)}s on "
        f"{', '.join(pools)}: {', '.join(ids)}; "
        "refresh quota via `aiuse --available --live` so a post-release reading reconciles them"
    )


def _stale_watermark_reason(pools: list[str]) -> str:
    return (
        f"quota reading for {', '.join(pools)} predates or cannot verify pruned release reconciliation watermark; "
        "refresh quota via `aiuse --available --live` and retry"
    )


# The placed launcher (rd-01, 2026-11-14): a bare `paseo run` has no workspace, and `paseo run --cwd` is ignored by Paseo
# (getpaseo/paseo#9699), so a worker launched from a plan line landed in the caller's own workspace. `ade-worker-run` is not
# on PATH; the checkout path is the one the fan-out skill and the load-watch lines use.
WORKER_RUN = "~/src/djbclark-ade/bin/ade-worker-run"
LEAD_PLACEHOLDER = "<lead>"        # emitted quoted ('<lead>'): an unquoted <...> is a shell redirection, not an inert token
SLICE_PLACEHOLDER = "<slice>"
RESERVATION_PLACEHOLDER = "<reservation>"
# The shapes `ade-worker-run` accepts (LEAD_RE, SLICE_RE there); a value outside them is refused at launch, so say so at plan time.
LEAD_SHAPE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
HERDR_LEAD = "herdr"                # --lead herdr: ade-worker-run binds this Herdr pane to its Paseo agent (bin/ade_herdr_lead.py)
HERDR_PANE_SHAPE = re.compile(r"[A-Za-z0-9]+:p[A-Za-z0-9]+")


def herdr_lead_spelling(value: str | None) -> bool:
    """`herdr`, `none` or a Herdr pane id: ade-worker-run resolves each to the pane's bound Paseo agent."""
    v = (value or "").strip()
    return v.lower() in (HERDR_LEAD, "none") or bool(HERDR_PANE_SHAPE.fullmatch(v))


def default_lead(explicit: str | None, env: dict[str, str] | os._Environ[str] | None = None) -> str | None:
    """The lead id a plan's dispatch line names: `--lead`, else $PASEO_AGENT_ID, else (a session in a Herdr pane has no
    $PASEO_AGENT_ID) the pane id (w3H:p2D). `--lead none` or `herdr` means the caller's own Paseo id when set, else the Herdr pane."""
    env = os.environ if env is None else env
    own = (env.get("PASEO_AGENT_ID") or "").strip() or None
    pane = (env.get("HERDR_PANE_ID") or "").strip()
    herdr = pane if HERDR_PANE_SHAPE.fullmatch(pane) else None  # the pane id itself: the line names this pane, not "whoever runs it"
    if explicit and explicit.strip().lower() in (HERDR_LEAD, "none"):
        return own or herdr
    return explicit or own or herdr
SLICE_SHAPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


@dataclass(frozen=True)
class Placement:
    """Where a planned worker goes: the inputs of `ade-worker-run` (docs/workspace-layout.md). None = not given."""
    lead: str | None = None             # the launching lead's own agent id (plan defaults it to $PASEO_AGENT_ID)
    slice: str | None = None            # this slice's name (the tab is `worker <slice> <lead id>`)
    cwd: str | None = None              # the window's own directory (the repo checkout); the slice's worktree goes in the brief
    window_middle: str | None = None    # the `(<work>)` text of the WORKER box a launch opens (default `workers`); never opens a second box
    repo: str | None = None             # window repo name when the cwd's own is not the one wanted
    caller: str | None = None           # $PASEO_AGENT_ID when plan ran: ade-worker-run refuses any other --lead
    reservation: str | None = None      # frontier reservation id for ade-worker-run --reservation (placed before `--`)
    target_host: str | None = None      # optional remote fleet host for ade-worker-run --target-host (placed before `--`)


@dataclass
class Choice:
    service: Service
    remaining: float | None
    score: float
    why: str = ""
    alternatives: list[str] = field(default_factory=list)
    model: str = ""                 # "<model> [--effort L]" for paseo run --thinking
    kind: str = ""                  # recorded as --label ade.kind=… on paseo run
    placement: Placement | None = None   # set by `plan` / `adjust`; None (the single-slice `route`) = a bare launch template
    skipped: list[str] = field(default_factory=list)   # profile and keeper-reservation refusals
    barred: list[str] = field(default_factory=list)    # pools `candidate_block` refused (never_route, repo scope, Pi acceptance), with why
    model_note: str = ""            # how a model family resolved (hold, state fallback, unresolved); empty for a literal id
    fleet_defer: str = ""           # set by fleet placement when every host is over its load ceiling: why the launch must wait

    fleet_host_warning: str = ""
    failover_warning: str = ""
    marginal_cost_usd_per_mtok: float | None = None
    dispatch_agent: str = ""        # effective Paseo provider when falling back from service.acp_agent (e.g. cursor -> pi)
    fallback_warning: str = ""      # warning emitted when native provider is unavailable and fallback_agent is used

    @property
    def effective_agent(self) -> str:
        return self.dispatch_agent or self.service.acp_agent

    @property
    def dispatch_warnings(self) -> list[str]:
        """What the `dispatch` line still lacks before it places the worker correctly (stderr and `dispatch_warnings` in --json)."""
        if self.effective_agent == "cursor-cloud":
            return [w for w in (self.fleet_host_warning, self.failover_warning) if w]  # a cloud agent: no Paseo workspace to place it in
        pl = self.placement
        out = [w for w in (self.fleet_host_warning, self.fallback_warning, self.failover_warning) if w]
        if self.fleet_defer:
            out.append(f"DEFER, do not launch yet: {self.fleet_defer}; queue the slice and re-run plan when "
                       "`ade-fleet status` shows a host under its load ceiling")
        words = self.model.split()
        mid = words[0] if words else ""
        if _family.is_family(mid):
            out.append(f"model family {mid} did not resolve (catalog unreadable and no id in state): "
                       f"replace it with an id from `paseo provider models {self.effective_agent}`")
        elif mid:
            effort = _spec_effort(self.model)
            if effort:
                _, thinking = family_catalog_info(self.effective_agent)
                warn = _family.check_effort(mid, effort, thinking)
                if warn:
                    out.append(f"{self.effective_agent}/{mid}: {warn}")
        if pl is None:
            return [*out, "bare `paseo run` template with no placement: launch through "
                    f"{WORKER_RUN} --lead <lead id> --slice <name> --cwd <window directory> -- <these arguments>, "
                    "or the worker lands in the caller's own workspace (`paseo run --cwd` is ignored, getpaseo/paseo#9699)"]
        if not self.model.split():
            out.append(f"no model profile for {self.kind or 'this kind'} on {self.effective_agent}: replace the quoted "
                       f"--provider placeholder with an id from `paseo provider models {self.effective_agent}`")
        if pl.lead and herdr_lead_spelling(pl.lead):
            own_pane = (os.environ.get("HERDR_PANE_ID") or "").strip()
            if HERDR_PANE_SHAPE.fullmatch(pl.lead) and pl.lead != own_pane:
                out.append(f"lead {pl.lead} is not this session's Herdr pane ({own_pane or 'unset'}): ade-worker-run refuses it "
                           "unless --on-behalf-of-lead is passed")
        elif pl.lead and pl.caller and pl.lead != pl.caller:
            out.append(f"lead {pl.lead} is not the caller's own id ({pl.caller}): ade-worker-run refuses it "
                       "unless --on-behalf-of-lead is passed")
        if not pl.lead:
            out.append(f"no lead id: {LEAD_PLACEHOLDER} stays in the line (pass --lead; $PASEO_AGENT_ID was not set)")
        elif not LEAD_SHAPE.fullmatch(pl.lead) and not herdr_lead_spelling(pl.lead):
            out.append(f"lead {pl.lead!r} is not an agent id: ade-worker-run refuses it (pass your own full id)")
        if not pl.slice:
            out.append(f"no slice name: {SLICE_PLACEHOLDER} stays in the line (pass --slice, once per kind)")
        elif not SLICE_SHAPE.fullmatch(pl.slice):
            out.append(f"slice {pl.slice!r} is not a valid slice name: ade-worker-run refuses it (letters, digits, . _ -)")
        if not pl.cwd:
            out.append("no --cwd: a lead's first launch opens its WORKER box in ade-worker-run's current directory; "
                       "pass --cwd <the window's directory, ~/src/<repo>> (a later launch uses the existing window's own)")
        if self.kind == "frontier" and not pl.reservation:
            out.append(
                f"no --reservation: {RESERVATION_PLACEHOLDER} stays before `--`; reserve a slot with "
                f"`route_agent.py reserve --kinds frontier --pool {self.service.name} ...` and replace "
                f"`--reservation '{RESERVATION_PLACEHOLDER}'` before `--` (keeping the `--provider` / `--model` after `--`)"
            )
        return out

    @property
    def dispatch(self) -> str:
        """Launch line: with a placement (`plan`, `adjust`) an `ade-worker-run` invocation whose arguments after `--` are the
        native `paseo run` flags; callers append only the positional brief (and any extra labels). For `frontier`, emits
        `--reservation '<reservation>'` (or the bound `--reservation ID`) before `--`. Without placement (`route`), the
        bare `paseo run` flags, a template. Cursor Cloud uses cursor-cloud launch. `dispatch_warnings` names what is missing."""
        if self.fleet_host_warning:
            return ""
        run = self._run_args(quote_template=self.placement is not None)
        if run is None:
            return self._cursor_cloud_dispatch()
        if self.placement is None:
            return f"paseo run {run}"
        pl = self.placement
        # Absolute at emit time: a `~` path works only where a shell parses the line directly (not shlex.split + exec, not $VAR).
        head = [shlex.quote(os.path.expanduser(WORKER_RUN)), "--lead", shlex.quote(pl.lead or LEAD_PLACEHOLDER),
                "--slice", shlex.quote(pl.slice or SLICE_PLACEHOLDER)]
        for flag, value in (("--window-middle", pl.window_middle), ("--repo", pl.repo), ("--cwd", pl.cwd)):
            if value:
                head += [flag, shlex.quote(value)]
        if self.kind == "frontier":
            head += ["--reservation", shlex.quote(pl.reservation or RESERVATION_PLACEHOLDER)]
        elif pl.reservation:
            head += ["--reservation", shlex.quote(pl.reservation)]
        if pl.target_host:
            head += ["--target-host", shlex.quote(pl.target_host)]
        return " ".join(head) + f" -- {run}"

    def _cursor_cloud_dispatch(self) -> str:
        parts = self.model.split(None, 1)
        return ("cursor-cloud launch --repo <url> --ref <branch> --prompt-file <brief>"
                + (f" --model {shlex.quote(parts[0])}" if parts else ""))

    def _run_args(self, quote_template: bool = False) -> str | None:
        """The `paseo run` arguments (no leading `paseo run`, no brief); None for Cursor Cloud, which has no `paseo run`."""
        agent = self.effective_agent
        mode = DISPATCH_MODES.get(agent)
        mode_args = ["--mode", mode] if mode else []
        # DISPATCH_EXTRA retained for config compatibility; unused on the native path
        # (was appended to acp-dispatch lines; empty in config/routing.toml).
        _ = DISPATCH_EXTRA.get(agent, "")
        # Whitespace split keeps literal backslashes in model ids (shlex.split would eat them).
        parts = self.model.split(None, 1)
        if agent == "cursor-cloud":
            return None
        if agent == "pi":
            # Keep provider and full physical namespace together, translating only explicit effort.
            spec = shlex.split(self.model)
            if not spec or len(spec) not in (1, 3) or (len(spec) == 3 and spec[1] != "--effort"):
                raise ValueError("invalid Pi dispatch profile")
            argv = ["paseo", "run", "--provider", f"pi/{spec[0]}"]
            if len(spec) == 3:
                argv += ["--thinking", spec[2]]
            argv += mode_args
            if self.kind:
                argv += ["--label", f"ade.kind={self.kind}"]
            return shlex.join(argv[2:] + ["--no-wait"])
        if not parts:
            # a placed line is a complete shell command: an unquoted `<id ...>` would be a redirection
            provider = f"{agent}/<id from: paseo provider models {agent}>"
            return (f"--provider {shlex.quote(provider) if quote_template else provider} "
                    + (shlex.join(mode_args) + " " if mode_args else "")
                    + (f"--label ade.kind={self.kind} " if self.kind else "")
                    + "--no-wait")
        argv = ["paseo", "run", "--provider", f"{agent}/{parts[0]}"]
        # suggest_model may append " --effort LEVEL"; map to paseo --thinking.
        if len(parts) == 2:
            rest = parts[1].split()
            if len(rest) >= 2 and rest[0] == "--effort":
                argv += ["--thinking", rest[1]]
        argv += mode_args
        if self.kind:
            argv += ["--label", f"ade.kind={self.kind}"]
        return shlex.join(argv[2:] + ["--no-wait"])


# DISPATCH_EXTRA comes from [dispatch].extra in config/routing.toml.


def _bound_pi_account(svc: Service, kind: str, info: dict[str, Any], *,
                     min_headroom: float, repo: str | None,
                     available_models: set[str] | None = None) -> dict[str, Any]:
    """Select a measured account that can fund this exact Pi model."""
    mappings = (POLICY.get("routing") or {}).get("account_providers") or {}
    providers = mappings.get(svc.name) if isinstance(mappings, dict) else None
    spec = svc.models.get(kind, "")
    reason = "no bindable Pi account with measured headroom above its floor"
    if not isinstance(providers, dict) or not spec.partition("/")[2] or info.get("excluded"):
        return dict(info, pi_account_block=reason)
    scope = REPO_SCOPED.get(svc.name)
    floor = max(min_headroom, scope.min_headroom if scope else 0)
    candidates = []
    shortfalls = []
    blocked = pi_blocked_services()
    for account, reading in (info.get("pi_account_readings") or {}).items():
        provider = providers.get(account)
        if not isinstance(provider, str) or provider in blocked or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", provider):
            continue
        if provider == PI_ACCOUNT_POOLS[svc.name] and account != "primary":
            continue
        left = _pct(plenty_remaining(reading))
        if left is None:
            continue
        bound = dict(reading, pi_account_provider=provider)
        model = suggest_model(svc, kind, bound).split()[0]
        if pi_excluded(model) or (available_models is not None and model not in available_models):
            continue
        required = max(floor, svc.reserve_floor, reading.get("floor_percent") or 0)
        if left < required:
            shortfalls.append((left, provider, required))
            continue
        if left > 0 and pool_fits(svc, kind, bound, min_headroom=floor, repo=repo):
            candidates.append((left, provider, bound))
    if candidates:
        return max(candidates, key=lambda row: row[:2])[2]
    if shortfalls:
        left, provider, required = max(shortfalls)
        reason += f" ({provider} has {left:g}% left, below its {required:g}% floor)"
    return dict(info, pi_account_block=reason)


def _pi_routing_quota(services: list[Service], kind: str, quota: dict[str, Any], *,
                      min_headroom: float, repo: str | None,
                      available_models: set[str] | None = None) -> dict[str, Any]:
    """Give scoring, floor checks and model selection the same account reading."""
    out = dict(quota)
    for svc in services:
        if svc.acp_agent != "pi" or svc.name not in PI_ACCOUNT_POOLS or not svc.models.get(kind):
            continue
        info = quota.get(svc.name) or quota.get(PI_ACCOUNT_POOLS[svc.name]) or {}
        out[svc.name] = _bound_pi_account(svc, kind, info, min_headroom=min_headroom, repo=repo,
                                          available_models=available_models)
    return out


def suggest_model(svc: Service, kind: str, info: dict[str, Any], *,
                  agent: str | None = None, models: dict[str, str] | None = None) -> str:
    """The model/effort to pass for `kind` on `svc`, from its profile.

    A frontier slice is never handed a cheaper model (operator 2026-11-13: "If we are out of Fable use for a time period we
    should wait, not automatically degrade"): while claude's Fable sublimit is short `route` does not offer claude for
    `frontier` at all (`fable_short`), so this never substitutes Opus for Fable."""
    eff_agent = svc.acp_agent if agent is None else agent
    eff_models = svc.models if models is None else models
    model = eff_models.get(kind, "")
    if eff_agent == "pi" and svc.name in PI_ACCOUNT_POOLS:
        provider = info.get("pi_account_provider")
        model = provider + "/" + model.partition("/")[2] if provider and model else ""
    if svc.name == "opencode-go" and model:
        from go_model_policy import classification
        if classification(model.split()[0]) != "routine":
            raise ValueError("routine Go routing requires a classified routine model")
    return resolve_spec(eff_agent, model)[0]


def model_note(svc: Service, kind: str, *,
               agent: str | None = None, models: dict[str, str] | None = None) -> str:
    """One line when `kind`'s model on `svc` is a family: what it resolved to and from where (empty for a literal id)."""
    eff_agent = svc.acp_agent if agent is None else agent
    eff_models = svc.models if models is None else models
    res = resolve_spec(eff_agent, eff_models.get(kind, ""))[1]
    if res is None:
        return ""
    target = f"{res.model} --effort {res.thinking}" if res.thinking else res.model
    return res.note or f"{res.family} -> {target} (newest in `paseo provider models {eff_agent}`)"


def quality_best(kind: str, services: list[Service],
                 exclude: frozenset[str] | set[str] = frozenset(),
                 quota: dict[str, Any] | None = None, *, need_profile: bool = False,
                 role_allowed: set[str] | frozenset[str] | None = None) -> Service | None:
    """The best-ranked pool eligible for `kind` (headroom aside, bar the `plenty_kinds` gate,
    which reads `quota`) that anchors the quality band ([routing].quality_max_rank_gap).
    Reserves and excluded pools never anchor it."""
    pool = [s for s in services
            if s.eligible(kind, quota, role_allowed=role_allowed) and s.name not in exclude and not s.reserve_floor
            and not (need_profile and not s.models.get(kind))]
    return min(pool, key=lambda s: (s.rank_for(kind), s.name), default=None)


def profile_skips(kind: str, quota: dict[str, Any] | None = None,
                  exclude: frozenset[str] | set[str] = frozenset(),
                  exclude_pools: frozenset[str] | set[str] = frozenset()) -> list[str]:
    """Pools that can take `kind` but have no model profile for it (what `route` passes over), e.g.
    `herdr-generic skipped: no model profile for bulk`."""
    svcs = list(discover(quota or {}))
    excluded = set(exclude) | shared_pool_peers(exclude_pools, _known_services(quota))
    return [f"{s.name} skipped: no model profile for {kind}" for s in svcs
            if s.eligible(kind, quota) and s.name not in excluded and not s.models.get(kind)]


_CLAUDE_FALLBACK_ALIASES: dict[str, str] = {
    "opus": "claude-opus-5-5",
    "sonnet": "claude-sonnet-5-5",
    "haiku": "claude-haiku-5-5",
    "fable": "claude-fable-5-2",
}


def canonical_model_id(spec: str | None) -> str:
    """Normalize a service model spec (`opus --effort high`, `anthropic/claude-opus-5-5 --effort high`)
    to a canonical model id so routes serving the same model can be priced and compared."""
    if not spec or not isinstance(spec, str):
        return ""
    parts = spec.split()
    if not parts:
        return ""
    token = parts[0].strip().lower()
    if "/" in token:
        _, _, tail = token.rpartition("/")
        if tail.startswith("claude-") or tail in _CLAUDE_FALLBACK_ALIASES:
            token = tail
    tiers = globals().get("MODEL_TIERS")
    if tiers is not None:
        for mid, info in getattr(tiers, "models", {}).items():
            if info.alias and info.alias.lower() == token:
                return mid.lower()
    return _CLAUDE_FALLBACK_ALIASES.get(token, token)


def is_api_route(svc: Service) -> bool:
    """True when `svc` bills per token (API credits or prepaid) rather than a flat monthly plan or free tier."""
    return svc.billing in ("credits", "prepaid", "api")


def route_marginal_cost_usd_per_mtok(svc: Service, kind: str) -> float | None:
    """Estimated marginal cost ($/MTok base input) for `svc` serving `kind`.

    A local subscription or free route costs $0/MTok at the margin while above its floor.
    A metered API/credits route (or `cursor-cloud`, which bills API price on the Cursor pool)
    uses `[routing.api_failover].prices_usd_per_mtok` (matching `bin/claude-cost-mix`); returns
    None when the model has no known price."""
    if not is_api_route(svc) and svc.acp_agent != "cursor-cloud":
        return 0.0
    model = canonical_model_id(svc.models.get(kind))
    if not model:
        return None
    prices = API_FAILOVER.prices_usd_per_mtok
    if model in prices:
        return prices[model]
    for prefix, price in prices.items():
        if model.startswith(prefix):
            return price
    return None


def format_mtok_price(cost: float) -> str:
    """Format a $/MTok marginal cost cleanly (`~$4/MTok`, `~$0.10/MTok`)."""
    if cost == int(cost):
        return f"~${int(cost)}/MTok"
    return f"~${cost:.2f}/MTok"


def api_failover_plan_peers(svc: Service, kind: str, services: list[Service]) -> list[Service]:
    """Subscription/free services in `services` that serve the same canonical model as `svc` for `kind`."""
    if not is_api_route(svc):
        return []
    model = canonical_model_id(svc.models.get(kind))
    if not model:
        return []
    return [
        other for other in services
        if other.name != svc.name
        and not other.retired
        and not other.hermes_only
        and not is_api_route(other)
        and other.acp_agent != "cursor-cloud"
        and kind in other.good_at
        and canonical_model_id(other.models.get(kind)) == model
    ]


def _quota_spend_usd(info: dict[str, Any]) -> tuple[float | None, float | None]:
    """Return `(spent_usd, balance_usd)` from aiuse/Paseo quota readings without any network call."""
    balance = _price(info.get("balance_usd"))
    spent = _price(info.get("spent_usd"))
    if spent is None:
        cap = _price(info.get("refill_capacity_usd"))
        if cap is not None and balance is not None:
            spent = round(max(0.0, cap - balance), 2)
    return spent, balance


def api_failover_block(svc: Service, kind: str, info: dict[str, Any], *, has_plan_peer: bool) -> str | None:
    """Return a refusal reason if `svc` cannot take API failover for `kind`, else None.

    Only governs metered API routes acting as failover for a model that also has a plan route
    (native `api-only` work has no plan peer and is unaffected)."""
    if not is_api_route(svc) or not has_plan_peer:
        return None
    cfg = API_FAILOVER
    if not cfg.enabled:
        return f"{svc.name}: API failover disabled ([routing.api_failover].enabled = false)"
    if cfg.max_window_spend_usd <= 0:
        return f"{svc.name}: API failover spend ceiling is $0 ([routing.api_failover].max_window_spend_usd)"
    spent_usd, balance_usd = _quota_spend_usd(info)
    if spent_usd is not None:
        if spent_usd >= cfg.max_window_spend_usd:
            return (f"{svc.name}: API failover spend ceiling reached "
                    f"(${spent_usd:.2f} >= ${cfg.max_window_spend_usd:g} window cap)")
    else:
        rem = _pct(info.get("remaining"))
        if rem is not None:
            spent_pct = round(max(0.0, 100.0 - rem), 1)
            if spent_pct >= cfg.max_window_spend_pct:
                return (f"{svc.name}: API failover spend ceiling reached "
                        f"({spent_pct:g}% >= {cfg.max_window_spend_pct:g}% window cap)")
    if balance_usd is not None and balance_usd < cfg.min_balance_usd:
        return (f"{svc.name}: API failover balance below floor "
                f"(${balance_usd:.2f} < ${cfg.min_balance_usd:g} min balance)")
    return None


def _route_stale_block(svc: Service, info: dict[str, Any]) -> str | None:
    """Return a reason when `info` carries an explicitly stale reading for `svc`."""
    age = _clean_age(info.get("age_s"))
    if age is not None and age > STALE_SOFT:
        return f"{svc.name}: stale quota reading ({age / 60:.0f} min old > {STALE_SOFT / 60:.0f} min limit)"
    return None


def route_ineligible_reasons(
    kind: str, quota: dict[str, Any] | None = None, *,
    min_headroom: float = 15.0,
    exclude: frozenset[str] | set[str] = frozenset(),
    exclude_pools: frozenset[str] | set[str] = frozenset(),
    repo: str | None = None,
    scope_repo: str | None = None,
    role: str | None = None,
    account_pool: str | None = None,
    pi_models: set[str] | None = None,
) -> list[str]:
    """Explain why each profiled in-band candidate route for `kind` was ineligible."""
    raw_quota = {} if quota is None else quota
    services = [s for s in discover(raw_quota) if account_pool is None or s.name == account_pool]
    routing_quota = _pi_routing_quota(services, kind, raw_quota, min_headroom=min_headroom, repo=repo,
                                      available_models=pi_models)
    role_allowed = role_allowed_pools(role)
    barred = _barred(services, routing_quota, scope_repo, role=role)
    excluded = set(exclude) | shared_pool_peers(exclude_pools, _known_services(routing_quota))
    keeper_blocked, _ = keeper_low_bid(kind, routing_quota, services, role, account_pool)
    profiled_all = [
        s for s in services
        if not s.retired and not s.hermes_only and kind in s.good_at and s.models.get(kind)
        and not (kind in ("judgment", "frontier") and not s.judgment_tier
                 and not (kind == "judgment" and role_allowed is not None and s.name in role_allowed))
    ]
    if not profiled_all:
        return []
    gap = QUALITY_MAX_RANK_GAP.get(kind)
    anchor = min(
        (s for s in profiled_all if not s.reserve_floor and s.name not in barred),
        key=lambda s: (s.rank_for(kind), s.name),
        default=min(profiled_all, key=lambda s: (s.rank_for(kind), s.name)),
    )
    in_band = [
        s for s in sorted(profiled_all, key=lambda s: (s.rank_for(kind), s.name))
        if gap is None or s.rank_for(kind) - anchor.rank_for(kind) <= gap
    ]
    reasons: list[str] = []
    by_name = {s.name: s for s in services if s.name not in keeper_blocked}
    for svc in in_band:
        info = routing_quota.get(svc.name) or {}
        if svc.name in barred:
            # Skip unconfigured named Claude profiles unless explicitly present in quota or requested.
            if _is_named_claude_profile(svc.acp_agent) and svc.name not in raw_quota and account_pool != svc.name:
                continue
            reasons.append(barred[svc.name])
            continue
        if svc.name in keeper_blocked:
            reasons.append(keeper_blocked[svc.name])
            continue
        if svc.name in excluded:
            latch = pi_latch_reason(svc.name) if svc.acp_agent == "pi" else None
            reasons.append(f"{svc.name}: {latch}" if latch else f"{svc.name}: excluded/disabled")
            continue
        if kind != "api-only" and not service_ready(svc):
            reasons.append(f"{svc.name}: provider {svc.acp_agent} not ready")
            continue
        if stale_why := _route_stale_block(svc, info):
            reasons.append(stale_why)
            continue
        if info.get("requires_operator_approval") is True:
            reasons.append(f"{svc.name}: requires operator approval")
            continue
        rem = plenty_remaining(info)
        if svc.measured_only:
            age = _clean_age(info.get("age_s"))
            if isinstance(rem, bool) or _pct(rem) is None or age is None or age > STALE_SOFT:
                reasons.append(f"{svc.name}: stale or unknown quota reading")
                continue
        elif (svc.pool or svc.pool_family or svc.shares_pool) and rem is None:
            reasons.append(f"{svc.name}: stale or unknown quota reading")
            continue
        if kind in svc.plenty_kinds:
            if rem is None:
                reasons.append(f"{svc.name}: stale or unknown quota reading (plenty_min {PLENTY_MIN:g}%)")
                continue
            if rem < PLENTY_MIN:
                reasons.append(f"{svc.name}: {rem:g}% headroom below plenty_min ({PLENTY_MIN:g}%)")
                continue
        if kind == "frontier" and (gates := frontier_floor_gates(svc, info)):
            reasons.append(f"{svc.name}: frontier gate ({', '.join(gates)})")
            continue
        if kind == "frontier" and _is_named_claude_profile(svc.acp_agent):
            if named := _named_claude_frontier_block(svc, info):
                reasons.append(named)
                continue
        if fb := fallback_block(svc, kind, routing_quota, services=by_name, min_headroom=min_headroom, repo=repo):
            reasons.append(fb)
            continue
        has_plan_peer = bool(api_failover_plan_peers(svc, kind, services))
        if failover_blk := api_failover_block(svc, kind, info, has_plan_peer=has_plan_peer):
            reasons.append(failover_blk)
            continue
        remaining = info.get("remaining")
        if remaining is not None and not pool_fits(svc, kind, info, min_headroom=min_headroom, repo=repo):
            ex = info.get("exhausted_reason")
            extra = f" ({ex})" if isinstance(ex, str) and ex else ""
            reasons.append(f"{svc.name}: {remaining:g}% headroom below floor ({min_headroom:g}%){extra}")
            continue
        if remaining is None and (svc.reserve_floor or svc.fallback_after):
            reasons.append(f"{svc.name}: no fresh quota reading")
            continue
    return reasons


def unrouted_why(kind: str, quota: dict[str, Any] | None = None,
                 exclude: frozenset[str] | set[str] = frozenset(),
                 exclude_pools: frozenset[str] | set[str] = frozenset(), *,
                 min_headroom: float = 15.0, repo: str | None = None,
                 scope_repo: str | None = None, role: str | None = None,
                 account_pool: str | None = None) -> str:
    """Why route() found nothing for `kind`, naming both profile skips and each ineligible candidate route."""
    text = _unrouted_why(kind, quota, exclude, exclude_pools=exclude_pools)
    skips = profile_skips(kind, quota, exclude, exclude_pools=exclude_pools)
    if skips:
        text = f"{text} ({'; '.join(skips)})"
    if not (kind == "frontier" and fable_wait_why((quota or {}).get("claude"))):
        route_reasons = route_ineligible_reasons(
            kind, quota, min_headroom=min_headroom, exclude=exclude,
            exclude_pools=exclude_pools, repo=repo, scope_repo=scope_repo,
            role=role, account_pool=account_pool,
        )
        if route_reasons:
            text = f"{text}; routes ineligible: {'; '.join(route_reasons)}"
    return text


def _unrouted_why(kind: str, quota: dict[str, Any] | None = None,
                  exclude: frozenset[str] | set[str] = frozenset(),
                  exclude_pools: frozenset[str] | set[str] = frozenset()) -> str:
    gap = QUALITY_MAX_RANK_GAP.get(kind)
    fable = fable_wait_why((quota or {}).get("claude")) if kind == "frontier" else None
    if fable:
        return fable
    svcs = list(discover(quota or {}))
    excluded = set(exclude) | shared_pool_peers(exclude_pools, _known_services(quota))
    best = quality_best(kind, svcs, excluded, quota, need_profile=True)
    if gap is None or best is None:
        # "no room" would be a lie when no pool profiles the kind at all: `github` and
        # `realtime-web` lost their only pools with copilot and the Grok CLI (2026-11-06/07).
        # Say which it is.
        profiled = [s.name for s in discover(quota or {})
                    if kind in s.good_at and not s.retired and not s.hermes_only]
        if not profiled:
            return (f"no pool profiles {kind}: declared kind, no live pool ranks it "
                    "(see [routing].kinds and docs/model-routing.md); nothing will be queued")
        return "no pool has room: keep queued"
    return (f"no pool within {gap} rank steps of the best for {kind} ({best.name} "
            f"r{best.rank_for(kind)}) has room; weaker pools are not used for {kind} "
            f"([routing].quality_max_rank_gap): keep queued until a reset")


def frontier_floor_gates(svc: Service, info: dict[str, Any]) -> list[str]:
    gate = frontier_gate()
    remaining = plenty_remaining(info)
    if svc.name != "claude" and not _is_named_claude_profile(svc.acp_agent):
        return ["frontier2_min_left"] if remaining is not None and remaining < gate["frontier2_min_left"] else []
    gates = []
    if remaining is not None and remaining < gate["frontier1_window_min_left"]:
        gates.append("frontier1_window_min_left")
    if fable_short(info):
        gates.append("frontier1_min_left")
    return gates


def fable_short(info: dict[str, Any] | None) -> bool:
    """Is the Fable sublimit of the claude pool reading below frontier1_min_left? Then claude is short for `frontier`: it is
    not a candidate (never Opus in its place; operator 2026-11-13), and the slice waits for the Fable window or goes to
    another frontier family under the usual order."""
    fable = ((info or {}).get("sublimits") or {}).get("fable")
    return fable is not None and fable < frontier_gate()["frontier1_min_left"]


def fable_wait_why(info: dict[str, Any] | None, now: datetime | None = None) -> str | None:
    """The plan line for a frontier slice that has no pool because claude's Fable sublimit is short: wait, never degrade to
    Opus, naming the Fable window's reset when the quota reading carries one (`sublimit_resets`). None when Fable is not short."""
    if not fable_short(info):
        return None
    left = ((info or {}).get("sublimits") or {}).get("fable")
    floor = frontier_gate()["frontier1_min_left"]
    when = ((info or {}).get("sublimit_resets") or {}).get("fable")
    text = (f"WAIT for Fable 5.2, do not run this on Opus: claude's Fable window has {left:g}% left (floor {floor:g}%) and no "
            "other frontier pool was eligible")
    stamp = None
    if when:
        try:
            stamp = datetime.fromisoformat(str(when))
            stamp = stamp if stamp.tzinfo else stamp.replace(tzinfo=UTC)
        except (ValueError, TypeError):
            stamp = None
    if stamp is None:
        text += "; the Fable reset time is not in the quota reading"
    elif stamp <= (now or datetime.now(UTC)):
        text += f"; the Fable window's reset {stamp.astimezone(UTC):%Y-%m-%dT%H:%M:%SZ} has passed: re-read the quota"
    else:
        text += f"; the Fable window resets at {stamp.astimezone(UTC):%Y-%m-%dT%H:%M:%SZ}"
    return text + "; record the work with bin/fable-wait add"


def _named_claude_frontier_model(svc: Service, model: str | None = None) -> bool:
    """Only the explicitly verified Fable model configured on this account qualifies."""
    configured = svc.models.get("frontier", "").partition(" ")[0].casefold()
    approved = {"fable", "claude-fable-5-2"}
    return (
        "frontier" in svc.good_at and configured in approved
        and (model is None or model.casefold() in approved)
    )


def _named_claude_frontier_block(svc: Service, info: dict[str, Any], *, check_floor: bool = True) -> str | None:
    if not _named_claude_frontier_model(svc):
        return f"{svc.name}: frontier model is not configured and verified for this account"
    fable = _pct((info.get("sublimits") or {}).get("fable"))
    age = _clean_age((info.get("sublimit_ages") or {}).get("fable"))
    if fable is None or age is None or age > STALE_SOFT:
        return f"{svc.name}: no fresh account-matched Fable sublimit"
    if check_floor and fable < frontier_gate()["frontier1_min_left"]:
        return f"{svc.name}: Fable headroom is below its frontier floor"
    return None


def estimate_from_history(values: list[float], floor: float, default: float = 3.0, cap: float | None = None) -> float:
    """acp-dispatch's slice estimate (percent of a pool), the one rule `estimate_pct` and `pool_fits` share: the median of
    the measured slices; fewer than 3 of them never beat the estimate floor; no measurement is the brief-size `default`
    raised to the floor. `cap` (a repo override, `repo_floors`) is an upper bound on the result."""
    if values:
        est = sorted(values)[len(values) // 2]
        if len(values) < 3 and floor:
            est = max(est, floor)
    else:
        est = max(default, floor) if floor else default
    return min(est, cap) if cap is not None else est


def estimate_windows_from_rows(rows: list[dict[str, Any]], floor: float, labels: list[str] | tuple[str, ...] = (),
                               cap: float | None = None) -> dict[str, float]:
    """Median measured drop per quota window (label -> percent) from history rows, as acp-dispatch's
    `estimate_windows` (adversary d13f2ed A2): a window with fewer than three comparable measurements is estimated at least
    at the floor, and once any window is measured every label of the reading is too. `cap` bounds each estimate."""
    seen: dict[str, list[float]] = {}
    for row in rows:
        try:
            for label, used in (row.get("measured_usage_windows") or {}).items():
                seen.setdefault(label, []).append(float(used))
        except (TypeError, ValueError, AttributeError):
            pass
    est = {label: (max(sorted(v)[len(v) // 2], floor) if floor and len(v) < 3 else sorted(v)[len(v) // 2])
           for label, v in seen.items() if v}
    if est and floor:
        for label in labels:
            est.setdefault(label, floor)
    if cap is not None:
        est = {k: min(v, cap) for k, v in est.items()}
    return est


def window_fit(estimates: dict[str, float], windows: dict) -> tuple[str | None, bool]:
    """(refusal reason or None, near-limit) comparing each window's estimate with its own remaining (acp-dispatch's check)."""
    near = False
    for label, est in sorted(estimates.items()):
        rem = windows.get(label)
        if rem is None:
            continue
        if est > float(rem):
            return f"estimated use {est:.1f}% > {float(rem):.1f}% left on {label}", near
        near = near or est <= float(rem) <= est * 1.5
    return None, near


def same_workload(row: dict, kind: str | None, effort: str | None, strict: bool = False) -> bool:
    """Does a history row measure the same workload (kind and effort) as the request? A field the row does not carry cannot
    contradict the request; `strict` (a kind with its own estimate floor) requires equal, recorded fields. Reached from
    `history_rows`, which acp-dispatch's `_history_rows` and the planner's `kind_rows` share (adversary 7802361 A3,
    bcdd223 A1 and d13f2ed A1 are the cases behind the rule)."""
    pairs = ((row.get("kind"), kind), (row.get("effort"), effort))
    if strict:
        return all(want is not None and have == want for have, want in pairs)
    return all(have is None or have == want for have, want in pairs)


def record_paths(items: list[str]) -> list[Path]:
    """Job record files under state roots (`ROOT/jobs/*.json` and `ROOT/*/jobs/*.json`) or listed .json files."""
    paths: list[Path] = []
    for item in items:
        p = Path(item).expanduser()
        if p.is_dir():
            paths += sorted(set(p.glob("jobs/*.json")) | set(p.glob("*/jobs/*.json")))
        elif p.suffix == ".json":
            paths.append(p)
    return paths


PLACEHOLDER_MODELS = frozenset({"m1"})   # test placeholders (acp-dispatch passes its own PLACEHOLDER_MODELS, the same set)


def load_history(paths: list[Path]) -> list[tuple[float, dict]]:
    """(mtime, row) of every readable record under `paths` that carries a measurement; the unfiltered half of `history_rows`."""
    rows: list[tuple[float, dict]] = []
    for path in paths:
        try:
            row = json.loads(path.read_text())
            mtime = path.stat().st_mtime
        except (OSError, ValueError, TypeError):
            continue
        if not isinstance(row, dict):
            continue
        if row.get("measured_usage_pct") is None and not row.get("measured_usage_windows"):
            continue
        rows.append((mtime, row))
    return rows


def select_history(rows: list[tuple[float, dict]], agent: str, model: str | None, *, skip_placeholders: bool,
                   placeholder_models: frozenset[str] = PLACEHOLDER_MODELS, kind: str | None = None,
                   effort: str | None = None, strict: bool = False) -> list[tuple[float, dict]]:
    """The `load_history` rows matching agent x model x kind x effort, newest first."""
    out = [(mtime, row) for mtime, row in rows
           if row.get("agent") == agent and row.get("model") == model and same_workload(row, kind, effort, strict)
           and not (skip_placeholders and str(row.get("model") or "") in placeholder_models)]
    out.sort(key=lambda t: t[0], reverse=True)
    return out


def history_rows(paths: list[Path], agent: str, model: str | None, *, skip_placeholders: bool,
                 placeholder_models: frozenset[str] = PLACEHOLDER_MODELS, kind: str | None = None,
                 effort: str | None = None, strict: bool = False) -> list[tuple[float, dict]]:
    """(mtime, row) for measured records matching agent x model x kind x effort, newest first (acp-dispatch's `_history_rows`)."""
    return select_history(load_history(paths), agent, model, skip_placeholders=skip_placeholders,
                          placeholder_models=placeholder_models, kind=kind, effort=effort, strict=strict)


FRONTIER_HISTORY_MAX = 20           # acp-dispatch's machine-wide history window (measured_history)
_FRONTIER_HISTORY_MEMO: dict[str, tuple[float, list[tuple[float, dict]]]] = {}   # state roots -> (read at, load_history rows)
FRONTIER_HISTORY_TTL = 30.0


def frontier_model_tokens() -> list[str]:
    """Union of [dispatch].frontier_models and every spelling/alias of each tiered
    vendor's frontier role from config/model-tiers.toml."""
    toks: list[str] = []
    seen: set[str] = set()
    for tok in list((POLICY.get("dispatch") or {}).get("frontier_models") or []) + list(
        _model_tiers.frontier_tokens(MODEL_TIERS)
    ):
        low = str(tok).lower()
        if low and low not in seen:
            seen.add(low)
            toks.append(str(tok))
    return toks


def _token_matches(tok: str, low: str) -> bool:
    """Does the lower-cased model `low` carry the frontier token `tok`? A token with a wildcard names a family
    (`gpt-*-astra`): it matches a model that contains an id of that family, so a newer release (gpt-6.2-astra) is frontier the
    day it resolves, with no list edit. A model that is itself still an UNRESOLVED family string (`gpt-*-astra`, no catalog and
    no state) carries the token's glob text, so it matches too and keeps its frontier floor and refusal rules."""
    tok = tok.lower()
    return tok in low or (_family.is_family(tok) and bool(_family.family_regex(tok).search(low)))


def is_frontier_model(model: str | None) -> bool:
    """A frontier token (dispatch list ∪ model-tiers frontier spellings) is a substring of the model."""
    low = (model or "").lower()
    return bool(low) and any(_token_matches(str(tok), low) for tok in frontier_model_tokens())


def is_frontier_slice_model(model: str | None) -> bool:
    """May `model` take a `frontier` slice? A frontier model (`is_frontier_model`) or a `[dispatch].frontier_slice_models` family.
    Neon is frontier r3 (operator 2026-11-21) but stays out of `frontier_models`, which also floors every slice of a matching
    model, Neon judgment included; `adjust` asks this, so its never-downgrade rule does not refuse a Neon frontier route."""
    toks = list((POLICY.get("dispatch") or {}).get("frontier_slice_models") or [])
    return is_frontier_model(model) or any(_slice_token_matches(str(t), model) for t in toks)


def _frontier_slice_only(svc: Service, kind: str) -> bool:
    """Is `svc` a pool that takes a `frontier` slice only as a slice model (`frontier_slice_models`: Neon, Carbon, cursor-grok), not as a
    `frontier_models` model (Astra, Fable)? Only for kind `frontier`. `route` keeps such a pool behind every frontier_models
    pool with room, whatever the pressure, burn bonus or pace penalty says (adversary PR 899 MED-1 rounds 1 and 2, 2026-11-21: the
    3-point pace penalty on a hot Astra pool, or the 4-point burn bonus, otherwise carried the hardest slice to an r3/r4/r6 pool)."""
    if kind != "frontier":
        return False
    model = svc.models.get("frontier", "")
    return bool(model) and not is_frontier_model(model)


def _frontier_tail(svc: Service, kind: str) -> bool:
    """Is `svc` in the tail of the `frontier` order: a slice-only pool (`_frontier_slice_only`: Neon, Carbon, cursor-grok) or a
    `fallback_after` pool? `route` sorts the tail behind every other frontier pool that has room and orders it by static rank,
    not pressure: Neon (r3), antigravity-carbon (r4), cursor-grok (r6) (2026-11-30: Neon and Carbon only in Antigravity Gemini)."""
    return kind == "frontier" and (_frontier_slice_only(svc, kind) or bool(svc.fallback_after))


def _slice_token_matches(tok: str, model: str | None) -> bool:
    """Does the id in `model` (its first word; the effort flag is not part of the id) BE the whole slice-model `tok`, a literal
    or a family? Unlike `_token_matches` it is anchored: `grok-*` is `grok-4.7`, not `grok-4.7-fast`, `grok-3-mini` or `cursor/grok-4`
    (adversary PR 899 LOW-2, 2026-11-21). An unresolved family string is its own glob text and matches itself."""
    words = (model or "").lower().split()
    tok = tok.lower()
    if not words or not tok:
        return False
    mid = words[0]
    return mid == tok or (_family.is_family(tok) and bool(_family.family_regex(tok).fullmatch(mid)))


def floor_lookup(table: dict[str, float], name: str, kind: str | None, frontier_model: bool) -> float | None:
    """The estimate floor `table` gives a slice of service `name`, or None when it names none: `SERVICE:frontier` floors a
    [dispatch].frontier_models slice and wins over `SERVICE:KIND`, which wins over `SERVICE`. The one lookup of the planner
    (`estimate_floor`) and of acp-dispatch (`estimate_floor_and_cap`)."""
    floor = table.get(name)
    if kind and kind != "frontier" and f"{name}:{kind}" in table:
        floor = table[f"{name}:{kind}"]
    if frontier_model and f"{name}:frontier" in table:
        floor = table[f"{name}:frontier"]
    return floor


def kind_floor_applies(floors: dict[str, float], name: str, kind: str | None) -> bool:
    """Is there an estimate floor for exactly this service's kind (`SERVICE:KIND`, kind not frontier)? Then history is matched strictly."""
    return bool(kind) and kind != "frontier" and f"{name}:{kind}" in floors


def base_floors() -> dict[str, float]:
    """[dispatch.estimate_floor] as floats (acp-dispatch's ESTIMATE_FLOOR)."""
    return {str(k): float(v) for k, v in ((POLICY.get("dispatch") or {}).get("estimate_floor") or {}).items()}


def planned_spec(svc: Service, kind: str, info: dict[str, Any]) -> tuple[str | None, str | None]:
    """(model, effort) `plan` would hand acp-dispatch for `kind` on `svc` (`suggest_model`: the profile's model, claude's
    frontier slot is always Fable); None for a part the profile does not name."""
    try:
        spec = suggest_model(svc, kind, info).split()
    except ValueError:
        return None, None
    effort = spec[spec.index("--effort") + 1] if "--effort" in spec and spec.index("--effort") + 1 < len(spec) else None
    return (spec[0] if spec else None), effort


def kind_rows(svc: Service, kind: str, info: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """The newest machine-wide measured slices of `kind` on the model and effort `plan` would hand acp-dispatch for `svc`, selected
    by the same filter acp-dispatch's `measured_history` uses (the planner has no task of its own, so only the machine-wide
    half). `ROUTE_AGENT_CALIBRATED_FLOOR=off` (the test suite) reads none. The record files are read once per state root and
    30 s, for every service and kind."""
    if os.environ.get("ROUTE_AGENT_CALIBRATED_FLOOR", "").strip().lower() in ("off", "0", "no", "false"):
        return []
    info = info or {}
    sf = Path(os.environ.get("SESSION_FINDER_STATE") or (Path.home() / ".local/state/session-finder"))
    key = f"{ACP_DISPATCH_STATE}|{sf}"
    now = time.time()
    hit = _FRONTIER_HISTORY_MEMO.get(key)
    if not hit or now - hit[0] >= FRONTIER_HISTORY_TTL:
        hit = (now, load_history(record_paths([str(ACP_DISPATCH_STATE), str(sf)])))
        _FRONTIER_HISTORY_MEMO[key] = hit
    model, effort = planned_spec(svc, kind, info)
    chosen = select_history(hit[1], svc.agent or svc.name, model, skip_placeholders=True, kind=kind, effort=effort,
                            strict=kind_floor_applies(base_floors(), svc.name, kind))
    return [r for _, r in chosen[:FRONTIER_HISTORY_MAX]]


_REPO_MEMO: dict[str, str | None] = {}
_WARNED_CWDS: set[str] = set()


def repo_of(directory: str | os.PathLike[str] | None) -> str | None:
    """Repository name of a working directory, lower case: the `origin` remote's last path part (a worktree such as
    ~/src/tendcf-foo-wt has the remote of its repository), else the basename of the git common dir's parent, else None."""
    if directory is None or not str(directory).strip():
        return None          # an empty string is not "here": Path('') resolves to the planner's cwd
    key = str(Path(directory).expanduser().resolve())
    if key in _REPO_MEMO:
        return _REPO_MEMO[key]

    def git(*argv: str) -> str:
        try:
            r = subprocess.run(["git", "-C", key, *argv], capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            return ""
        return r.stdout.strip() if r.returncode == 0 else ""
    name: str | None = None
    url = git("remote", "get-url", "origin")
    if url:
        name = url.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
        name = name.removesuffix(".git")
    if not name:
        common = git("rev-parse", "--path-format=absolute", "--git-common-dir")
        if common:
            top = Path(common)
            name = (top.parent if top.name == ".git" else top).name
    name = name.lower() if name else None
    _REPO_MEMO[key] = name
    return name


def scope_repo_of(args: argparse.Namespace) -> str | None:
    """The repository the slice works in for `candidate_block` (never_route, repo scope): the repo of --cwd when given, else of
    the planner's own cwd. `--repo` and slice names are not read: a pool restricted to a repository is judged by where
    the worker runs. None (fail closed) when that directory is no git repository or is gone."""
    cwd = getattr(args, "cwd", None)
    if cwd is None:
        return repo_of(os.getcwd())
    name = repo_of(cwd)          # an explicit but empty --cwd is None (fail closed), never the planner's cwd
    if name is None and str(cwd) not in _WARNED_CWDS:
        _WARNED_CWDS.add(str(cwd))
        print(f"route_agent: --cwd {str(cwd)!r} is empty, gone or no git repository: repo scope fails closed and "
              f"[dispatch.repo_overrides] do not apply", file=sys.stderr)
    return name


def override_repo_of(args: argparse.Namespace) -> str | None:
    """The repository whose `[dispatch.repo_overrides]` apply (tendcf's frontier order and estimate floors): an explicit `--repo`,
    else the repo of --cwd (`scope_repo_of`), as the scope reads it. Before 2026-11-22 the default was the planner's own cwd, so a
    lead planning tendcf slices from another repository got none of tendcf's overrides."""
    return args.repo or scope_repo_of(args)


def repo_floors(repo: str | None) -> dict[str, float]:
    """The `[dispatch.repo_overrides.REPO.estimate_floor]` table of `repo` (operator 2026-11-01), {} for any other repo."""
    if not repo:
        return {}
    table = ((POLICY.get("dispatch") or {}).get("repo_overrides") or {}).get(str(repo).lower()) or {}
    return {str(k): float(v) for k, v in (table.get("estimate_floor") or {}).items()}


def repo_frontier_order(repo: str | None) -> tuple[str, ...]:
    """`[dispatch.repo_overrides.REPO] frontier_order` of `repo` (a repository's declared frontier reviewer order, rt-01
    2026-11-14; updated 2026-11-30: tendcf's order is Astra, Fable, Neon, Carbon), () for any other repo. Names are validated at load
    (`_check_frontier_orders`)."""
    if not repo:
        return ()
    table = ((POLICY.get("dispatch") or {}).get("repo_overrides") or {}).get(str(repo).lower())
    order = table.get("frontier_order") if isinstance(table, dict) else None
    return tuple(x for x in order if isinstance(x, str)) if isinstance(order, list) else ()


def estimate_floor(svc: Service, kind: str, info: dict[str, Any], repo: str | None = None) -> tuple[float, float | None]:
    """(estimate floor, cap) of a `kind` slice on `svc` in `repo`, by the lookup acp-dispatch's `estimate_floor_and_cap` uses
    (`floor_lookup`, on the model `plan` would hand it): [dispatch.estimate_floor], replaced by the repo's override when that
    names the slice, which is then also the cap. (0.0, None): no floor, whatever the service or kind."""
    model, _ = planned_spec(svc, kind, info)
    frontier = is_frontier_model(model)
    over = floor_lookup(repo_floors(repo), svc.name, kind, frontier)
    if over is not None:
        return over, over
    base = floor_lookup(base_floors(), svc.name, kind, frontier)
    return (base if base is not None else 0.0), None


def _window_sample_counts(rows: list[dict[str, Any]], labels: set[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        win = row.get("measured_usage_windows")
        if not isinstance(win, dict):
            continue
        for label, used in win.items():
            if label in labels and used is not None:
                try:
                    float(used)
                except (TypeError, ValueError):
                    continue
                counts[label] = counts.get(label, 0) + 1
    return counts


def _scalar_pcts(rows: list[dict[str, Any]]) -> list[float]:
    out: list[float] = []
    for row in rows:
        val = row.get("measured_usage_pct")
        if val is not None:
            try:
                out.append(float(val))
            except (TypeError, ValueError):
                continue
    return out


def _fits_rows(rows: list[dict[str, Any]], floor: float, cap: float | None,
               left: float, windows: dict[str, Any]) -> bool:
    per_window = {k: v for k, v in estimate_windows_from_rows(rows, floor, list(windows), cap).items()
                  if windows.get(k) is not None}
    if per_window:
        return window_fit(per_window, windows)[0] is None
    return left >= estimate_from_history(_scalar_pcts(rows), floor, cap=cap)


def _parent_uncalibrated_fits(parent_rows: list[dict[str, Any]], rows: list[dict[str, Any]],
                              floor: float, cap: float | None, left: float, windows: dict[str, Any]) -> bool:
    if not parent_rows:
        return True
    if windows:
        own_counts = _window_sample_counts(rows, set(windows))
        uncalibrated = {k: v for k, v in windows.items() if own_counts.get(k, 0) < 3}
        if not uncalibrated:
            return True
        parent_per_window = {
            k: v for k, v in estimate_windows_from_rows(parent_rows, floor, list(uncalibrated), cap).items()
            if uncalibrated.get(k) is not None
        }
        if parent_per_window:
            return window_fit(parent_per_window, uncalibrated)[0] is None
        if len(_scalar_pcts(rows)) >= 3:
            return True
        est = estimate_from_history(_scalar_pcts(parent_rows), floor, cap=cap)
        return all(float(rem) >= est for rem in uncalibrated.values())
    if len(_scalar_pcts(rows)) >= 3:
        return True
    return _fits_rows(parent_rows, floor, cap, left, windows)


def pool_fits(svc: Service, kind: str, info: dict[str, Any], *, min_headroom: float = 15.0, repo: str | None = None) -> bool:
    """Would the deleted acp-dispatch have admitted a `kind` slice onto `svc` given its reading `info` (remaining, windows)? The router floor, and
    for EVERY service and kind (floor or none, measured or not) the same fit acp-dispatch applied (history, 2026-11-14): each window's measured
    estimate against that window's own remaining when a window estimate applies, else the scalar estimate against the tightest
    window. Both callers use the same rows, filters, floor lookup and arithmetic (`kind_rows`, `estimate_floor`,
    `estimate_from_history`, `estimate_windows_from_rows`, `window_fit`); there is no early return for a service without a
    floor, so measured history binds an unfloored pool too. Unmeasured, the planner's estimate is acp-dispatch's smallest
    brief-size default (3%, raised to the floor): it has no brief. A task's own history is invisible to the planner (a slice
    sent from a task with 3+ own measured slices can be estimated differently), as was a slice's in-flight reservation (acp-dispatch's, now gone). The
    verdict also assumes the slice is routed with the model and effort `plan` prints (`models.KIND`, `--effort high`): a
    dispatch without `--effort` filters the history on no effort and can read other rows (2026-11-01 live: median 12 and a
    5-hour estimate of 100, against 2 and 73), so route with the effort `plan` prints. For a same-adapter `shares_pool` peer
    (e.g. `antigravity-carbon` on `antigravity-neon`'s `google:gemini` window), any window (or scalar reading when no windows
    are present) with fewer than three comparable measurements of `svc`'s own also inherits the parent's measured history for
    that kind so an uncalibrated costlier tier cannot bypass the parent's measured window fit."""
    left = info.get("remaining")
    if left is None:
        return True
    if left < max(min_headroom, svc.reserve_floor):
        return False
    floor, cap = estimate_floor(svc, kind, info, repo)
    rows = kind_rows(svc, kind, info)
    windows = {k: v for k, v in (info.get("windows") or {}).items() if v is not None}
    if not _fits_rows(rows, floor, cap, left, windows):
        return False
    if kind == "frontier" and _is_named_claude_profile(svc.acp_agent):
        fable_left = _pct((info.get("sublimits") or {}).get("fable"))
        if fable_left is None or estimate_from_history(_scalar_pcts(rows), floor, cap=cap) > fable_left:
            return False
    if svc.shares_pool:
        parent = BY_NAME.get(svc.shares_pool)
        if parent is not None and parent.acp_agent == svc.acp_agent and parent.models.get(kind):
            parent_floor, parent_cap = estimate_floor(parent, kind, info, repo)
            parent_rows = kind_rows(parent, kind, info)
            if not _parent_uncalibrated_fits(
                parent_rows, rows, max(floor, parent_floor),
                cap if cap is not None else parent_cap, left, windows,
            ):
                return False
    return True


def configured_everyday_estimate(svc: Service, kind: str, repo: str | None) -> float | None:
    """The configured everyday estimate, with no frontier key or inferred default."""
    override = floor_lookup(repo_floors(repo), svc.name, kind, False)
    return override if override is not None else floor_lookup(base_floors(), svc.name, kind, False)


def pool_usable(svc: Service, kind: str, quota: dict[str, Any], *, min_headroom: float = 15.0,
                repo: str | None = None, ignore_frontier_floors: bool = False) -> bool:
    """Could `svc` take `kind` now by quota and readiness? Short means: ineligible,
    not ready, below a frontier floor, or the pool's tightest window not fitting the slice
    (`pool_fits`). A pool with no reading is usable unless it is a reserve or a fallback (fail closed)."""
    info = (quota or {}).get(svc.name) or {}
    if info.get("pi_account_block") or not svc.eligible(kind, quota) or not service_ready(svc):
        return False
    if _is_named_claude_profile(svc.acp_agent) and (
        _named_claude_block(svc, info) or (kind == "frontier" and _named_claude_frontier_block(svc, info, check_floor=False))
    ):
        return False
    if kind == "frontier" and not ignore_frontier_floors and frontier_floor_gates(svc, info):
        return False                       # not a candidate, never Opus in its place
    left = info.get("remaining")
    if left is None:
        return not (svc.reserve_floor or svc.fallback_after)
    return pool_fits(svc, kind, info, min_headroom=min_headroom, repo=repo)


def fallback_block(svc: Service, kind: str, quota: dict[str, Any], *, services: dict[str, Service] | None = None,
                   min_headroom: float = 15.0, repo: str | None = None) -> str | None:
    """Why `svc`, a fallback (`fallback_after`), may not take `kind` now: every service it sits behind is usable. None when it
    may (some pool it sits behind is short, or it is no fallback). The one predicate of the planner (`route`) and of
    (history) acp-dispatch's fallback-only enforcement, deleted 2026-11-14. `services` maps names to the services that exist (default: the whole policy,
    a name not in it counts as short)."""
    if not svc.fallback_after:
        return None
    known = BY_NAME if services is None else services
    ok = [n for n in svc.fallback_after
          if n in known and pool_usable(known[n], kind, quota, min_headroom=min_headroom, repo=repo)]
    if len(ok) < len(svc.fallback_after):
        return None
    return (f"{svc.name} is a fallback behind {', '.join(svc.fallback_after)} (operator 2026-10-31) and "
            f"{', '.join(ok)} can take --kind {kind} now; use it only when one is short of quota")


def keeper_low_bid(
    kind: str, quota: dict[str, Any], services: list[Service], role: str | None, account_pool: str | None = None,
) -> tuple[dict[str, str], set[str]]:
    """Return reservation refusals and services eligible for a capped bid."""
    reserve = KEEPER_RESERVE
    if reserve is None:
        return {}, set()
    reserved = shared_pool_peers(reserve.pools, _known_services(quota))
    blocked: dict[str, str] = {}
    capped: set[str] = set()
    for svc in services:
        if kind not in svc.good_at:
            continue
        if svc.name not in reserved:
            if role == "keeper":
                blocked[svc.name] = f"{svc.name}: outside keeper's reserved pools"
            continue
        if role == "keeper":
            continue
        label = f"{svc.name}: keeper-reserve low-bid cap"
        model = svc.models.get(kind, "").partition(" ")[0]
        if role in reserve.separate_roles:
            blocked[svc.name] = f"{label} excludes the {role} seat from the keeper pool"
        elif svc.name == account_pool == "claude":
            continue  # a positive operator selection waives the low-bid cap
        elif kind in ("judgment", "frontier") or not any(
            model == family or re.fullmatch(rf"claude-{family}-[0-9]+(?:[.-][0-9]+)*", model)
            for family in reserve.model_families
        ):
            blocked[svc.name] = f"{label} rules out {kind} profile ({model or 'no model'})"
        else:
            # A peer's own reading can be tighter than its parent's, but it cannot raise the pool's headroom.
            rows = [quota.get(name) or {} for name in (svc.name, svc.shares_pool) if name]
            readings = [_pct(value) for info in rows
                        for value in (info.get("remaining"), *(info.get("windows") or {}).values())]
            ages = [_clean_age(info.get("age_s")) for info in rows]
            floor = reserve.min_headroom
            if None in readings or any(age is None or age > STALE_SOFT for age in ages):
                blocked[svc.name] = f"{label} needs fresh headroom in every window (floor {floor:g}%)"
            elif (left := min(readings)) < floor:
                blocked[svc.name] = f"{label}: {left:g}% headroom is below the {floor:g}% floor"
            else:
                capped.add(svc.name)
    return blocked, capped


def keeper_skip_notes(kind: str, quota: dict[str, Any], role: str | None,
                      account_pool: str | None = None) -> list[str]:
    if KEEPER_RESERVE is None:
        return []
    services = [s for s in discover(quota) if account_pool is None or s.name == account_pool]
    blocked, _ = keeper_low_bid(kind, quota, services, role, account_pool)
    return list(blocked.values())


def route(kind: str, *, quota: dict[str, Any] | None = None,
          min_headroom: float = 15.0,
          exclude: frozenset[str] | set[str] = frozenset(),
          exclude_pools: frozenset[str] | set[str] = frozenset(),
          repo: str | None = None,
          avoid: frozenset[str] | set[str] = frozenset(), need_profile: bool = True,
          scope_repo: str | None = None, role: str | None = None,
          account_pool: str | None = None, pi_models: set[str] | None = None,
          prefer_fallback: bool = False) -> Choice | None:
    """Choose a service for `kind`, preferring idle paid capacity for bulk.

    A pool with no model profile for `kind` (`models[kind]`) is passed over (rt-bulk: its dispatch line would carry a
    `--provider` placeholder and `dispatch_warnings` would block the slice) and named in `Choice.skipped`; only when no
    other pool can take the kind is it chosen anyway, placeholder and warning as before (`need_profile=False`).

    Score = rank + (100 − remaining) × weight / 10, then pace/reset adjustments
    (2026-10-18): burn_first_bonus when expected waste at reset is high (or the
    static TOML flag when waste is unknown), and a pace_penalty when the
    binding window is burning ahead of schedule.

    `exclude` names individual services to skip (full for this wave, or an unlaunchable/held slot). `exclude_pools`
    names services whose entire shared quota pool (parent and `shares_pool` siblings, via `shared_pool_peers`) must be
    skipped after a shared-quota refusal. `avoid` (route_adjust holds) skips candidates without moving the quality
    band's anchor.

    `scope_repo` is the repository of the slice's --cwd (`repo_of`; never the `repo` name, which only selects
    `[dispatch.repo_overrides]`), which `candidate_block` reads for
    `[routing].never_route`, `[routing.repo_scoped]` and the Pi pool acceptance (2026-11-22). A barred pool is no
    candidate and no anchor of the quality band, and is named in `Choice.barred` (and the JSON output's `barred`). Fail closed: no `scope_repo`
    means no repo-scoped pool."""
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}")
    quota = {} if quota is None else quota
    services = [s for s in discover(quota) if account_pool is None or s.name == account_pool]
    original_quota = quota
    quota = _pi_routing_quota(services, kind, quota, min_headroom=min_headroom, repo=repo,
                              available_models=pi_models)
    role_allowed = role_allowed_pools(role)
    barred = _barred(services, quota, scope_repo, role=role, prefer_fallback=prefer_fallback)
    excluded = set(exclude) | shared_pool_peers(exclude_pools, _known_services(quota))
    keeper_blocked, capped = keeper_low_bid(kind, quota, services, role, account_pool)
    best = quality_best(kind, services, excluded | barred.keys() | keeper_blocked.keys(), quota,
                        need_profile=need_profile, role_allowed=role_allowed)
    gap = QUALITY_MAX_RANK_GAP.get(kind)
    by_name = {s.name: s for s in services if s.name not in keeper_blocked}

    scored: list[tuple[float, Service, float | None, list[str]]] = []
    skipped = [why for name, why in keeper_blocked.items() if name not in excluded and name not in avoid]
    barred_list: list[str] = []            # barred pools are named in Choice.barred and never re-open the unprofiled retry below
    missing_profile = False
    profiled = False                       # some pool that can take `kind` has a model profile (headroom aside)
    for svc in services:
        if svc.name in barred:
            if svc.eligible(kind, quota, role_allowed=role_allowed,
                            any_headroom=bool(quota.get(svc.name, {}).get("pi_account_block"))):
                barred_list.append(barred[svc.name])
            continue
        if not svc.eligible(kind, quota, role_allowed=role_allowed):
            continue
        if svc.name in keeper_blocked:
            continue
        eff_agent, eff_models, _ = effective_transport(svc, kind=kind, prefer_fallback=prefer_fallback)
        has_profile = bool(eff_models.get(kind))
        profiled = profiled or has_profile     # counted before exclude/avoid: a full, held or disabled profiled pool still queues
        if svc.name in excluded or svc.name in avoid:
            continue
        if need_profile and not has_profile:
            missing_profile = True
            skipped.append(f"{svc.name}: no model profile for {kind}")
            continue
        ready_target = (replace(svc, ready_probe="pi")
                        if prefer_fallback and eff_agent == "pi" and svc.ready_probe == "cursor-or-pi" else svc)
        if kind != "api-only" and not service_ready(ready_target):
            continue                       # e.g. omp without a working Anthropic login
        if kind == "frontier" and frontier_floor_gates(svc, quota.get(svc.name) or {}):
            continue                       # Fable short: wait for its window, never hand a frontier slice to Opus (operator 2026-11-13)
        if kind == "frontier" and _is_named_claude_profile(svc.acp_agent):
            if reason := _named_claude_frontier_block(svc, quota.get(svc.name) or {}):
                skipped.append(reason)
                continue
        if fallback_block(svc, kind, quota, services=by_name, min_headroom=min_headroom, repo=repo) is not None:
            continue                       # a fallback: only while a pool it sits behind is short
        if gap is not None and best is not None and svc.rank_for(kind) - best.rank_for(kind) > gap:
            continue                       # outside the quality band: quota never buys this pool in
        info = quota.get(svc.name) or {}
        if stale_why := _route_stale_block(svc, info):
            skipped.append(stale_why)
            continue
        has_plan_peer = bool(api_failover_plan_peers(svc, kind, services))
        if failover_blk := api_failover_block(svc, kind, info, has_plan_peer=has_plan_peer):
            skipped.append(failover_blk)
            continue
        remaining = info.get("remaining")
        if remaining is not None and not pool_fits(svc, kind, info, min_headroom=min_headroom, repo=repo):
            continue                       # too tight to hand work to, a reserve at its floor, or (frontier) under the slice estimate acp-dispatch demands
        if remaining is None and (svc.reserve_floor or svc.fallback_after):
            continue                       # a reserve or a fallback_after pool with no fresh reading fails closed (review 2026-10-15; 2026-10-31)
        # Lower is better. Rank encodes fitness; headroom pulls idle pools up
        # for bulk work and is only a tie-break for judgment, where capability
        # must dominate cost.
        weight = 1.0 if kind in ("bulk", "mechanical", "research") else 0.25
        if remaining is None:
            # Unmeasured capacity is a worse bet than measured headroom: we
            # cannot tell whether it is idle or exhausted. Penalise it so a
            # peer with known room wins, while still leaving it reachable as
            # a last resort rather than dropping it from the roster.
            pressure = 5.0
        else:
            pressure = (100.0 - remaining) * weight / 10.0
        rank = svc.rank_for(kind) + pressure
        tags: list[str] = []
        if svc.name in capped:
            tags.append(f"keeper-reserve low-bid cap: {KEEPER_RESERVE.min_headroom:g}% floor, "
                        f"{svc.models[kind].split()[0]}")
        # A frontier slice is not spent to burn idle quota on a pool outside `frontier_models` (Neon r3, Carbon r4, cursor-grok r6): the
        # bonus (4.0) would lift it above the Astra/Fable tier the policy calls frontier (adversary PR 899 MED-1, 2026-11-21)
        burn_bonus_ok = not _frontier_slice_only(svc, kind)
        waste = expected_waste(remaining, info.get("pace_ratio"),
                               info.get("resets_at"), info.get("window_minutes"))
        grant = False
        if waste is None and svc.grant_days:
            waste = grant_waste(remaining, info.get("resets_at"), svc.grant_days)
            grant = waste is not None
        if waste is not None:
            # Reserves keep their floor gate; never boost them to burn unused
            # quota (2026-10-18 review finding 6c).
            # A fallback_after pool never outranks a usable pool it sits behind: no bonus either (adversary N1, 2026-11-01).
            if waste >= BURN_FIRST_WASTE_MIN and not svc.reserve_floor and not svc.fallback_after and burn_bonus_ok:
                rank -= BURN_FIRST_BONUS
                if grant:
                    tags.append(f"burn before reset: {waste:.0f}% of the grant is ahead "
                                "of an even spend and expires unspent otherwise")
                else:
                    tags.append(f"would waste {waste:.0f}% at reset")
        elif svc.burn_first and not svc.fallback_after and burn_bonus_ok and remaining is not None and remaining >= BURN_FIRST_MIN:
            # Static TOML fallback only when waste cannot be computed.
            rank -= BURN_FIRST_BONUS
        pace = info.get("pace_ratio")
        if pace is not None:
            try:
                pace_f = float(pace)
            except (ValueError, TypeError):
                pace_f = None
            if pace_f is not None and pace_f > PACE_PENALTY_ABOVE:
                pen = PACE_PENALTY
                if kind in ("judgment", "frontier"):
                    pen = pen * PACE_PENALTY_JUDGMENT_FACTOR
                rank += pen
                tags.append(f"pace {pace_f:.1f}× (penalty {pen:g})")
        scored.append((rank, svc, remaining, tags))

    if not scored:
        if need_profile and missing_profile and not profiled:
            # NO pool that can take the kind has a profile: an unprofiled one stays reachable, placeholder and warning intact.
            # A profiled pool that is merely full queues the slice instead (a placeholder line would only be blocked)
            return route(kind, quota=original_quota, min_headroom=min_headroom, exclude=exclude,
                         exclude_pools=exclude_pools, repo=repo, avoid=avoid,
                         need_profile=False, scope_repo=scope_repo, role=role, account_pool=account_pool,
                         pi_models=pi_models, prefer_fallback=prefer_fallback)
        return None
    # A `fallback_after` pool sorts behind every candidate it sits behind, whatever the scores say: ordering is structural, not
    # a tie of rank + pressure + penalties (Codex review of PR 224, round 6). The pool must be in `scored`, i.e. take the kind now.
    # A pool a wave cap or an `exclude` took out is not short on quota, so it does not admit a `fallback_after` pool
    # (`fallback_block` reads quota only); it is admitted only while a pool it sits behind is quota-short
    # (docs/model-routing.md B4a; adversary PR 921 r1 MED-1, r2 LOW-1).
    candidates = {s.name for _, s, _, _ in scored}
    # A repo's declared frontier reviewer order (`frontier_order`) sorts the pools that already passed every gate above:
    # listed pools by their position, unlisted ones after them, the score only inside a position. It never admits a pool a
    # gate closed, and a fallback still sorts behind the pools it sits behind.
    order = repo_frontier_order(repo) if kind == "frontier" else ()
    position = {n: i for i, n in enumerate(order)}
    # Value-based route choice per model (#1865): when multiple eligible routes serve the SAME
    # canonical model (e.g. `claude` subscription plan at $0/MTok vs `anthropic` API at ~$4/MTok),
    # the cheaper route wins regardless of headroom/burn-first adjustments.
    cheapest_by_model: dict[str, float] = {}
    for _, s, _, _ in scored:
        cm = canonical_model_id(s.models.get(kind))
        mc = route_marginal_cost_usd_per_mtok(s, kind)
        if cm and mc is not None:
            prev = cheapest_by_model.get(cm)
            if prev is None or mc < prev:
                cheapest_by_model[cm] = mc

    def _same_model_more_expensive(s: Service) -> bool:
        cm = canonical_model_id(s.models.get(kind))
        mc = route_marginal_cost_usd_per_mtok(s, kind)
        if not cm or mc is None or cm not in cheapest_by_model:
            return False
        return mc > cheapest_by_model[cm]

    scored.sort(key=lambda t: (any(n in candidates for n in t[1].fallback_after),
                               kind in t[1].fallback_kinds,   # last-resort kinds sort last, whatever the score
                               position.get(t[1].name, len(position)),
                               _frontier_tail(t[1], kind),   # frontier: Neon, Carbon and cursor-grok sort behind every other frontier_models pool that has room
                               _same_model_more_expensive(t[1]),   # cheaper route for the same canonical model wins (plan $0/MTok over API ~$X/MTok)
                               t[1].rank_for(kind) if _frontier_tail(t[1], kind) else 0.0,   # the tail is ordered by static rank, not by pressure
                               t[0], t[1].name))
    best_score, best, remaining, tags = scored[0]
    best_cost = route_marginal_cost_usd_per_mtok(best, kind)
    failover_warning = ""
    if is_api_route(best):
        plan_peers = api_failover_plan_peers(best, kind, services)
        if plan_peers and not any(p.name in candidates for p in plan_peers):
            route_label = f"{best.acp_agent}/{best.name}" if best.acp_agent == "pi" else best.name
            price_text = format_mtok_price(best_cost) if best_cost is not None else "metered API"
            peer_notes: list[str] = []
            for p in plan_peers:
                if p.name in keeper_blocked:
                    peer_notes.append(keeper_blocked[p.name])
                elif p.name in barred:
                    if not (_is_named_claude_profile(p.acp_agent) and p.name not in original_quota):
                        peer_notes.append(barred[p.name])
                elif p.name in excluded:
                    peer_notes.append(f"{p.name}: excluded/disabled")
                else:
                    pinfo = quota.get(p.name) or {}
                    prem = pinfo.get("remaining")
                    if stale_p := _route_stale_block(p, pinfo):
                        peer_notes.append(stale_p)
                    elif prem is None:
                        peer_notes.append(f"{p.name}: no fresh reading")
                    else:
                        peer_notes.append(f"{p.name}: {prem:g}% headroom")
            detail = f" ({'; '.join(peer_notes)})" if peer_notes else ""
            failover_warning = f"plan pool below reserve; using {route_label} API at {price_text}{detail}"
            _log(f"failover {kind}: {failover_warning}")
            tags.append(f"API failover ({price_text})")
    why = [f"{kind}: {best.cli}"]
    if remaining is not None:
        why.append(f"{remaining:.0f}% headroom")
    why.extend(tags)
    if best.billing == "free":
        why.append("free tier")
    elif kind in ("bulk", "mechanical") and remaining is not None and remaining > 80:
        why.append("idle paid capacity")
    if best.reserve_floor and not best.measured_only:
        why.append(f"RESERVE: floor {best.reserve_floor:.0f}% left, one small slice, "
                   "check the window first")
    if best.note:
        why.append(best.note)
    eff_agent, eff_models, fb_warn = effective_transport(best, kind=kind, prefer_fallback=prefer_fallback)
    return Choice(best, remaining, best_score, "; ".join(why),
                  [s.name for _, s, _, _ in scored[1:4]],
                  model=suggest_model(best, kind, quota.get(best.name) or {}, agent=eff_agent, models=eff_models),
                  kind=kind, skipped=skipped, barred=barred_list,
                  model_note=model_note(best, kind, agent=eff_agent, models=eff_models),
                  failover_warning=failover_warning, marginal_cost_usd_per_mtok=best_cost,
                  dispatch_agent="" if eff_agent == best.acp_agent else eff_agent,
                  fallback_warning=fb_warn)


def _barred(services: list[Service], quota: dict[str, Any], scope_repo: str | None, *,
            role: str | None = None, prefer_fallback: bool = False) -> dict[str, str]:
    """`{service name: why}` for every service `candidate_block` refuses a slice working in `scope_repo`."""
    pi_off = (pi_unaccepted_services(role=role)
              if any(s.acp_agent == "pi" or s.fallback_agent == "pi" for s in services) else set())
    r_allowed = role_allowed_pools(role) if role else None
    return {s.name: why for s in services
            if (why := candidate_block(s, quota, scope_repo, pi_unaccepted=pi_off, role=role,
                                       role_allowed=r_allowed, prefer_fallback=prefer_fallback)) is not None}


def barred_notes(kind: str, quota: dict[str, Any] | None, scope_repo: str | None, *,
                 role: str | None = None, min_headroom: float = 15.0,
                 repo: str | None = None, pi_models: set[str] | None = None) -> list[str]:
    """The refusals that a choice would carry when no service can be selected."""
    services = list(discover(quota or {}))
    quota = _pi_routing_quota(services, kind, quota or {}, min_headroom=min_headroom, repo=repo,
                              available_models=pi_models)
    barred = _barred(services, quota, scope_repo, role=role)
    allowed = role_allowed_pools(role)
    return [barred[s.name] for s in services if s.name in barred
            and s.eligible(kind, quota, role_allowed=allowed,
                           any_headroom=bool(quota.get(s.name, {}).get("pi_account_block")))]


@dataclass
class WaveQuota:
    """The base reading and ordered debits used to check a fleet pool substitution."""

    base: dict[str, Any] = field(default_factory=dict)
    debits: dict[int, dict[str, Any]] = field(default_factory=dict)

    def alternative(self, index: int, svc: Service, kind: str, *, min_headroom: float,
                    repo: str | None) -> dict[str, Any] | None:
        quota = self.base
        for position, row in self.debits.items():
            if position >= index:
                break
            quota = subtract_reservations(quota, [row])
        routing_quota = _pi_routing_quota([svc], kind, quota, min_headroom=min_headroom, repo=repo)
        info = routing_quota.get(svc.name) or {}
        estimate = wave_estimate(svc, kind, info, repo)
        if not pool_usable(svc, kind, routing_quota, min_headroom=min_headroom, repo=repo):
            return None
        if kind == "frontier" and (plenty_remaining(info) is None or not frontier_estimate_fits(svc, info, estimate)):
            return None
        debit = {"pool": svc.name, "estimate_pct": estimate or 0.0, "kind": kind, "service": svc}
        quota = subtract_reservations(quota, [debit])
        peers = reservation_peers(svc.name, quota)
        for position, row in self.debits.items():
            if position <= index:
                continue
            if row["pool"] in peers:
                later = row["service"]
                later_quota = _pi_routing_quota([later], row["kind"], quota, min_headroom=min_headroom, repo=repo)
                if not pool_usable(later, row["kind"], later_quota, min_headroom=min_headroom, repo=repo):
                    return None
                if row["kind"] == "frontier" and not frontier_estimate_fits(
                        later, quota.get(later.name) or {}, row["estimate_pct"]):
                    return None
            quota = subtract_reservations(quota, [row])
        return dict(debit, info=info)


def frontier_estimate_fits(svc: Service, info: dict[str, Any], estimate: float | None) -> bool:
    if estimate is None or estimate_shortfall(info, estimate):
        return False
    if svc.name == "claude" or _is_named_claude_profile(svc.acp_agent):
        fable = _pct((info.get("sublimits") or {}).get("fable"))
        if fable is not None and estimate > fable:
            return False
    return True


def wave_estimate(svc: Service, kind: str, info: dict[str, Any], repo: str | None) -> float | None:
    if kind == "frontier":
        return slice_estimate(svc, kind, info, repo)
    if svc.billing == "subscription" and info.get("remaining") is not None:
        return configured_everyday_estimate(svc, kind, repo)
    return None


def plan(kinds: list[str], *, quota: dict[str, Any] | None = None,
         min_headroom: float = 15.0,
         exclude: frozenset[str] | set[str] = frozenset(),
         exclude_pools: frozenset[str] | set[str] = frozenset(),
         repo: str | None = None,
         kind_exclude: dict[str, set[str]] | None = None,
         reject: Callable[[str, Choice], str | None] | None = None,
         refusals: list[str | None] | None = None,
         scope_repo: str | None = None,
         role: str | None = None,
         account_pool: str | None = None,
         reservations: list[dict[str, Any]] | None = None,
         reservation_error: str | None = None,
         holder: str | None = None,
         unreserved_consumers: list[dict[str, Any]] | None = None,
         census_error: str | None = None,
         stale_watermarks: dict[str, float] | None = None,
         now: float | None = None,
         wave_quota: WaveQuota | None = None,
         ) -> list[tuple[str, Choice | None]]:
    """Assign each slice kind to a service for ONE wave, right now.

    `reservations` (active rows from `_ledger.view`) debit pool headroom: others' held rows,
    the holder's claimed or assigned rows, and every unreconciled settling row. A settling row
    past `SETTLE_MAX_S` (`settle_until <= now`) fails frontier
    admission closed on its pool and `shares_pool` peers. `unreserved_consumers` (live Paseo frontier agents not in any
    held reservation's `consumers`) each subtract their default frontier slice estimate from
    headroom. A holder can re-plan its own unclaimed and unassigned reservation. Reserve charges every active row. `reservation_error` (an unreadable ledger) and
    `census_error` (an unreadable Paseo census) fail closed: every `frontier` slice comes back None with that reason in
    `refusals`. None for all reservation/census arguments (the default) leaves a plan as it was before the ledger.

    `kind_exclude` (route_adjust, W8) holds pools off per kind (`route(avoid=)`, so the quality band
    keeps its anchor); it is soft: a kind that finds no room, or only a choice `reject` refuses, is routed
    again with them allowed, so a hold never strands a kind. `reject(kind, choice)` returns a refusal
    reason or None; a refused slice comes back None, does not debit wave headroom, and its reason is appended to
    `refusals` (one entry per slice, None when not refused). `scope_repo`: see `route` (the repo of the slices' --cwd).
    `exclude` skips named services only; `exclude_pools` expands across `shares_pool` parent and siblings.

    Greedy in the given order. Each selected frontier slice debits its estimated quota
    from the remaining wave. Re-plan when headroom changes."""
    known_services = _known_services(quota)
    full = set(exclude) | shared_pool_peers(exclude_pools, known_services)
    out: list[tuple[str, Choice | None]] = []
    t = time.time() if now is None else now
    timed_out_by_pool: dict[str, list[str]] = {}
    stale_wm_pools: set[str] = set()
    subtract_rows: list[dict[str, Any]] = []
    if stale_watermarks:
        for wp in stale_watermarks:
            stale_wm_pools |= reservation_peers(wp, quota)
    if reservations:
        counted = [
            x for x in reservations
            if holder is None or x["holder"] != holder or x["state"] != "held"
            or bool(x.get("launch_claim")) or bool(x.get("consumers")) or x.get("override_pending")
        ]
        for x in reservations:
            if x.get("state") == "settling" and x.get("settle_until", float("inf")) <= t:
                for n in reservation_peers(x["pool"], quota):
                    timed_out_by_pool.setdefault(n, []).append(str(x["id"]))
        subtract_rows.extend(counted)
    if unreserved_consumers:
        subtract_rows.extend(unreserved_consumers)
    if subtract_rows:
        quota = subtract_reservations(quota or {}, subtract_rows)
    if wave_quota is not None:
        wave_quota.base = quota or {}
        wave_quota.debits.clear()
    for index, kind in enumerate(kinds):
        if kind == "frontier" and _is_named_claude_profile(account_pool or ""):
            svc = BY_NAME.get(account_pool or "")
            reason = (_named_claude_frontier_block(svc, (quota or {}).get(svc.name) or {}) if svc is not None
                      else f"{account_pool}: no dedicated Claude pool configured")
            if reason:
                if refusals is not None:
                    refusals.append(reason)
                out.append((kind, None))
                continue
        if kind == "frontier" and reservation_error:
            if refusals is not None:
                refusals.append(f"frontier reservation ledger unreadable, failing closed: {reservation_error}")
            out.append((kind, None))
            continue
        if kind == "frontier" and census_error:
            if refusals is not None:
                refusals.append(f"frontier Paseo census unreadable, failing closed: {census_error}")
            out.append((kind, None))
            continue
        skip = full
        if kind == "frontier":
            skip = skip | set(timed_out_by_pool) | stale_wm_pools
            skip |= {
                svc.name for svc in known_services if "frontier" in svc.good_at
                and (info := (quota or {}).get(svc.name))
                and not frontier_estimate_fits(svc, info, slice_estimate(svc, kind, info, repo))
            }
        held = (kind_exclude or {}).get(kind) or set()
        choice = route(kind, quota=quota, min_headroom=min_headroom, exclude=skip,
                       repo=repo, avoid=held, scope_repo=scope_repo, role=role, account_pool=account_pool)
        reason = reject(kind, choice) if reject and choice is not None else None
        if held and (choice is None or reason):
            retry = route(kind, quota=quota, min_headroom=min_headroom, exclude=skip,
                          repo=repo, scope_repo=scope_repo, role=role, account_pool=account_pool)
            retry_reason = reject(kind, retry) if reject and retry is not None else None
            if retry is not None and (choice is None or not retry_reason):
                choice, reason = retry, retry_reason
        if reason:
            choice = None                  # refused: no quota debit, the caller reports the reason
        if kind == "frontier" and choice is None and reason is None:
            if timed_out_by_pool:
                blocked_pools = sorted(p for p in timed_out_by_pool if p not in full)
                if blocked_pools:
                    blocked_ids = sorted({rid for p in blocked_pools for rid in timed_out_by_pool[p]})
                    reason = _timed_out_settling_reason(blocked_pools, blocked_ids)
            if reason is None and stale_wm_pools:
                wm_blocked = sorted(p for p in stale_wm_pools if p not in full)
                if wm_blocked:
                    reason = _stale_watermark_reason(wm_blocked)
        if refusals is not None:
            refusals.append(reason)
        if choice is not None:
            svc = choice.service
            info = (quota or {}).get(svc.name) or {}
            if svc.acp_agent == "pi" and svc.name in PI_ACCOUNT_POOLS:
                info = {**info, "remaining": choice.remaining}
            estimate = wave_estimate(svc, kind, info, repo)
            if estimate is not None or wave_quota is not None:
                debit = {"pool": svc.name, "estimate_pct": estimate or 0.0, "kind": kind, "service": svc}
                if estimate:
                    quota = subtract_reservations(quota or {}, [debit])
                if wave_quota is not None:
                    wave_quota.debits[index] = debit
        out.append((kind, choice))
    return out


# HERMES_MODELS and HERMES_PROVIDER_NAME come from [hermes] in config/routing.toml.


def hermes_chain(quota: dict[str, Any] | None = None) -> list[dict[str, str]]:
    """Build Hermes's provider chain: free-first, then paid, headroom-ordered.

    Hermes's own `fallback_providers` only reacts to *failure* — it has no
    notion of cost or headroom, and cannot see pools Hermes has no provider
    for. This generates it from the same capability + headroom model the
    router uses, restricted to what we may legitimately call as an API.
    """
    quota = quota or {}
    eligible = [s for s in SERVICES if s.access == "api" and not s.retired]
    # Free before paid; within a tier, more headroom first. A pool we cannot
    # measure sorts last rather than being dropped.
    def key(s: Service) -> tuple[int, float]:
        rem = (quota.get(s.name) or {}).get("remaining")
        return (0 if s.billing == "free" else 1,
                -(rem if rem is not None else -1.0))
    chain = []
    for svc in sorted(eligible, key=key):
        for model in HERMES_MODELS.get(svc.name, []):
            chain.append({"provider": HERMES_PROVIDER_NAME.get(svc.name, svc.name),
                          "model": model,
                          "_pool": svc.name,
                          "_billing": svc.billing})
    return chain


def apply_hermes_chain(chain: list[dict[str, str]]) -> str:
    """Write the chain into Hermes's config.

    `hermes fallback add` is an interactive picker, so a generated chain has
    to be written to config.yaml directly. The primary is the chain head; the
    remainder becomes fallback_providers.
    """
    cfg = Path.home()/".hermes/config.yaml"
    text = cfg.read_text()
    backup = cfg.with_suffix(f".yaml.bak-generated-{datetime.now():%Y%m%d%H%M%S}")
    backup.write_text(text)

    head, *rest = chain
    text = re.sub(r"(?m)^model:\n(?:  .*\n)+",
                  "model:\n"
                  "  # GENERATED by bin/route_agent.py hermes-chain --apply.\n"
                  "  # Edit the model table there, not here.\n"
                  f"  provider: {head['provider']}\n"
                  f"  default: {head['model']}\n"
                  "  allow_paid_opencode_zen: false\n", text, count=1)
    body = "".join(f"  - provider: {e['provider']}\n    model: {e['model']}\n"
                   for e in rest)
    text = re.sub(r"(?m)^fallback_providers:\n(?:(?:  #.*|  - .*|    .*)\n)*",
                  "fallback_providers:\n"
                  "  # GENERATED — free tiers first, paid pools last. Only\n"
                  "  # providers whose terms permit direct API use appear here;\n"
                  "  # everything else is reachable only via its vendor CLI.\n"
                  + body, text, count=1)
    cfg.write_text(text)
    return str(backup)


# The main-loop ("Dann") substrate chain: Flash-primary, provider failover.
# Primary and fallback serve the SAME model (deepseek-v4.1-flash), so a provider
# failover does not change the model — which is what makes it safe against
# Paseo's per-provider constraint: `set_agent_model` refuses a provider other
# than the agent's, so a cross-provider move is a NEW session, never a live
# switch (that is what killed the ◈ Dann tab on 2026-10-23). A within-provider
# switch is lifecycle-safe but must also pass the model cost policy.
# Source of truth: spec/composite-individual/deepseek-cost-routing.md.
DANN_SUBSTRATE: tuple[tuple[str, str, str], ...] = (
    ("opencode-go", "opencode", "opencode-go/deepseek-v4.1-flash"),
    ("clinepass", "cline", "cline-pass/deepseek-v4.1-flash"),
)
# Costly Go models are explicit bounded advisors, never main-loop escalations.
# A measured pool below this much headroom is "tight": still in the chain, but
# an unmeasured pool is not preferred over it.
SUBSTRATE_MIN_HEADROOM = 10.0


def _substrate_pool_state(pool: str, quota: dict[str, Any] | None,
                          accounts: list[dict[str, Any]],
                          file_age: float | None = None,
                          ignore_absent: bool = False) -> dict[str, Any]:
    """Binding allowance across all measured windows, including monthly.

    Wide-open rate windows do not replenish an exhausted monthly budget. Keep
    monthly headroom visible, but never skip it to promote a spent Go pool.

    Applies the guards `load_snapshot` applies to the same rows: a row with an
    `error` is skipped; a row older than STALE_SOFT (or `reading_expired`) measures
    nothing except an exhausted window; a file older than STALE_HARD measures
    nothing. The fresh quota dict (`aiuse --available`) can only tighten the file's
    reading, never loosen it.
    """
    remaining: float | None = None
    monthly: float | None = None
    for a in accounts:
        if a.get("provider") != pool or a.get("error"):
            continue
        row_age = _clean_age(a.get("age_seconds"))
        if row_age is None and a.get("collected_at"):
            try:
                row_age = (datetime.now(UTC)
                           - datetime.fromisoformat(str(a["collected_at"]))).total_seconds()
            except (ValueError, TypeError):
                row_age = None
        if row_age is None:
            row_age = file_age
        if (row_age is not None and row_age > STALE_HARD) or (
                file_age is not None and file_age > STALE_HARD):
            continue                                  # hard-stale: unmeasured
        old = ((row_age is not None and row_age > STALE_SOFT)
               or a.get("reading_expired") is True)
        wins = a.get("windows") or []

        def rem(w: dict[str, Any]) -> float | None:
            head = _pct(w.get("headroom_percent"))
            return head if head is not None else _pct(w.get("remaining_percent"))

        def is_month(w: dict[str, Any]) -> bool:
            return "month" in ((w.get("label") or "").lower())

        exhausted = (a.get("usable_now") is False
                     or any(w.get("state") == "exhausted" for w in wins))
        measured = [] if old else [x for x in (rem(w) for w in wins) if x is not None]
        row_rem: float | None
        if exhausted:
            row_rem = 0.0
        else:
            row_rem = min(measured) if measured else None
        if row_rem is not None:
            remaining = row_rem if remaining is None else min(remaining, row_rem)
        if monthly is None and not old:
            monthly = next((rem(w) for w in wins if is_month(w)), None)
    fresh_info = (quota or {}).get(pool) or {}
    # `--available` lists only pools aiuse collects, and a disabled pool is not collected:
    # load_snapshot reads such a pool as 0% (`absent_from_available`). For the lifeline that
    # is "not measured", not "exhausted" (operator 2026-10-23), so the marker is ignored.
    fresh = None if (ignore_absent and fresh_info.get("absent_from_available")) else _pct(
        fresh_info.get("remaining"))
    if fresh is not None:
        remaining = fresh if remaining is None else min(remaining, fresh)
    return {"remaining": remaining, "monthly": monthly}


def substrate_chain(quota: dict[str, Any] | None = None,
                    accounts: list[dict[str, Any]] | None = None,
                    *, file_age: float | None = None,
                    disabled: set[str] | frozenset[str] | None = None,
                    lifeline: set[str] | frozenset[str] | None = None) -> list[dict[str, Any]]:
    """Order the main-loop substrates: healthy-measured first, unmeasured lifeline last.

    Both Flash entries serve deepseek-v4.1-flash, so a provider failover keeps
    the model constant. A pool in aiuse's `[disabled_services]` (`operator_disabled()`)
    is never chosen, except a pool named in `[substrate].lifeline` of routing.toml
    (clinepass, operator ruling 2026-10-23): that one is allowed while disabled, and
    sorts as unmeasured because aiuse does not collect it. `remaining` is None for a
    pool aiuse does not measure; such a pool sorts after a healthy one but is never
    dropped. An exhausted pool stays listed with `usable: False`; with nothing usable
    left the caller prints `no usable substrate`. `disabled` and `lifeline` default
    to the live aiuse config and the loaded policy.
    """
    quota = quota or {}
    accounts = accounts or []
    disabled_set = operator_disabled() if disabled is None else set(disabled)
    allowed = set(SUBSTRATE_LIFELINE if lifeline is None else lifeline)
    off = disabled_set - allowed
    pools = [t for t in DANN_SUBSTRATE if t[0] not in off]
    # a lifeline kept despite being disabled is not collected by aiuse: absent from
    # `--available` there means unmeasured, not exhausted
    states = {p: _substrate_pool_state(p, quota, accounts, file_age,
                                       ignore_absent=p in disabled_set & allowed)
              for p, _, _ in pools}

    def key(item: tuple[str, str, str]) -> tuple[int, float]:
        rem = states[item[0]]["remaining"]
        if rem is None:
            return (1, 0.0)                       # unmeasured lifeline: after healthy, before tight
        if rem >= SUBSTRATE_MIN_HEADROOM:
            return (0, -rem)                      # healthy -> first, most headroom wins
        if rem > 0:
            return (2, -rem)                      # tight -> yield to the lifeline
        return (3, 0.0)                           # exhausted -> last

    chain: list[dict[str, Any]] = []
    seen_usable = False
    for pool, provider, model in sorted(pools, key=key):
        rem = states[pool]["remaining"]
        usable = rem is None or rem > 0
        if not usable:
            role = "exhausted"
        elif not seen_usable:
            role, seen_usable = "primary", True
        else:
            role = "fallback"
        chain.append({
            "role": role, "usable": usable,
            "pool": pool, "provider": provider, "model": model,
            "remaining": rem, "monthly": states[pool]["monthly"],
        })
    return chain


# `route_agent.py substrate` exit codes beyond 0; 1 and 3-4 pass paseo-set-model's own through.
SUBSTRATE_EXIT_BAD_AGENT = 2          # --apply AGENT empty or ambiguous
SUBSTRATE_EXIT_NO_AGENT = 3           # --apply AGENT matches nothing
SUBSTRATE_EXIT_CROSS_PROVIDER = 5     # needs a NEW session on the primary's provider
SUBSTRATE_EXIT_NONE_USABLE = 6        # every substrate disabled or exhausted
SUBSTRATE_EXIT_CANNOT_LIST = 7        # paseo-set-model list failed or unreadable


def apply_substrate(agent: str, chain: list[dict[str, Any]]) -> tuple[int, str]:
    """Apply the chain's primary to `agent` IF it is a within-provider move.

    Returns (exit code, message). `paseo-set-model` talks to the daemon's own
    `set_agent_model` RPC, which only sets a model *within* the agent's provider. So a
    cross-provider move is refused here with the start-a-new-session instruction rather
    than attempted (attempting it is what breaks the session). The agent is an exact id
    or a unique id prefix; the id actually checked is the id passed to `set`.
    """
    primary = next((e for e in chain if e.get("usable") and e.get("role") == "primary"), None)
    if primary is None:
        return SUBSTRATE_EXIT_NONE_USABLE, "no usable substrate"
    if not agent:
        return SUBSTRATE_EXIT_BAD_AGENT, "empty agent id"
    helper = Path(__file__).resolve().parent / "paseo-set-model"
    try:
        proc = subprocess.run([str(helper), "list", "--json"], capture_output=True, text=True, check=False)
    except OSError as e:
        return SUBSTRATE_EXIT_CANNOT_LIST, f"cannot run paseo-set-model: {e}"
    if proc.returncode != 0:
        return (SUBSTRATE_EXIT_CANNOT_LIST,
                f"cannot list agents (rc={proc.returncode}): {proc.stderr.strip()[:200]}")
    try:
        data = json.loads(proc.stdout)
    except (json.JSONDecodeError, TypeError):
        return SUBSTRATE_EXIT_CANNOT_LIST, "cannot parse paseo-set-model list output"
    if not isinstance(data, list):
        return SUBSTRATE_EXIT_CANNOT_LIST, "paseo-set-model list output is not a JSON list"
    agents = [a for a in data if isinstance(a, dict)]
    match = [a for a in agents if str(a.get("id", "")) == agent]
    if not match:
        match = [a for a in agents if str(a.get("id", "")).startswith(agent)]
    if not match:
        return SUBSTRATE_EXIT_NO_AGENT, f"no such agent: {agent}"
    if len(match) > 1:
        ids = ", ".join(str(a.get("id", ""))[:12] for a in match[:5])
        return SUBSTRATE_EXIT_BAD_AGENT, f"ambiguous agent {agent!r}: {len(match)} match ({ids})"
    cur = match[0]
    if cur.get("provider") != primary["provider"]:
        return (SUBSTRATE_EXIT_CROSS_PROVIDER,
                (f"cross-provider: {agent} is {cur.get('provider')}/{cur.get('model')}; "
                 f"start a NEW session on {primary['provider']}/{primary['model']} "
                 f"(set_agent_model cannot switch providers)"))
    try:
        proc = subprocess.run([str(helper), "set", str(cur["id"]), primary["model"]],
                              capture_output=True, text=True, check=False)
    except OSError as e:
        return SUBSTRATE_EXIT_CANNOT_LIST, f"cannot run paseo-set-model: {e}"
    return (proc.returncode,
            proc.stdout.strip() or proc.stderr.strip()
            or f"set rc={proc.returncode} ({primary['model']})")


# Dispatch state root (same default as acp-dispatch). Overridable for tests.
ACP_DISPATCH_STATE = Path(os.environ.get("ACP_DISPATCH_STATE")
                          or (Path.home() / ".local" / "state" / "bigteam"))

# Copied from bin/acp-dispatch (do not import: slice B edits that file). Agent
# name → (aiuse provider, pool_family). cursor/opencode are model-dependent.
_AGENT_PROVIDER_MAP: dict[str, tuple[str, str | None]] = {
    "claude": ("claude", "default"),
    "codex": ("codex", None),
    "cursor": ("cursor", None),
    "cursor-cloud": ("cursor-cloud", None),
    "opencode": ("opencode-go", None),
    "omp": ("omp", None),
}


def map_agent_to_provider(agent: str, model: str | None) -> tuple[str, str | None] | None:
    """Map acp agent and model to aiuse (provider, pool_family). None if unknown.

    Kept in sync with acp-dispatch.map_agent_to_provider by hand (2026-10-18);
    calibrate must not import acp-dispatch while that file is mid-edit.
    """
    if agent == "pi":
        # Pi is a transport, not a billing pool. Never map every Pi model to OpenAI credits.
        provider, _, rest = (model or "").partition("/")
        provider = provider.strip().lower()
        submodel = (rest.strip().split()[0].lower() if rest.strip() else "")
        if provider == "cursor":
            if submodel in ("auto", "default"):
                return "cursor", "auto"
            return "cursor", "third_party"
        if provider == "clinepass" or provider.startswith("clinepass-"):
            return "clinepass", None
        if provider == "opencode-go" or provider.startswith("opencode-go-"):
            return "opencode-go", None
        if provider in ("xai-oauth", "grok"):
            return "grok", None
        if provider in ("zai", "deepseek", "google", "openrouter", "venice", "rfab"):
            return provider, None
        if provider == "openai":
            return "pi", "codex_api"
        if provider == "anthropic":
            return "omp", "claude"
        return None
    if agent == "cursor":
        if not model or model in ("default", "auto"):
            return "cursor", "auto"
        return "cursor", "third_party"
    if agent == "codex":
        # Codex CLI models (gpt-*-astra, gpt-*-sol, gpt-*-luna) bill the ChatGPT/Codex
        # monthly subscription windows (`default` family, `openai:codex`), not the
        # separate OpenAI API prepaid credits (operator ruling + live proof 2026-11-28).
        return "codex", "default"
    if agent == "antigravity":
        # Only Gemini Neon and Carbon are routed on the shared Gemini family (2026-11-30);
        # non-Gemini (claude_gpt) and retired/unrouted Gemini models (Argon, Hydrogen, Flash, Orchestrator) stay unmapped here.
        m = (model or "").lower()
        if re.match(r"gemini-[0-9]+(?:\.[0-9]+)*-(?:neon|carbon)(?:-(?:low|medium|high|xhigh))?(?:$|\s)", m):
            return "antigravity", "gemini"
        return None
    if agent == "opencode":
        if model and model.startswith("opencode-go/"):
            return "opencode-go", None
        if model and ("free" in model or model.startswith("opencode-zen-free/")):
            return "opencode-zen-free", None
        if model and model.startswith("opencode-zen/"):
            return "opencode-zen", None
    return _AGENT_PROVIDER_MAP.get(agent)


def dispatch_service_name(agent: str, model: str | None) -> str:
    """Routing service key for a dispatch record's agent+model.

    For `agent == "pi"`, an unresolvable model prefix (e.g. `ade/auto` or an unmapped custom provider)
    returns `""` rather than `"pi"`, because `"pi"` in snapshots is the OpenAI API payg row (0% remaining).
    """
    mapping = map_agent_to_provider(agent, model)
    if mapping is None:
        return "" if agent == "pi" else (agent or "?")
    if (
        agent == "antigravity"
        and re.match(r"gemini-[0-9]+(?:\.[0-9]+)*-carbon(?:-(?:low|medium|high|xhigh))?(?:$|\s)", (model or "").lower())
        and "antigravity-carbon" in BY_NAME
    ):
        return "antigravity-carbon"
    resolved = pool_service(mapping[0], mapping[1])
    if resolved:
        return resolved
    return "" if agent == "pi" else (agent or "?")


def _is_test_placeholder(rec: dict[str, Any]) -> bool:
    """Skip synthetic pytest / temp-dir acp-run records."""
    if rec.get("model") == "m1":
        return True
    cmd = str(rec.get("cmd") or "")
    for part in cmd.split():
        if "acp-run" not in part:
            continue
        if "/tmp/" in part or "/var/folders/" in part or "/pytest" in part:
            return True
    return False


def _iter_job_records(state_dir: Path | None = None) -> list[dict[str, Any]]:
    """Every `*/jobs/*.json` and `*/*/jobs/*.json` under the dispatch state dir."""
    root = state_dir or ACP_DISPATCH_STATE
    out: list[dict[str, Any]] = []
    for pat in ("*/jobs/*.json", "*/*/jobs/*.json"):
        for path in sorted(glob.glob(str(root / pat))):
            try:
                data = json.loads(Path(path).read_text())
            except (OSError, ValueError):
                continue
            if isinstance(data, dict):
                data = dict(data)
                data["_path"] = path
                out.append(data)
    return out


def _record_when(rec: dict[str, Any]) -> datetime | None:
    """Best timestamp for --since filtering: finished, else started.

    Real dispatch records store epoch floats; ISO strings remain accepted.
    The `done` key is a report path, never a timestamp.
    """
    for key in ("finished", "started"):
        raw = rec.get(key)
        if raw is None or raw == "":
            continue
        if isinstance(raw, (int, float)):
            try:
                return datetime.fromtimestamp(float(raw), UTC)
            except (ValueError, OSError, OverflowError):
                continue
        try:
            stamp = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))  # noqa: FURB162  (keeps the exact Z handling for malformed input)
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=UTC)
            return stamp
        except (ValueError, TypeError):
            continue
    return None


def _no_report_class(rec: dict[str, Any]) -> str | None:
    """Class after `NO-REPORT:` in detail/failure, or status==no-report → 'no-report'."""
    for key in ("detail", "failure"):
        text = str(rec.get(key) or "")
        if text.startswith("NO-REPORT:"):
            rest = text[len("NO-REPORT:"):].strip()
            parts = rest.split("(", 1)[0].strip().split()
            return parts[0].lower() if parts else "no-report"
    if rec.get("status") == "no-report":
        return "no-report"
    return None


def _suggest_basis_counts(recs: list[dict[str, Any]]) -> tuple[int, int]:
    """(n, done) for suggestion rates: finished, non-quota, non-unavailable."""
    n = done = 0
    for rec in recs:
        if _no_report_class(rec) == "quota":
            continue
        if rec.get("unavailable_class") is not None or rec.get("status") == "unavailable":
            continue
        n += 1
        if rec.get("status") == "done":
            done += 1
    return n, done


def _median_or_none(vals: list[float]) -> float | None:
    if not vals:
        return None
    return float(statistics.median(vals))


def calibrate_report(*, since_days: float | None = None, min_n: int | None = None,
                     state_dir: Path | None = None,
                     now: datetime | None = None) -> dict[str, Any]:
    """Summarise dispatch outcomes for re-ranking good_at.

    Schema (read-only; `acp-dispatch outcome RECORD --ci/--review/--merged` writes it):
      outcome.ci      — "pass" | "fail"
      outcome.review  — "pass" | "fail"
      outcome.merged  — bool

    Groups by service × model × kind (missing kind → `?`). Skips model `m1`
    and temp-dir fake acp-run cmds. Running / unfinished records are counted
    as `in_flight` and excluded from groups. Suggestions compare each
    service×kind done rate (finished, non-quota, non-unavailable) to the
    median of at least `[calibrate].min_peers` other services eligible for
    that kind, when n ≥ min (config `[calibrate].min_outcomes`).
    """
    min_n = CALIBRATE_MIN_OUTCOMES if min_n is None else int(min_n)
    now = now or datetime.now(UTC)
    cutoff = None if since_days is None else now - timedelta(days=float(since_days))

    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    in_flight = 0
    for rec in _iter_job_records(state_dir):
        if _is_test_placeholder(rec):
            continue
        when = _record_when(rec)
        if cutoff is not None and (when is None or when < cutoff):
            continue
        if rec.get("status") == "running" or rec.get("finished") is None:
            in_flight += 1
            continue
        agent = str(rec.get("agent") or "?")
        model = rec.get("model")
        model_s = "?" if model is None else str(model)
        kind = rec.get("kind")
        kind_s = "?" if not kind else str(kind)
        service = dispatch_service_name(agent, None if model is None else str(model))
        groups.setdefault((service, model_s, kind_s), []).append(rec)

    group_rows: list[dict[str, Any]] = []
    for (service, model, kind), recs in sorted(groups.items()):
        n = len(recs)
        done = sum(1 for r in recs if r.get("status") == "done")
        no_report = 0
        quota_stop = 0
        for r in recs:
            cls = _no_report_class(r)
            if cls is not None:
                no_report += 1
                if cls == "quota":
                    quota_stop += 1
            elif r.get("unavailable_class") == "quota":
                quota_stop += 1
        usage = [float(r["measured_usage_pct"])
                 for r in recs if r.get("measured_usage_pct") is not None]
        win_vals: dict[str, list[float]] = {}
        for r in recs:
            windows = r.get("measured_usage_windows") or {}
            if isinstance(windows, dict):
                for label, val in windows.items():
                    if val is None:
                        continue
                    try:
                        win_vals.setdefault(str(label), []).append(float(val))
                    except (ValueError, TypeError):
                        pass
        ci_n = rev_n = merged_n = 0
        ci_pass = rev_pass = merged_true = 0
        for r in recs:
            out = r.get("outcome")
            if not isinstance(out, dict):
                continue
            if out.get("ci") in ("pass", "fail"):
                ci_n += 1
                if out["ci"] == "pass":
                    ci_pass += 1
            if out.get("review") in ("pass", "fail"):
                rev_n += 1
                if out["review"] == "pass":
                    rev_pass += 1
            if isinstance(out.get("merged"), bool):
                merged_n += 1
                if out["merged"]:
                    merged_true += 1
        group_rows.append({
            "service": service,
            "model": model,
            "kind": kind,
            "n": n,
            "done": done,
            "done_rate": round(100.0 * done / n, 1) if n else 0.0,
            "no_report": no_report,
            "quota_stop": quota_stop,
            "median_measured_usage_pct": _median_or_none(usage),
            "median_measured_usage_windows": {
                k: _median_or_none(v) for k, v in sorted(win_vals.items())
            },
            "outcome": {
                "ci_pass_rate": (round(100.0 * ci_pass / ci_n, 1) if ci_n else None),
                "review_pass_rate": (round(100.0 * rev_pass / rev_n, 1) if rev_n else None),
                "merged_rate": (round(100.0 * merged_true / merged_n, 1) if merged_n else None),
                "n_ci": ci_n, "n_review": rev_n, "n_merged": merged_n,
            },
        })

    # Suggestions: aggregate by service × kind (models folded). Rates use the
    # non-quota / non-unavailable basis; raw table counts stay above.
    # kind=? is a reporting bucket for legacy records with no kind — it is not
    # a good_at key, so never suggest a rank change for it (2026-10-18).
    sk: dict[tuple[str, str], dict[str, float]] = {}
    for (service, _model, kind), recs in groups.items():
        if kind == "?":
            continue
        sn, sd = _suggest_basis_counts(recs)
        key = (service, kind)
        agg = sk.setdefault(key, {"n": 0.0, "done": 0.0})
        agg["n"] += sn
        agg["done"] += sd

    # Peer medians: eligible services with n ≥ min; need ≥ min_peers others.
    by_kind: dict[str, list[tuple[str, float, float]]] = {}
    for (service, kind), agg in sk.items():
        if agg["n"] < min_n:
            continue
        svc = BY_NAME.get(service)
        if svc is None or not svc.eligible(kind, any_headroom=True):
            continue
        rate = 100.0 * agg["done"] / agg["n"]
        by_kind.setdefault(kind, []).append((service, rate, agg["n"]))

    suggestions: list[dict[str, Any]] = []
    for kind, peers in sorted(by_kind.items()):
        for service, rate, n in peers:
            others = [r for s, r, _ in peers if s != service]
            if len(others) < CALIBRATE_MIN_PEERS:
                continue
            med = float(statistics.median(others))
            delta = None
            reason = None
            if rate < med - CALIBRATE_SUGGEST_WORSE_BELOW:
                delta = CALIBRATE_SUGGEST_WORSE_DELTA
                reason = (f"done_rate {rate:.1f} is >{CALIBRATE_SUGGEST_WORSE_BELOW:g} "
                          f"points below peer median {med:.1f}")
            elif rate > med + CALIBRATE_SUGGEST_BETTER_ABOVE:
                delta = -CALIBRATE_SUGGEST_BETTER_DELTA
                reason = (f"done_rate {rate:.1f} is >{CALIBRATE_SUGGEST_BETTER_ABOVE:g} "
                          f"points above peer median {med:.1f}")
            if delta is None:
                continue
            suggestions.append({
                "service": service,
                "kind": kind,
                "n": int(n),
                "done_rate": round(rate, 1),
                "peer_median_done_rate": round(med, 1),
                "suggest_rank_delta": delta,
                "reason": reason,
            })
    suggestions.sort(key=lambda s: (s["kind"], s["service"]))

    return {
        "generated_at": now.isoformat(),
        "since_days": since_days,
        "min_n": min_n,
        "in_flight": in_flight,
        "groups": group_rows,
        "suggestions": suggestions,
    }


def format_calibrate_table(report: dict[str, Any]) -> str:
    """Human table for `route_agent.py calibrate` (non-JSON)."""
    lines = [
        f"calibrate: {len(report['groups'])} groups, "
        f"{len(report['suggestions'])} suggestions, "
        f"{report.get('in_flight', 0)} in_flight "
        f"(min n={report['min_n']}"
        + (f", since {report['since_days']}d" if report.get("since_days") else "")
        + ")",
        "",
        (f"{'service':18} {'model':28} {'kind':10} {'done':8} "
         f"{'n':>4} {'nr':>3} {'q':>3} {'usage%':>7}"),
    ]
    for g in report["groups"]:
        done = f"{g['done']}/{g['n']}"
        usage = g["median_measured_usage_pct"]
        usage_s = "—" if usage is None else f"{usage:.1f}"
        lines.append(
            f"{g['service'][:18]:18} {g['model'][:28]:28} {g['kind'][:10]:10} "
            f"{done:8} {g['n']:4d} {g['no_report']:3d} {g['quota_stop']:3d} "
            f"{usage_s:>7}"
        )
    if report["suggestions"]:
        lines += ["", "suggestions:"]
        for s in report["suggestions"]:
            sign = "+" if s["suggest_rank_delta"] > 0 else ""
            lines.append(
                f"  {s['service']} × {s['kind']}: rank {sign}{s['suggest_rank_delta']} "
                f"(done {s['done_rate']}% vs peer median {s['peer_median_done_rate']}%, "
                f"n={s['n']})"
            )
    else:
        lines += ["", "suggestions: (none)"]
    return "\n".join(lines) + "\n"


ADJUST_EXIT_REFUSED = 3


def parse_window_middle(work: str) -> str:
    try:
        return ade_ws_names.check_work(work)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def add_placement_args(sp: argparse.ArgumentParser) -> None:
    """The `ade-worker-run` placement inputs `plan` and `adjust` put into every dispatch line (rd-01)."""
    sp.add_argument("--lead", help="your own agent id, for ade-worker-run --lead (default: $PASEO_AGENT_ID, else `herdr` in a Herdr pane: ade-worker-run binds the pane to its Paseo agent; `none` means the same)")
    sp.add_argument("--slice", action="append", default=[], dest="slices",
                    help="slice name per kind, in --kinds order (repeat), for ade-worker-run --slice")
    sp.add_argument("--cwd", help="the WORKER box's directory (the repo checkout, ~/src/<repo>), for ade-worker-run --cwd; "
                    "the slice's worktree goes in the brief, not here")
    sp.add_argument("--window-middle", type=parse_window_middle,
                    help="optional compatibility work label stored in WORKER box registry metadata (`WORKERS <repo>`), for ade-worker-run --window-middle: "
                    "box a launch opens or picks among several the lead owns, never opens another (default: workers)")
    sp.add_argument("--worker-repo", help="window repo name for ade-worker-run --repo, when the cwd's own is not the one wanted")
    sp.add_argument("--reservation", help="active frontier reservation id to bind into ade-worker-run --reservation (placed before `--`)")


def apply_placement(rows: list[tuple[Any, ...]], args: argparse.Namespace, parser: argparse.ArgumentParser,
                    kinds: list[str]) -> None:
    """Give every routed Choice its Placement, so its `dispatch` is an `ade-worker-run` line (rd-01, 2026-11-14)."""
    if args.slices and len(args.slices) != len(kinds):
        parser.error("--slice must be given once per kind, in --kinds order")
    lead = default_lead(args.lead)
    reservation = getattr(args, "reservation", None)
    if reservation:
        frontier_count = sum(1 for k in kinds if k == "frontier")
        if frontier_count != 1:
            parser.error(
                "--reservation binds a single-use frontier slot and requires exactly one `frontier` slice in --kinds "
                "(omit --reservation and substitute each dispatch's --reservation '<reservation>' separately)"
            )
    for i, row in enumerate(rows):
        choice = row[1]
        if choice is not None:
            choice.placement = Placement(lead=lead, slice=args.slices[i] if args.slices else None, cwd=args.cwd,
                                         window_middle=args.window_middle, repo=args.worker_repo,
                                         caller=os.environ.get("PASEO_AGENT_ID") or None,
                                         reservation=reservation if row[0] == "frontier" else None)


def warn_dispatch(rows: list[tuple[Any, ...]]) -> None:
    """Print each routed slice's `dispatch_warnings` on stderr (an unplaced line must not look finished)."""
    for i, row in enumerate(rows, 1):
        choice = row[1]
        for w in (choice.dispatch_warnings if choice is not None else []):
            print(f"WARNING: slice {i} ({row[0]}): {w}", file=sys.stderr)


def _adjust_command(args: argparse.Namespace, parser: argparse.ArgumentParser,
                    quota: dict[str, Any], age: float | None, loaded_at: float) -> int:
    """`adjust`: `plan` with memory. Exit 0 (rows may be queued), 3 when a slice was refused
    (a frontier slice that would have been downgraded, or a never_target pool)."""
    import route_adjust as ra
    cfg = ra.settings(sys.modules[__name__])
    try:
        directory = ra.state_dir()
    except ValueError as e:
        parser.error(str(e))
    if args.status:
        state = ra.load_state(directory / "state.json")
        print(json.dumps({"enabled": cfg["enabled"], "state_dir": str(directory), **state}, indent=1))
        return 0
    if not args.kinds:
        parser.error("adjust needs --kinds (or --status)")
    kinds = [k.strip() for k in args.kinds.split(",") if k.strip()]
    bad = [k for k in kinds if k not in KINDS]
    if bad:
        parser.error(f"unknown kind(s) {bad}; choose from {KINDS}")
    if args.slices and len(args.slices) != len(kinds):
        parser.error("--slice must be given once per kind, in --kinds order")   # before the locked write below
    if getattr(args, "reservation", None) and sum(1 for k in kinds if k == "frontier") != 1:
        parser.error(
            "--reservation binds a single-use frontier slot and requires exactly one `frontier` slice in --kinds "
            "(omit --reservation and substitute each dispatch's --reservation '<reservation>' separately)"
        )   # validate BEFORE acquiring ra.locked(directory) or writing adjust state (Round-4 LOW-7)
    skip = {x.strip() for arg in args.exclude for x in arg.split(",") if x.strip()}
    pool_skip = {x.strip() for arg in args.exclude_pool for x in arg.split(",") if x.strip()}
    try:
        expanded_pool_skip = shared_pool_peers(pool_skip, _known_services(quota), strict=True)
    except ValueError as e:
        parser.error(str(e))
    skip |= operator_disabled() | expanded_pool_skip
    repo = override_repo_of(args)
    scope_repo = scope_repo_of(args)
    write = cfg["enabled"] and not args.dry_run
    holder = (args.holder or os.environ.get("PASEO_AGENT_ID") or "").strip() or None
    quota, age, ledger, unreserved, census_err, _plan_now = _ledger_for_plan(
        quota, age, loaded_at, need_census="frontier" in kinds,
    )
    held_rows = dict(
        reservations=ledger.rows, reservation_error=ledger.error, holder=holder,
        unreserved_consumers=unreserved, census_error=census_err,
        stale_watermarks=ledger.stale_watermarks,
    )
    if ledger.error and "frontier" not in kinds:
        print(f"WARNING: frontier reservation ledger unreadable ({ledger.error}); this plan ignores reservations", file=sys.stderr)
    try:
        with (ra.locked(directory) if write else contextlib.nullcontext()):
            state = ra.load_state(directory / "state.json") if cfg["enabled"] else ra.empty_state()
            result = ra.adjust(sys.modules[__name__], kinds, quota=quota, age=age, state=state,
                               exclude=skip, min_headroom=args.min_headroom, repo=repo, cfg=cfg,
                               scope_repo=scope_repo, plan_now=time.time(), **held_rows)
            if write:
                ra.log_events(directory, result["events"])
                ra.save_state(directory / "state.json", result["state"])
    except ra.LockBusy as e:
        # A hung holder must not block launches: plan read-only, record nothing.
        print(f"WARNING: {e}; planning read-only (no hold or restore recorded)", file=sys.stderr)
        result = ra.adjust(sys.modules[__name__], kinds, quota=quota, age=age,
                           state=ra.load_state(directory / "state.json"), exclude=skip,
                           min_headroom=args.min_headroom, repo=repo, cfg=cfg, scope_repo=scope_repo,
                           plan_now=time.time(), **held_rows)
    for event in result["events"]:
        print("adjust: " + json.dumps(event, sort_keys=True), file=sys.stderr)
    refused = any(r is not None for _, _, r in result["rows"])
    apply_placement(result["rows"], args, parser, kinds)
    warn_dispatch(result["rows"])
    if args.json:
        print(json.dumps({
            "enabled": cfg["enabled"], "snapshot_age_s": age, "fresh": result["fresh"],
            "held": result["held"], "events": result["events"], "dry_run": args.dry_run,
            "slices": [{"kind": k, "service": c.service.name if c else None,
                        "agent": c.effective_agent if c else None,
                        "model": c.model if c else None,
                        "dispatch": c.dispatch if c else None,
                        "dispatch_warnings": c.dispatch_warnings if c else [],
                        "remaining": c.remaining if c else None,
                        "refused": refusal,
                        "barred": c.barred if c else barred_notes(k, quota, scope_repo, min_headroom=args.min_headroom, repo=repo),
                        "why": refusal or (c.why if c else unrouted_why(
                            k, quota, skip, min_headroom=args.min_headroom, repo=repo,
                            scope_repo=scope_repo, role=getattr(args, "role", None),
                            account_pool=getattr(args, "account_pool", None)))}
                       for k, c, refusal in result["rows"]]}, indent=1))
    else:
        if not result["fresh"] and cfg["enabled"]:
            print("WARNING: quota snapshot empty or older than "
                  f"{cfg['max_age_seconds']:g}s -> no hold or restore changed; run `aiuse --available --live` first",
                  file=sys.stderr)
        for i, (k, c, refusal) in enumerate(result["rows"], 1):
            if refusal:
                print(f"{i}. {k:10} -> REFUSED: {refusal}")
            elif c is None:
                print(f"{i}. {k:10} -> (none: {unrouted_why(k, quota, skip, min_headroom=args.min_headroom, repo=repo, scope_repo=scope_repo, role=getattr(args, 'role', None), account_pool=getattr(args, 'account_pool', None))}; re-plan at the next boundary)")
            else:
                rem = "" if c.remaining is None else f" {c.remaining:.0f}% left"
                print(f"{i}. {k:10} -> {c.service.name}{rem}  [{c.service.cli}]  {c.dispatch}")
        if result["held"]:
            print("held off: " + json.dumps(result["held"], sort_keys=True))
    return ADJUST_EXIT_REFUSED if refused else 0


def model_family_rows() -> list[dict[str, Any]]:
    """One row per (provider, family) the roster's `models` name, resolved now: the newest catalog id, its source, and the
    recorded change (previous id and when). Literal ids are not families and have no row."""
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    efforts: dict[tuple[str, str], list[str]] = {}
    for svc in SERVICES:
        if svc.retired or svc.acp_agent == "cursor-cloud":
            continue
        for kind, spec in sorted(svc.models.items()):
            parts = spec.split()
            if not parts or not _family.is_family(parts[0]):
                continue
            key = (svc.acp_agent, parts[0])
            row = seen.setdefault(key, {"provider": svc.acp_agent, "family": parts[0], "uses": []})
            row["uses"].append(f"{svc.name}:{kind}")
            eff = _spec_effort(spec)
            if eff and eff not in efforts.setdefault(key, []):
                efforts[key].append(eff)
    for (provider, family), row in seen.items():
        res = resolve_family(provider, family)
        _, thinking = family_catalog_info(provider)
        eff_warns = [w for eff in efforts.get((provider, family), ())
                     if (w := _family.check_effort(res.model, eff, thinking))]
        note = res.note
        if eff_warns:
            joined = "; ".join(eff_warns)
            note = f"{note}; {joined}" if note else joined
        rec = _family.load_state().get(_family.state_key(provider, family)) or {}
        row.update(model=res.model, source=res.source, newest=res.newest, note=note,
                   thinking=res.thinking, thinking_warning=bool(eff_warns),
                   previous=rec.get("previous"), changed_at=rec.get("changed_at"))
    return sorted(seen.values(), key=lambda r: (r["provider"], r["family"]))


def model_family_lines(changed_only: bool = False) -> list[str]:
    """Text for `models` (every family) and `show` (changed families, held ones and trouble only: a quiet roster prints nothing)."""
    out = []
    for r in model_family_rows():
        changed = bool(r["previous"])
        trouble = r["source"] in ("state", "unresolved", "hold") or bool(r.get("thinking_warning"))
        if changed_only and not (changed or trouble):
            continue
        target = f"{r['model']} --effort {r['thinking']}" if r.get("thinking") else r["model"]
        line = f"  model family {r['family']:24} -> {target}  [{r['source']}, {r['provider']}]"
        if changed:
            line += f"  CHANGED from {r['previous']} at {r['changed_at']}"
        if r["note"]:
            line += f"  ({r['note']})"
        out.append(line)
    return out


def _models_command(args: argparse.Namespace) -> int:
    rows = model_family_rows()
    if args.json:
        print(json.dumps({"families": rows, "holds": {k: {"model": h.model, "until": h.until.isoformat(), "reason": h.reason}
                                                       for k, h in model_holds().items()}}, indent=1))
    else:
        lines = model_family_lines()
        print("\n".join(lines) if lines else "no model family in the roster (every model is a pinned id)")
        for fam, h in sorted(model_holds().items()):
            print(f"  hold {fam}: {h.model} until {h.until.isoformat()} {h.reason}".rstrip())
    return 1 if any(r["source"] == "unresolved" for r in rows) else 0


def _holder_of(args: argparse.Namespace, parser: argparse.ArgumentParser) -> str:
    holder = (args.holder or os.environ.get("PASEO_AGENT_ID") or "").strip()
    if not holder:
        parser.error("--holder is required (the full Paseo agent id of the lead holding the reservation; "
                     "default $PASEO_AGENT_ID, unset here)")
    return holder


def _consumer_status(hit: dict[str, Any]) -> tuple[str | None, str | None]:
    """`(status, error)` of one `paseo ls -a` row for auto-release: `archived` (archived flag or `archivedAt`), else the
    Paseo status word lower-cased (`closed`, `idle`, `running`, `error`, ...). Malformed archive or status fields: error."""
    is_live, err = _validate_archived_and_status(hit)
    if err is not None:
        return None, err
    if is_live:
        return str(hit["status"]).strip().lower(), None
    if hit.get("archived") is True or hit.get("archivedAt") is not None:
        return "archived", None
    return str(hit["status"]).strip().lower(), None


def _reservation_consumer_census(row: dict[str, Any], cache: dict[Any, Any],
                                 ) -> tuple[dict[str, str] | None, str | None]:
    """`({consumer id: status}, None)` for every consumer of a held reservation, from the `paseo ls -a` census of its host
    (the local daemon for a bare id, the paired peer for `<server_id>:<agent_id>`), or `(None, why)` when any consumer cannot
    be inspected: unreadable or offline host, malformed row, duplicate id, consumer missing, or a bare consumer on a row
    that targets another host (#1631: the caller leaves the reservation held)."""
    out: dict[str, str] = {}
    for cid in row.get("consumers") or []:
        sid, aid = _ledger.parse_consumer(cid)
        if sid is None and row.get("target_server_id"):
            # a bare id on a targeted row means the target's own census, which is the local daemon only when the target
            # IS the local server (named-Claude and NATS rows record the local id as target); anything unproven fails closed
            if "local-server" not in cache:
                cache["local-server"] = _local_paseo_server_id()
            if cache["local-server"] != row["target_server_id"]:
                return None, (f"consumer {cid!r} is not host-qualified and the reservation targets "
                              f"{row['target_server_id']!r}, which is not verified to be this host")
        if sid not in cache:
            cache[sid] = (_read_all_paseo_rows(bypass_memo=True) if sid is None
                          else _read_remote_paseo_rows(sid, include_archived=True))
        rows, why = cache[sid]
        host = sid or "local"
        if not isinstance(rows, list):
            return None, f"Paseo census on {host} unreadable: {why}"
        hits = []
        for item in rows:
            if not isinstance(item, dict):
                return None, f"Paseo census on {host} has a non-object agent entry"
            if item.get("id") == aid:
                hits.append(item)
        if not hits:
            return None, f"consumer {cid!r} not found in the Paseo census on {host}"
        if len(hits) > 1:
            return None, f"consumer {cid!r} appears {len(hits)} times in the Paseo census on {host}"
        status, err = _consumer_status(hits[0])
        if err is not None:
            return None, f"consumer {cid!r}: {err}"
        out[cid] = status
    return out, None


def _auto_release_finished_reservations(reading_at: Any, *, label: str) -> list[dict[str, Any]]:
    """Lazy auto-release (#1631): settle every held frontier reservation whose consumers are ALL closed or archived, as
    `release` would, before the caller reads the ledger. Fail closed and never raise: a census that cannot name every
    consumer leaves the row held and says why on stderr (a consumer that is simply still running stays quiet)."""
    try:
        cache: dict[Any, Any] = {}
        decisions = _ledger.auto_release_terminal(
            lambda row: _reservation_consumer_census(row, cache), reading_at=reading_at)
    except _ledger.LedgerError as exc:
        print(f"route_agent {label}: auto-release skipped, ledger unusable: {exc}", file=sys.stderr)
        return []
    except Exception as exc:  # noqa: BLE001 - a lazy convenience must never break plan, reserve or ls
        print(f"route_agent {label}: auto-release skipped ({exc.__class__.__name__}: {exc})", file=sys.stderr)
        return []
    for d in decisions:
        cons = ", ".join(f"{c}={st}" for c, st in sorted(d["consumers"].items()))
        if d["released"]:
            print(f"route_agent {label}: auto-released reservation {d['id']} (holder {d['holder']}, {d['pool']}): "
                  f"every consumer finished ({cons}); settling like `release`", file=sys.stderr)
            if d.get("audit_error"):
                print(f"route_agent {label}: auto-release audit line not written ({d['audit_error']})", file=sys.stderr)
        elif d["blocked"] in ("incomplete", "changed"):
            print(f"route_agent {label}: reservation {d['id']} left held ({d['blocked']}): {d['reason']}",
                  file=sys.stderr)
    return decisions


def _ledger_for_plan(
    quota: dict[str, Any], age: float | None, loaded_at: float, *, need_census: bool = False,
) -> tuple[dict[str, Any], float | None, Any, list[dict[str, Any]] | None, str | None, float]:
    """`(quota, age, ledger view, unreserved_consumers, census_error, now)` for a planner (`plan`, `adjust`): the active
    frontier rows, settled against each pool's own reading, plus live unreserved Paseo frontier consumers when `need_census`.
    `loaded_at` is the clock taken before `quota` was loaded. When a consumer finished since the last reading (or a pruned
    release watermark is newer than the reading), the quota is re-read fresh (past the 30 s memo). `now` is sampled AFTER
    the census completes so settlement deadlines crossed during census are caught at admission time."""
    if need_census:                                 # frontier kinds only: a code/judgment plan never pays for the census
        _auto_release_finished_reservations(reading_epoch(quota, loaded_at), label="plan")
    now = time.time()
    ledger = _ledger.view(now=now, reading_at=reading_epoch(quota, loaded_at))
    if ledger.error is None and (
        _ledger.unsettled(ledger.rows, now, reading_epoch(quota, loaded_at)) or bool(ledger.stale_watermarks)
    ):
        loaded_at = time.time()
        quota, age = load_snapshot(bypass_memo=True)
        now = time.time()
        ledger = _ledger.view(now=now, reading_at=reading_epoch(quota, loaded_at))
    unreserved: list[dict[str, Any]] | None = None
    census_error: str | None = None
    if need_census and ledger.error is None:
        live_rows, why = _read_live_paseo_rows()
        now = time.time()
        ledger = _ledger.view(now=now, reading_at=reading_epoch(quota, loaded_at))
        if ledger.error is None:
            unreserved, census_error = unreserved_frontier_consumers(live_rows, ledger.rows, quota=quota, why=why)
    return quota, age, ledger, unreserved, census_error, now


def _ledger_print(row: dict[str, Any] | list[dict[str, Any]], as_json: bool) -> None:
    if as_json:
        print(json.dumps(row, indent=1, sort_keys=True))
        return
    for x in row if isinstance(row, list) else [row]:
        state = x["state"]
        if state == "held":
            left = f" until {datetime.fromtimestamp(x['until'], UTC).strftime('%Y-%m-%d %H:%MZ')}"
            if x.get("launch_claim"):
                left += " (launch pending)"
        elif state == "unreserved":
            left = f" provider={x.get('provider') or '-'} status={x.get('status') or '-'} (bypassed reserve)"
        elif x.get("timed_out"):
            left = (f" released {datetime.fromtimestamp(x['released_at'], UTC).strftime('%H:%MZ')}, "
                    "TIMED OUT unreconciled (refresh via `aiuse --available --live`)")
        else:
            left = f" released {datetime.fromtimestamp(x['released_at'], UTC).strftime('%H:%MZ')}, estimate counts until reconciled"
        holder = x.get("holder") or "-"
        print(f"{x['id']}  {state:10} {x['pool']}  holder={holder}  {x.get('repo') or '-'}/{x.get('slice') or '-'}  "
              f"estimate={x['estimate_pct']:g}%  consumers={','.join(x['consumers']) or '-'}{left}")


def _ledger_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """`reserve` / `release` / `renew` / `attach` / `ls` on the frontier ledger. Exit 0 done, 75 reserve refused (headroom,
    timed-out unreconciled settling, or unreadable Paseo census), 66 no such active reservation, 1 ledger unreadable / unlockable /
    unwritable (or `ls` Paseo census unreadable: fail closed), 2 usage."""
    cmd = args.command
    try:
        if cmd == "release":
            row = _ledger.release(args.id, unused=args.unused, holder=args.holder)
            if row is None:
                print(f"route_agent release: no active reservation {args.id} (expired, reconciled or never recorded"
                      + ("; --unused drops only a held one, not one already released" if args.unused else "") + ")", file=sys.stderr)
                return 66
            if args.unused:
                if args.json:
                    print(json.dumps({**row, "dropped": True, "unused": True}, indent=2, sort_keys=True))
                else:
                    print(f"{args.id} dropped (unused)")
            else:
                _ledger_print(row, args.json)
            return 0
        if cmd == "renew":
            row = _ledger.renew(args.id, args.ttl, holder=args.holder)
            if row is None:
                print(f"route_agent renew: no active held reservation {args.id}", file=sys.stderr)
                return 66
            _ledger_print(row, args.json)
            return 0
        if cmd == "attach":
            row = _ledger.attach(args.id, args.consumer, holder=args.holder)
            if row is None:
                print(f"route_agent attach: no active held reservation {args.id}", file=sys.stderr)
                return 66
            _ledger_print(row, args.json)
            return 0
        if cmd == "recover":
            holder = _holder_of(args, parser)
            if args.operator_confirmed and not args.settle:
                parser.error("--operator-confirmed requires --settle")

            def _verified_rows(include_archived: bool, *, target_server_id: str | None = None) -> tuple[list[dict[str, Any]] | None, str | None]:
                if target_server_id:
                    raw_rows, why = _read_remote_paseo_rows(target_server_id, include_archived=include_archived)
                else:
                    raw_rows, why = (
                        _read_all_paseo_rows(bypass_memo=True) if include_archived
                        else _read_live_paseo_rows(bypass_memo=True)
                    )
                if raw_rows is None or not isinstance(raw_rows, list):
                    return None, f"Paseo census unreadable, failing recovery closed: {why}"
                clean: list[dict[str, Any]] = []
                for item in raw_rows:
                    if not isinstance(item, dict):
                        return None, "Paseo census returned a non-object agent entry, failing recovery closed"
                    if not include_archived:
                        is_live, status_err = _validate_archived_and_status(item)
                        if status_err is not None:
                            return None, f"Paseo census row invalid, failing recovery closed: {status_err}"
                        if not is_live:
                            continue
                    lbls = item.get("labels")
                    if not isinstance(lbls, dict) or not all(isinstance(k, str) for k in lbls):
                        return None, f"Paseo census entry {item.get('id')!r} has missing or malformed labels, failing recovery closed"
                    clean.append(item)
                return clean, None

            def _verify_consumer(row: dict[str, Any], cid: str) -> str | None:
                target_srv = row.get("target_server_id")
                rows_all, err = _verified_rows(include_archived=True, target_server_id=target_srv)
                if err is not None:
                    return err
                claim = row.get("launch_claim")
                cid_srv, bare_cid = _ledger.parse_consumer(cid)
                if target_srv and cid_srv != target_srv:
                    return (
                        f"consumer {cid!r} must be host-qualified as {target_srv}:<agent_id> "
                        f"for cross-host reservation targeting {target_srv!r}"
                    )
                if not target_srv and cid_srv:
                    return (
                        f"consumer {cid!r} carries server prefix {cid_srv!r} on a local reservation "
                        "without target_server_id"
                    )
                hit = next((x for x in (rows_all or []) if x.get("id") == bare_cid), None)
                if hit is None:
                    return f"consumer {cid!r} was not found in Paseo; cannot verify recovery for {row['id']}"
                got_claim = (hit.get("labels") or {}).get("ade.launch_claim")
                if got_claim != claim:
                    return (
                        f"consumer {cid!r} does not carry matching ade.launch_claim={claim!r} "
                        f"(got {got_claim!r}); failing recovery closed"
                    )
                return None

            def _verify_no_live_claim(row: dict[str, Any]) -> str | None:
                target_srv = row.get("target_server_id")
                live_rows, err = _verified_rows(include_archived=False, target_server_id=target_srv)
                if err is not None:
                    return err
                claim = row.get("launch_claim")
                matches = [
                    str(x.get("id") or "?")
                    for x in (live_rows or [])
                    if (x.get("labels") or {}).get("ade.launch_claim") == claim
                ]
                if matches:
                    bind_cid = _ledger.qualify_consumer(matches[0], target_srv) if target_srv else matches[0]
                    bind_cmd = shlex.join(["route_agent.py", "recover", row["id"], "--holder", holder, "--consumer", bind_cid])
                    return (
                        f"live agent(s) {', '.join(matches)} carry ade.launch_claim={claim!r}; "
                        f"cannot settle while live (run `{bind_cmd}`)"
                    )
                return None

            row = _ledger.recover_launch(
                args.id,
                holder=holder,
                consumer=args.consumer,
                settle=bool(args.settle),
                operator_confirmed=bool(args.operator_confirmed),
                verify_consumer=_verify_consumer if args.consumer else None,
                verify_no_live_claim=_verify_no_live_claim if args.settle else None,
                ttl=args.ttl,
            )
            _ledger_print(row, args.json)
            return 0
        loaded_at = time.time()                     # before the load: the readings' ages are measured inside it
        quota, age = load_snapshot()
        reading_at = reading_epoch(quota, loaded_at)
        now = time.time()
        if cmd == "ls":
            _auto_release_finished_reservations(reading_at, label=cmd)
            now = time.time()
            v_pre = _ledger.view(now=now, reading_at=reading_at)
            if v_pre.error:
                print(f"route_agent ls: {v_pre.error}", file=sys.stderr)
                return 1
            live_rows, why = _read_live_paseo_rows()
            # Re-evaluate active reservations against a post-census clock so holds that expired during `paseo ls`
            # cannot hide a live unreserved consumer (matches `_ledger_for_plan`).
            now = time.time()
            v = _ledger.view(now=now, reading_at=reading_at)
            if v.error:
                print(f"route_agent ls: {v.error}", file=sys.stderr)
                return 1
            unres, census_err = unreserved_frontier_consumers(
                live_rows, v.rows, quota=quota, pool=args.pool, why=why,
            )
            if census_err is not None:
                print(f"route_agent ls: frontier Paseo census unreadable, failing closed: {census_err}", file=sys.stderr)
                return 1
            pool_peers = reservation_peers(args.pool, quota) if args.pool else None
            rows: list[dict[str, Any]] = []
            for x in v.rows:
                if pool_peers is not None and x["pool"] not in pool_peers:
                    continue
                entry = dict(x)
                if _ledger.is_settling_timed_out(entry, now, reading_at):
                    entry["timed_out"] = True
                rows.append(entry)
            if args.check_holders:
                ids = {str(a.get("id")) for a in (live_rows or []) if isinstance(a, dict) and _is_live_agent(a)}
                rows = [{**x, "holder_live": x["holder"] in ids} for x in rows]
            rows.extend(unres or [])
            _ledger_print(rows, args.json)
            return 0
        # reserve
        kinds = [k.strip() for k in args.kinds.split(",") if k.strip()]
        if kinds != ["frontier"]:
            parser.error("--kinds must be exactly `frontier` (the only reserved kind)")
        override = args.operator_override
        if override is not None and not override.strip():
            parser.error("--operator-override requires a non-empty reason")
        holder = _holder_of(args, parser)
        svc = BY_NAME.get(args.pool)
        if svc is None:
            parser.error(f"unknown pool {args.pool!r}; a service name (route_agent.py services), e.g. codex, claude, antigravity-neon")
        named = _is_named_claude_profile(svc.acp_agent)
        origin_srv = getattr(args, "origin_server_id", None)
        target_srv = getattr(args, "target_server_id", None)
        if named:
            info = quota.get(svc.name) or {}
            if reason := _named_claude_frontier_block(svc, info, check_floor=False) or _named_claude_block(svc, info):
                raise _ledger.Refused(reason)
            local_srv = _local_paseo_server_id()
            if local_srv is None:
                raise _ledger.Refused(f"{svc.name}: cannot verify the local Paseo server identity")
            if any(server_id not in (None, local_srv) for server_id in (origin_srv, target_srv)):
                raise _ledger.Refused(f"{svc.name}: named Claude account readiness is verified only on this host")
            origin_srv = target_srv = local_srv
        if args.estimate is not None:
            estimate = args.estimate
        else:
            estimate = default_frontier_estimate(svc.name, quota, args.repo)
        bypassed_gates: list[str] = []

        def unreserved_cb(keep: list[dict[str, Any]]) -> list[dict[str, Any]]:
            live_rows, why = _read_live_paseo_rows(bypass_memo=True)
            found, err = unreserved_frontier_consumers(live_rows, keep, quota=quota, why=why)
            if err is not None:
                raise _ledger.Refused(f"frontier Paseo census unreadable, failing closed: {err}")
            return found or []

        def admit(rows: list[dict[str, Any]]) -> str | None:
            # every active reservation (the holder's own too) + unreserved live consumers are already spoken for
            raw = quota.get(svc.name) or {}
            windows = raw.get("windows") or {}
            if (raw.get("unknown") or _pct(raw.get("remaining")) is None
                    or any(_pct(value) is None for value in windows.values())):
                return f"quota unreadable or unknown for {svc.name}"
            own_age = _clean_age(raw.get("age_s", age))
            if own_age is not None and own_age > STALE_SOFT:
                return f"quota stale for {svc.name}"
            left = subtract_reservations(quota, rows)
            info = left.get(svc.name) or {}
            bypassed_gates[:] = frontier_floor_gates(svc, info)
            if svc.name == "claude" or named:
                fable_left = _pct((info.get("sublimits") or {}).get("fable"))
                fable_age = _clean_age((info.get("sublimit_ages") or {}).get("fable"))
                if fable_left is None or fable_age is None or fable_age > ade_gates.GUARD_STATE_MAX_AGE_S:
                    return f"quota unreadable or stale for {svc.name}'s Fable sublimit"
                if estimate > fable_left:
                    return f"headroom: the requested estimate of {estimate:g}% exceeds {svc.name}'s Fable sublimit"
            if not pool_usable(svc, "frontier", left, repo=args.repo, ignore_frontier_floors=True):
                return (f"headroom: {svc.name} cannot take a frontier slice after the {len(rows)} active reservation(s) "
                        "and/or unreserved consumer(s) are subtracted (pool short, not ready, or under the slice estimate)")
            # `pool_usable` fits the planner's own estimate; the amount being reserved (a larger --estimate too) must fit as well
            short = estimate_shortfall(left.get(svc.name) or {}, estimate)
            if short:
                return f"headroom: the requested estimate of {estimate:g}% does not fit {svc.name}: {short}"
            if bypassed_gates and override is None:
                return f"headroom: {svc.name} below {', '.join(bypassed_gates)}"
            return None

        def audit_override(row: dict[str, Any]) -> None:
            model = suggest_model(svc, "frontier", quota.get(svc.name) or {}).partition(" ")[0]
            _ledger.audit_operator_override(
                holder=holder, pool=svc.name, model=model,
                gates=row["operator_override"], reason=override, reservation=row["id"], operation="reserve",
            )

        if _ledger._resolve_nats_backend(None, None) is not None and not origin_srv:
            prod_err = _ledger.production_daemon_error()
            if prod_err is not None:
                raise _ledger.Refused(prod_err)
            pin_env = {"PASEO_HOME": _ledger.canonical_production_paseo_home()} if not _ledger.is_isolated_ledger() else None
            st_data, st_why = _paseo_json(["status"], env_override=pin_env)
            if not isinstance(st_data, dict) or not isinstance(st_data.get("serverId"), str) or not st_data["serverId"].strip():
                raise _ledger.Refused(
                    f"shared NATS frontier ledger requires local Paseo serverId (paseo status failed: {st_why})"
                )
            origin_srv = st_data["serverId"].strip()
            if not target_srv:
                target_srv = origin_srv
        _auto_release_finished_reservations(reading_at, label="reserve")
        row = _ledger.reserve(pool=svc.name, holder=holder, peers=reservation_peers(svc.name, quota),
                              audit_override=audit_override if override is not None else None,
                              override_gates=bypassed_gates if override is not None else None,
                              estimate_pct=estimate, ttl=args.ttl, repo=args.repo or "", slice_=args.slice or "",
                              consumers=args.consumer, admit=admit, unreserved=unreserved_cb, reading_at=reading_at,
                              origin_server_id=origin_srv,
                              target_server_id=target_srv)
    except _ledger.Refused as exc:
        print(f"route_agent {cmd}: refused: {exc.reason}", file=sys.stderr)
        return 75
    except _ledger.LedgerError as exc:
        print(f"route_agent {cmd}: frontier ledger unusable, failing closed: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        parser.error(str(exc))
    if args.json:
        _ledger_print(row, True)
    else:
        print(row["id"])
    return 0



def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Route work to a vendor")
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("route")
    r.add_argument("--kind", required=True, choices=KINDS)
    r.add_argument("--json", action="store_true")
    r.add_argument("--min-headroom", type=float, default=15.0)
    r.add_argument("--repo", help="repository the slice works in, for [dispatch.repo_overrides] (default: the repo of --cwd, else of the caller's cwd); "
                   "never read for the never_route / repo scope, which follows --cwd")
    r.add_argument("--cwd", help="the directory the slice works in (a repo checkout or worktree): its repository decides [routing.repo_scoped] "
                   "and, without --repo, [dispatch.repo_overrides] (default: the caller's cwd)")
    r.add_argument("--role", default=None, help="agent role for keeper reservations and per-role substrate constraints (e.g. keeper or thought-thread)")
    r.add_argument("--account-pool", choices=("claude", "claude-mit"),
                   help="select only this Claude account; explicit claude selection waives keeper reservation only")
    r.add_argument("--brief", help="the slice's brief file (accepted and ignored since 2026-11-06, when the "
                   "Jev shadow ask was removed)")
    rs = sub.add_parser("reserve", help="take one frontier slot on a pool machine-wide, held until release/expiry (exit 75 refused, 1 ledger unusable)")
    rs.add_argument("--kinds", required=True, help="`frontier` (the only reserved kind)")
    rs.add_argument("--pool", required=True, help="service name of the pool, e.g. codex, claude, antigravity-neon")
    rs.add_argument("--holder", help="full Paseo agent id of the lead holding the slot (default $PASEO_AGENT_ID)")
    rs.add_argument("--repo", help="repository of the slice (also selects [dispatch.repo_overrides] estimate floors)")
    rs.add_argument("--slice", help="slice name, for the record")
    rs.add_argument("--ttl", type=float, default=_ledger.DEFAULT_TTL_S, metavar="SECONDS",
                    help=f"ceiling the hold lasts without a release (default {_ledger.DEFAULT_TTL_S:g}, max {_ledger.MAX_TTL_S:g}); `renew` extends")
    rs.add_argument("--estimate", type=float, default=None, metavar="PCT",
                    help="percent of the pool's headroom this consumer is expected to spend (default: the slice's estimate floor)")
    rs.add_argument("--consumer", action="append", default=[], help="full agent id that will consume the pool (repeatable; `attach` adds later)")
    rs.add_argument("--origin-server-id", default=None, help="origin Paseo serverId reserving this cross-host frontier slot")
    rs.add_argument("--target-server-id", default=None, help="target Paseo serverId where the frontier worker will run")
    rs.add_argument("--operator-override", metavar="REASON", help="audit an operator-authorized frontier-floor bypass")
    rs.add_argument("--json", action="store_true")
    rl = sub.add_parser("release", help="the consumer finished: free the slot; its estimate keeps counting until a newer quota reading")
    rl.add_argument("id")
    rl.add_argument("--unused", action="store_true", help="the launch never happened (nothing spent): drop the row outright")
    rl.add_argument("--holder", help="only if this agent id holds it (guards against freeing another lead's slot with a pasted id)")
    rl.add_argument("--json", action="store_true")
    rn = sub.add_parser("renew", help="extend a held reservation's ceiling to now + TTL (never shortens)")
    rn.add_argument("id")
    rn.add_argument("--ttl", type=float, default=_ledger.DEFAULT_TTL_S, metavar="SECONDS")
    rn.add_argument("--holder", help="only if this agent id holds it")
    rn.add_argument("--json", action="store_true")
    at = sub.add_parser("attach", help="record the consumer agent id(s) of a reservation once they exist")
    at.add_argument("id")
    at.add_argument("--consumer", action="append", required=True, help="full agent id (repeatable)")
    at.add_argument("--holder", help="only if this agent id holds it")
    at.add_argument("--json", action="store_true")
    rc_p = sub.add_parser("recover", help="holder-authorized recovery for a stuck pending launch_claim reservation")
    rc_p.add_argument("id")
    rc_grp = rc_p.add_mutually_exclusive_group(required=True)
    rc_grp.add_argument("--consumer", help="verified spawned agent id carrying ade.launch_claim=<claim_token>")
    rc_grp.add_argument("--settle", action="store_true",
                        help="requires --operator-confirmed: verify via live Paseo census that no live agent carries "
                             "ade.launch_claim=<claim_token> and transition the row to settling so its estimate stays charged until reconciled")
    rc_p.add_argument("--operator-confirmed", action="store_true",
                      help="required with --settle: operator confirms that the launcher has exited and cannot still submit, "
                           "and no creation request is in flight on the Paseo daemon")
    rc_p.add_argument("--holder", help="full Paseo agent id of the lead holding the reservation (default $PASEO_AGENT_ID)")
    rc_p.add_argument("--ttl", type=float, default=None, metavar="SECONDS",
                      help="optional positive TTL extension when recovering a --consumer row (default 10800s from commit)")
    rc_p.add_argument("--json", action="store_true")
    ls = sub.add_parser("ls", help="the active frontier reservations (held, and released ones not yet reconciled); exit 1 when the ledger is unreadable")
    ls.add_argument("--pool", help="only this pool and the services sharing its quota")
    ls.add_argument("--check-holders", action="store_true", help="add holder_live from `paseo ls` (informational; expiry is what reaps a row)")
    ls.add_argument("--json", action="store_true")
    pl = sub.add_parser("plan", help="assign a wave of slice kinds to services now")
    pl.add_argument("--kinds", required=True,
                    help="comma list, hardest first, e.g. code,code,research,bulk")
    pl.add_argument("--exclude", action="append", default=[],
                    help="comma list of services to skip (named services only; use --exclude-pool after a "
                    "shared-quota refusal); repeatable. aiuse [disabled_services] are always skipped")
    pl.add_argument("--exclude-pool", action="append", default=[],
                    help="comma list of services, unambiguous single-pool providers, or <provider>:<family> / canonical "
                    "aiuse pool_id tokens (e.g. antigravity-neon, antigravity:gemini, google:gemini, openai:codex, "
                    "anthropic:subscription, cursor:third_party) to skip together with their shares_pool parent and "
                    "siblings; repeatable")
    pl.add_argument("--min-headroom", type=float, default=15.0)
    pl.add_argument("--repo", help="repository the slices work in, for [dispatch.repo_overrides] (default: the repo of --cwd, else of the caller's cwd)")
    pl.add_argument("--role", default=None, help="agent role for keeper reservations and per-role substrate constraints (e.g. keeper or thought-thread)")
    pl.add_argument("--account-pool", choices=("claude", "claude-mit"),
                    help="select only this Claude account; explicit claude selection waives keeper reservation only")
    pl.add_argument("--holder", help="full Paseo agent id of the planning lead: its own frontier reservations are not subtracted "
                    "(default $PASEO_AGENT_ID; unset: every reservation counts)")
    pl.add_argument("--json", action="store_true")
    pl.add_argument("--brief", action="append", default=[],
                    help="brief file per kind, in --kinds order (repeat; accepted and ignored since 2026-11-06)")
    pl.add_argument("--mem", choices=("normal", "heavy"),
                    help="memory placement class (defaults to the repository's memory_class or normal)")
    pl.add_argument("--host", default="auto",
                    help="target fleet host selector: auto (default), local, or an explicit host name")
    pl.add_argument("--os", dest="target_os", choices=("any", "macos", "linux"), default=None,
                    help="target OS constraint (default: macos for ui-automation, any otherwise)")
    pl.add_argument("--require-cap", action="append", default=[],
                    help="required host capability from fleet.toml (repeatable, e.g. --require-cap xcode)")
    pl.add_argument("--local-only", action="store_true",
                    help="pin planning to the local host (alias for --host local)")
    add_placement_args(pl)
    ad = sub.add_parser("adjust", help="plan a wave like `plan`, but move kinds off a pool that fell below its "
                        "floor and back once it recovers (hysteresis, state and change log; new launches only)")
    ad.add_argument("--kinds", help="comma list, hardest first, e.g. code,code,research,bulk")
    ad.add_argument("--holder", help="full Paseo agent id of the planning lead: its own frontier reservations are not subtracted "
                    "(default $PASEO_AGENT_ID; unset: every reservation counts)")
    ad.add_argument("--exclude", action="append", default=[],
                    help="comma list of services to skip (named services only; use --exclude-pool after a "
                    "shared-quota refusal); repeatable")
    ad.add_argument("--exclude-pool", action="append", default=[],
                    help="comma list of services, unambiguous single-pool providers, or <provider>:<family> / canonical "
                    "aiuse pool_id tokens (e.g. antigravity-neon, antigravity:gemini, google:gemini, openai:codex, "
                    "anthropic:subscription, cursor:third_party) to skip together with their shares_pool parent and "
                    "siblings; repeatable")
    ad.add_argument("--min-headroom", type=float, default=15.0)
    ad.add_argument("--repo", help="repository the slices work in, for [dispatch.repo_overrides] (default: the repo of --cwd, else of the caller's cwd)")
    ad.add_argument("--json", action="store_true")
    ad.add_argument("--dry-run", action="store_true", help="compute and print, but write no state and no log")
    ad.add_argument("--status", action="store_true", help="print the saved holds and exit")
    add_placement_args(ad)
    sub.add_parser("show", help="snapshot age, headroom, pace, expected waste")
    mo = sub.add_parser("models", help="every model family the roster names, its newest catalog id, and any change")
    mo.add_argument("--json", action="store_true")
    sv = sub.add_parser("services", help="every service discovered right now, with its Paseo provider's status")
    sv.add_argument("--check-models", action="store_true",
                    help="check every curated model suggestion against `paseo provider models <provider> --json`; "
                    "exit 1 when one is not listed, 2 when Paseo cannot list a provider's models")
    hc = sub.add_parser("hermes-chain", help="generate Hermes's provider chain")
    hc.add_argument("--apply", action="store_true", help="write it to config.yaml")
    sb = sub.add_parser(
        "substrate",
        help="main-loop substrate chain (Dann: Flash-primary, cline↔opencode-go failover)",
    )
    sb.add_argument("--json", action="store_true")
    sb.add_argument("--apply", metavar="AGENT", default=None,
                    help="apply the primary to this Paseo agent (within-provider only). "
                    "Exit codes: 0 ok; 1 paseo-set-model failed; 2 empty or ambiguous AGENT; "
                    "3 no such agent; 4 model not applied; 5 cross-provider (start a new session); "
                    "6 no usable substrate (also without --apply); 7 cannot list agents")
    pol = sub.add_parser("policy", help="print the effective routing policy")
    pol.add_argument("--md", action="store_true",
                     help="markdown tables (services × kinds, gates, caps)")
    cal = sub.add_parser(
        "calibrate",
        help="dispatch outcome report + suggested good_at rank changes",
    )
    cal.add_argument("--since", type=float, default=None, metavar="DAYS",
                     help="only records finished/started within the last DAYS")
    cal.add_argument("--json", action="store_true",
                     help="stable JSON for the monthly AI re-rank job")
    cal.add_argument("--min", type=int, default=None, metavar="N",
                     help="minimum n for suggestions "
                     f"(default [calibrate].min_outcomes={CALIBRATE_MIN_OUTCOMES})")

    args = parser.parse_args(argv)
    if args.command == "calibrate":
        # No snapshot needed; avoid a stale-hard wipe delaying the report.
        report = calibrate_report(since_days=args.since, min_n=args.min)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(format_calibrate_table(report))
        return 0

    if args.command == "models":
        return _models_command(args)

    if args.command in ("reserve", "release", "renew", "attach", "recover", "ls"):
        return _ledger_command(args, parser)

    loaded_at = time.time()                         # before the load: reading_epoch places each capture from this clock
    quota, age = load_snapshot()

    if args.command == "plan":
        kinds = [k.strip() for k in args.kinds.split(",") if k.strip()]
        bad = [k for k in kinds if k not in KINDS]
        if bad:
            parser.error(f"unknown kind(s) {bad}; choose from {KINDS}")
        skip = {x.strip() for arg in args.exclude for x in arg.split(",") if x.strip()}
        pool_skip = {x.strip() for arg in args.exclude_pool for x in arg.split(",") if x.strip()}
        try:
            expanded_pool_skip = shared_pool_peers(pool_skip, _known_services(quota), strict=True)
        except ValueError as e:
            parser.error(str(e))
        skip |= operator_disabled() | expanded_pool_skip
        _fr = None
        snap = None
        try:
            import ade_fleet_router as _fr_mod  # noqa: PLC0415
            _fr = _fr_mod
            snap = _fr.load_fleet_snapshot()
        except ImportError:
            _fr = None
        req_host = "local" if args.local_only else args.host or "auto"
        local_host = _fr.local_host_name() if _fr is not None else None
        remote_pin = req_host not in ("auto", "local", local_host)
        if remote_pin:
            skip |= {svc.name for svc in _known_services(quota) if _is_named_claude_profile(svc.acp_agent)}
        holder = (args.holder or os.environ.get("PASEO_AGENT_ID") or "").strip() or None
        quota, age, ledger, unreserved, census_err, plan_now = _ledger_for_plan(
            quota, age, loaded_at, need_census="frontier" in kinds,
        )
        refusals: list[str | None] = []
        wave_quota = WaveQuota() if snap is not None else None
        rows = plan(kinds, quota=quota, min_headroom=args.min_headroom, exclude=skip,
                    repo=override_repo_of(args), scope_repo=scope_repo_of(args), role=args.role,
                    account_pool=args.account_pool,
                    reservations=ledger.rows, reservation_error=ledger.error, holder=holder, refusals=refusals,
                    unreserved_consumers=unreserved, census_error=census_err,
                    stale_watermarks=ledger.stale_watermarks, now=plan_now, wave_quota=wave_quota)
        if remote_pin and _is_named_claude_profile(args.account_pool or ""):
            refusals = [f"{args.account_pool}: account readiness is verified locally; cannot use --host {req_host}"] * len(rows)
        if ledger.error and "frontier" not in kinds:
            print(f"WARNING: frontier reservation ledger unreadable ({ledger.error}); this plan ignores reservations", file=sys.stderr)
        if args.brief and len(args.brief) != len(kinds):
            parser.error("--brief must be given once per kind, in --kinds order")
        apply_placement(rows, args, parser, kinds)
        # Phase 1B-2: joint (service x host) fleet placement from local cached beacons (< 50 ms, zero SSH).
        fleet_placements: list[Any] = [None] * len(rows)
        if _fr is not None and snap is not None and wave_quota is not None:
            req_os = getattr(args, "target_os", None)
            req_caps = list(getattr(args, "require_cap", None) or [])
            cwd_repo = Path(args.cwd).expanduser() if getattr(args, "cwd", None) else Path.cwd()
            repo_cfg = _fr.load_repo_constraints(cwd_repo)
            from ade_fleet_config import FleetConfigError, validate_repo_memory

            try:
                repo_memory = validate_repo_memory(repo_cfg, str(cwd_repo / ".ade" / "fleet.toml"))
            except FleetConfigError as exc:
                parser.error(str(exc))
            mem = args.mem or repo_memory["memory_class"]
            if not req_os and isinstance(repo_cfg.get("worker_os"), str):
                req_os = repo_cfg["worker_os"]
            if isinstance(repo_cfg.get("required_capabilities"), list):
                req_caps = sorted(set(req_caps) | {str(x) for x in repo_cfg["required_capabilities"]})
            online_ids = _fr.read_online_server_ids() if (snap["settings"].get("enabled") is True or req_host not in ("auto", "local")) else None
            # Track per-host admission for this wave.
            wave_host_reserved: dict[str, int] = {}
            try:
                import ade_fleet_state as _fs  # noqa: PLC0415

                _snap_beacons = snap.get("beacons") if isinstance(snap, dict) else getattr(snap, "beacons", None)
                wave_host_reserved.update(_fs.load_active_pending_leases(_snap_beacons))
            except Exception:  # noqa: BLE001 - optional anti-herd lease hint never blocks plan
                pass
            for i, (k, c) in enumerate(rows):
                if c is None:
                    continue
                # Without ade-worker-run placement, a bare `paseo run` dispatch stays local so JSON and dispatch agree.
                # Auto-placed frontier slices also stay local unless the shared NATS frontier ledger is active.
                effective_req_host = req_host if c.placement is not None else "local"
                if _is_named_claude_profile(c.service.acp_agent):
                    effective_req_host = "local"
                if (
                    k == "frontier"
                    and effective_req_host == "auto"
                    and _ledger._resolve_nats_backend(None, None) is None
                ):
                    effective_req_host = "local"
                cands = [{
                    "service": c.service.name,
                    "provider": c.effective_agent,
                    "model": c.model,
                    "rank": c.service.rank_for(k),
                }]
                alternative_debits = {}
                for alt_name in (c.alternatives or []):
                    alt_svc = BY_NAME.get(alt_name)
                    if alt_svc is None or alt_svc.name == c.service.name:
                        continue
                    if _is_named_claude_profile(alt_svc.acp_agent) and effective_req_host != "local":
                        continue
                    debit = wave_quota.alternative(i, alt_svc, k, min_headroom=args.min_headroom,
                                                   repo=override_repo_of(args))
                    if debit is None:
                        continue
                    alternative_debits[alt_svc.name] = debit
                    alt_agent, alt_models, _ = effective_transport(alt_svc, kind=k)
                    cands.append({
                        "service": alt_svc.name,
                        "provider": alt_agent,
                        "model": suggest_model(alt_svc, k, debit["info"], agent=alt_agent, models=alt_models),
                        "rank": alt_svc.rank_for(k),
                    })
                _cwd_raw = getattr(args, "cwd", None)
                _repo_slug = override_repo_of(args) or (
                    Path(_cwd_raw).expanduser().name if isinstance(_cwd_raw, str) and _cwd_raw.strip() else None
                )
                hp = _fr.select_host_for_slice(
                    kind=k,
                    mem=mem,
                    ranked_candidates=cands,
                    snapshot=snap,
                    requested_host=effective_req_host,
                    requested_os=req_os,
                    required_caps=req_caps,
                    mcp_profile=getattr(args, "mcp", None),
                    online_server_ids=online_ids,
                    extra_reserved_by_host=wave_host_reserved,
                    repo_name=_repo_slug,
                )
                fleet_placements[i] = hp
                if req_host not in ("auto", "local") and (
                    req_host != hp.target_host or hp.host_tier in ("local", "deferred")
                    or c.placement is None or c.service.acp_agent == "cursor-cloud"
                ):
                    c.fleet_host_warning = (f"Do not dispatch: requested --host {req_host} ineligible "
                                            f"({hp.host_reason}); repair placement or replan with another host")
                if getattr(hp, "deferred", False):
                    c.fleet_defer = f"no fleet host can take it now: the caller's host is over its load ceiling ({hp.host_reason})"
                elif hp.target_host and not c.fleet_host_warning:
                    wave_host_reserved[hp.target_host] = wave_host_reserved.get(hp.target_host, 0) + 1
                if getattr(hp, "constraint_warnings", None):
                    print(
                        f"WARNING: slice {i + 1} ({k}): fallback host {hp.target_host} does not satisfy "
                        f"constraints ({', '.join(hp.constraint_warnings)})",
                        file=sys.stderr,
                    )
                if hp.selected_service in alternative_debits and not c.fleet_defer and not c.fleet_host_warning:
                    debit = alternative_debits[hp.selected_service]
                    wave_quota.debits[i] = debit
                    alt_svc = debit["service"]
                    prev_svc = c.service.name
                    alt_agent, alt_models, alt_fb_warn = effective_transport(alt_svc, kind=k)
                    c.service = alt_svc
                    c.dispatch_agent = "" if alt_agent == alt_svc.acp_agent else alt_agent
                    c.fallback_warning = alt_fb_warn
                    q_alt = debit["info"]
                    c.model = suggest_model(alt_svc, k, q_alt or {}, agent=alt_agent, models=alt_models)
                    c.model_note = ""
                    if isinstance(q_alt, dict) and isinstance(q_alt.get("remaining"), (int, float)):
                        c.remaining = float(q_alt["remaining"])
                    elif isinstance(q_alt, dict) and isinstance(q_alt.get("used_percent"), (int, float)):
                        c.remaining = 100.0 - float(q_alt["used_percent"])
                    else:
                        c.remaining = None
                    c.why = f"fleet-routed from {prev_svc} to {alt_svc.name} on {hp.target_host} ({hp.host_reason})"
                if hp.is_remote and c.placement is not None:
                    from dataclasses import replace as _dc_replace  # noqa: PLC0415
                    c.placement = _dc_replace(c.placement, target_host=hp.target_host)
        elif req_host not in ("auto", "local"):
            for _, choice in rows:
                if choice is not None:
                    choice.fleet_host_warning = f"Do not dispatch: could not verify requested --host {req_host}"
        warn_dispatch(rows)
        stale = (not quota) or age is None or age > STALE_SOFT
        if args.json:
            print(json.dumps({
                "snapshot_age_s": age, "stale": stale,
                "quota_source": quota_source_info(),
                "slices": [{"kind": k, "service": c.service.name if c else None,
                            "cli": c.service.cli if c else None,
                            "agent": c.effective_agent if c else None,
                            "model": c.model if c else None,
                            "dispatch": c.dispatch if c else None,
                            "dispatch_warnings": c.dispatch_warnings if c else [],
                            "target_host": fleet_placements[i].target_host if fleet_placements[i] else None,
                            "target_server_id": fleet_placements[i].target_server_id if fleet_placements[i] else None,
                            "host_tier": fleet_placements[i].host_tier if fleet_placements[i] else None,
                            "host_reason": fleet_placements[i].host_reason if fleet_placements[i] else None,
                            "deferred": bool(fleet_placements[i] and fleet_placements[i].deferred),
                            "host_candidates_rejected": fleet_placements[i].host_candidates_rejected if fleet_placements[i] else {},
                            "skipped": c.skipped if c else keeper_skip_notes(k, quota, args.role, args.account_pool),
                            "barred": c.barred if c else barred_notes(k, quota, scope_repo_of(args), role=args.role,
                                                 min_headroom=args.min_headroom, repo=override_repo_of(args)),
                            "model_note": c.model_note if c else "",
                            "remaining": c.remaining if c else None,
                            "why": c.why if c else (
                                refusals[i] if i < len(refusals) and refusals[i] else unrouted_why(
                                    k, quota, skip, min_headroom=args.min_headroom, repo=override_repo_of(args),
                                    scope_repo=scope_repo_of(args), role=args.role, account_pool=args.account_pool))}
                           for i, (k, c) in enumerate(rows)]}, indent=1))
        else:
            if QuotaSource.fallback_reason:
                print(f"WARNING: {QuotaSource.fallback_reason}; quota below is from the "
                      "snapshot file and misses aiuse's credits override and Admin API "
                      "readings", file=sys.stderr)
            if stale:
                print("WARNING: quota snapshot "
                      + ("empty" if not quota else f"{(age or 0) / 60:.0f} min old")
                      + " -> run `aiuse --available --live` first; routing below "
                      "is capability-only for unmeasured pools", file=sys.stderr)
            for i, (k, c) in enumerate(rows, 1):
                if c is None:
                    why_none = (refusals[i - 1] if i - 1 < len(refusals) and refusals[i - 1]
                                else unrouted_why(
                                    k, quota, skip, min_headroom=args.min_headroom, repo=override_repo_of(args),
                                    scope_repo=scope_repo_of(args), role=args.role, account_pool=args.account_pool))
                    print(f"{i}. {k:10} -> (none: {why_none}; "
                          "re-plan at the next boundary)")
                    for note in keeper_skip_notes(k, quota, args.role):
                        print(f"   skipped {note}")
                else:
                    rem = "" if c.remaining is None else f" {c.remaining:.0f}% left"
                    print(f"{i}. {k:10} -> {c.service.name}{rem}  [{c.service.cli}]"
                          f"  {c.dispatch}")
                    for note in c.skipped:
                        print(f"   skipped {note}")
                    if c.model_note:
                        print(f"   model: {c.model_note}")
        return 0

    if args.command == "adjust":
        return _adjust_command(args, parser, quota, age, loaded_at)

    if args.command == "show":
        import quota_nudge
        quota_nudge.print_reminder(quota)
        print(f"quota source: {quota_source_info()['source']}"
              + (f" (aiuse unavailable: {QuotaSource.fallback_reason})"
                 if QuotaSource.fallback_reason else ""))
        print(f"snapshot: {SNAPSHOT}")
        print(f"paseo usage: {QuotaSource.paseo or 'not read'}")
        print(f"age: {'absent' if age is None else f'{age / 60:.1f} min'}"
              f"  (refreshed by launchd com.djbclark.aiuse every 15 min)")
        for line in model_family_lines(changed_only=True):
            print(line)
        for name, info in sorted(quota.items(),
                                 key=lambda kv: (kv[1].get("remaining") is None,
                                                 kv[1].get("remaining") or 0)):
            svc = BY_NAME.get(name)
            flag = "" if not svc else ("  [retired]" if svc.retired else
                                       "  [never-bulk]" if svc.never_bulk else "")
            if name in REPO_SCOPED:
                scope = REPO_SCOPED[name]
                flag += (f"  [repo-scoped: {', '.join(sorted(scope.repos))} only"
                         + (f", >= {scope.min_headroom:g}% left" if scope.min_headroom else "") + "]")
            elif name in NEVER_ROUTE:
                flag += "  [never_route]"
            rem = info.get("remaining")
            pace = info.get("pace_ratio")
            hrs = hours_to_reset(info.get("resets_at"))
            waste = expected_waste(rem, pace, info.get("resets_at"),
                                   info.get("window_minutes"))
            if waste is None and svc and svc.grant_days:
                waste = grant_waste(rem, info.get("resets_at"), svc.grant_days)
            extra = []
            if pace is not None:
                try:
                    extra.append(f"pace {float(pace):.2f}×")
                except (ValueError, TypeError):
                    pass
            if hrs is not None:
                extra.append(f"reset in {hrs:.1f}h")
            if waste is not None:
                extra.append(f"waste≈{waste:.0f}%")
            src = QuotaSource.pools.get(name)
            if src:
                extra.append(f"from {src}")
            if info.get("unknown") or info.get("paseo_unknown"):
                extra.append(str(info.get("unknown") or info.get("paseo_unknown")))
            trail = ("  " + ", ".join(extra)) if extra else ""
            print(f"  {name:16} {rem!s:>6}% remaining{trail}{flag}")
        return 0

    if args.command == "hermes-chain":
        chain = hermes_chain(quota)
        for i, e in enumerate(chain):
            role = "primary" if i == 0 else f"fallback {i}"
            rem = (quota.get(e["_pool"]) or {}).get("remaining")
            print(f"  {role:11} {e['provider']}/{e['model']:32} "
                  f"{e['_billing']:12} {'' if rem is None else f'{rem:.0f}% left'}")
        excluded = [s for s in SERVICES if s.access != "api" and not s.retired]
        print(f"\n  excluded ({len(excluded)}): "
              + ", ".join(f"{s.name}[{s.access}]" for s in excluded))
        if args.apply:
            print("\n  backup:", apply_hermes_chain(chain))
        return 0

    if args.command == "substrate":
        accounts, file_age = _read_snapshot_file()
        chain = substrate_chain(quota, accounts, file_age=file_age)
        usable = any(e["usable"] for e in chain)
        if args.json:
            doc: dict[str, Any] = {"snapshot_age_s": age, "usable": usable, "chain": chain}
            if not usable:
                doc["error"] = "no usable substrate"
            print(json.dumps(doc, indent=2))
            if not usable:
                print("no usable substrate", file=sys.stderr)
        else:
            for e in chain:
                rem = e["remaining"]
                remtxt = "unmeasured" if rem is None else f"{rem:.0f}% left"
                mon = e.get("monthly")
                montxt = "" if mon is None else f"  (monthly {mon:.0f}%)"
                flag = "" if e["usable"] else "  [EXHAUSTED]"
                print(f"  {e['role']:9} {e['provider']}/{e['model']:34} {remtxt}{montxt}{flag}")
            print("\n  primary→fallback is a PROVIDER failover at session start, not a live")
            print("  switch: Paseo binds one provider per session (set_agent_model refuses a")
            print("  cross-provider change), so a new session starts on the other provider")
            print("  with the SAME model.")
            if not usable:
                print("no usable substrate")
        if not usable:
            return SUBSTRATE_EXIT_NONE_USABLE
        if args.apply:
            rc, msg = apply_substrate(args.apply, chain)
            print("\n  apply:", msg, file=sys.stderr if args.json else sys.stdout)
            return rc
        return 0

    if args.command == "policy":
        if args.md:
            sys.stdout.write(policy_markdown())
        else:
            print(json.dumps(policy_public(), indent=2))
        return 0

    if args.command == "services":
        found = discover(quota)
        curated = {s.name for s in SERVICES}
        rows = {r["provider"]: r for r in paseo_provider_rows()}
        print(f"{len(found)} services discovered "
              f"({len(curated & {s.name for s in found})} curated, "
              f"{len(found) - len(curated & {s.name for s in found})} auto)")
        for svc in sorted(found, key=lambda s: s.name):
            kinds = ",".join(sorted(svc.good_at))
            mark = " " if svc.name in curated else "*"
            eff_agent, _, _ = effective_transport(svc)
            row = rows.get(eff_agent)
            status = ("paseo: ?" if not rows else "paseo: not listed" if row is None
                      else f"paseo: {row.get('status')}" + ("" if row.get("enabled") == "Enabled" else ", disabled"))
            if eff_agent != svc.acp_agent:
                status += f" (fallback from {svc.acp_agent})"
            print(f" {mark}{svc.name:22} {kinds[:44]:44} {svc.billing:12} {status}")
        print(" * = discovered without a curated profile; paseo: the provider's `paseo provider ls` status "
              "(? = Paseo not readable)")
        if not args.check_models:
            return 0
        missing = unreadable = False
        for svc in sorted(SERVICES, key=lambda s: s.name):
            if svc.retired or svc.access == "api" or svc.name == "cursor-cloud" or not svc.models:
                continue                    # api pools and Cursor Cloud are not Paseo providers
            eff_agent, eff_models, _ = effective_transport(svc)
            listed = provider_models(eff_agent)
            thinking = provider_thinking_options(eff_agent) if listed is not None else {}
            for kind, spec in sorted(eff_models.items()):
                model = spec.split()[0]
                effort = _spec_effort(spec)
                if _family.is_family(model):
                    if listed is None:
                        print(f"  ? {svc.name} {kind}: {model} (paseo provider models {eff_agent} unreadable)")
                        unreadable = True
                        continue
                    matched, inferred = _family.newest_with_thinking(model, listed, thinking)
                    if matched is None:
                        print(f"  MISSING {svc.name} {kind}: no id in `paseo provider models {eff_agent}` matches family {model}")
                        missing = True
                        continue
                    warn = _family.check_effort(matched, effort or inferred, thinking)
                    if warn:
                        print(f"  MISSING {svc.name} {kind}: {warn}")
                        missing = True
                    continue
                if listed is None:
                    print(f"  ? {svc.name} {kind}: {model} (paseo provider models {eff_agent} unreadable)")
                    unreadable = True
                elif model not in listed and f"{eff_agent}/{model}" not in listed:
                    print(f"  MISSING {svc.name} {kind}: {model} is not in `paseo provider models {eff_agent}`")
                    missing = True
                else:
                    matched_id = model if model in listed else f"{eff_agent}/{model}"
                    warn = _family.check_effort(matched_id, effort, thinking)
                    if warn:
                        print(f"  MISSING {svc.name} {kind}: {warn}")
                        missing = True
        if not (missing or unreadable):
            print("  every suggested model is listed by its Paseo provider")
        return 1 if missing else 2 if unreadable else 0

    choice = route(args.kind, quota=quota, min_headroom=args.min_headroom, exclude=operator_disabled(),
                   repo=override_repo_of(args), scope_repo=scope_repo_of(args), role=args.role,
                   account_pool=args.account_pool)
    if choice is None:
        svc = BY_NAME.get(args.account_pool or "")
        named_reason = (_named_claude_frontier_block(svc, quota.get(svc.name) or {})
                        if svc is not None and args.kind == "frontier" and _is_named_claude_profile(svc.acp_agent) else None)
        print(json.dumps({"kind": args.kind, "service": None,
                          "reason": named_reason or unrouted_why(
                              args.kind, quota, operator_disabled(), min_headroom=args.min_headroom,
                              repo=override_repo_of(args), scope_repo=scope_repo_of(args),
                              role=args.role, account_pool=args.account_pool),
                          "skipped": (profile_skips(args.kind, quota, operator_disabled())
                                      + keeper_skip_notes(args.kind, quota, args.role, args.account_pool)),
                          "barred": barred_notes(args.kind, quota, scope_repo_of(args), role=args.role,
                                                 min_headroom=args.min_headroom, repo=override_repo_of(args))}))
        return 1
    if args.json:
        print(json.dumps({
            "kind": args.kind, "service": choice.service.name, "cli": choice.service.cli,
            "agent": choice.effective_agent, "model": choice.model,
            "dispatch": choice.dispatch,
            "dispatch_warnings": choice.dispatch_warnings,
            "remaining_percent": choice.remaining, "why": choice.why,
            "alternatives": choice.alternatives,
            "skipped": choice.skipped,
            "barred": choice.barred,
            "model_note": choice.model_note,
            "snapshot_age_seconds": None if age is None else round(age),
            "quota_source": quota_source_info(),
        }, indent=2))
    else:
        if choice.fallback_warning:
            print(f"WARNING: {choice.fallback_warning}", file=sys.stderr)
        print(f"{choice.service.cli}   — {choice.why}")
        print(f"  dispatch: {choice.dispatch}")
        if choice.model_note:
            print(f"  model: {choice.model_note}")
        if KEEPER_RESERVE:
            for note in choice.skipped:
                print(f"  skipped {note}")
        if choice.alternatives:
            print(f"  alternatives: {', '.join(choice.alternatives)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
