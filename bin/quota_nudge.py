#!/usr/bin/env python3
"""Batch-boundary quota advice. Print-only; never changes routing or gates.

Seed: claude/hooks/quota_nudge.py (level/profile reminders). Unlike the old
hook this is explicit, per-pool, and reads the router's current merged sources.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import tempfile
import tomllib
from datetime import datetime, timezone
from pathlib import Path

CONFIG = Path(__file__).resolve().parent.parent / "config/quota-advisory.toml"


def state_path():
    return Path(os.environ.get("ADE_SPENDING_PROFILES") or
                Path.home() / ".local/state/ade/spending-profiles.json")


def parse_until(value):
    if not isinstance(value, str):
        raise ValueError("until must be an ISO-8601 timestamp")
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("until requires a timezone")
    return stamp


def load_profiles(path=None, now=None):
    """Expiry is evaluated on every read, with no daemon or state rewrite."""
    now = now or datetime.now(timezone.utc)
    try:
        raw = json.loads((path or state_path()).read_text())
        if not isinstance(raw, dict):
            return {}
    except (OSError, ValueError):
        return {}
    active = {}
    for pool, row in raw.items():
        try:
            if (re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", pool)
                    and isinstance(row, dict) and isinstance(row.get("name"), str)
                    and row["name"].isprintable() and 0 < len(row["name"]) <= 160
                    and parse_until(row["until"]) > now):
                active[pool] = {"name": row["name"], "until": row["until"]}
        except (ValueError, TypeError, KeyError):
            continue
    return active


def save_profile(pool, name=None, until=None, path=None):
    """Explicit operator command; atomic replace. Expired rows are pruned."""
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", pool):
        raise ValueError("pool must be a router pool id")
    rows = load_profiles(path)
    if name is None:
        rows.pop(pool, None)
    else:
        if not name.isprintable() or not 0 < len(name) <= 160:
            raise ValueError("profile name must be 1-160 printable characters")
        if parse_until(until) <= datetime.now(timezone.utc):
            raise ValueError("until must be in the future")
        rows[pool] = {"name": name, "until": until}
    path = path or state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as handle:
            json.dump(rows, handle)
            handle.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _num(x):
    return type(x) in (int, float) and math.isfinite(x)


def derived_limits(info, defaults):
    """Per-account (critical_left, conserve_left) from the account's price-scaled aiuse floor, or None.

    A wrap-up/handoff costs roughly fixed ABSOLUTE tokens, so the percent remaining that must trigger it scales with
    the plan: aiuse's `floor_percent` is clamp(reserve_usd / monthly_price * 100, 2, 20) (the $10 reserve is 5% of a
    $200 Max 20x and 20% of a $20 Pro). critical = floor * `critical_floor_multiple`, conserve = floor *
    `conserve_floor_multiple` (both set in `[thresholds]`; absent or invalid means no derivation). None when the pool
    reports no usable `floor_percent`, so the global `critical_left`/`conserve_left` stay the fallback."""
    floor = info.get("floor_percent")
    cmul, smul = defaults.get("critical_floor_multiple"), defaults.get("conserve_floor_multiple")
    if not (_num(floor) and 0 < floor <= 100 and _num(cmul) and _num(smul) and 0 < cmul < smul):
        return None
    critical, conserve = min(floor * cmul, 100.0), min(floor * smul, 100.0)
    return (critical, conserve) if 0 <= critical < conserve <= 100 else None


def _level(left, critical, conserve):
    return "critical" if left <= critical else "conserve" if left <= conserve else "ok"



def report(quota, *, profiles=None, config=CONFIG):
    with config.open("rb") as handle:
        cfg = tomllib.load(handle)
    defaults = cfg["thresholds"]
    if not isinstance(defaults, dict) or not isinstance(cfg.get("pools", {}), dict):
        raise ValueError("advisory thresholds/pools must be tables")
    profiles = load_profiles() if profiles is None else profiles
    result = []
    for pool in sorted(set(quota) | set(profiles)):
        info = quota.get(pool)
        if not isinstance(info, dict):
            info = {}
        # precedence: global values < the account's price-scaled floor < an explicit [pools.ID] override
        derived = derived_limits(info, defaults)
        base = dict(defaults)
        if derived:
            base["critical_left"], base["conserve_left"] = derived
        override = cfg.get("pools", {}).get(pool, {})
        limits = {**base, **override}
        # name the source of the lines actually used: an explicit `[pools.ID]` value replaces the derived/global one
        basis = "floor_percent" if derived else "global"
        overridden = {"critical_left", "conserve_left"} & set(override)
        if overridden:
            basis = "pool override" if len(overridden) == 2 else f"{basis} + pool override"
        critical, conserve, max_age = (limits[k] for k in
                                       ("critical_left", "conserve_left", "max_age_seconds"))
        if not (all(type(x) in (int, float) and math.isfinite(x)
                    for x in (critical, conserve, max_age))
                and 0 <= critical < conserve <= 100 and max_age >= 0):
            raise ValueError("invalid advisory thresholds")
        left, age = info.get("remaining"), info.get("age_s")
        known = (type(left) in (int, float) and math.isfinite(left) and 0 <= left <= 100
                 and type(age) in (int, float) and math.isfinite(age) and 0 <= age <= max_age)
        level, window = "unknown", None
        if known:
            level = _level(left, critical, conserve)
            # `remaining` is already the tightest window (aiuse's headroom is the least over every window, the weekly
            # one included, which is the real depletion risk on a small plan); name the window that binds
            measured = [(pct, label) for label, pct in sorted((info["windows"] if isinstance(info.get("windows"), dict) else {}).items())
                        if _num(pct) and 0 <= pct <= 100]
            if level != "ok" and measured:
                window = min(measured)[1]
            elif level != "ok":
                window = info.get("binding_window")
        result.append({"pool": pool, "level": level,
                       "remaining_percent": left if known else None,
                       "profile": profiles.get(pool),
                       "account": info.get("account") if isinstance(info.get("account"), str) else None, "window": window,
                       "critical_left": critical, "conserve_left": conserve,
                       "basis": basis})
    return result


def print_reminder(quota):
    """Always advisory: even unavailable config/state cannot block a batch."""
    try:
        rows = report(quota)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        print("[quota advisory] unavailable; check quota sources/config")
        return
    print("[quota advisory] batch reminder (print-only)")
    if not rows:
        print("  quota unknown; refresh aiuse/Paseo before planning")
    for row in rows:
        left = row["remaining_percent"]
        text = "unmeasured/stale" if left is None else f"{left:g}% left"
        detail = [x for x in (row.get("account"),
                              f"binding {row['window']}" if row.get("window") else None,
                              f"lines {row['critical_left']:g}/{row['conserve_left']:g} ({row['basis']})")
                  if x]
        print(f"  {row['pool']}: {row['level']} ({text}) [{'; '.join(detail)}]")
        info = quota.get(row["pool"])
        others = info.get("other_accounts") if isinstance(info, dict) else None
        for other in others if isinstance(others, list) else []:
            if not isinstance(other, dict):
                continue
            print(f"    not launchable by default: {other.get('account')} "
                  f"({other.get('remaining')}% left, {other.get('binding_window')})")
        if row["profile"]:
            p = row["profile"]
            print(f"    operator profile: {p['name']} until {p['until']} (advisory only)")


def print_reset_reminder(quota, *, now=None):
    """Name every pool whose binding window has already refilled since its reading.

    A 0% (or tight) reading that predates the window's reset is stale, not exhausted: this is the
    zero-token nudge that tells a lead to re-probe before treating the pool as out of quota (2026-11-20).
    """
    import route_agent
    refilled = []
    for pool, info in (quota or {}).items():
        if not isinstance(info, dict):
            continue
        resets = info.get("resets_at") or info.get("available_at")
        try:
            if resets and route_agent.hours_to_reset(resets, now=now) == 0.0:
                refilled.append((pool, resets))
        except (ValueError, TypeError):
            continue
    if not refilled:
        print("[quota reset] no pool's window has refilled since its reading")
        return
    print("[quota reset] re-probe these pools (their window already refilled):")
    for pool, resets in sorted(refilled):
        print(f"  {pool}: window reset {resets}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--set-profile", metavar="POOL")
    group.add_argument("--clear-profile", metavar="POOL")
    group.add_argument("--reset", action="store_true", help="name pools whose window already refilled (re-probe)")
    parser.add_argument("--name")
    parser.add_argument("--until", help="ISO-8601 timestamp with timezone")
    args = parser.parse_args(argv)
    if args.clear_profile and (args.name is not None or args.until is not None):
        parser.error("--name/--until require --set-profile")
    if args.set_profile or args.clear_profile:
        if args.set_profile and (not args.name or not args.until):
            parser.error("--set-profile requires --name and --until")
        try:
            save_profile(args.set_profile or args.clear_profile,
                         args.name if args.set_profile else None, args.until)
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
    else:
        if args.name or args.until:
            parser.error("--name/--until require --set-profile")
        import route_agent
        quota, _age = route_agent.load_snapshot()
        print_reset_reminder(quota) if args.reset else print_reminder(quota)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
