#!/usr/bin/env python3
"""route_adjust: hold, hysteresis, restoration, the frontier and omp rules (W8, 2026-11-12).

Offline: fixture quota dicts and mock services; no aiuse, no Paseo, no real state directory."""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import route_adjust as ra
import route_agent as r

NOW = datetime(2026, 11, 12, 18, 0, tzinfo=UTC)


def svc(name: str, rank: int, kind: str = "code", **kw) -> r.Service:
    return r.Service(name, name, {kind: rank}, "subscription", judgment_tier=True, **kw)


def reading(remaining: float | None) -> dict:
    return {"remaining": remaining}


class Base(unittest.TestCase):
    kinds_services: tuple[r.Service, ...] = ()

    def setUp(self):
        self.a = svc("w8-a", 1)
        self.b = svc("w8-b", 5)
        self.services = self.kinds_services or (self.a, self.b)
        self.cfg = {**ra.DEFAULTS}
        stack = [
            mock.patch.object(r, "SERVICES", self.services),
            mock.patch.object(r, "BY_NAME", {s.name: s for s in self.services}),
            mock.patch.object(r, "discover", return_value=list(self.services)),
        ]
        for p in stack:
            p.start()
            self.addCleanup(p.stop)

    def run_adjust(self, kinds, quota, state=None, *, now=NOW, age=60.0, **kw):
        return ra.adjust(r, kinds, quota=quota, age=age, state=state or ra.empty_state(), now=now,
                         cfg=self.cfg, **kw)

    def pools(self, result):
        return [c.service.name if c else None for _, c, _ in result["rows"]]


class TestSettings(unittest.TestCase):
    def policy(self, adjust):
        return mock.Mock(POLICY={"routing": {"adjust": adjust}})

    def test_defaults_and_shipped_config(self):
        self.assertEqual(ra.settings(self.policy({}))["restore_margin"], 10.0)
        shipped = ra.settings(r)
        self.assertTrue(shipped["enabled"])
        self.assertIn("omp", shipped["never_target"])

    def test_omp_cannot_be_removed(self):
        self.assertIn("omp", ra.settings(self.policy({"never_target": ["other"]}))["never_target"])

    def test_bad_values_are_refused(self):
        for bad in ({"nope": 1}, {"enabled": "yes"}, {"restore_margin": -1}, {"min_dwell_seconds": True},
                    {"never_target": "omp"}):
            with self.assertRaises(ValueError, msg=bad):
                ra.settings(self.policy(bad))


class TestHoldAndRestore(Base):
    def test_first_route_is_logged_without_a_hold(self):
        res = self.run_adjust(["code"], {"w8-a": reading(80), "w8-b": reading(80)})
        self.assertEqual(self.pools(res), ["w8-a"])
        self.assertEqual([e["event"] for e in res["events"]], ["route"])
        self.assertEqual(res["held"], {})

    def test_dip_below_floor_switches_new_launches_and_logs_it(self):
        state = self.run_adjust(["code"], {"w8-a": reading(80), "w8-b": reading(80)})["state"]
        res = self.run_adjust(["code"], {"w8-a": reading(10), "w8-b": reading(80)}, state,
                              now=NOW + timedelta(minutes=5))
        self.assertEqual(self.pools(res), ["w8-b"])
        self.assertEqual(res["held"], {"code": ["w8-a"]})
        (event,) = res["events"]
        self.assertEqual((event["event"], event["from"], event["to"]), ("switch", "w8-a", "w8-b"))
        self.assertIn("10% left < floor 15%", event["why"])

    def test_hysteresis_then_restore(self):
        state = self.run_adjust(["code"], {"w8-a": reading(80), "w8-b": reading(80)})["state"]
        t1 = NOW + timedelta(minutes=5)
        state = self.run_adjust(["code"], {"w8-a": reading(10), "w8-b": reading(80)}, state, now=t1)["state"]
        # 18% clears the floor (15) but not floor + margin (25): still held, no flap.
        res = self.run_adjust(["code"], {"w8-a": reading(18), "w8-b": reading(80)}, state,
                              now=t1 + timedelta(hours=1))
        self.assertEqual(self.pools(res), ["w8-b"])
        self.assertEqual(res["events"], [])
        # 40% but inside the dwell: still held.
        res = self.run_adjust(["code"], {"w8-a": reading(40), "w8-b": reading(80)}, state,
                              now=t1 + timedelta(minutes=5))
        self.assertEqual(self.pools(res), ["w8-b"])
        # 40% after the dwell: restored, and the launch moves back.
        res = self.run_adjust(["code"], {"w8-a": reading(40), "w8-b": reading(80)}, state,
                              now=t1 + timedelta(minutes=20))
        self.assertEqual(self.pools(res), ["w8-a"])
        self.assertEqual(res["held"], {})
        (event,) = res["events"]
        self.assertEqual((event["event"], event["from"], event["to"]), ("restore", "w8-b", "w8-a"))

    def test_stale_snapshot_changes_no_hold(self):
        state = self.run_adjust(["code"], {"w8-a": reading(80), "w8-b": reading(80)})["state"]
        res = self.run_adjust(["code"], {"w8-a": reading(10), "w8-b": reading(80)}, state, age=99999)
        self.assertFalse(res["fresh"])
        self.assertEqual(res["held"], {})
        self.assertEqual(res["state"]["kinds"]["code"]["last"], "w8-b")  # routed around, no hold written
        # an empty snapshot is stale too
        self.assertFalse(self.run_adjust(["code"], {}, state)["fresh"])
        # and a stale snapshot never releases a hold
        held = self.run_adjust(["code"], {"w8-a": reading(10), "w8-b": reading(80)}, state)["state"]
        res = self.run_adjust(["code"], {"w8-a": reading(90), "w8-b": reading(80)}, held, age=None,
                              now=NOW + timedelta(hours=2))
        self.assertEqual(res["held"], {"code": ["w8-a"]})

    def test_unknown_reading_is_not_a_dip(self):
        state = self.run_adjust(["code"], {"w8-a": reading(80), "w8-b": reading(80)})["state"]
        res = self.run_adjust(["code"], {"w8-a": reading(None), "w8-b": reading(80)}, state)
        self.assertEqual(res["held"], {})

    def test_no_alternative_restores_early_instead_of_stranding(self):
        self.services = (self.a,)
        with mock.patch.object(r, "discover", return_value=[self.a]), \
             mock.patch.object(r, "SERVICES", (self.a,)), mock.patch.object(r, "BY_NAME", {"w8-a": self.a}):
            state = self.run_adjust(["code"], {"w8-a": reading(80)})["state"]
            state = self.run_adjust(["code"], {"w8-a": reading(10)}, state, now=NOW + timedelta(minutes=1))["state"]
            self.assertIn("w8-a", state["kinds"]["code"]["held"])
            res = self.run_adjust(["code"], {"w8-a": reading(18)}, state, now=NOW + timedelta(minutes=2))
        self.assertEqual(self.pools(res), ["w8-a"])
        self.assertEqual(res["held"], {})
        self.assertEqual(res["events"][0]["why"], "no acceptable alternative pool")

    def test_hold_extends_to_shares_pool_peers_and_restores_early_when_needed(self):
        a = svc("w8-a", 1, pool=("antigravity", "gemini"), agent="antigravity")
        alias = svc("w8-alias", 2, shares_pool="w8-a", agent="antigravity")
        with mock.patch.object(r, "discover", return_value=[a, alias, self.b]), \
             mock.patch.object(r, "SERVICES", (a, alias, self.b)), \
             mock.patch.object(r, "BY_NAME", {"w8-a": a, "w8-alias": alias, "w8-b": self.b}):
            state = self.run_adjust(["code"], {"w8-a": reading(80), "w8-alias": reading(80), "w8-b": reading(80)})["state"]
            t1 = NOW + timedelta(minutes=5)
            dip_res = self.run_adjust(["code"], {"w8-a": reading(10), "w8-alias": reading(10), "w8-b": reading(80)},
                                      state, now=t1)
            self.assertEqual([(e["event"], e.get("pool") or e.get("to")) for e in dip_res["events"]],
                             [("switch", "w8-b"), ("hold", "w8-alias")])
            state = dip_res["state"]
            self.assertEqual(state["kinds"]["code"]["last"], "w8-b")
            self.assertEqual(sorted(state["kinds"]["code"]["held"]), ["w8-a", "w8-alias"])
            # 18% clears floor (15) but stays below floor + margin (25): w8-alias must also stay held off.
            in_band = self.run_adjust(["code"], {"w8-a": reading(18), "w8-alias": reading(18), "w8-b": reading(80)},
                                      state, now=t1 + timedelta(hours=1))
            self.assertEqual(self.pools(in_band), ["w8-b"])
            self.assertEqual(in_band["events"], [])
            # No acceptable alternative left: soft kind_exclude restores early on w8-alias while keeping w8-a held.
            early = self.run_adjust(["code"], {"w8-a": reading(18), "w8-alias": reading(18), "w8-b": reading(80)},
                                    in_band["state"], exclude={"w8-a", "w8-b"}, now=t1 + timedelta(minutes=61))
            self.assertEqual(self.pools(early), ["w8-alias"])
            self.assertEqual(early["held"], {"code": ["w8-a"]})
            self.assertEqual(early["events"][0]["why"], "no acceptable alternative pool")
            still_held = self.run_adjust(["code"], {"w8-a": reading(18), "w8-alias": reading(18), "w8-b": reading(80)},
                                         early["state"], now=t1 + timedelta(minutes=62))
            self.assertEqual(self.pools(still_held), ["w8-alias"])
            self.assertEqual(still_held["held"], {"code": ["w8-a"]})  # better-ranked w8-a stays held off without dwell/hysteresis
            parent_still_blocked = self.run_adjust(
                ["code"], {"w8-a": reading(18), "w8-alias": reading(18), "w8-b": reading(80)},
                early["state"], exclude={"w8-alias"}, now=t1 + timedelta(minutes=62),
            )
            self.assertEqual(self.pools(parent_still_blocked), ["w8-b"])
            # Above floor + margin after dwell: restored to w8-a and both holds release.
            restored = self.run_adjust(["code"], {"w8-a": reading(30), "w8-alias": reading(30), "w8-b": reading(80)},
                                       in_band["state"], now=t1 + timedelta(minutes=20))
            self.assertEqual(self.pools(restored), ["w8-a"])
            self.assertEqual(restored["held"], {})
            self.assertEqual([(e["event"], e.get("pool") or e.get("to")) for e in restored["events"]],
                             [("release", "w8-alias"), ("restore", "w8-a")])

    def test_service_specific_child_hold_does_not_avoid_usable_parent(self):
        a = svc("w8-a", 1, pool=("antigravity", "gemini"), agent="antigravity")
        alias = svc("w8-alias", 2, shares_pool="w8-a", agent="antigravity", reserve_floor=25.0)
        with mock.patch.object(r, "discover", return_value=[a, alias, self.b]), \
             mock.patch.object(r, "SERVICES", (a, alias, self.b)), \
             mock.patch.object(r, "BY_NAME", {"w8-a": a, "w8-alias": alias, "w8-b": self.b}):
            # Seed last = w8-alias (exclude w8-a temporarily), then drop to 22% (short for w8-alias, fits w8-a).
            state = self.run_adjust(["code"], {"w8-a": reading(80), "w8-alias": reading(80), "w8-b": reading(80)},
                                    exclude={"w8-a"})["state"]
            t1 = NOW + timedelta(minutes=5)
            sw = self.run_adjust(["code"], {"w8-a": reading(22), "w8-alias": reading(22), "w8-b": reading(80)},
                                 state, now=t1)
            self.assertEqual(self.pools(sw), ["w8-a"])
            self.assertEqual(sw["held"], {"code": ["w8-alias"]})
            # Now dip BOTH below their floors (10%): both w8-a and w8-alias get independent holds.
            state2 = self.run_adjust(["code"], {"w8-a": reading(80), "w8-alias": reading(80), "w8-b": reading(80)},
                                     exclude={"w8-a"})["state"]
            both = self.run_adjust(["code"], {"w8-a": reading(10), "w8-alias": reading(10), "w8-b": reading(80)},
                                   state2, now=t1)
            self.assertEqual(self.pools(both), ["w8-b"])
            self.assertEqual(both["held"], {"code": ["w8-a", "w8-alias"]})
            # Recover to 28% after dwell: w8-a (>= 15+10) releases and restores; w8-alias (< 25+10) stays held.
            partial = self.run_adjust(["code"], {"w8-a": reading(28), "w8-alias": reading(28), "w8-b": reading(80)},
                                      both["state"], now=t1 + timedelta(minutes=20))
            self.assertEqual(self.pools(partial), ["w8-a"])
            self.assertEqual(partial["held"], {"code": ["w8-alias"]})
            # Inside restore margin (28% < 35%), excluding w8-a routes to w8-b rather than dropping w8-alias's hold.
            keep_alias_held = self.run_adjust(
                ["code"], {"w8-a": reading(28), "w8-alias": reading(28), "w8-b": reading(80)},
                partial["state"], exclude={"w8-a"}, now=t1 + timedelta(minutes=21),
            )
            self.assertEqual(self.pools(keep_alias_held), ["w8-b"])
            self.assertEqual(keep_alias_held["held"], {"code": ["w8-alias"]})
            # Recover to 36%: w8-alias is released cleanly.
            full = self.run_adjust(["code"], {"w8-a": reading(36), "w8-alias": reading(36), "w8-b": reading(80)},
                                   partial["state"], now=t1 + timedelta(minutes=40))
            self.assertEqual(full["held"], {})
            self.assertEqual([(e["event"], e["pool"]) for e in full["events"]], [("release", "w8-alias")])
            # Releasing w8-alias while simultaneously switching from w8-b to never-held w8-a preserves
            # the release event and logs a score-based switch rather than misreporting a w8-a restore.
            dip = self.run_adjust(["code"], {"w8-a": reading(22), "w8-alias": reading(22), "w8-b": reading(80)},
                                  state, exclude={"w8-a"}, now=t1)
            self.assertEqual(self.pools(dip), ["w8-b"])
            rec = self.run_adjust(["code"], {"w8-a": reading(36), "w8-alias": reading(36), "w8-b": reading(80)},
                                  dip["state"], now=t1 + timedelta(minutes=20))
            self.assertEqual(self.pools(rec), ["w8-a"])
            self.assertEqual(rec["held"], {})
            self.assertEqual([(e["event"], e.get("pool") or e.get("to")) for e in rec["events"]],
                             [("release", "w8-alias"), ("switch", "w8-a")])
            self.assertEqual(rec["events"][1]["why"], "better pool by score")

    def test_legacy_hold_without_peers_key_checks_shortfall_and_recovery(self):
        a = svc("w8-a", 1, pool=("antigravity", "gemini"), agent="antigravity", reserve_floor=25.0)
        alias = svc("w8-alias", 2, shares_pool="w8-a", agent="antigravity")
        with mock.patch.object(r, "discover", return_value=[a, alias, self.b]), \
             mock.patch.object(r, "SERVICES", (a, alias, self.b)), \
             mock.patch.object(r, "BY_NAME", {"w8-a": a, "w8-alias": alias, "w8-b": self.b}):
            # Legacy hold without "peers_checked" when w8-a dipped to 20% (< 25% reserve_floor, >= 15% peer floor):
            # migration sees w8-alias was not short and must NOT hold or avoid w8-alias.
            t1 = NOW + timedelta(minutes=5)
            legacy_specific = ra.empty_state()
            legacy_specific["kinds"]["code"] = {
                "last": "w8-b",
                "held": {"w8-a": {"since": ra._iso(t1), "remaining": 20.0, "why": "remaining 20% left < floor 25%"}},
                "refused": None,
            }
            res1 = self.run_adjust(["code"], {"w8-a": reading(22), "w8-alias": reading(22), "w8-b": reading(80)},
                                   legacy_specific, now=t1 + timedelta(minutes=1))
            self.assertEqual(self.pools(res1), ["w8-alias"])
            self.assertEqual(res1["held"], {"code": ["w8-a"]})
            # Legacy hold without "peers_checked" at 10% (short for BOTH w8-a and w8-alias):
            # at 18% inside dwell, w8-alias gets its own hold entry and is avoided; at 28% after dwell, w8-alias releases.
            legacy_shared = ra.empty_state()
            legacy_shared["kinds"]["code"] = {
                "last": "w8-b",
                "held": {"w8-a": {"since": ra._iso(t1), "remaining": 10.0, "why": "remaining 10% left < floor 25%"}},
                "refused": None,
            }
            res2 = self.run_adjust(["code"], {"w8-a": reading(18), "w8-alias": reading(18), "w8-b": reading(80)},
                                   legacy_shared, now=t1 + timedelta(minutes=1))
            self.assertEqual(self.pools(res2), ["w8-b"])
            self.assertEqual(res2["held"], {"code": ["w8-a", "w8-alias"]})
            self.assertEqual([(e["event"], e["pool"]) for e in res2["events"]], [("hold", "w8-alias")])
            res3 = self.run_adjust(["code"], {"w8-a": reading(28), "w8-alias": reading(28), "w8-b": reading(80)},
                                   res2["state"], now=t1 + timedelta(minutes=20))
            self.assertEqual(self.pools(res3), ["w8-alias"])
            self.assertEqual(res3["held"], {"code": ["w8-a"]})

    def test_hold_expires(self):
        state = self.run_adjust(["code"], {"w8-a": reading(80), "w8-b": reading(80)})["state"]
        state = self.run_adjust(["code"], {"w8-a": reading(10), "w8-b": reading(80)}, state)["state"]
        res = self.run_adjust(["code"], {"w8-a": reading(18), "w8-b": reading(80)}, state, age=None,
                              now=NOW + timedelta(seconds=self.cfg["max_hold_seconds"] + 60))
        self.assertEqual(res["held"], {})
        self.assertIn("expire", [e["event"] for e in res["events"]])

    def test_holds_are_per_kind(self):
        a = r.Service("w8-a", "w8-a", {"code": 1, "bulk": 1}, "subscription", judgment_tier=True)
        b = r.Service("w8-b", "w8-b", {"code": 5, "bulk": 5}, "subscription", judgment_tier=True)
        with mock.patch.object(r, "discover", return_value=[a, b]), \
             mock.patch.object(r, "SERVICES", (a, b)), mock.patch.object(r, "BY_NAME", {"w8-a": a, "w8-b": b}):
            ok = {"w8-a": reading(80), "w8-b": reading(80)}
            state = self.run_adjust(["code"], ok)["state"]
            res = self.run_adjust(["code", "bulk"], {"w8-a": reading(10), "w8-b": reading(80)}, state)
        self.assertEqual(res["held"], {"code": ["w8-a"]})        # bulk never routed to a, so never held


class TestHardRules(Base):
    def setUp(self):
        self.astra = r.Service("w8-astra", "w8-astra", {"frontier": 1}, "subscription", judgment_tier=True,
                               models={"frontier": "gpt-6-astra --effort high"})
        self.opus = r.Service("w8-opus", "w8-opus", {"frontier": 4}, "subscription", judgment_tier=True,
                              models={"frontier": "claude-opus-5-5 --effort high"})
        self.kinds_services = (self.astra, self.opus)
        super().setUp()

    def test_frontier_is_never_silently_downgraded(self):
        state = self.run_adjust(["frontier"], {"w8-astra": reading(80), "w8-opus": reading(80)})["state"]
        self.assertEqual(state["kinds"]["frontier"]["last"], "w8-astra")
        res = self.run_adjust(["frontier"], {"w8-astra": reading(5), "w8-opus": reading(80)}, state)
        (kind, choice, refusal) = res["rows"][0]
        self.assertIsNone(choice)
        self.assertIn("refused, not downgraded", refusal)
        self.assertEqual(res["state"]["kinds"]["frontier"]["last"], "w8-astra")   # not moved onto Opus
        self.assertIn("refuse", [e["event"] for e in res["events"]])

    def test_frontier_to_another_frontier_pool_is_allowed(self):
        astra2 = r.Service("w8-astra2", "w8-astra2", {"frontier": 2}, "subscription", judgment_tier=True,
                           models={"frontier": "fable --effort high"})
        with mock.patch.object(r, "discover", return_value=[self.astra, astra2, self.opus]), \
             mock.patch.object(r, "SERVICES", (self.astra, astra2, self.opus)), \
             mock.patch.object(r, "BY_NAME", {s.name: s for s in (self.astra, astra2, self.opus)}):
            q = {"w8-astra": reading(80), "w8-astra2": reading(80), "w8-opus": reading(80)}
            state = self.run_adjust(["frontier"], q)["state"]
            res = self.run_adjust(["frontier"], {**q, "w8-astra": reading(5)}, state)
        self.assertEqual(self.pools(res), ["w8-astra2"])

    def test_omp_is_never_a_target(self):
        omp = svc("omp", 0)
        with mock.patch.object(r, "discover", return_value=[omp, self.a, self.b]), \
             mock.patch.object(r, "SERVICES", (omp, self.a, self.b)), \
             mock.patch.object(r, "BY_NAME", {s.name: s for s in (omp, self.a, self.b)}):
            res = self.run_adjust(["code"], {"omp": reading(99), "w8-a": reading(80), "w8-b": reading(80)})
        self.assertEqual(self.pools(res), ["w8-a"])

    def test_omp_model_or_agent_is_refused_even_if_routed(self):
        class Fake:
            service = svc("pi-like", 1, agent="omp")
            model = "x"
        self.assertIn("never_target", ra._refusal(r, "code", Fake(), self.cfg))

    def refusal(self, name, model, **kw):
        choice = r.Choice(svc(name, 1, **kw), 80.0, 1.0, model=model, kind="code")
        return ra._refusal(r, "code", choice, self.cfg)

    def test_never_target_is_exact_not_a_substring(self):
        # A1: "composer" contains "omp"; the Pi Composer pool and accepted Pi anthropic pool must stay routable.
        self.assertIsNone(self.refusal("cursor", "cursor/composer-2.5", agent="pi"))
        self.assertIsNone(self.refusal("cursor", "composer-2.5"))
        self.assertIsNone(self.refusal("anthropic", "anthropic/claude-sonnet-5-5", agent="pi"))
        self.assertIn("never_target", self.refusal("x", "omp/claude-opus"))        # provider prefix
        self.assertIn("never_target", self.refusal("omp", "m"))                    # name
        self.assertIn("never_target", self.refusal("x", "m", agent="omp"))         # agent
        self.assertIn("never_target", self.refusal("omp-dev", "m"))                # family name

    def test_disabled_still_enforces_both_hard_rules(self):
        # A9: enabled = false is plan with no state, not plan without the guards.
        self.cfg = {**ra.DEFAULTS, "enabled": False}
        res = self.run_adjust(["frontier"], {"w8-astra": reading(80), "w8-opus": reading(80)})
        self.assertEqual(res["held"], {})                      # no holds; the CLI persists nothing when disabled
        self.assertEqual(res["events"], [])
        self.assertEqual(self.pools(res), ["w8-astra"])
        res = self.run_adjust(["frontier"], {"w8-astra": reading(5), "w8-opus": reading(80)})
        self.assertIn("refused, not downgraded", res["rows"][0][2])


class TestRepairs(Base):
    """Regression tests for the adversary round (A2-A10)."""

    def ok(self):
        return {"w8-a": reading(80), "w8-b": reading(80)}

    def test_multi_slice_kind_tracks_first_slice_and_logs_once(self):  # A2
        a = svc("w8-a", 1)
        with mock.patch.object(r, "discover", return_value=[a, self.b]), \
             mock.patch.object(r, "SERVICES", (a, self.b)), \
             mock.patch.object(r, "BY_NAME", {"w8-a": a, "w8-b": self.b}):
            res = self.run_adjust(["code", "code"], self.ok())
            self.assertEqual(self.pools(res), ["w8-a", "w8-a"])
            self.assertEqual([e["event"] for e in res["events"]], ["route"])
            state = res["state"]
            res = self.run_adjust(["code", "code"], self.ok(), state, now=NOW + timedelta(minutes=1))
            self.assertEqual(res["events"], [])                      # steady state: no change lines
            self.assertEqual(res["state"]["kinds"]["code"]["last"], "w8-a")
            res = self.run_adjust(["code", "code"], {"w8-a": reading(10), "w8-b": reading(80)}, state)
            self.assertEqual(res["held"], {"code": ["w8-a"]})        # the first slice's pool gets hysteresis

    def test_restore_margin_sits_on_the_binding_estimate_floor(self):  # A3
        def floor(svc_, kind, info, repo=None):
            return (60.0 if svc_.name == "w8-a" else 0.0), None
        with mock.patch.object(r, "estimate_floor", side_effect=floor):
            state = self.run_adjust(["code"], self.ok())["state"]
            state = self.run_adjust(["code"], {"w8-a": reading(58), "w8-b": reading(80)}, state,
                                    now=NOW + timedelta(minutes=1))["state"]
            later = NOW + timedelta(hours=1)
            res = self.run_adjust(["code"], {"w8-a": reading(62), "w8-b": reading(80)}, state, now=later)
            self.assertEqual(self.pools(res), ["w8-b"])                # 62 clears 60 but not 60 + 10
            res = self.run_adjust(["code"], {"w8-a": reading(75), "w8-b": reading(80)}, state, now=later)
            self.assertEqual(self.pools(res), ["w8-a"])

    def test_hold_does_not_move_the_quality_band(self):  # A4
        far = svc("w8-far", 12)
        with mock.patch.object(r, "discover", return_value=[self.a, far]), \
             mock.patch.object(r, "SERVICES", (self.a, far)), \
             mock.patch.object(r, "BY_NAME", {"w8-a": self.a, "w8-far": far}), \
             mock.patch.object(r, "QUALITY_MAX_RANK_GAP", {"code": 10}):
            q = {"w8-a": reading(10), "w8-far": reading(80)}
            self.assertIsNone(r.plan(["code"], quota=q)[0][1])          # plain plan: far is outside the band
            state = self.run_adjust(["code"], {"w8-a": reading(80), "w8-far": reading(80)})["state"]
            res = self.run_adjust(["code"], q, state)
        self.assertEqual(self.pools(res), [None])                       # adjust keeps the band
        self.assertEqual(res["held"], {"code": ["w8-a"]})
        self.assertIn("hold", [e["event"] for e in res["events"]])      # A10a: a hold with no route line

    def test_refused_slice_takes_no_wave_slot_and_hold_yields_to_frontier(self):  # A5, A10d
        astra = r.Service("w8-astra", "w8-astra", {"frontier": 1}, "subscription", judgment_tier=True,
                          models={"frontier": "gpt-6-astra --effort high"})
        opus = r.Service("w8-opus", "w8-opus", {"frontier": 4}, "subscription", judgment_tier=True,
                         models={"frontier": "claude-opus-5-5 --effort high"})
        with mock.patch.object(r, "discover", return_value=[astra, opus]), \
             mock.patch.object(r, "SERVICES", (astra, opus)), \
             mock.patch.object(r, "BY_NAME", {"w8-astra": astra, "w8-opus": opus}):
            good = {"w8-astra": reading(80), "w8-opus": reading(80)}
            state = self.run_adjust(["frontier"], good)["state"]
            held = self.run_adjust(["frontier"], {"w8-astra": reading(5), "w8-opus": reading(80)}, state)["state"]
            self.assertIn("w8-astra", held["kinds"]["frontier"]["held"])
            # astra is back at 80% but still inside the dwell: the hold yields rather than refuse
            res = self.run_adjust(["frontier"], good, held, now=NOW + timedelta(minutes=1))
            self.assertEqual(self.pools(res), ["w8-astra"])
            self.assertIsNone(res["rows"][0][2])
            self.assertEqual(res["events"][0]["event"], "restore")
            # a refusal logs once, not on every call
            down = {"w8-astra": reading(5), "w8-opus": reading(80)}
            first = self.run_adjust(["frontier"], down, state)
            again = self.run_adjust(["frontier"], down, first["state"], now=NOW + timedelta(minutes=1))
            self.assertIn("refuse", [e["event"] for e in first["events"]])
            self.assertIn("hold", [e["event"] for e in first["events"]])     # B1: the hold is logged too
            self.assertNotIn("refuse", [e["event"] for e in again["events"]])
            self.assertIsNotNone(again["rows"][0][2])

    def test_refused_choice_does_not_consume_a_slot(self):  # A10d
        astra = r.Service("w8-astra", "w8-astra", {"frontier": 1}, "subscription", judgment_tier=True,
                          models={"frontier": "gpt-6-astra --effort high"})
        refusals: list = []
        with mock.patch.object(r, "discover", return_value=[astra]), \
             mock.patch.object(r, "SERVICES", (astra,)), mock.patch.object(r, "BY_NAME", {"w8-astra": astra}):
            rows = r.plan(["frontier", "frontier"], quota={"w8-astra": reading(80)},
                          reject=lambda k, c: "no" if not refusals else None, refusals=refusals)
        self.assertEqual([c is None for _, c in rows], [True, False])   # the refused first slice freed the cap
        self.assertEqual(refusals, ["no", None])

    def test_never_target_by_agent_is_skipped_not_refused(self):  # B7
        bad = svc("w8-bad", 0, agent="omp")
        with mock.patch.object(r, "discover", return_value=[bad, self.a, self.b]), \
             mock.patch.object(r, "SERVICES", (bad, self.a, self.b)), \
             mock.patch.object(r, "BY_NAME", {s.name: s for s in (bad, self.a, self.b)}):
            res = self.run_adjust(["code"], {"w8-bad": reading(90), **self.ok()})
        self.assertEqual(self.pools(res), ["w8-a"])
        self.assertIsNone(res["rows"][0][2])

    def test_repo_key_is_lowercased(self):  # B6
        self.assertEqual(ra.skey("TendCF", "code"), "tendcf:code")

    def test_bad_held_type_reads_as_no_holds(self):  # A6
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            for bad in (["x"], "x", 3, None):
                path.write_text(json.dumps({"schema_version": 1, "kinds": {"code": {"held": bad}}}))
                self.assertEqual(ra.load_state(path)["kinds"]["code"]["held"], {})

    def test_future_timestamp_expires(self):  # A7
        state = ra.empty_state()
        state["kinds"]["code"] = {"last": "w8-b", "refused": None, "held": {
            "w8-a": {"since": ra._iso(NOW + timedelta(days=1)), "why": "x"}}}
        res = self.run_adjust(["code"], self.ok(), state)
        self.assertEqual(res["held"], {})
        self.assertIn("expire", [e["event"] for e in res["events"]])

    def test_holds_are_scoped_to_the_repo(self):  # A8
        state = self.run_adjust(["code"], self.ok(), repo="tendcf")["state"]
        self.assertIn("tendcf:code", state["kinds"])
        state = self.run_adjust(["code"], {"w8-a": reading(10), "w8-b": reading(80)}, state, repo="tendcf")["state"]
        other = self.run_adjust(["code"], self.ok(), state, repo=None)
        self.assertEqual(other["held"], {})                              # another repo's hold does not apply
        self.assertEqual(self.pools(other), ["w8-a"])
        mine = self.run_adjust(["code"], self.ok(), state, repo="tendcf", now=NOW + timedelta(minutes=1))
        self.assertEqual(mine["held"], {"code": ["w8-a"]})


class TestStateAndLog(unittest.TestCase):
    def test_lock_times_out_instead_of_blocking(self):  # A11b
        import fcntl
        with tempfile.TemporaryDirectory() as tmp:
            with ra.locked(Path(tmp)):
                fd = os.open(Path(tmp) / "state.lock", os.O_WRONLY)
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    with self.assertRaises(TimeoutError):
                        with ra.locked(Path(tmp), timeout=0.2):
                            pass
                finally:
                    os.close(fd)

    def test_symlinked_log_and_relative_dir_are_refused(self):  # A11c, A11d
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "elsewhere"
            target.write_text("")
            (Path(tmp) / "changes.jsonl").symlink_to(target)
            with self.assertRaises(OSError):
                ra.log_events(Path(tmp), [{"event": "a"}])
            self.assertEqual(target.read_text(), "")
        with mock.patch.dict(os.environ, {"ADE_ROUTE_ADJUST_DIR": "relative/dir"}):
            with self.assertRaises(ValueError):
                ra.state_dir()

    def test_roundtrip_and_corruption_reads_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "state.json"
            state = {"schema_version": 1, "kinds": {"code": {"last": "x", "refused": None, "held": {
                "y": {"since": "2026-11-12T18:00:00Z", "why": "w"}}}}}
            ra.save_state(path, state)
            self.assertEqual(ra.load_state(path), state)
            self.assertEqual([p.name for p in path.parent.iterdir()], ["state.json"])   # no temp left
            path.write_text("{not json")
            self.assertEqual(ra.load_state(path), ra.empty_state())
            path.write_text(json.dumps({"schema_version": 99, "kinds": {}}))
            self.assertEqual(ra.load_state(path), ra.empty_state())
            path.write_text(json.dumps({"schema_version": 1, "kinds": {"code": {"held": {"y": {"since": "junk"}}}}}))
            self.assertEqual(ra.load_state(path)["kinds"]["code"]["held"], {})

    def test_one_log_line_per_event(self):
        with tempfile.TemporaryDirectory() as tmp:
            ra.log_events(Path(tmp), [{"event": "a"}, {"event": "b"}])
            ra.log_events(Path(tmp), [])
            ra.log_events(Path(tmp), [{"event": "c"}])
            lines = (Path(tmp) / "changes.jsonl").read_text().splitlines()
            self.assertEqual([json.loads(x)["event"] for x in lines], ["a", "b", "c"])


class TestPlanKindExclude(Base):
    def test_soft_exclude(self):
        q = {"w8-a": reading(80), "w8-b": reading(80)}
        rows = r.plan(["code"], quota=q, kind_exclude={"code": {"w8-a"}})
        self.assertEqual(rows[0][1].service.name, "w8-b")
        rows = r.plan(["code"], quota=q, kind_exclude={"code": {"w8-a", "w8-b"}})
        self.assertEqual(rows[0][1].service.name, "w8-a")     # nothing else: the hold yields to the best
        rows = r.plan(["code"], quota=q)
        self.assertEqual(rows[0][1].service.name, "w8-a")


class TestCli(Base):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = mock.patch.dict(os.environ, {"ADE_ROUTE_ADJUST_DIR": self.tmp.name})
        env.start()
        self.addCleanup(env.stop)
        self.quota = {"w8-a": reading(80), "w8-b": reading(80)}
        for p in (mock.patch.object(r, "load_snapshot", side_effect=lambda *a, **k: (self.quota, 60.0)),
                  mock.patch.object(r, "operator_disabled", return_value=set()),
                  mock.patch.object(r, "repo_of", return_value=None),
                  mock.patch.object(r, "quota_source_info", return_value={})):
            p.start()
            self.addCleanup(p.stop)

    def call(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = r.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_switch_is_persisted_logged_and_dry_run_writes_nothing(self):
        state = Path(self.tmp.name) / "state.json"
        code, out, _ = self.call("adjust", "--kinds", "code", "--dry-run", "--json")
        self.assertEqual(code, 0)
        self.assertFalse(state.exists())
        self.assertEqual(json.loads(out)["slices"][0]["service"], "w8-a")
        self.call("adjust", "--kinds", "code")
        self.quota = {"w8-a": reading(10), "w8-b": reading(80)}
        code, out, err = self.call("adjust", "--kinds", "code", "--json")
        doc = json.loads(out)
        self.assertEqual((code, doc["slices"][0]["service"], doc["held"]), (0, "w8-b", {"code": ["w8-a"]}))
        self.assertIn('"event": "switch"', err)
        log = (Path(self.tmp.name) / "changes.jsonl").read_text().splitlines()
        self.assertEqual([json.loads(x)["event"] for x in log], ["route", "switch"])
        code, out, _ = self.call("adjust", "--status")
        self.assertEqual(json.loads(out)["kinds"]["code"]["held"].keys(), {"w8-a"})

    def test_refusal_exit_code(self):
        astra = r.Service("w8-astra", "w8-astra", {"frontier": 1}, "subscription", judgment_tier=True,
                          models={"frontier": "gpt-6-astra --effort high"})
        opus = r.Service("w8-opus", "w8-opus", {"frontier": 4}, "subscription", judgment_tier=True,
                         models={"frontier": "claude-opus-5-5 --effort high"})
        self.quota = {"w8-astra": reading(80), "w8-opus": reading(80)}
        with mock.patch.object(r, "discover", return_value=[astra, opus]), \
             mock.patch.object(r, "SERVICES", (astra, opus)), \
             mock.patch.object(r, "BY_NAME", {"w8-astra": astra, "w8-opus": opus}):
            self.assertEqual(self.call("adjust", "--kinds", "frontier")[0], 0)
            self.quota = {"w8-astra": reading(5), "w8-opus": reading(80)}
            code, out, _ = self.call("adjust", "--kinds", "frontier")
        self.assertEqual(code, r.ADJUST_EXIT_REFUSED)
        self.assertIn("REFUSED", out)

    def test_adjust_exclude_pool_skips_shared_peers_and_rejects_unknown_pool(self):
        a = svc("w8-a", 1, pool=("antigravity", "gemini"), agent="antigravity")
        alias = svc("w8-alias", 2, shares_pool="w8-a", agent="antigravity")
        b = svc("w8-b", 5)
        self.quota = {"w8-a": reading(80), "w8-alias": reading(80), "w8-b": reading(80)}
        with mock.patch.object(r, "discover", return_value=[a, alias, b]), \
             mock.patch.object(r, "SERVICES", (a, alias, b)), \
             mock.patch.object(r, "BY_NAME", {"w8-a": a, "w8-alias": alias, "w8-b": b}):
            for token in ("w8-alias", "google:gemini", "antigravity"):
                code, out, _ = self.call("adjust", "--kinds", "code", "--exclude-pool", token, "--dry-run", "--json")
                self.assertEqual(code, 0)
                self.assertEqual(json.loads(out)["slices"][0]["service"], "w8-b", token)
            code, out, _ = self.call("adjust", "--kinds", "code", "--exclude", "w8-a", "--dry-run", "--json")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["slices"][0]["service"], "w8-alias")
            with self.assertRaises(SystemExit) as cm, redirect_stderr(io.StringIO()):
                r.main(["adjust", "--kinds", "code", "--exclude-pool", "typo-nope"])
            self.assertEqual(cm.exception.code, 2)
            self.assertEqual(os.listdir(self.tmp.name), [])
        # Dynamically discovered services (absent from curated SERVICES) also work with --exclude-pool.
        with mock.patch.object(r, "discover", return_value=[a, alias, b]), \
             mock.patch.object(r, "SERVICES", (a, alias)), \
             mock.patch.object(r, "BY_NAME", {"w8-a": a, "w8-alias": alias}):
            self.quota = {"w8-a": reading(0), "w8-alias": reading(0), "w8-b": reading(80)}
            code, out, _ = self.call("adjust", "--kinds", "code", "--exclude-pool", "w8-b", "--dry-run", "--json")
            self.assertEqual(code, 0)
            self.assertIsNone(json.loads(out)["slices"][0]["service"])

    def test_lock_timeout_plans_read_only(self):
        with mock.patch.object(ra, "locked", side_effect=ra.LockBusy("busy")):
            code, out, err = self.call("adjust", "--kinds", "code")
        self.assertEqual(code, 0)
        self.assertIn("w8-a", out)
        self.assertIn("planning read-only", err)
        self.assertEqual(os.listdir(self.tmp.name), [])

    def test_disabled_is_plan_plus_hard_rules_no_state(self):
        with mock.patch.object(ra, "settings", return_value={**ra.DEFAULTS, "enabled": False}):
            code, out, _ = self.call("adjust", "--kinds", "code")
        self.assertEqual(code, 0)
        self.assertIn("w8-a", out)
        self.assertEqual(os.listdir(self.tmp.name), [])

    def test_bad_kind_and_missing_kinds(self):
        for argv in (("adjust", "--kinds", "nope"), ("adjust",)):
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                r.main(list(argv))


class TestPlentyMinThresholds(Base):
    """Carried 100(L1): plenty_min is a plenty_kinds eligibility gate, distinct from admission floors."""

    def setUp(self):
        super().setUp()
        for p in (
            mock.patch.object(r, "PLENTY_MIN", 20.0),
            mock.patch.object(r, "estimate_floor", return_value=(0.0, None)),
            mock.patch.object(r, "kind_rows", return_value=[]),
        ):
            p.start()
            self.addCleanup(p.stop)

    def test_floors_short_reason_and_recovered_plenty_vs_admission_floor(self):
        plenty = svc("w8-plenty", 1, plenty_kinds=("code",))
        plain = svc("w8-plain", 2)
        with mock.patch.object(r, "discover", return_value=[plenty, plain]), \
             mock.patch.object(r, "SERVICES", (plenty, plain)), \
             mock.patch.object(r, "BY_NAME", {"w8-plenty": plenty, "w8-plain": plain}):
            # Between min_headroom (15%) and PLENTY_MIN (20%): plenty_kinds fails plenty_min, plain is usable.
            self.assertEqual(ra.floors(r, plenty, "code", reading(17), 15.0), [("remaining", 17, 20.0)])
            self.assertEqual(ra.floors(r, plain, "code", reading(17), 15.0), [("remaining", 17, 15.0)])
            self.assertEqual(ra.short_reason(r, plenty, "code", {"w8-plenty": reading(17)}, 15.0, None),
                             "remaining 17% left < plenty_min 20%")
            self.assertIsNone(ra.short_reason(r, plain, "code", {"w8-plain": reading(17)}, 15.0, None))
            # Below both min_headroom and PLENTY_MIN: PLENTY_MIN is higher and checked first in eligible().
            self.assertEqual(ra.short_reason(r, plenty, "code", {"w8-plenty": reading(10)}, 15.0, None),
                             "remaining 10% left < plenty_min 20%")
            self.assertEqual(ra.short_reason(r, plain, "code", {"w8-plain": reading(10)}, 15.0, None),
                             "remaining 10% left < floor 15%")
            # Tie (min_headroom == PLENTY_MIN == 20%): admission floor binds, so wording stays "floor".
            self.assertEqual(ra.short_reason(r, plenty, "code", {"w8-plenty": reading(18)}, 20.0, None),
                             "remaining 18% left < floor 20%")
            # recovered() applies restore_margin (10) to the binding threshold (20 for plenty, 15 for plain).
            self.assertFalse(ra.recovered(r, plenty, "code", {"w8-plenty": reading(25)}, 15.0, 10.0, None))
            self.assertTrue(ra.recovered(r, plain, "code", {"w8-plain": reading(25)}, 15.0, 10.0, None))
            self.assertTrue(ra.recovered(r, plenty, "code", {"w8-plenty": reading(30)}, 15.0, 10.0, None))
            # adjust() switch event records the plenty_min reason verbatim.
            state = self.run_adjust(["code"], {"w8-plenty": reading(80), "w8-plain": reading(80)})["state"]
            sw = self.run_adjust(["code"], {"w8-plenty": reading(17), "w8-plain": reading(80)}, state,
                                 now=NOW + timedelta(minutes=5))
            self.assertEqual(self.pools(sw), ["w8-plain"])
            self.assertEqual(sw["events"][0]["why"], "remaining 17% left < plenty_min 20%")

    def test_reserve_floor_above_plenty_min_reports_floor(self):
        reserve = svc("w8-reserve", 1, plenty_kinds=("code",), reserve_floor=25.0)
        with mock.patch.object(r, "discover", return_value=[reserve]), \
             mock.patch.object(r, "SERVICES", (reserve,)), \
             mock.patch.object(r, "BY_NAME", {"w8-reserve": reserve}):
            self.assertEqual(ra.floors(r, reserve, "code", reading(22), 15.0), [("remaining", 22, 25.0)])
            self.assertEqual(ra.short_reason(r, reserve, "code", {"w8-reserve": reading(22)}, 15.0, None),
                             "remaining 22% left < floor 25%")
            self.assertFalse(ra.recovered(r, reserve, "code", {"w8-reserve": reading(30)}, 15.0, 10.0, None))
            self.assertTrue(ra.recovered(r, reserve, "code", {"w8-reserve": reading(35)}, 15.0, 10.0, None))

    def test_fable_sublimit_keeps_floor_label_even_with_plenty_kinds(self):
        claude = svc("claude", 1, kind="frontier", plenty_kinds=("frontier",))
        quota = {"claude": {"remaining": 80.0, "sublimits": {"fable": 5.0}}}
        with mock.patch.object(r, "discover", return_value=[claude]), \
             mock.patch.object(r, "SERVICES", (claude,)), \
             mock.patch.object(r, "BY_NAME", {"claude": claude}), \
             mock.patch.object(r, "frontier_gate", return_value={"frontier1_min_left": 15.0, "frontier1_window_min_left": 15.0}):
            self.assertEqual(ra.floors(r, claude, "frontier", quota["claude"], 15.0),
                             [("remaining", 80.0, 20.0), ("fable sublimit", 5.0, 15.0)])
            self.assertEqual(ra.short_reason(r, claude, "frontier", quota, 15.0, None),
                             "fable sublimit 5% left < floor 15%")


if __name__ == "__main__":
    unittest.main()
