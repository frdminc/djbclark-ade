#!/usr/bin/env python3
"""Tests for vendor routing.

The rules under test are the operator's standing orders, which exist because
they encode consequences a score cannot see — routing bulk work at clinepass
would starve Hindsight and hermes of inference.
"""
from __future__ import annotations

import dataclasses
import contextlib
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import tomllib
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import route_agent as r
from test_gates import close_frontier_baseline

LEGACY_ROUTING = (Path(__file__).resolve().parent.parent / "tests" / "fixtures"
                  / "config" / "legacy" / "config" / "routing.toml")
LEGACY_GATES = (Path(__file__).resolve().parent.parent / "tests" / "fixtures"
                / "config" / "legacy" / "config" / "gates.toml")

IDLE = {
    "antigravity": {"remaining": 96.5}, "opencode-go": {"remaining": 97.0},
    "claude": {"remaining": 47.0}, "codex": {"remaining": 100.0},
    "clinepass": {"remaining": 48.0}, "copilot": {"remaining": 69.8},
    "zai": {"remaining": 70.3}, "grok": {"remaining": 65.0},
    "cursor": {"remaining": 56.0}, "devin": {"remaining": 100.0},
    # The free half of opencode-zen. Present in the fixture because it is a
    # strong default for bulk, so leaving it out let it win tests by accident.
    "opencode-zen-free": {"remaining": 100.0},
    # 2026-10-15 rows: Cursor's Auto pool, the free SIPB models via crush and
    # the aiuse-disabled Alibaba plan; present so "drain every pool" fixtures
    # drain them too instead of leaving them unmeasured and routable.
    "cursor-auto": {"remaining": 56.0}, "crush": {"remaining": 100.0},
    "alibaba": {"remaining": 50.0}, "cursor-cloud": {"remaining": 56.0},
}


class TestStandingRules(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(r, "KEEPER_RESERVE", None))

    def test_clinepass_is_not_preferred_while_others_have_headroom(self):
        """The blanket never-bulk rule was retired 2026-08-24 in favour of a
        measured burn alert, so clinepass is now eligible — but it should
        still lose to genuinely idle pools rather than being picked first."""
        for kind in ("bulk", "mechanical"):
            self.assertNotEqual(r.route(kind, quota=IDLE).service.name, "clinepass")

    def test_clinepass_is_not_usable_even_when_it_is_the_pool_with_room(self):
        """Re-inverted 2026-11-22 (operator 2026-10-23, 2026-11-02).

        The 2026-08-24 burn-alert test said that a clinepass with headroom is correct to use. clinepass is the lifeline of
        Hermes and Dann (`[routing].never_route`) and only the techno-euphora repo may route to it
        (`[routing.repo_scoped.clinepass]`, tests/test_route_agent_never_route.py), however much room it reads: a slice
        with no known repository, or in another one, finds nothing."""
        tight = {name: {"remaining": 0.0} for name in IDLE}
        tight["clinepass"] = {"remaining": 100.0}
        self.assertIsNone(r.route("bulk", quota=tight))
        self.assertIsNone(r.route("bulk", quota=tight, repo="tendcf"))

    def test_prepaid_tier_is_retired(self):
        for name in ("opencode-zen",):
            self.assertTrue(r.BY_NAME[name].retired)
            for kind in r.KINDS:
                c = r.route(kind, quota=IDLE)
                if c:
                    self.assertNotEqual(c.service.name, name)

    def test_judgment_only_goes_to_judgment_tier(self):
        c = r.route("judgment", quota=IDLE)
        self.assertTrue(c.service.judgment_tier)
        self.assertEqual(c.service.name, "claude")

    def test_judgment_reaches_codex_only_when_claude_is_tight_and_codex_is_plentiful(self):
        # a bulk pool at 100% must not win judgment work. Since 2026-10-25 codex's judgment
        # row (rank 3, gpt-6.1-sol at high) is an eligible, lower-ranked pool while its quota is
        # plentiful: the router weighs pressure, burn and pace as well as rank, so it wins
        # when claude is short of room (it won at claude=15% too), never while claude has plenty.
        q = dict(IDLE, **{"cursor-auto": {"remaining": 100.0}}, claude={"remaining": 20.0})
        self.assertEqual(r.route("judgment", quota=q).service.name, "claude")
        q = dict(IDLE, claude={"remaining": 5.0})
        c = r.route("judgment", quota=q)
        self.assertEqual((c.service.name, c.model), ("codex", "gpt-6.1-sol --effort medium"))
        q = dict(IDLE, claude={"remaining": 5.0}, codex={"remaining": r.PLENTY_MIN - 1})
        self.assertIsNone(r.route("judgment", quota=q))


@contextlib.contextmanager
def restorable_transport_policy():
    """Exercise retained ranking mechanics with explicitly restored transports.

    These synthetic fixtures do not describe the current operator policy;
    TestPiConsolidationPolicy checks the actual retirement decision separately.
    """
    legacy = {"opencode-go", "opencode-zen-free"}
    services = tuple(replace(s, retired=False) if s.name in legacy else s for s in r.SERVICES)
    with mock.patch.object(r, "SERVICES", services), mock.patch.object(
            r, "BY_NAME", {s.name: s for s in services}):
        yield


class RestorableTransportPolicyCase(unittest.TestCase):
    def setUp(self):
        self.enterContext(restorable_transport_policy())


class TestPiConsolidationPolicy(unittest.TestCase):
    def test_removed_transports_cannot_win_even_with_full_pools(self):
        self.assertNotIn("omp", r.BY_NAME)
        self.assertIn("omp", r.NEVER_ROUTE)
        self.assertIn("pi", r.NEVER_ROUTE)
        for name in ("opencode-go", "opencode-zen-free", "opencode-zen"):
            service = r.BY_NAME[name]
            self.assertTrue(service.retired, name)
            for kind in r.KINDS:
                self.assertFalse(service.eligible(kind, any_headroom=True), (name, kind))
        full = {**IDLE, "omp": {"remaining": 100.0}, "anthropic": {"remaining": 99.0, "age_s": 0}}
        with mock.patch.object(r, "paseo_providers", return_value={"pi", "claude", "codex", "cursor"}):
            for kind in r.KINDS:
                choice = r.route(kind, quota=full)
                if choice:
                    self.assertNotIn(choice.service.acp_agent, ("omp", "opencode"))
                    self.assertNotEqual(choice.service.name, "omp")
            api = r.route("api-only", quota=full)
            self.assertIsNotNone(api)
            self.assertEqual(api.service.name, "anthropic")
            self.assertEqual(api.service.acp_agent, "pi")
        # Unmeasured anthropic fails closed for api-only too.
        self.assertIsNone(r.route("api-only", quota=IDLE))


class TestOpencodeGoTakesNoCode(RestorableTransportPolicyCase):
    """djbclark 2026-10-30: no code slice goes to opencode-go, however idle it is."""

    ONLY_GO = {name: {"remaining": 0.0} for name in IDLE} | {"opencode-go": {"remaining": 100.0}}

    def test_code_is_never_routed_to_opencode_go(self):
        choice = r.route("code", quota=self.ONLY_GO)
        self.assertTrue(choice is None or choice.service.name != "opencode-go")
        for _, c in r.plan(["code", "code", "code", "code"], quota=IDLE):
            self.assertTrue(c is None or c.service.name != "opencode-go")
        for _, c in r.plan(["code", "code", "code", "code"], quota=self.ONLY_GO):
            self.assertTrue(c is None or c.service.name != "opencode-go")

    def test_opencode_go_still_takes_bulk_and_mechanical(self):
        for kind in ("bulk", "mechanical"):
            c = r.route(kind, quota=self.ONLY_GO)
            self.assertIsNotNone(c, kind)
            self.assertEqual(c.service.name, "opencode-go")


class TestWasteBurning(RestorableTransportPolicyCase):
    def test_bulk_goes_to_idle_capacity(self):
        c = r.route("bulk", quota=IDLE)
        self.assertEqual(c.service.name, "opencode-go")
        self.assertGreater(c.remaining, 90)

    def test_mechanical_prefers_the_free_tier(self):
        self.assertEqual(r.route("mechanical", quota=IDLE).service.name, "opencode-go")

    def test_headroom_shifts_bulk_away_from_a_drained_pool(self):
        drained = dict(IDLE, **{"opencode-go": {"remaining": 5.0}})
        self.assertNotEqual(r.route("bulk", quota=drained).service.name, "opencode-go")

    def test_min_headroom_excludes_tight_services(self):
        q = dict(IDLE, **{"opencode-go": {"remaining": 10.0}})
        c = r.route("bulk", quota=q, min_headroom=15.0)
        self.assertNotEqual(c.service.name, "opencode-go")

    def test_default_headroom_excludes_note_exhausted_pool(self):
        q = dict(IDLE, codex={"remaining": 0.0, "windows": {"weekly": 0.0}})
        self.assertNotEqual(r.route("code", quota=q).service.name, "codex")

class TestDegradation(RestorableTransportPolicyCase):
    def test_missing_quota_never_authorizes_a_family_scoped_route(self):
        """Unnamed legacy pools may degrade; named family pools require readings."""
        for kind in r.KINDS:
            c = r.route(kind, quota={})
            if kind in ("github", "realtime-web", "judgment"):
                self.assertIsNone(c, kind)
            elif c is not None:
                self.assertFalse(c.service.pool or c.service.pool_family or c.service.shares_pool)
                self.assertFalse(c.service.measured_only)

    def test_unknown_kind_rejected(self):
        with self.assertRaises(ValueError):
            r.route("vibes", quota=IDLE)

    def test_every_kind_is_servable(self):
        q = {**IDLE, "anthropic": {"remaining": 99.0, "age_s": 0}}
        with mock.patch.object(r, "paseo_providers", return_value={"pi", "claude", "codex", "cursor"}):
            for kind in r.KINDS:
                # github and realtime-web route again since 2026-12-31 (claude, codex, antigravity-neon)
                self.assertIsNotNone(r.route(kind, quota=q), kind)

    def test_alternatives_exclude_the_winner(self):
        c = r.route("bulk", quota=IDLE)
        self.assertNotIn(c.service.name, c.alternatives)


if __name__ == "__main__":
    unittest.main()


class TestDiscovery(unittest.TestCase):
    """Services are discovered, so the roster tracks reality over time."""

    def test_discovery_includes_curated_services(self):
        names = {s.name for s in r.discover(IDLE)}
        for curated in ("claude", "codex", "anthropic"):
            self.assertIn(curated, names)
        self.assertNotIn("omp", names)

    def test_unknown_provider_becomes_routable_conservatively(self):
        found = r.discover({**IDLE, "brand-new-vendor": {"remaining": 80.0}})
        svc = next(s for s in found if s.name == "brand-new-vendor")
        self.assertEqual(set(svc.good_at), {"bulk", "mechanical"})
        self.assertFalse(svc.judgment_tier, "unprofiled services must not take judgment")

    def test_aliases_do_not_become_second_services(self):
        """`claude-agent-teams` is claude's; a duplicate entry would dodge its constraints."""
        found = list(r.discover(IDLE))
        names = {s.name for s in found}
        for alias in ("claude-agent-teams", "openclaude"):
            self.assertNotIn(alias, names)
        for retired in ("antigravity", "copilot", "devin", "alibaba", "crush"):
            self.assertNotIn(retired, names, "a retired TUI's aiuse account is never a routable service")
        # Z.ai is an explicit measured Pi subscription profile, not its retired standalone client.
        zai = [s for s in found if s.name == "zai"]
        self.assertEqual(len(zai), 1)
        self.assertEqual(zai[0].acp_agent, "pi")
        self.assertTrue(zai[0].measured_only)
        self.assertEqual(r.ALIASES["openclaude"], "claude")

    def test_retired_tui_names_are_never_discovered(self):
        """Adapted from the old clinepass-alias test: a `cline` (or other retired TUI) account in aiuse, or a
        retired agent in acp-run's list, must not become a routable service."""
        names_in = ("cline", "agy", "qwen", "goose", "zcode", "pi", "crush", "muse", "kiro", "devin", "copilot", "aider", "venicecode")
        quota = {name: {"remaining": 100.0} for name in IDLE}
        quota.update({n: {"remaining": 100.0} for n in names_in})
        names = {s.name for s in r.discover(quota)}
        for n in names_in:
            self.assertNotIn(n, names)
        self.assertIn("clinepass", names)

    @mock.patch.dict(os.environ, {"ROUTE_AGENT_OMP_READY": "0"})   # omp-ready: TestOmpReadyRoster
    def test_measured_idle_capacity_beats_unmeasured(self):
        """Between two unprofiled pools, the one we can see is idle should win."""
        # Drain every curated pool so the comparison is strictly between two
        # discovered ones: measured-idle vs unmeasurable.
        q = {**{k: {"remaining": 0.0} for k in IDLE},
             "fresh-pool": {"remaining": 99.0}, "murky-pool": {}}
        self.assertEqual(r.route("bulk", quota=q, need_profile=False).service.name, "fresh-pool")

    def test_hermes_only_providers_never_win_claude_side_routing(self):
        """A provider with no Claude-invocable CLI must not win here.

        Nothing sets this today — opencode-zen's free models are reachable
        from Claude via the `opencode` TUI — so this guards the mechanism
        against a future provider that genuinely is Hermes-only.
        """
        ghost = r.Service("ghost-pool", "n/a", {"bulk": 1}, "free",
                          "", access="api", hermes_only=True)
        self.assertFalse(ghost.eligible("bulk"))

    def test_retired_opencode_zen_free_is_not_routable(self):
        """It is the free half of opencode-zen, not a Hermes-only provider."""
        svc = r.BY_NAME["opencode-zen-free"]
        self.assertFalse(svc.hermes_only)
        self.assertTrue(svc.retired)
        self.assertFalse(svc.eligible("bulk"))

    def test_unmeasured_agents_remain_reachable_as_fallback(self):
        """With the profile gate off (rt-bulk: `route` now queues rather than hand out an unprofiled placeholder), all
        available agents stay routable, just ranked last."""
        drained = {k: {"remaining": 0.0} for k in IDLE}
        with sources(PASEO_ROWS):                         # not whatever providers the host's Paseo lists
            choice = r.route("bulk", quota=drained, need_profile=False)
        self.assertIsNotNone(choice, "roster agents should still provide a fallback")
        self.assertNotEqual(choice.service.name, "clinepass")


def prow(provider: str, status: str = "available", enabled: str = "Enabled") -> dict[str, str]:
    return {"provider": provider, "label": provider, "status": status, "enabled": enabled, "defaultMode": "default", "modes": ""}


PASEO_ROWS = [prow("claude"), prow("codex"), prow("opencode"), prow("fresh-provider"), prow("copilot"), prow("pi"),
              prow("antigravity"), prow("off-provider", enabled="Disabled"), prow("broken", status="error"),
              prow("gone", status="unavailable")]
FAKES = Path(__file__).resolve().parent / "fakes"


@contextlib.contextmanager
def sources(rows=()):
    """Pin the Paseo registry so a test sees only the provider rows it declares."""
    with mock.patch.object(r, "paseo_provider_rows", return_value=list(rows)):
        yield


# The suite's canned model catalog (tests/conftest.py ROUTE_AGENT_MODEL_CATALOG_JSON): what a model family resolves against.
FAMILY_CATALOG: dict[str, list[Any]] = json.loads((Path(__file__).parent / "fixtures" / "model_catalog.json").read_text())


@contextlib.contextmanager
def fake_paseo(**env: str):
    """route_agent's Paseo reads against tests/fakes/paseo, with its own state dir (no daemon, no network)."""
    with tempfile.TemporaryDirectory(prefix="ra-paseo-") as state, mock.patch.dict(os.environ, {
            "ROUTE_AGENT_PASEO": "on", "ROUTE_AGENT_PASEO_BIN": str(FAKES / "paseo"), "FAKE_PASEO_STATE": state,
            "ROUTE_AGENT_PI_BIN": str(FAKES / "pi"), "PI_CODING_AGENT_DIR": state, **env}), \
            mock.patch.object(r, "PASEO_LOADING_WAIT", 0.01):
        r._reset_paseo_cache()
        try:
            yield Path(state)
        finally:
            r._reset_paseo_cache()


class TestDiscoverySources(unittest.TestCase):
    """Discovery reflects what Paseo can dispatch now (`paseo provider ls --json`, 2026-11-07, slim-down E7): enabled and
    available rows only, through ALIASES, never a `never_route` provider; a `loading` row is retried, then absent."""

    def names(self):
        return {s.name for s in r.discover(IDLE)}

    def test_only_enabled_and_available_providers_are_routable(self):
        with sources(PASEO_ROWS):
            names = self.names()
        self.assertIn("fresh-provider", names)
        for absent in ("off-provider", "broken", "gone"):
            self.assertNotIn(absent, names)

    def test_paseo_rows_pass_through_aliases_and_never_route(self):
        """Paseo's `opencode` provider is the opencode-go pool, not a second entry; retired providers Paseo still lists
        (copilot, pi, antigravity) are never discovered."""
        with sources(PASEO_ROWS):
            names = self.names()
        self.assertNotIn("opencode", names)
        self.assertIn("opencode-go", names)
        for retired in ("copilot", "pi", "antigravity"):
            self.assertNotIn(retired, names)

    def test_paseo_failure_degrades_to_no_providers(self):
        r._reset_paseo_cache()
        with mock.patch.object(r.subprocess, "run", side_effect=OSError("gone")), \
                mock.patch.dict(os.environ, {"ROUTE_AGENT_PASEO": "on", "ROUTE_AGENT_PASEO_BIN": "/fake/paseo"}):
            self.assertEqual(r.paseo_providers(), set())
        r._reset_paseo_cache()
        with mock.patch.object(r.subprocess, "run", side_effect=r.subprocess.TimeoutExpired("paseo", 15)), \
                mock.patch.dict(os.environ, {"ROUTE_AGENT_PASEO": "on", "ROUTE_AGENT_PASEO_BIN": "/fake/paseo"}):
            self.assertEqual(r.paseo_providers(), set())
        with fake_paseo(FAKE_PASEO_PROVIDERS='{"not": "a list"}'):
            self.assertEqual(r.paseo_providers(), set())
        r._reset_paseo_cache()
        with mock.patch.dict(os.environ, {"ROUTE_AGENT_PASEO": "off"}):
            self.assertEqual(r.paseo_providers(), set())          # the suite's default: no spawn at all
        r._reset_paseo_cache()

    def test_provider_ls_is_read_once_per_process(self):
        with fake_paseo(FAKE_PASEO_PROVIDERS=json.dumps(PASEO_ROWS)) as state:
            first = r.paseo_providers()
            self.assertEqual(r.paseo_providers(), first)
            self.assertEqual({s.name for s in r.discover(IDLE)} >= {"fresh-provider"}, True)
            calls = [json.loads(x) for x in (state / "calls.jsonl").read_text().splitlines()]
            self.assertEqual(calls.count(["provider", "ls", "--json"]), 1)

    def test_the_fake_paseo_registry_is_read_and_filtered(self):
        rows = json.dumps(PASEO_ROWS)
        with fake_paseo(FAKE_PASEO_PROVIDERS=rows):
            self.assertEqual(r.paseo_providers(), {"claude", "codex", "opencode", "fresh-provider", "copilot", "pi",
                                                   "antigravity"})

    def test_loading_rows_are_retried_twice_then_absent_with_a_note(self):
        with fake_paseo(FAKE_PASEO_LOADING="2") as state:
            self.assertIn("claude", r.paseo_providers())           # loading, loading, available
            self.assertEqual((state / "provider-ls-count").read_text(), "3")
        err = io.StringIO()
        with fake_paseo(FAKE_PASEO_LOADING="3") as state, contextlib.redirect_stderr(err):
            self.assertEqual(r.paseo_providers(), set())           # still loading after the retries: absent
            self.assertEqual((state / "provider-ls-count").read_text(), "3")
        self.assertIn("still loading", err.getvalue())

    def test_provider_models_lists_ids_once_per_process(self):
        with fake_paseo(FAKE_PASEO_MODELS=json.dumps({"codex": ["gpt-6.1-sol", "gpt-6-luna"]})) as state:
            self.assertEqual(r.provider_models("codex"), ["gpt-6.1-sol", "gpt-6-luna"])
            self.assertEqual(r.provider_models("codex"), ["gpt-6.1-sol", "gpt-6-luna"])
            calls = [json.loads(x) for x in (state / "calls.jsonl").read_text().splitlines()]
            self.assertEqual(calls.count(["provider", "models", "codex", "--json"]), 1)
        with mock.patch.dict(os.environ, {"ROUTE_AGENT_PASEO": "off"}):
            r._reset_paseo_cache()
            self.assertIsNone(r.provider_models("codex"))

    PI_TABLE = ("provider     model              context  max-out  thinking  images\n"
                "antigravity  gemini-3.8-flash   1.0M     65.5K    yes       yes\n"
                "antigravity  gemini-4-argon     1.0M     65.5K    yes       yes\n"
                "cursor       composer-1         200K     64K      yes       no\n")

    def pi_paseo_list(self):
        return json.dumps({"pi": ["antigravity/gemini-3.8-flash", "antigravity/gemini-3.1-pro", "cursor/composer-2.5"]})

    def test_pi_models_follow_pis_own_catalog_where_pi_keeps_one(self):
        # 2026-11-10: Paseo's Pi list kept a model Pi dropped (gemini-3.1-pro) and omitted one Pi runs (gemini-4-argon).
        # The correction logic is `_pi_models`; `provider_models("pi")` then drops antigravity/* (2026-11-21, below).
        with fake_paseo(FAKE_PASEO_MODELS=self.pi_paseo_list(), FAKE_PI_LIST=self.PI_TABLE) as state:
            (state / "models-store.json").write_text(json.dumps({"antigravity": {"models": []}}))
            r._reset_paseo_cache()
            self.assertEqual(r._pi_models(json.loads(self.pi_paseo_list())["pi"]), [
                "cursor/composer-2.5",                       # live extension namespace: Paseo's list stands
                "antigravity/gemini-3.8-flash", "antigravity/gemini-4-argon"])

    def test_pi_models_exclude_antigravity_and_retired_cursor(self):
        """Operator 2026-11-21: Pi reaches Antigravity only through pre-paid API money; antigravity work goes through
        Paseo's native `antigravity` provider. The Pi catalog the router reads has no antigravity/* id, whoever lists it."""
        with fake_paseo(FAKE_PASEO_MODELS=self.pi_paseo_list(), FAKE_PI_LIST=self.PI_TABLE) as state:
            (state / "models-store.json").write_text(json.dumps({"antigravity": {"models": []}}))
            r._reset_paseo_cache()
            self.assertEqual(r.provider_models("pi"), [])
        with fake_paseo(FAKE_PASEO_MODELS=self.pi_paseo_list()):
            r._reset_paseo_cache()
            self.assertEqual(r.provider_models("pi"), [])
        with fake_paseo(FAKE_PI_LIST=self.PI_TABLE, ROUTE_AGENT_PASEO_BIN="/nonexistent/paseo"):
            r._reset_paseo_cache()
            self.assertEqual(r.provider_models("pi"), [])
        # no Pi routing row names an antigravity model, and the native provider's own rows are the antigravity pools
        for svc in r.SERVICES:
            if svc.acp_agent == "pi":
                for model in svc.models.values():
                    self.assertNotEqual(model.split()[0].partition("/")[0], "antigravity", (svc.name, model))
        self.assertEqual({s.name for s in r.SERVICES if s.acp_agent == "antigravity"},
                         {"antigravity-neon", "antigravity-carbon", "antigravity-claude-gpt"})

    def test_pi_models_do_not_touch_other_providers(self):
        with fake_paseo(FAKE_PASEO_MODELS=json.dumps({"codex": ["gpt-6-luna"]}), FAKE_PI_LIST=self.PI_TABLE):
            self.assertEqual(r.provider_models("codex"), ["gpt-6-luna"])

    def test_provider_models_captures_thinking_option_ids(self):
        agy = [
            {"model": "Gemini 4 Neon", "id": "gemini-4-neon",
             "thinkingOptionIds": ["low", "medium", "high", "xhigh"], "defaultThinkingOptionId": "high"},
            {"model": "Gemini 4 Carbon", "id": "gemini-4-carbon",
             "thinkingOptionIds": ["low", "medium", "high"], "defaultThinkingOptionId": "high"},
        ]
        with fake_paseo(FAKE_PASEO_MODELS=json.dumps({"antigravity": agy})):
            self.assertEqual(r.provider_models("antigravity"), ["gemini-4-neon", "gemini-4-carbon"])
            self.assertEqual(
                r.provider_thinking_options("antigravity"),
                {
                    "gemini-4-neon": ("low", "medium", "high", "xhigh"),
                    "gemini-4-carbon": ("low", "medium", "high"),
                },
            )

    def test_services_check_models_flags_a_suggestion_paseo_does_not_list(self):
        listed: dict[str, list[Any]] = {}
        for s in r.SERVICES:                      # cursor-auto and cursor share the cursor provider
            raw = {
                "claude": ["claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5", "claude-mythos-5-2"],
                "claude-mit": ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"],
                "pi": ["anthropic/claude-opus-5-6", "anthropic/claude-sonnet-5-6", "anthropic/claude-haiku-5-5"],
            }.get(s.acp_agent, FAMILY_CATALOG.get(s.acp_agent, []))
            parsed = r._family.parse_catalog(raw) or ([], {})
            cat_ids, cat_thinking = parsed
            # a model family (`gpt-*-astra`, `gemini-*-neon`) is listed as the id it resolves to (2026-11-21)
            ids = {r._family.newest_with_thinking(m.split()[0], cat_ids, cat_thinking)[0] or m.split()[0]
                   if r._family.is_family(m.split()[0]) else m.split()[0] for m in s.models.values()}
            existing = {e["id"] if isinstance(e, dict) else e: e for e in listed.get(s.acp_agent, [])}
            for mid in sorted(ids):
                if mid in cat_thinking:
                    existing[mid] = {"id": mid, "model": mid, "thinkingOptionIds": list(cat_thinking[mid])}
                elif mid not in existing:
                    existing[mid] = mid
            listed[s.acp_agent] = [existing[k] for k in sorted(existing)]
        out = io.StringIO()
        with fake_paseo(FAKE_PASEO_MODELS=json.dumps(listed)), contextlib.redirect_stdout(out):
            self.assertEqual(r.main(["services", "--check-models"]), 0, out.getvalue())
        self.assertIn("every suggested model is listed", out.getvalue())
        # Fork 13/15 lists an obsolete id without the native alias. Its effort
        # options cannot prove or disprove the actual alias launch.
        stale = dict(listed)
        stale["claude"] = [
            {"id": "claude-opus-5-5", "thinkingOptionIds": ["low"]} if mid == "claude-opus-5-6" else mid
            for mid in listed["claude"]
        ]
        out = io.StringIO()
        with fake_paseo(FAKE_PASEO_MODELS=json.dumps(stale)), contextlib.redirect_stdout(out):
            self.assertEqual(r.main(["services", "--check-models"]), 2, out.getvalue())
        self.assertIn("native alias opus, effective version and effort unverified", out.getvalue())
        self.assertNotIn("every suggested model is listed", out.getvalue())
        self.assertNotIn("MISSING claude", out.getvalue())
        # An active hold whose pinned ID is missing from a readable catalog reports MISSING (exit 1).
        out = io.StringIO()
        held_missing = {"claude-opus-*": r._family.Hold("claude-opus-5-4", datetime(2999, 1, 1).date(), "pin test")}
        with (fake_paseo(FAKE_PASEO_MODELS=json.dumps(listed)),
              mock.patch.object(r, "model_holds", return_value=held_missing),
              contextlib.redirect_stdout(out)):
            self.assertEqual(r.main(["services", "--check-models"]), 1, out.getvalue())
        self.assertIn("MISSING claude", out.getvalue())
        self.assertIn("held model claude-opus-5-4 is not listed", out.getvalue())
        # A missing Claude account profile remains an unreadable catalog, even with a launch fallback.
        out = io.StringIO()
        read_models = r.provider_models

        def without_mit(provider):
            return None if provider == "claude-mit" else read_models(provider)

        # claude-mit is retired since 2026-12-31 and retired rows are skipped by --check-models; un-retire it here
        live_mit = dataclasses.replace(r.BY_NAME["claude-mit"], retired=False)
        with (fake_paseo(FAKE_PASEO_MODELS=json.dumps(listed)),
              mock.patch.object(r, "SERVICES", [live_mit if s.name == "claude-mit" else s for s in r.SERVICES]),
              mock.patch.object(r, "provider_models", side_effect=without_mit), contextlib.redirect_stdout(out)):
            self.assertEqual(r.main(["services", "--check-models"]), 2, out.getvalue())
        self.assertIn("? claude-mit code: claude-sonnet-*", out.getvalue())
        self.assertNotIn("MISSING claude", out.getvalue())
        # an unsupported thinkingOptionId is flagged by --check-models too
        bad_thinking = dict(listed)
        bad_thinking["antigravity"] = [
            {"id": "gemini-4-neon", "model": "Gemini 4 Neon", "thinkingOptionIds": ["low", "medium"]},
            {"id": "gemini-4-carbon", "model": "Gemini 4 Carbon", "thinkingOptionIds": ["low", "medium", "high"]},
        ]
        out = io.StringIO()
        with fake_paseo(FAKE_PASEO_MODELS=json.dumps(bad_thinking)), contextlib.redirect_stdout(out):
            self.assertEqual(r.main(["services", "--check-models"]), 1, out.getvalue())
        self.assertIn("thinkingOptionIds", out.getvalue())
        listed["codex"] = [m for m in listed["codex"] if m != "gpt-6-astra"]
        out = io.StringIO()
        with fake_paseo(FAKE_PASEO_MODELS=json.dumps(listed)), contextlib.redirect_stdout(out):
            self.assertEqual(r.main(["services", "--check-models"]), 1)
        self.assertIn("MISSING codex frontier: no id in `paseo provider models codex` matches family gpt-*-astra",
                      out.getvalue())
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"ROUTE_AGENT_PASEO": "off"}), contextlib.redirect_stdout(out):
            r._reset_paseo_cache()
            self.assertEqual(r.main(["services", "--check-models"]), 2)
        self.assertIn("paseo: ?", out.getvalue())


class TestPoolSplitIsGeneral(unittest.TestCase):
    """Any service can claim one pool family of its provider via `pool=`."""

    def test_any_declared_pool_is_split_and_undeclared_families_are_unknown(self):
        svc = r.Service("copilot-premium", "copilot", {"code": 20}, "subscription",
                        pool=("copilot", "premium"))
        with mock.patch.object(r, "SERVICES", r.SERVICES + (svc,)):
            self.assertEqual(r.pool_service("copilot", "premium"), "copilot-premium")
            self.assertEqual(r.pool_service("copilot", "chat"), None)
            self.assertEqual(r.pool_service("copilot", None), None)

    def test_claude_fable_sublimit_is_not_split(self):
        self.assertEqual(r.pool_service("claude", "fable"), "claude")


class TestDispatchUnattendedModes(unittest.TestCase):
    def test_each_provider_uses_its_native_unattended_mode(self):
        for service, model, mode in (
            ("claude", "sonnet --effort high", "bypassPermissions"),
            ("codex", "gpt-6.1-sol --effort high", "full-access"),
            ("antigravity-neon", "gemini-4-neon --effort high", "full-access"),
            ("zai", "zai/glm-5.3-flash --effort high", None),

        ):
            with self.subTest(service=service):
                argv = shlex.split(r.Choice(r.BY_NAME[service], 80, 1,
                                           model=model, kind="code").dispatch)
                if mode is None:
                    self.assertNotIn("--mode", argv)
                else:
                    self.assertEqual(argv[argv.index("--mode") + 1], mode)
                    self.assertEqual(argv.count("--mode"), 1)
                self.assertEqual(argv[argv.index("--label") + 1], "ade.kind=code")
                self.assertEqual(argv[-1], "--no-wait")
                if "--effort" in model:
                    self.assertEqual(argv[argv.index("--thinking") + 1], "high")

    def test_placeholder_dispatch_still_has_mode_and_pi_honors_configured_modes(self):
        argv = shlex.split(r.Choice(r.BY_NAME["codex"], 80, 1).dispatch)
        self.assertEqual(argv[argv.index("--mode") + 1], "full-access")
        with mock.patch.object(r, "DISPATCH_MODES", {"pi": "provider-native-mode"}):
            argv = shlex.split(r.Choice(r.BY_NAME["zai"], 80, 1,
                                       model="zai/glm-5.3-flash").dispatch)
            self.assertEqual(argv[argv.index("--mode") + 1], "provider-native-mode")


class TestQuotaFamilyIsolation(unittest.TestCase):
    """Sanitized shapes from aiuse schema 1.5, observed 2026-11-12."""

    @staticmethod
    def row(provider, family, left):
        return {"provider": provider, "pool_family": family, "usable_now": left > 1,
                "headroom_percent": left, "age_seconds": 60,
                "binding_window": family, "models_hint": "family-specific allowance",
                "windows": [{"label": family or "unnamed", "pool_family": family,
                             "remaining_percent": left, "headroom_percent": left,
                             "state": "ok" if left > 1 else "exhausted"}]}

    def test_dispatch_model_mapping_selects_explicit_policy_family(self):
        self.assertEqual(r.map_agent_to_provider("claude", "sonnet"), ("claude", "default"))
        self.assertEqual(r.map_agent_to_provider("claude", "fable"), ("claude", "default"))
        self.assertEqual(r.map_agent_to_provider("cursor", "composer-2.5"), ("cursor", "third_party"))
        self.assertEqual(r.map_agent_to_provider("pi", "cursor/composer-2.5"), ("cursor", "third_party"))
        self.assertEqual(r.dispatch_service_name("claude", "sonnet"), "claude")
        # Codex CLI models bill the ChatGPT/Codex monthly subscription (`default` family, 2026-11-28)
        self.assertEqual(r.map_agent_to_provider("codex", "gpt-6-luna"), ("codex", "default"))
        self.assertEqual(r.map_agent_to_provider("codex", "gpt-6.1-sol"), ("codex", "default"))
        self.assertEqual(r.map_agent_to_provider("codex", "gpt-6-astra"), ("codex", "default"))
        self.assertEqual(r.map_agent_to_provider("antigravity", "gemini-4-neon-high"), ("antigravity", "gemini"))
        self.assertEqual(r.map_agent_to_provider("antigravity", "gemini-4-carbon-high"), ("antigravity", "gemini"))
        self.assertEqual(r.dispatch_service_name("antigravity", "gemini-4-neon-high"), "antigravity-neon")
        self.assertEqual(r.dispatch_service_name("antigravity", "gemini-4-carbon-high"), "antigravity-carbon")
        for unrouted in ("gemini-4-argon-high", "gemini-4-hydrogen-high", "gemini-3.8-flash",
                         "gemini-pro-orchestrator-neon"):
            self.assertIsNone(r.map_agent_to_provider("antigravity", unrouted), unrouted)
        self.assertEqual(r.map_agent_to_provider("antigravity", "claude-opus-5-5"), ("antigravity", "claude_gpt"))
        self.assertEqual(r.dispatch_service_name("codex", "gpt-6-luna"), "codex")
        self.assertEqual(r.dispatch_service_name("codex", "gpt-6.1-sol"), "codex")

    def test_cursor_grok_bot_cannot_fund_composer_or_auto(self):
        bot = self.row("cursor", "grok_bot", 82)
        for family in ("grok_bot", None, "unknown"):
            row = dict(bot, pool_family=family)
            q = r._providers_from_available([row], 60)
            for name in ("cursor", "cursor-auto"):
                self.assertNotIn(name, q)
                self.assertFalse(r.BY_NAME[name].eligible("research", q))
        windows = [self.row("cursor", f, 0)["windows"][0]
                   for f in ("total", "auto", "third_party", "on_demand")]
        q = r._providers_from_accounts([{"provider": "cursor", "windows": bot["windows"] + windows}], 60)
        self.assertEqual(q["cursor"]["remaining"], 0)
        self.assertEqual(q["cursor-auto"]["remaining"], 0)
        self.assertEqual(r._providers_from_available(
            [self.row("cursor", "third_party", 37)], 60)["cursor"]["remaining"], 37)

    def test_cursor_shared_total_still_constrains_each_child(self):
        windows = []
        for family, left in (("total", 0), ("auto", 80), ("third_party", 90)):
            w = self.row("cursor", family, left)["windows"][0]
            if family != "total":
                w["shared_pool_family"] = "total"
            windows.append(w)
        q = r._providers_from_accounts([{"provider": "cursor", "windows": windows}], 60)
        self.assertEqual(q["cursor"]["remaining"], 0)
        self.assertEqual(q["cursor-auto"]["remaining"], 0)

    def test_cursor_missing_declared_parent_is_unknown(self):
        w = self.row("cursor", "auto", 80)["windows"][0]
        w["shared_pool_family"] = "total"
        q = r._providers_from_accounts([{"provider": "cursor", "windows": [w]}], 60)
        self.assertIsNone(r.plenty_remaining(q["cursor-auto"]))
        self.assertFalse(r.BY_NAME["cursor-auto"].eligible("research", q))

    def test_paseo_provider_only_report_cannot_authorize_family_route(self):
        for provider in ("cursor", "antigravity"):
            rows = [{"sourceId": provider, "fetchedAt": datetime.now(UTC).isoformat(),
                     "report": {"status": "available", "windows": [
                         {"label": "usage", "remainingPct": 82}]}}]
            self.assertEqual(r.usage_from_paseo(rows), {})
            rows[0]["pool_family"] = "fable"
            self.assertEqual(r.usage_from_paseo(rows), {})

    def test_paseo_native_claude_defaults_only_missing_family(self):
        now = datetime(2026, 11, 12, 12, tzinfo=UTC)
        row = {"sourceId": "claude", "fetchedAt": now.isoformat(),
               "report": {"status": "available", "windows": [
                   {"label": "Weekly", "remainingPct": 23}]}}
        expected = r.usage_from_paseo([dict(row, pool_family="default")], now=now)
        self.assertEqual(expected["claude"]["remaining"], 23)
        self.assertEqual(r.usage_from_paseo([row], now=now), expected)
        self.assertEqual(r.usage_from_paseo([dict(row, pool_family=None)], now=now), expected)
        for family in ("fable", "unknown", "", "api"):
            with self.subTest(family=family):
                self.assertEqual(r.usage_from_paseo([dict(row, pool_family=family)], now=now), {})
        stale = dict(row, fetchedAt="2026-11-11T12:00:00+00:00")
        self.assertIsNone(r.usage_from_paseo([stale], now=now)["claude"]["remaining"])
        unavailable = dict(row, report={"status": "unavailable"})
        self.assertIsNone(r.usage_from_paseo([unavailable], now=now)["claude"]["remaining"])

    def test_antigravity_gemini_services_never_borrow_claude_gpt_or_argon(self):
        for fold in (r._providers_from_available, r._providers_from_accounts):
            for family in ("claude_gpt", "gemini_argon", None, "unknown"):
                with self.subTest(fold=fold.__name__, family=family):
                    q = fold([self.row("antigravity", family, 80)], 60)
                    self.assertNotIn("antigravity-neon", q)
                    self.assertNotIn("antigravity-carbon", q)
                    self.assertFalse(r.BY_NAME["antigravity-neon"].eligible("frontier", q))
                    self.assertFalse(r.BY_NAME["antigravity-carbon"].eligible("frontier", q))
            q = fold([self.row("antigravity", "gemini", 57),
                      self.row("antigravity", "claude_gpt", 0)], 60)
            self.assertEqual(q["antigravity-neon"]["remaining"], 57)
            q_zero = fold([self.row("antigravity", "gemini", 0),
                           self.row("antigravity", "claude_gpt", 80)], 60)
            self.assertEqual(q_zero["antigravity-neon"]["remaining"], 0)
        # load_snapshot propagates antigravity-neon's google:gemini reading to antigravity-carbon via shares_pool.
        path = Path(self._write_temp_snapshot([self.row("antigravity", "gemini", 57),
                                               self.row("antigravity", "claude_gpt", 0)]))
        try:
            with mock.patch.dict(os.environ, {"ROUTE_AGENT_AIUSE_JSON": str(path), "ROUTE_AGENT_PASEO": "off"}):
                q_snap, _ = r.load_snapshot()
            self.assertEqual(q_snap["antigravity-neon"]["remaining"], 57)
            self.assertEqual(q_snap["antigravity-carbon"]["remaining"], 57)
        finally:
            path.unlink(missing_ok=True)

    def _write_temp_snapshot(self, available: list[dict[str, Any]]) -> str:
        import tempfile
        fd, name = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        Path(name).write_text(json.dumps({"schema_version": "1.5", "fresh": True, "age_seconds": 5, "available": available}))
        return name

    def test_claude_default_and_fable_cap_are_not_interchangeable(self):
        default = self.row("claude", "default", 23)
        cap = {"pool_family": "fable", "label": "Fable", "quota_scope": "model_sublimit",
               "shared_pool_family": "default", "max_share_of_parent_percent": 50,
               "headroom_percent": 0, "remaining_percent": 0, "usable_now": False,
               "state": "exhausted"}
        default["model_sublimits"] = [cap]
        q = r._providers_from_available([default], 60)
        self.assertEqual(q["claude"]["remaining"], 23)
        self.assertEqual(q["claude"]["sublimits"]["fable"], 0)
        account = {"provider": "claude", "windows": default["windows"] + [cap]}
        q = r._providers_from_accounts([account], 60)
        self.assertEqual(q["claude"]["remaining"], 23)
        self.assertEqual(q["claude"]["sublimits"]["fable"], 0)
        for fold in (r._providers_from_available, r._providers_from_accounts):
            for family in ("fable", None, "unknown"):
                q = fold([self.row("claude", family, 80)], 60)
                self.assertIsNone(q.get("claude", {}).get("remaining"))
                self.assertFalse(r.BY_NAME["claude"].eligible("code", q))


class TestPlanWave(unittest.TestCase):
    """`plan` spreads one wave over pools and re-plans from live headroom."""

    Q: ClassVar[dict[str, Any]] = {**IDLE, "antigravity-neon": {"remaining": 90.0}}

    def test_replan_follows_a_pool_that_just_drained(self):
        before = r.plan(["code"], quota=self.Q)[0][1].service.name
        after = r.plan(["code"], quota={**self.Q, "codex": {"remaining": 4.0}})[0][1].service.name
        self.assertEqual(before, "codex")
        self.assertEqual(after, "antigravity-neon")

    def test_exclude_skips_a_service_that_just_failed(self):
        c = r.plan(["code"], quota=self.Q, exclude={"antigravity-neon"})[0][1]
        self.assertNotEqual(c.service.name, "antigravity-neon")

    def test_plan_applies_default_fifteen_percent_headroom(self):
        q = {**self.Q, "antigravity-neon": {"remaining": 14.0}}
        c = r.plan(["code"], quota=q)[0][1]
        self.assertNotEqual(c.service.name, "antigravity-neon")

    def test_plan_skips_note_exhausted_pool(self):
        q = {**self.Q, "codex": {"remaining": 0.0}}
        c = r.plan(["code"], quota=q)[0][1]
        self.assertIsNotNone(c)
        self.assertNotEqual(c.service.name, "codex")

    @mock.patch.dict(os.environ, {"ROUTE_AGENT_OMP_READY": "0"})   # omp-ready: TestOmpReadyRoster
    def test_no_room_comes_back_as_none_not_an_error(self):
        drained = {k: {"remaining": 1.0} for k in {*IDLE, "antigravity-neon"}}
        rows = r.plan(["code"], quota=drained)
        self.assertIsNone(rows[0][1])

    def test_cli_plan_prints_one_numbered_line_per_slice(self):
        import contextlib
        import io
        buf = io.StringIO()
        with mock.patch.object(r, "load_snapshot", return_value=(self.Q, 60.0)), \
             contextlib.redirect_stdout(buf):
            self.assertEqual(r.main(["plan", "--kinds", "code,bulk"]), 0)
        lines = [line for line in buf.getvalue().strip().splitlines() if line[:1].isdigit()]
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("1. code"))


class TestExhaustedAndStaleReadings(unittest.TestCase):
    """(b) route_agent obeys exhausted state and ignores old readings."""

    def make_snapshot(self, tmp, *, accounts, collected_at=None):
        path = Path(tmp) / "latest.json"
        data = {
            "snapshot": {"accounts": accounts},
            "collected_at": collected_at or r.datetime.now(r.UTC).isoformat(),
        }
        path.write_text(r.json.dumps(data))
        return path

    def load(self, accounts, collected_at=None):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            snap = self.make_snapshot(tmp, accounts=accounts, collected_at=collected_at)
            with mock.patch.object(r, "SNAPSHOT", snap):
                return r.load_snapshot()[0]

    def test_exhausted_state_counts_as_zero_remaining(self):
        """A window with state == 'exhausted' counts as 0 remaining even if remaining_percent is positive."""
        accts = [{
            "provider": "cursor",
            "windows": [{
                "label": "Auto monthly",
                "pool_family": "auto",
                "remaining_percent": 47.6,
                "state": "exhausted",
            }],
        }]
        q = self.load(accts)
        self.assertEqual(q["cursor-auto"]["remaining"], 0.0)

    def test_zero_headroom_percent_counts_as_zero_remaining(self):
        """A window with headroom_percent == 0 counts as 0 remaining."""
        accts = [{
            "provider": "cursor",
            "windows": [{
                "label": "Auto monthly",
                "pool_family": "auto",
                "remaining_percent": 50.0,
                "headroom_percent": 0.0,
                "state": "ok",
            }],
        }]
        q = self.load(accts)
        self.assertEqual(q["cursor-auto"]["remaining"], 0.0)

    def test_old_reading_by_age_seconds_treated_as_unmeasured_none(self):
        """An account older than STALE_SOFT (25 min) has its headroom treated as None."""
        accts = [{
            "provider": "cursor",
            "age_seconds": 1800.0,  # 30 min > STALE_SOFT (1500s)
            "windows": [{
                "label": "Auto monthly",
                "pool_family": "auto",
                "remaining_percent": 90.0,
                "state": "ok",
            }],
        }]
        q = self.load(accts)
        self.assertIsNone(q["cursor-auto"]["remaining"])

    def test_old_reading_by_collected_at_treated_as_unmeasured_none(self):
        """An account whose collected_at is older than STALE_SOFT has headroom treated as None."""
        old_time = (datetime.now(UTC) - timedelta(minutes=35)).isoformat()
        accts = [{
            "provider": "cursor",
            "collected_at": old_time,
            "windows": [{
                "label": "Auto monthly",
                "pool_family": "auto",
                "remaining_percent": 90.0,
                "state": "ok",
            }],
        }]
        q = self.load(accts)
        self.assertIsNone(q["cursor-auto"]["remaining"])

    def test_old_reading_does_not_get_burn_first_bonus(self):
        """When headroom is None (unmeasured), burn_first bonus is not applied."""
        neon = replace(r.BY_NAME["antigravity-neon"], pool=None, burn_first=True)
        with mock.patch.object(r, "discover", return_value=[neon]):
            stale = r.route("code", quota={neon.name: {"remaining": None}})
            fresh = r.route("code", quota={neon.name: {"remaining": 90.0, "age_s": 0}})
        self.assertEqual(stale.service.name, neon.name)
        self.assertEqual(fresh.service.name, neon.name)
        self.assertGreaterEqual(stale.score - fresh.score, r.BURN_FIRST_BONUS)

    def test_exhausted_state_on_old_reading_still_counts_as_zero(self):
        """An override on an older account reading still registers as 0.0 remaining (exhausted)."""
        accts = [{
            "provider": "cursor",
            "age_seconds": 2400.0,  # 40 min
            "windows": [{
                "label": "Auto monthly",
                "pool_family": "auto",
                "remaining_percent": 47.6,
                "state": "exhausted",
            }],
        }]
        q = self.load(accts)
        self.assertEqual(q["cursor-auto"]["remaining"], 0.0)



class TestRoutingPolicy2026_10_15(unittest.TestCase):
    """Operator policy of 2026-10-15: frontier pools for serious work, reserves
    with a floor, hermes/omp never routable, Fable a sublimit of the shared pool,
    a model suggestion on every route."""

    def test_hermes_is_never_discovered(self):
        q = {**IDLE, "hermes": {"remaining": 100.0}, "omp": {"remaining": 99.7}}
        names = {s.name for s in r.discover(q)}
        self.assertNotIn("hermes", names)
        for kind in r.KINDS:
            c = r.route(kind, quota=q)
            self.assertNotEqual(c.service.name if c else None, "hermes")

    def test_manual_grok_and_retired_cursor_are_never_targets(self):
        """Native Grok remains visible to accounting and excluded from automatic dispatch."""
        self.assertNotIn("grok", r.BY_NAME)
        self.assertEqual(r.map_agent_to_provider("grok", "grok-4.7"), ("grok", None))
        q = {**{name: {"remaining": 0.0} for name in IDLE}, "grok": {"remaining": 100.0}, "grok-bot": {"remaining": 100.0}}
        names = {s.name for s in r.discover(q)}
        self.assertFalse({"grok", "grok-bot"} & names)
        for kind in r.KINDS:
            c = r.route(kind, quota=q)
            self.assertNotIn(c.service.name if c else None, ("grok", "grok-bot"), kind)

    def test_everyday_code_avoids_the_frontier_pools_when_others_have_room(self):
        q = {**IDLE, "antigravity-neon": {"remaining": 96.0}, "codex": {"remaining": 70.0}}
        c = r.route("code", quota=q)
        self.assertNotIn(c.service.name, {"claude", "codex"})

    def test_judgment_is_opus_high_and_never_fable(self):
        q = {**IDLE, "claude": {"remaining": 90.0, "sublimits": {"fable": 97.0}}}
        self.assertEqual(r.route("judgment", quota=q, role="keeper").model, "opus --effort medium")

    def test_frontier_suggests_fable_high_and_never_falls_back_to_opus(self):
        """Operator 2026-11-13: out of Fable for a window means wait, not degrade (the old test pinned the Opus fallback)."""
        q = {**IDLE, "codex": {"remaining": 0.0},
             "claude": {"remaining": 90.0, "sublimits": {"fable": 97.0}}}
        self.assertEqual(r.route("frontier", quota=q, role="keeper").model, "claude-mythos-5-2 --effort high")
        q["claude"] = {"remaining": 90.0, "sublimits": {"fable": 4.0}}
        self.assertIsNone(r.route("frontier", quota=q, role="keeper"))
        self.assertEqual(r.suggest_model(r.BY_NAME["claude"], "frontier", q["claude"]), "claude-mythos-5-2 --effort high")
        for svc in r.SERVICES:
            self.assertFalse(any("xhigh" in m and ("fable" in m or "mythos" in m) for m in svc.models.values()), svc.name)

    def test_codex_frontier_is_the_top_frontier_model(self):
        c = r.route("frontier", quota=IDLE)
        self.assertEqual(c.service.name, "codex")
        self.assertEqual(c.dispatch,
                         "paseo run --provider codex/gpt-6-astra --thinking high --mode full-access "
                         "--label ade.kind=frontier --no-wait")


class TestFrontierConservative2026_10_18(unittest.TestCase):
    """Operator 2026-10-18: a wave of four astra slices emptied codex's 5-hour
    window; codex only for work that really needs astra, Fable xhigh almost never."""

    def setUp(self):
        self.enterContext(mock.patch.object(r, "KEEPER_RESERVE", None))

    def test_codex_takes_only_frontier_and_the_plentiful_everyday_kinds(self):
        """2026-10-25 widened this: judgment, code, bulk and mechanical only while plentiful (see
        TestCodexEverydayKinds); research joined them 2026-11-16 (it has no vendor-specific
        capability limit). Every other kind stays off codex at any headroom."""
        q = {s.name: {"remaining": 0.0} for s in r.SERVICES}
        q["codex"] = {"remaining": 100.0}
        for kind in r.KINDS:
            c = r.route(kind, quota=q)
            # writing, github and realtime-web joined codex's everyday kinds on 2026-12-31
            if kind not in ("frontier", "judgment", "code", "bulk", "mechanical", "research", "ui-automation",
                            "writing", "writing-important", "github", "realtime-web"):
                self.assertNotEqual(c.service.name if c else None, "codex", kind)

    def test_judged_allowance_does_not_limit_frontier_wave_size(self):
        quota = {**IDLE, "claude": {"remaining": 100.0, "sublimits": {"fable": 100.0}}}
        with mock.patch.object(r, "kind_rows", return_value=[]):
            for closed in (True, False):
                with self.subTest(closed=closed), mock.patch.dict(os.environ, self.gate_env(closed=closed)):
                    rows = r.plan(["frontier"] * 4, quota=quota)
                    self.assertEqual([choice.service.name for _, choice in rows],
                                     ["codex", "claude", "claude", "claude"])

    def test_judgment_slices_after_a_frontier_slice_stay_on_claude(self):
        rows = r.plan(["frontier", "judgment", "judgment"], quota=IDLE)
        self.assertEqual([c.service.name for _, c in rows], ["codex", "claude", "claude"])

    @staticmethod
    def claude_usage(claude: str | None, path: Path) -> Path | None:
        """A canned `paseo usage ls --json` with one Claude report: `fresh` (weekly 70% left, Fable 60%), `tight` (weekly 20%),
        `stale` (fetched 40 min ago), `unknown` (report unavailable, rejected 403); None: no report at all."""
        if claude is None:
            return None
        now = datetime.now(UTC)
        stamp = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")
        weekly = 20.0 if claude == "tight" else 70.0
        fetched = now - (timedelta(minutes=40) if claude == "stale" else timedelta(seconds=30))
        report: dict[str, Any] = ({"status": "unavailable", "problem": {"kind": "rejected", "status": 403}} if claude == "unknown"
                                  else {"status": "available", "windows": [
                                      {"id": "w", "label": "Weekly", "usedPct": 100 - weekly, "remainingPct": weekly,
                                       "resetsAt": stamp(now + timedelta(days=3))},
                                      {"id": "5h", "label": "5-hour", "usedPct": 10.0, "remainingPct": 90.0,
                                       "resetsAt": stamp(now + timedelta(hours=2))},
                                      {"id": "f", "label": "Weekly (Fable)", "usedPct": 40.0, "remainingPct": 60.0,
                                       "resetsAt": stamp(now + timedelta(days=3))}]})
        path.write_text(json.dumps([{"id": "claude:default", "sourceId": "claude", "pool_family": "default", "sourceLabel": "Claude", "icon": "<svg/>",
                                     "account": "a", "fetchedAt": stamp(fetched), "report": report, "loginErrors": []}]))
        return path

    def gate_env(self, tighten_min_left: float | None = None, closed: bool = False,
                 claude: str | None = "fresh") -> dict[str, str]:
        """Env pointing the frontier gate at a temp gates.toml copy (`closed` closes its [frontier] baseline, the pre-2026-10-27 rule)
        and the Claude reading at a canned Paseo usage report (`claude_usage`); aiuse and its snapshot file are pinned away."""
        tmp = Path(tempfile.mkdtemp(prefix="ragate-"))
        toml = LEGACY_GATES.read_text()
        if closed:
            toml = close_frontier_baseline(toml)
        if tighten_min_left is not None:
            toml = toml.replace("frontier1_min_left = 15.0 ", f"frontier1_min_left = {tighten_min_left} ", 1)
        (tmp / "gates.toml").write_text(toml)
        usage = self.claude_usage(claude, tmp / "usage.json")
        return {"GATES_TOML": str(tmp / "gates.toml"), "ROUTE_AGENT_AIUSE": "off", "AIUSE_SNAPSHOT": str(tmp / "no-snapshot.json"),
                "ROUTE_AGENT_PASEO": "off", "ROUTE_AGENT_PASEO_USAGE_JSON": str(usage) if usage else ""}

    def test_frontier_wave_debits_each_astra_estimate(self):
        quota = {"codex": {"remaining": 95.0}}
        excluded = set(r.BY_NAME) - {"codex"}
        with mock.patch.object(r, "kind_rows", return_value=[]):
            rows = r.plan(["frontier"] * 3, quota=quota, repo="tendcf", exclude=excluded)
        self.assertEqual([choice.service.name if choice else None for _, choice in rows],
                         ["codex", "codex", None])

    def test_the_fable_floor_comes_from_the_frontier_gate(self):
        q = {**IDLE, "codex": {"remaining": 0.0}, "claude": {"remaining": 90.0, "sublimits": {"fable": 15.0}}}
        with mock.patch.dict(os.environ, self.gate_env()):
            self.assertEqual(r.route("frontier", quota=q).model, "claude-mythos-5-2 --effort high")
        with mock.patch.object(r, "frontier_gate", return_value={**r.frontier_gate(), "frontier1_min_left": 20.0}):
            self.assertIsNone(r.route("frontier", quota=q))              # Fable short: waits, never Opus (operator 2026-11-13)

    def test_the_policy_no_longer_carries_the_moved_keys(self):
        self.assertNotIn("frontier_per_wave", r.POLICY["routing"])
        self.assertNotIn("fable_min_left", r.POLICY["routing"])
        with mock.patch.dict(os.environ, self.gate_env()):
            gate = r.policy_public()["frontier_gate"]
        self.assertEqual(gate["frontier1_min_left"], 15.0)

    def test_dispatch_line_uses_the_acp_agent_name(self):
        svc = r.BY_NAME["antigravity-neon"]  # service name differs from the native provider
        c = r.Choice(svc, 90.0, 1.0, model="gemini-4-neon", kind="code")
        self.assertEqual(c.dispatch,
                         "paseo run --provider antigravity/gemini-4-neon --mode full-access --label ade.kind=code --no-wait")
        argv = shlex.split(r.Choice(svc, 90.0, 1.0, model=r"vendor\model", kind="code").dispatch)
        self.assertEqual(argv[3], r"antigravity/vendor\model")

    def test_plan_json_carries_model_and_dispatch(self):
        rows = r.plan(["judgment", "bulk"], quota=IDLE)
        for _, c in rows:
            self.assertIsNotNone(c)
            self.assertTrue(c.dispatch.startswith("paseo run --provider "))


class TestFableSublimitAndCursorSplit(unittest.TestCase):
    def load(self, accounts):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "latest.json"
            path.write_text(r.json.dumps({"snapshot": {"accounts": accounts},
                                          "collected_at": r.datetime.now(r.UTC).isoformat()}))
            with mock.patch.object(r, "SNAPSHOT", path):
                return r.load_snapshot()[0]

    def test_spent_fable_sublimit_does_not_exhaust_the_claude_pool(self):
        q = self.load([{"provider": "claude", "windows": [
            {"label": "Claude Code 5-hour", "pool_family": "default", "remaining_percent": 86.0,
             "headroom_percent": 86.0, "state": "ok", "quota_scope": "shared"},
            {"label": "Claude Code weekly", "pool_family": "default", "remaining_percent": 96.0,
             "headroom_percent": 96.0, "state": "ok", "quota_scope": "shared"},
            {"label": "Claude Code weekly — Fable", "pool_family": "fable", "remaining_percent": 0.0,
             "headroom_percent": 0.0, "state": "exhausted", "quota_scope": "model_sublimit",
             "shared_pool_family": "default", "max_share_of_parent_percent": 50.0}]}])
        self.assertEqual(q["claude"]["remaining"], 86.0)
        self.assertEqual(q["claude"]["sublimits"], {"fable": 0.0})
        self.assertIsNone(r.route("frontier", quota={**q, "codex": {"remaining": 0.0}}))     # waits for Fable, never Opus

    def test_historical_cursor_quota_parse_does_not_authorize_routing(self):
        q = self.load([{"provider": "cursor", "windows": [
            {"label": "total", "pool_family": "total", "remaining_percent": 73.9,
             "headroom_percent": 73.9, "state": "ok"},
            {"label": "auto", "pool_family": "auto", "remaining_percent": 75.4,
             "headroom_percent": 73.9, "state": "ok", "quota_scope": "model_sublimit",
             "shared_pool_family": "total"},
            {"label": "third-party", "pool_family": "third_party", "remaining_percent": 11.2,
             "headroom_percent": 11.2, "state": "tight", "quota_scope": "model_sublimit",
             "shared_pool_family": "total"}]}])
        self.assertEqual(q["cursor-auto"]["remaining"], 73.9)
        self.assertEqual(q["cursor"]["remaining"], 11.2)
        c = r.route("code", quota=q)
        self.assertNotIn(c.service.name if c else None, {"cursor", "cursor-auto"})


class TestRoutingPolicyToml(unittest.TestCase):
    """config/routing.toml is the source of truth for curated routing data."""

    # Frozen expectation for three representative rows (behaviour-preserving refactor).
    EXPECTED: ClassVar[dict[str, dict[str, Any]]] = {
        "claude": {
            "cli": "claude (newest Opus @ high for judgment; Sonnet for code; Mythos only for frontier)",
            "good_at": {
                "judgment": 1,
                "frontier": 2,
                "code": 12,
                "research": 10,
                "bulk": 32,
                "mechanical": 30,
                "ui-automation": 1,
                "writing": 1,
                "writing-important": 1,
                "github": 1,
                "realtime-web": 1
            },
            "billing": "subscription",
            "judgment_tier": True,
            "models": {
                "judgment": "claude-opus-* --effort medium",
                "frontier": "claude-mythos-* --effort high",
                "code": "claude-sonnet-* --effort high",
                "research": "claude-opus-* --effort medium",
                "bulk": "claude-haiku-* --effort low",
                "mechanical": "claude-haiku-* --effort low",
                "ui-automation": "claude-sonnet-* --effort medium",
                "writing": "claude-sonnet-* --effort medium",
                "writing-important": "claude-opus-* --effort high",
                "github": "claude-sonnet-* --effort medium",
                "realtime-web": "claude-sonnet-* --effort medium"
            },
            "pool": None, "agent": "", "burn_first": False,
        },
        "codex": {
            "cli": ("codex (newest gpt-*-astra for frontier; newest gpt-*-sol for judgment/code/research/ui-automation; "
                    "newest gpt-*-luna for bulk/mechanical on the ChatGPT/Codex subscription)"),
            "good_at": {
                "frontier": 1,
                "judgment": 3,
                "code": 13,
                "research": 13,
                "ui-automation": 4,
                "mechanical": 12,
                "bulk": 20,
                "writing": 2,
                "writing-important": 2,
                "github": 2,
                "realtime-web": 2
            },
            "billing": "subscription",
            "judgment_tier": True,
            # model families (2026-11-21): the router resolves them to the newest id the provider lists
            "models": {
                "frontier": "gpt-*-astra --effort high",
                "judgment": "gpt-*-sol --effort medium",
                "code": "gpt-*-sol --effort medium",
                "bulk": "gpt-*-luna --effort low",
                "mechanical": "gpt-*-luna --effort low",
                "research": "gpt-*-sol --effort medium",
                "ui-automation": "gpt-*-sol --effort medium",
                "writing": "gpt-*-sol --effort medium",
                "writing-important": "gpt-*-astra --effort medium",
                "github": "gpt-*-sol --effort medium",
                "realtime-web": "gpt-*-sol --effort medium"
            },
            "pool": ("codex", "default"),
            "agent": "codex", "burn_first": False,
        },
        "cursor-auto": {
            "cli": "cursor-auto",
            "good_at": {},
            "billing": "subscription",
            "judgment_tier": False,
            "models": {},
            "pool": ("cursor", "auto"),
            "agent": "cursor", "burn_first": False, "retired": True,
        },
    }

    def setUp(self):
        # The EXPECTED rows are the frozen fixture's; do not depend on the active policy or test order.
        self._saved_runtime = (r.POLICY, r.POLICY_PATH, r.POLICY_PROVENANCE, r.MODEL_TIERS, r.SUBLIMIT_FAMILIES)
        r.reload_policy(LEGACY_ROUTING)

    def tearDown(self):
        # Restore the prior runtime policy (not the legacy fixture) so later tests see config/ade.toml.
        policy, path, provenance, tiers, families = self._saved_runtime
        r.POLICY_PATH = path
        r.apply_policy(policy)
        r.POLICY_PROVENANCE = provenance
        r.MODEL_TIERS, r.SUBLIMIT_FAMILIES = tiers, families

    def test_clinepass_dispatches_through_configured_pi_provider(self):
        # Native clinepass is not a Paseo provider; Pi registers provider
        # clinepass, whose model ids themselves start cline-pass/.
        svc = r.BY_NAME["clinepass"]
        self.assertEqual(svc.agent, "pi")
        for model in svc.models.values():
            self.assertTrue(model.startswith("clinepass/cline-pass/"), model)
            self.assertTrue(f"{svc.agent}/{model}".startswith("pi/clinepass/cline-pass/"))

    def test_loaded_services_match_frozen_expectation(self):
        for name, expect in self.EXPECTED.items():
            svc = r.BY_NAME[name]
            self.assertEqual(svc.cli, expect["cli"], name)
            self.assertEqual(svc.good_at, expect["good_at"], name)
            self.assertEqual(svc.billing, expect["billing"], name)
            self.assertEqual(svc.judgment_tier, expect["judgment_tier"], name)
            self.assertEqual(svc.models, expect["models"], name)
            self.assertEqual(svc.pool, expect["pool"], name)
            self.assertEqual(svc.agent, expect["agent"], name)
            self.assertEqual(svc.burn_first, expect["burn_first"], name)
            self.assertEqual(svc.retired, expect.get("retired", False), name)

    def test_routing_policy_env_changes_route_output(self):
        import tempfile
        import textwrap
        base = (LEGACY_ROUTING).read_text()
        # Make claude lose judgment (rank 99) and invent a fake judgment winner.
        patched = base.replace(
            'good_at = { judgment = 1, frontier = 2 }',
            'good_at = { judgment = 99, frontier = 2 }',
            1,
        )
        # Inject a judgment-tier service that wins when claude is demoted.
        inject = textwrap.dedent('''
            [[service]]
            name = "policy-test-judge"
            cli = "policy-test-judge"
            good_at = { judgment = 1 }
            billing = "subscription"
            judgment_tier = true
            models = { judgment = "test-model" }
        ''')
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as fh:
            fh.write(patched + inject)
            tmp = fh.name
        try:
            with mock.patch.dict(os.environ, {"ROUTING_POLICY": tmp}):
                r.reload_policy()
            # Drain everything else; only our test judge should take judgment.
            q = {**IDLE, "claude": {"remaining": 5.0},
                 "policy-test-judge": {"remaining": 100.0}}
            choice = r.route("judgment", quota=q)
            self.assertIsNotNone(choice)
            self.assertEqual(choice.service.name, "policy-test-judge")
        finally:
            Path(tmp).unlink(missing_ok=True)

    def test_unknown_key_names_the_file(self):
        import tempfile
        import textwrap
        bad = textwrap.dedent('''
            [routing]
            kinds = ["bulk"]
            burn_first_min = 40.0
            burn_first_bonus = 4.0
            burn_first_waste_min = 30.0
            pace_penalty_above = 1.5
            pace_penalty = 6.0
            pace_penalty_judgment_factor = 0.5
            default_profile = { bulk = 60 }

            [calibrate]
            min_outcomes = 5
            min_peers = 2
            suggest_worse_below = 25.0
            suggest_worse_delta = 5
            suggest_better_above = 15.0
            suggest_better_delta = 3

            [discovery]
            never_route = []
            operator_gated = []
            aliases = {}

            [dispatch]
            operator_gated = []
            fable_gated_efforts = []
            inflight_cap = {}
            extra = {}

            [hermes]
            provider_name = {}

            [hermes.models]

            [[service]]
            name = "x"
            cli = "x"
            good_at = { bulk = 1 }
            billing = "free"
            not_a_field = true
        ''')
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as fh:
            fh.write(bad)
            tmp = fh.name
        try:
            with self.assertRaises(ValueError) as ctx:
                r.load_policy(tmp)
            msg = str(ctx.exception)
            self.assertIn(tmp, msg)
            self.assertIn("unknown key", msg)
        finally:
            Path(tmp).unlink(missing_ok=True)

    def test_missing_name_names_the_file(self):
        import tempfile
        import textwrap
        bad = textwrap.dedent('''
            [routing]
            kinds = ["bulk"]
            burn_first_min = 40.0
            burn_first_bonus = 4.0
            burn_first_waste_min = 30.0
            pace_penalty_above = 1.5
            pace_penalty = 6.0
            pace_penalty_judgment_factor = 0.5
            default_profile = { bulk = 60 }

            [calibrate]
            min_outcomes = 5
            min_peers = 2
            suggest_worse_below = 25.0
            suggest_worse_delta = 5
            suggest_better_above = 15.0
            suggest_better_delta = 3

            [discovery]
            never_route = []
            operator_gated = []
            aliases = {}

            [dispatch]
            operator_gated = []
            fable_gated_efforts = []
            inflight_cap = {}
            extra = {}

            [hermes]
            provider_name = {}

            [hermes.models]

            [[service]]
            cli = "x"
            good_at = { bulk = 1 }
            billing = "free"
        ''')
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as fh:
            fh.write(bad)
            tmp = fh.name
        try:
            with self.assertRaises(ValueError) as ctx:
                r.load_policy(tmp)
            msg = str(ctx.exception)
            self.assertIn(tmp, msg)
            self.assertIn("missing required", msg)
            self.assertIn("name", msg)
        finally:
            Path(tmp).unlink(missing_ok=True)

    def test_missing_routing_or_calibrate_key_names_the_file(self):
        import tempfile
        import textwrap
        # Missing [calibrate] table → load_policy ValueError with path.
        no_cal = textwrap.dedent('''
            [routing]
            kinds = ["bulk"]
            burn_first_min = 40.0
            burn_first_bonus = 4.0
            burn_first_waste_min = 30.0
            pace_penalty_above = 1.5
            pace_penalty = 6.0
            pace_penalty_judgment_factor = 0.5
            default_profile = { bulk = 60 }

            [discovery]
            never_route = []
            operator_gated = []
            aliases = {}

            [dispatch]
            operator_gated = []
            fable_gated_efforts = []
            inflight_cap = {}
            extra = {}

            [hermes]
            provider_name = {}

            [hermes.models]

            [[service]]
            name = "x"
            cli = "x"
            good_at = { bulk = 1 }
            billing = "free"
        ''')
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as fh:
            fh.write(no_cal)
            tmp = fh.name
        try:
            with self.assertRaises(ValueError) as ctx:
                r.load_policy(tmp)
            msg = str(ctx.exception)
            self.assertIn(tmp, msg)
            self.assertIn("calibrate", msg)
        finally:
            Path(tmp).unlink(missing_ok=True)

        # Present sections but a missing routing key → apply_policy ValueError.
        base = (LEGACY_ROUTING
                ).read_text()
        patched = base.replace(
            "pace_penalty_judgment_factor = 0.5\n", "", 1)
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as fh:
            fh.write(patched)
            tmp = fh.name
        try:
            data = r.load_policy(tmp)
            with self.assertRaises(ValueError) as ctx:
                r.POLICY_PATH = Path(tmp)
                r.apply_policy(data)
            msg = str(ctx.exception)
            self.assertIn(tmp, msg)
            self.assertIn("pace_penalty_judgment_factor", msg)
            self.assertNotIsInstance(ctx.exception, KeyError)
        finally:
            Path(tmp).unlink(missing_ok=True)
            r.reload_policy(
                LEGACY_ROUTING)

    def test_policy_md_contains_codex_frontier_row(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = r.main(["policy", "--md"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("codex", out)
        self.assertIn("frontier", out)
        self.assertIn("gpt-*-astra", out)

    def test_policy_md_and_json_carry_the_lead_session_model(self):
        """[lead] (2026-10-23): the session that dispatches runs on Opus 5.5 at high, Sonnet at
        medium to drive a pipeline, never Fable; `policy --md` and `--json` must say so."""
        import io
        import json
        from contextlib import redirect_stdout
        md, js = io.StringIO(), io.StringIO()
        with redirect_stdout(md):
            self.assertEqual(r.main(["policy", "--md"]), 0)
        with redirect_stdout(js):
            self.assertEqual(r.main(["policy"]), 0)
        self.assertIn("## Lead / orchestrator session", md.getvalue())
        self.assertIn("| lead.model | opus |", md.getvalue())
        self.assertIn("| lead.effort | high |", md.getvalue())
        self.assertIn("| lead.pipeline_model | sonnet |", md.getvalue())
        self.assertIn("| lead.pipeline_effort | medium |", md.getvalue())
        self.assertIn("pipeline lead: sonnet at medium; high for judgment turns", md.getvalue())
        self.assertEqual(json.loads(js.getvalue())["lead"],
                         {"model": "opus", "effort": "high", "pipeline_model": "sonnet",
                          "pipeline_effort": "medium", "fable_lead": True})

    def test_the_shipped_policy_allows_a_fable_lead_and_policy_md_says_so(self):
        """Operator 2026-11-07: `[lead].fable_lead = true` allows a Fable lead; `policy --md` prints the switch."""
        import io
        from contextlib import redirect_stdout
        self.assertIs(r.LEAD_FABLE_ALLOWED, True)
        md = io.StringIO()
        with redirect_stdout(md):
            self.assertEqual(r.main(["policy", "--md"]), 0)
        self.assertIn("| lead.fable_lead | true |", md.getvalue())
        self.assertIn("a Fable 5.2 lead is allowed", md.getvalue())

    def test_a_lead_table_without_fable_lead_keeps_the_never_fable_rule(self):
        """Absent (an older file) or false: the 2026-10-23 rule; a non-boolean is refused, naming the file."""
        import io
        from contextlib import redirect_stdout
        for line in ("", "fable_lead = false\n"):
            with self.subTest(line=line):
                path = self._lead_policy_variant('pipeline_effort = "medium"\n', line)
                try:
                    r.reload_policy(path)
                    self.assertIs(r.LEAD_FABLE_ALLOWED, False)
                    md = io.StringIO()
                    with redirect_stdout(md):
                        r.main(["policy", "--md"])
                    self.assertIn("| lead.fable_lead | false |", md.getvalue())
                    self.assertIn("not on Fable", md.getvalue())
                finally:
                    r.reload_policy(LEGACY_ROUTING)
        for value in ('"yes"', "1"):
            path = self._lead_policy_variant('pipeline_effort = "medium"\n', f"fable_lead = {value}\n")
            with self.assertRaises(ValueError) as ctx:
                r.load_policy(path)
            self.assertIn("fable_lead", str(ctx.exception))

    def _lead_policy_variant(self, replacement, fable_line=None):
        """Write routing.toml with the pipeline_effort line replaced (and, given `fable_line`, the fable_lead line too);
        return the temp path."""
        import tempfile
        src = (LEGACY_ROUTING).read_text()
        bad = src.replace('pipeline_effort = "medium"\n', replacement)
        if fable_line is not None:
            self.assertIn("fable_lead = true\n", bad)
            bad = bad.replace("fable_lead = true\n", fable_line, 1)
        self.assertNotEqual(src, bad)
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
            f.write(bad)
        self.addCleanup(Path(f.name).unlink, missing_ok=True)
        return f.name

    def test_a_lead_table_without_pipeline_effort_defaults_to_high(self):
        """Older policy files predate pipeline_effort and must still load, at high."""
        data = r.load_policy(self._lead_policy_variant(""))
        self.assertEqual(data["lead"]["pipeline_effort"], "high")

    def test_a_pipeline_effort_a_claude_lead_cannot_take_is_rejected_naming_the_file(self):
        """Strings outside Paseo's Claude levels (acp-run's `minimal`, `none`, `ultra`) and
        non-strings (TOML integer, boolean) all fail at load, naming the file."""
        for value in ('"turbo"', '"minimal"', '"none"', '"ultra"', '"Medium"', "3", "true"):
            with self.subTest(value=value):
                path = self._lead_policy_variant(f"pipeline_effort = {value}\n")
                with self.assertRaises(ValueError) as ctx:
                    r.load_policy(path)
                self.assertIn(path, str(ctx.exception))
                self.assertIn("pipeline_effort", str(ctx.exception))

    def test_a_judgment_lead_effort_outside_the_claude_levels_is_rejected(self):
        import tempfile
        src = (LEGACY_ROUTING).read_text()
        bad = src.replace('effort = "high"\npipeline_model', 'effort = "minimal"\npipeline_model')
        self.assertNotEqual(src, bad)
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
            f.write(bad)
        self.addCleanup(Path(f.name).unlink, missing_ok=True)
        with self.assertRaises(ValueError) as ctx:
            r.load_policy(f.name)
        self.assertIn(f.name, str(ctx.exception))
        self.assertIn("effort", str(ctx.exception))

    def test_a_lead_effort_xhigh_and_max_load(self):
        """Paseo's top Claude levels are valid [lead] effort and pipeline_effort (PR 33 round 2)."""
        import tempfile
        src = (LEGACY_ROUTING).read_text()
        for value in ("xhigh", "max"):
            for key, needle in (("effort", 'effort = "high"\n'), ("pipeline_effort", 'pipeline_effort = "medium"\n')):
                with self.subTest(key=key, value=value):
                    bad = src.replace(needle, f'{key} = "{value}"\n', 1)
                    with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
                        f.write(bad)
                    self.addCleanup(Path(f.name).unlink, missing_ok=True)
                    data = r.load_policy(f.name)
                    self.assertEqual(data["lead"][key], value)

    def test_a_misspelt_lead_key_is_rejected_not_silently_defaulted(self):
        """`pipline_effort = "medium"` must not load as the default high."""
        path = self._lead_policy_variant('pipline_effort = "medium"\n')
        with self.assertRaises(ValueError) as ctx:
            r.load_policy(path)
        self.assertIn(path, str(ctx.exception))
        self.assertIn("pipline_effort", str(ctx.exception))

    def test_a_lead_table_missing_a_key_is_rejected_naming_the_file(self):
        import tempfile
        src = (LEGACY_ROUTING).read_text()
        bad = src.replace('pipeline_model = "sonnet"\n', "")
        self.assertNotEqual(src, bad)
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
            f.write(bad)
        try:
            with self.assertRaises(ValueError) as ctx:
                r.load_policy(f.name)
            self.assertIn(f.name, str(ctx.exception))
            self.assertIn("[lead]", str(ctx.exception))
        finally:
            Path(f.name).unlink(missing_ok=True)


class TestQualityBand(unittest.TestCase):
    """[routing].quality_max_rank_gap (2026-10-18, plektra lead with djbclark's approval): quota
    never buys a much weaker pool into code or judgment."""

    # The live readings when `plan --kinds code` picked Gemini Flash (r40): every r11-r20 code
    # pool was under the 15% headroom floor, and Flash had 98% left.
    CASE: ClassVar[dict[str, Any]] = {"antigravity": {"remaining": 97.8},
            "opencode-go": {"remaining": 2.5},
            # Fresh age_s so measured_only Service.eligible() reaches pool_fits(..., min_headroom=15.0).
            "zai": {"remaining": 12.2, "age_s": 0},
            "cursor-auto": {"remaining": 0.0},
            "cursor": {"remaining": 11.2, "age_s": 0},
            # claude was not a code pool then (code added 2026-10-18 by the operator); drained
            # here so the case still isolates the band
            "codex": {"remaining": 0.0}, "claude": {"remaining": 0.0},
            "opencode-zen-free": {"remaining": 100.0}, "clinepass": {"remaining": 100.0},
            "devin": {"remaining": 100.0}, "alibaba": {"remaining": 100.0},
            "crush": {"remaining": 100.0}}

    @mock.patch.dict(os.environ, {"ROUTE_AGENT_OMP_READY": "0"})   # omp-ready: TestOmpReadyRoster
    def test_the_2026_10_18_case_queues_code_instead_of_routing_far_down(self):
        best = r.quality_best("code", list(r.discover(self.CASE)), quota=self.CASE)
        self.assertIsNotNone(best)
        c = r.route("code", quota=self.CASE)
        self.assertIsNone(c, c and f"{c.service.name} r{c.service.rank_for('code')}")
        why = r.unrouted_why("code", self.CASE)
        self.assertIn(f"{best.name} r{best.rank_for('code')}", why)
        self.assertIn("quality_max_rank_gap", why)

    @mock.patch.object(r, "paseo_providers", return_value={"pi"})
    def test_a_far_lower_ranked_pool_never_wins_on_headroom(self, _providers):
        """Even with every pool idle, nothing outside the band is chosen for code; and the
        moment an in-band pool has room again, it gets the slice."""
        gap = r.QUALITY_MAX_RANK_GAP["code"]
        services = list(r.discover(self.CASE))
        best = r.quality_best("code", services, quota=self.CASE)
        assert best is not None
        far = [s.name for s in services
               if s.eligible("code", any_headroom=True) and s.rank_for("code") - best.rank_for("code") > gap]
        self.assertTrue(far, "fixture should include pools outside the band")
        q = {**self.CASE, "antigravity-neon": {"remaining": 50.0, "age_s": 0}}
        c = r.route("code", quota=q)
        self.assertIsNotNone(c)
        self.assertNotIn(c.service.name, far)
        self.assertLessEqual(c.service.rank_for("code") - best.rank_for("code"), gap)

    def test_claude_codes_on_sonnet_never_fable(self):
        """Operator 2026-10-18: claude is a code pool; only Fable is not."""
        c = r.route("code", quota=dict(self.CASE, claude={"remaining": 61.0, "age_s": 1}))
        self.assertIsNotNone(c)
        self.assertEqual((c.service.name, c.model), ("claude", "sonnet --effort high"))
        self.assertNotIn("fable", c.model)

    def test_judgment_has_a_band_too(self):
        self.assertIn("judgment", r.QUALITY_MAX_RANK_GAP)

    def test_an_excluded_best_pool_moves_the_band(self):
        """A failed pool passed in `exclude` no longer anchors the band (the reroute path)."""
        services = list(r.discover(self.CASE))
        best = r.quality_best("code", services, quota=self.CASE)
        assert best is not None
        nxt = r.quality_best("code", services, {best.name}, quota=self.CASE)
        self.assertIsNotNone(nxt)
        self.assertNotEqual(nxt.name, best.name)

    @mock.patch.object(r, "paseo_providers", return_value={"pi"})
    def test_measured_only_cursor_and_zai_reach_pool_fits_headroom_floor(self, _providers):
        """Fresh age_s on CASE lets measured_only pools pass eligible() and hit pool_fits()."""
        cursor = r.BY_NAME["cursor"]
        zai = r.BY_NAME["zai"]
        self.assertTrue(cursor.eligible("code", self.CASE))
        self.assertFalse(r.pool_fits(cursor, "code", self.CASE["cursor"], min_headroom=15.0))
        self.assertIsNone(r.route("code", quota=self.CASE))
        # zai no longer carries a code rank; exercise its eligible kinds (bulk/mechanical/research).
        self.assertFalse(zai.eligible("code", self.CASE))
        for kind in ("bulk", "mechanical", "research"):
            self.assertTrue(zai.eligible(kind, self.CASE), kind)
            self.assertFalse(r.pool_fits(zai, kind, self.CASE["zai"], min_headroom=15.0), kind)
            self.assertIsNone(r.route(kind, quota=self.CASE), kind)
            c = r.route(kind, quota=dict(self.CASE, zai={"remaining": 50.0, "age_s": 0}))
            self.assertIsNotNone(c, kind)
            self.assertEqual(c.service.name, "zai", kind)

    def test_pi_dynamic_defaults_kinds_match_ade_toml_excluding_api_only_and_frontier(self):
        """/ade-task KINDS tracks agent="pi" kinds in config/ade.toml (excluding SDK-only api-only; never frontier)."""
        repo_root = Path(__file__).resolve().parent.parent
        ade_toml = tomllib.loads((repo_root / "config" / "ade.toml").read_text())
        pi_kinds = {
            kind
            for svc in ade_toml["service"]
            if svc.get("agent") == "pi" and not svc.get("retired", False)
            for kind in svc.get("good_at", {})
        }
        expected = {"code", "mechanical", "bulk", "research", "judgment"}
        self.assertNotIn("frontier", pi_kinds)
        self.assertIn("api-only", pi_kinds)
        self.assertEqual(pi_kinds - {"api-only"}, expected)

        ext_src = (repo_root / "pi-extensions" / "dynamic-defaults" / "index.mjs").read_text()
        match = re.search(r"const KINDS = new Set\(\[([^\]]+)\]\);", ext_src)
        self.assertIsNotNone(match, "KINDS set literal not found in pi-extensions/dynamic-defaults/index.mjs")
        assert match is not None
        parsed_kinds = set(json.loads(f"[{match.group(1)}]"))
        self.assertNotIn("frontier", parsed_kinds)
        self.assertNotIn("api-only", parsed_kinds)
        self.assertEqual(parsed_kinds, expected)


class TestAntigravityGeminiNeonAndCarbonOnly(unittest.TestCase):
    """2026-11-30: only Gemini 4 Neon and Gemini 4 Carbon remain in Antigravity Gemini pool routing."""

    @staticmethod
    def reading(left):
        return {"remaining": left, "age_s": 0, "windows": {"weekly": left}}

    def quota(self, **left):
        q = {s.name: self.reading(0.0) for s in r.SERVICES}
        q.update({name: self.reading(value) for name, value in left.items()})
        return q

    def test_only_neon_and_carbon_exist_for_antigravity(self):
        self.assertEqual({s.name for s in r.SERVICES if s.acp_agent == "antigravity"},
                         {"antigravity-neon", "antigravity-carbon", "antigravity-claude-gpt"})

    def test_neon_ranks_ahead_of_carbon_for_research(self):
        neon = r.BY_NAME["antigravity-neon"].rank_for("research")
        carbon = r.BY_NAME["antigravity-carbon"].rank_for("research")
        self.assertLess(neon, carbon)

    def test_neon_takes_research_over_carbon_and_exclude_pools_blocks_both(self):
        q = self.quota(**{"antigravity-neon": 100.0, "antigravity-carbon": 100.0})
        self.assertEqual(r.route("research", quota=q).service.name, "antigravity-neon")
        self.assertEqual(r.route("research", quota=q, exclude={"antigravity-neon"}).service.name, "antigravity-carbon")
        self.assertIsNone(r.route("research", quota=q, exclude_pools={"antigravity-neon"}))
        self.assertIsNone(r.route("research", quota=q, exclude_pools={"antigravity-carbon"}))


class TestLastResortKinds(unittest.TestCase):
    """`fallback_kinds`: a pool that may take a kind only when nothing else can (r5 A6).

    A weak rank cannot express this, because the winner is rank + headroom pressure + pace
    penalty when a routine pool has a weaker raw score than the last resort.
    """

    def drained(self, **over):
        return {**{s.name: {"remaining": 0.0} for s in r.SERVICES}, **over}

    def test_claude_is_declared_a_last_resort_for_bulk_and_mechanical(self):
        claude = next(s for s in r.SERVICES if s.name == "claude")
        self.assertEqual(set(claude.fallback_kinds), {"bulk", "mechanical"})
        # It is not a last resort for the kinds the weekly pool is kept for.
        for kind in ("judgment", "code", "research", "frontier"):
            self.assertNotIn(kind, claude.fallback_kinds)

    def test_a_penalised_but_usable_pool_still_beats_the_last_resort(self):
        q = self.drained(claude={"remaining": 100.0}, codex={"remaining": 30.0})
        claude = r.BY_NAME["claude"]
        codex = replace(r.BY_NAME["codex"], good_at={kind: claude.rank_for(kind)
                        for kind in ("bulk", "mechanical")})
        with mock.patch.object(r, "discover", return_value=[claude, codex]):
            for kind in ("bulk", "mechanical"):
                self.assertEqual(r.route(kind, quota=q).service.name, "codex")

    def test_the_last_resort_still_takes_the_slice_when_nothing_else_can(self):
        q = self.drained(claude={"remaining": 90.0, "age_s": 1})
        self.assertEqual(r.route("bulk", quota=q).service.name, "claude")
        self.assertEqual(r.route("mechanical", quota=q).service.name, "claude")

    def test_the_last_resort_does_not_leak_into_judgment_or_code(self):
        q = self.drained(claude={"remaining": 90.0, "age_s": 1})
        self.assertEqual(r.route("judgment", quota=q, role="keeper").service.name, "claude")


class TestCodexEverydayKinds(unittest.TestCase):
    """Operator 2026-10-25 (rebound to monthly subscription 2026-11-28): everyday kinds are gated on
    [routing].plenty_min of the Codex subscription headroom (`pool = ["codex", "default"]`, isolated
    from OpenAI API prepaid credits). astra stays frontier-only."""

    EVERYDAY = ("judgment", "code", "bulk", "mechanical", "research", "ui-automation")
    SUBSCRIPTION = ("bulk", "mechanical")

    def setUp(self):
        # The codex subscription policy lives in the repo's effective config (ade.toml);
        # TestRoutingPolicyToml reloads a legacy fixture and leaves it in place.
        r.reload_policy()

    def codex(self):
        return r.BY_NAME["codex"]

    def drained(self, **over):
        return {**{s.name: {"remaining": 0.0} for s in r.SERVICES}, **over}

    def test_eligible_at_high_headroom_only_for_the_everyday_kinds_profiled(self):
        q = {"codex": {"remaining": 100.0}}
        for kind in self.EVERYDAY:
            self.assertTrue(self.codex().eligible(kind, q), kind)
        for kind in ("github", "realtime-web", "writing"):    # codex is their backup since 2026-12-31
            self.assertTrue(self.codex().eligible(kind, q), kind)
        self.assertFalse(self.codex().eligible("api-only", q), "api-only")
        self.assertTrue(self.codex().eligible("frontier", q))

    def test_ineligible_below_the_constant_and_without_a_reading_but_frontier_stays(self):
        edge = r.PLENTY_MIN
        for kind in self.EVERYDAY:
            self.assertTrue(self.codex().eligible(kind, {"codex": {"remaining": edge}}), kind)
            self.assertFalse(self.codex().eligible(kind, {"codex": {"remaining": edge - 0.1}}), kind)
            self.assertFalse(self.codex().eligible(kind, {"codex": {"remaining": None}}), kind)
            self.assertFalse(self.codex().eligible(kind), kind)
        self.assertTrue(self.codex().eligible("frontier", {"codex": {"remaining": 1.0}}))
        self.assertFalse(self.codex().eligible("frontier"))      # a pool-scoped service needs a measured reading even for frontier

    def test_a_window_with_no_reading_fails_closed_for_the_gated_kinds(self):
        """A null window must not stand for headroom (adversary 7802361, A2): the reader keeps
        `remaining` = the tightest KNOWN window, and a null one keeps the plenty gate closed."""
        known = [{"label": "weekly", "pool_family": "default", "remaining_percent": 95.0}]
        unknown = [{"label": "weekly", "pool_family": "default", "remaining_percent": None}]
        whole = r._providers_from_accounts([{"provider": "codex", "vendor": "openai", "pool_id": "openai:codex", "windows": known}], 0.0)
        none = r._providers_from_accounts([{"provider": "codex", "vendor": "openai", "pool_id": "openai:codex", "windows": unknown}], 0.0)
        self.assertEqual(whole["codex"]["remaining"], 95.0)
        self.assertIsNone(none["codex"]["remaining"])
        for kind in self.EVERYDAY:
            self.assertTrue(self.codex().eligible(kind, whole), kind)
            self.assertFalse(self.codex().eligible(kind, none), kind)
        self.assertTrue(self.codex().eligible("code", {"codex": {"remaining": 95.0}}))   # no windows listed

    def test_only_codex_pools_have_a_plenty_gate(self):
        """The partial-reading rule lives in the plenty gate: only codex carries one."""
        self.assertEqual([s.name for s in r.SERVICES if s.plenty_kinds], ["codex"])

    def test_the_default_constant_is_a_fifth_of_the_window(self):
        self.assertEqual(r.PLENTY_MIN, 20.0)

    def test_route_never_hands_codex_an_everyday_slice_below_the_constant(self):
        low = self.drained(codex={"remaining": r.PLENTY_MIN - 1})
        for kind in self.EVERYDAY:
            c = r.route(kind, quota=low)          # an installed unprofiled agent may still take bulk
            self.assertNotEqual(c.service.name if c else None, "codex", kind)
        self.assertTrue(self.codex().eligible("code", self.drained(codex={"remaining": r.PLENTY_MIN})))
        self.assertTrue(self.codex().eligible("frontier", low))      # frontier stays codex's below the constant ...
        at_floor = self.drained(codex={"remaining": 60.0})            # ... but the planner hands it a slice only at the astra estimate floor
        self.assertEqual(r.route("frontier", quota=at_floor).service.name, "codex")
        mid = self.drained(codex={"remaining": 49.0})                 # a fixed 49, independent of the plenty gate (20 since 2026-11-13)
        self.assertIsNone(r.route("frontier", quota=mid))             # uncalibrated, 49% is below what dispatch will demand
        # Calibrated history can reduce the estimate below the everyday gate. Isolate that behavior
        # from the independent frontier2_min_left floor.
        for quota, pct in ((low, 10.0), (mid, 20.0)):
            state = Path(tempfile.mkdtemp(prefix="route-hist-"))
            (state / "task" / "jobs").mkdir(parents=True)
            for k in range(3):
                (state / "task" / "jobs" / f"s{k}.json").write_text(json.dumps(
                    {"agent": "codex", "model": "gpt-6-astra", "kind": "frontier", "effort": "high", "measured_usage_pct": pct}))
            r._FRONTIER_HISTORY_MEMO.clear()
            self.addCleanup(r._FRONTIER_HISTORY_MEMO.clear)
            with mock.patch.dict(os.environ, {"ROUTE_AGENT_CALIBRATED_FLOOR": "on", "SESSION_FINDER_STATE": str(state / "sf")}), \
                    mock.patch.object(r, "ACP_DISPATCH_STATE", state), \
                    mock.patch.object(r, "frontier_gate", return_value={**r.frontier_gate(), "frontier2_min_left": 15}):
                self.assertEqual(r.route("frontier", quota=quota).service.name, "codex", quota)

    def test_astra_is_frontier_only_in_the_profile(self):
        models = self.codex().models
        frontier = [str(m).lower() for m in r.POLICY["dispatch"]["frontier_models"]]
        self.assertEqual(models["frontier"], "gpt-*-astra --effort high")          # a family, resolved at plan time
        self.assertEqual(r.suggest_model(self.codex(), "frontier", {}), "gpt-6-astra --effort high")   # canned catalog
        for kind in self.EVERYDAY:
            self.assertFalse(any(tok in models[kind].lower() for tok in frontier), (kind, models[kind]))
        c = r.route("code", quota=self.drained(codex={"remaining": 100.0}))
        self.assertEqual((c.service.name, c.model), ("codex", "gpt-6.1-sol --effort medium"))
        c = r.route("mechanical", quota=self.drained(codex={"remaining": 100.0}))
        self.assertEqual((c.service.name, c.model), ("codex", "gpt-6-luna --effort low"))

    def test_codex_competes_on_rank_it_is_not_forced_first(self):
        # zai is off (retired) since 2026-12-31; un-retire it here to keep testing rank competition
        live = dataclasses.replace(r.BY_NAME["zai"], retired=False)
        q = self.drained(codex={"remaining": 80.0}, zai={"remaining": 100.0, "age_s": 0})
        with mock.patch.object(r, "paseo_providers", return_value={"pi", "codex"}), \
                mock.patch.object(r, "SERVICES", [live if s.name == "zai" else s for s in r.SERVICES]), \
                mock.patch.object(r, "BY_NAME", {**r.BY_NAME, "zai": live}):
            for kind in self.SUBSCRIPTION:
                self.assertEqual(r.route(kind, quota=q).service.name, "zai")
        q["antigravity-neon"] = {"remaining": 100.0}
        self.assertEqual(r.route("code", quota=q).service.name, "antigravity-neon")

    def test_everyday_wave_stops_at_the_subscription_floor(self):
        quota = self.drained(codex={"remaining": 39.0, "windows": {"5h": 39.0}})
        with mock.patch.object(r, "kind_rows", return_value=[]):
            rows = r.plan(["code"] * 4, quota=quota)
        self.assertEqual([choice.service.name if choice else None for _, choice in rows],
                         ["codex", "codex", None, None])

    def test_everyday_wave_does_not_infer_a_debit_from_frontier_config(self):
        quota = self.drained(codex={"remaining": 23.0})
        with mock.patch.object(r, "base_floors", return_value={"codex:frontier": 60.0}), \
                mock.patch.object(r, "kind_rows", return_value=[]):
            rows = r.plan(["code"] * 3, quota=quota)
        self.assertEqual([choice.service.name for _, choice in rows], ["codex"] * 3)

    def test_default_codex_wave_admits_seven_slices_from_eighty_percent(self):
        quota = self.drained(codex={"remaining": 80.0})
        with mock.patch.object(r, "kind_rows", return_value=[]):
            rows = r.plan(["code"] * 8, quota=quota)
        self.assertEqual([choice.service.name if choice else None for _, choice in rows],
                         ["codex"] * 7 + [None])

    def test_codex_plenty_min_boundary_matches_between_route_and_plan(self):
        # LOW-10: both route() and plan() admit at >= plenty_min ("at least") and refuse strictly below.
        for remaining, expected in (
            (r.PLENTY_MIN - 0.1, None),
            (r.PLENTY_MIN, "codex"),
            (r.PLENTY_MIN + 0.1, "codex"),
        ):
            with self.subTest(remaining=remaining):
                quota = self.drained(codex={"remaining": remaining})
                routed = r.route("code", quota=quota)
                planned = r.plan(["code"], quota=quota)
                self.assertEqual(routed.service.name if routed else None, expected)
                self.assertEqual(planned[0][1].service.name if planned[0][1] else None, expected)


    def test_policy_json_and_md_carry_the_constant_and_the_gated_kinds(self):
        pub = r.policy_public()
        self.assertEqual(pub["routing"]["plenty_min"], 20.0)
        row = next(s for s in pub["services"] if s["name"] == "codex")
        self.assertEqual(sorted(row["plenty_kinds"]), ["bulk", "code", "github", "judgment", "mechanical", "realtime-web",
                                                     "research", "ui-automation", "writing",
                                                     "writing-important"])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(r.main(["policy", "--md"]), 0)
        self.assertIn("| routing.plenty_min | 20 |", buf.getvalue())



class TestOmpReadyRoster(RestorableTransportPolicyCase):
    """With a working omp login (ROUTE_AGENT_OMP_READY=1) omp is a code/bulk pool. conftest pins the
    probe off so the suite does not depend on the host; these are the omp-ready counterparts of
    test_measured_idle_capacity_beats_unmeasured, test_no_room_comes_back_as_none_not_an_error and
    test_the_2026_10_18_case_queues_code_instead_of_routing_far_down (docs/queue.md item 6, 2026-10-20).
    Left out on purpose: omp ready with NO quota reading (the state this Mac was in). There an unmeasured
    omp outranks a measured pool in all three scenarios, which is the open follow-up carried from item 6,
    not behaviour to pin (adversary, 2026-10-20)."""

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(r, "paseo_providers", return_value={"pi", "claude", "codex", "cursor"}))

    def test_a_measured_full_anthropic_pool_beats_another_measured_idle_pool_for_bulk(self):
        q = {**{k: {"remaining": 0.0} for k in IDLE},
             "fresh-pool": {"remaining": 99.0}, "murky-pool": {},
             "anthropic": {"remaining": 100.0, "age_s": 0}}
        self.assertEqual(r.route("bulk", quota=q).service.name, "anthropic")
        # ...and a drained anthropic leaves the original ordering alone.
        q["anthropic"] = {"remaining": 0.0, "age_s": 0}
        self.assertEqual(r.route("bulk", quota=q, need_profile=False).service.name, "fresh-pool")

    def test_anthropic_is_the_room_when_every_other_code_pool_is_drained(self):
        drained = {k: {"remaining": 1.0} for k in IDLE}
        self.assertIsNone(r.plan(["code"], quota={**drained, "anthropic": {"remaining": 1.0, "age_s": 0}})[0][1])
        c = r.plan(["code"], quota={**drained, "anthropic": {"remaining": 100.0, "age_s": 0}})[0][1]
        self.assertIsNotNone(c)
        self.assertEqual(c.service.name, "anthropic")

    def test_anthropic_with_room_is_inside_the_2026_10_18_quality_band(self):
        """anthropic (code r13) is within quality_max_rank_gap of the band's best (r12), so with credits
        left the case no longer queues; with anthropic drained it still does."""
        case = TestQualityBand.CASE
        c = r.route("code", quota={**case, "anthropic": {"remaining": 100.0, "age_s": 0}})
        self.assertIsNotNone(c)
        self.assertEqual(c.service.name, "anthropic")
        self.assertIsNone(r.route("code", quota={**case, "anthropic": {"remaining": 1.0, "age_s": 0}}))
        self.assertIn("quality_max_rank_gap",
                      r.unrouted_why("code", {**case, "anthropic": {"remaining": 1.0, "age_s": 0}}))


class TestOmpCreditsTier(RestorableTransportPolicyCase):
    """Operator 2026-10-19 & 2026-12-19: `anthropic` (Pi Anthropic API backed by Claude Max monthly API
    credits, aiuse `omp`/`claude`) is a normal tier, no per-run approval: `api-only` work first,
    judgment/code/bulk so the grant is spent before it expires."""

    # Credits 100% left, expiring 16 days out of a 30-day grant (when pace is absent: a
    # reset date, no window_minutes, no pace). Relative to now: the router reads the clock.
    @property
    def EXPIRY(self):
        return (datetime.now(UTC) + timedelta(days=16)).isoformat()

    def quota(self, remaining=99.7, **over):
        q = {**IDLE, "anthropic": {"remaining": remaining, "age_s": 0, "resets_at": self.EXPIRY,
                                   "window_minutes": None, "pace_ratio": None}}
        q.update(over)
        return q

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(r, "paseo_providers", return_value={"pi", "claude", "codex", "cursor"}))

    def test_anthropic_is_no_longer_gated_anywhere(self):
        self.assertNotIn("anthropic", r.OPERATOR_GATED)
        self.assertNotIn("anthropic", r.POLICY["dispatch"]["operator_gated"])
        self.assertIn("hermes", r.POLICY["dispatch"]["operator_gated"])

    def test_anthropic_is_eligible_for_code_and_bulk_without_operator_approval(self):
        env = {k: v for k, v in os.environ.items() if k != "ACP_OPERATOR_APPROVED"}
        with mock.patch.dict(os.environ, env, clear=True):
            svc = r.BY_NAME["anthropic"]
            q = self.quota()
            self.assertTrue(svc.eligible("code", q))
            self.assertTrue(svc.eligible("bulk", q))
            self.assertTrue(svc.eligible("api-only", q))
            self.assertTrue(svc.eligible("judgment", q))     # adversary rounds, 2026-10-23
            self.assertFalse(svc.eligible("frontier", q))
            self.assertIn("anthropic", {s.name for s in r.discover(q)})

    def test_anthropic_takes_judgment_on_opus_when_claude_is_drained_and_never_frontier(self):
        """Adversary rounds go to anthropic (2026-10-23, Pi-accepted 2026-12-19): Opus 5.5 at high on
        the API credits. With claude drained it wins judgment; frontier never lands on anthropic."""
        drained = self.quota(claude={"remaining": 0.0})
        c = r.route("judgment", quota=drained)
        self.assertEqual(c.service.name, "anthropic")
        self.assertEqual(c.model, "anthropic/claude-opus-5-6 --effort medium")
        self.assertNotIn("anthropic", {s.name for s in r.SERVICES if s.eligible("frontier", any_headroom=True)})
        self.assertEqual(r.route("judgment", quota=self.quota(anthropic={"remaining": 0.0, "age_s": 0}), role="keeper").service.name, "claude")

    def test_api_only_is_a_kind_for_the_api_billing_pool(self):
        self.assertIn("api-only", r.KINDS)
        self.assertEqual([s.name for s in r.SERVICES if s.eligible("api-only", any_headroom=True)], ["anthropic"])
        c = r.route("api-only", quota=self.quota())
        self.assertIsNotNone(c)
        self.assertEqual(c.service.name, "anthropic")
        self.assertIn("claude", c.model)
        self.assertEqual(c.kind, "api-only")

    def test_api_only_ignores_the_acp_readiness_probe(self):
        """api-only is the caller's own API call, so a disabled Pi provider in Paseo does not block it."""
        with mock.patch.object(r, "paseo_providers", return_value={"claude", "codex"}):
            self.assertEqual(r.route("api-only", quota=self.quota()).service.name, "anthropic")

    def test_anthropic_gets_code_slices_so_the_credits_are_spent(self):
        # Every other code pool at its floor: anthropic, with the grant untouched, takes the slice.
        q = {name: {"remaining": 0.0} for name in IDLE}
        q["claude"] = {"remaining": 10.0}
        q = self.quota(**{k: v for k, v in q.items()})
        c = r.route("code", quota=q)
        self.assertEqual(c.service.name, "anthropic")
        self.assertEqual(c.model, "anthropic/claude-sonnet-5-6 --effort high")

    def test_unspent_grant_far_ahead_of_an_even_spend_earns_the_burn_bonus(self):
        # 16 days of 30 left means an even spend leaves 53.3%; 99.7% is about 46 points ahead.
        waste = r.grant_waste(99.7, self.EXPIRY, 30)
        self.assertAlmostEqual(waste, 99.7 - 100 * 16 / 30, delta=1.0)
        c = r.route("code", quota=self.quota())
        self.assertEqual(c.service.name, "anthropic")
        self.assertIn("burn before reset", c.why)

    def test_grant_waste_is_zero_when_spending_on_schedule_and_none_when_unknown(self):
        soon = (datetime.now(UTC) + timedelta(days=3)).isoformat()
        self.assertAlmostEqual(r.grant_waste(10.0, soon, 30), 0.0, places=3)  # 3/30 left, holds 10%: on schedule
        self.assertGreater(r.grant_waste(60.0, soon, 30), 30.0)    # late in the month, far from spent
        self.assertIsNone(r.grant_waste(None, soon, 30))
        self.assertIsNone(r.grant_waste(50.0, None, 30))
        self.assertIsNone(r.grant_waste(50.0, soon, 0))

    def test_late_month_unspent_credits_win_code_over_a_healthy_pool(self):
        soon = (datetime.now(UTC) + timedelta(days=3)).isoformat()
        q = self.quota(anthropic={"remaining": 90.0, "age_s": 0, "resets_at": soon,
                                  "window_minutes": None, "pace_ratio": None})
        q["claude"] = {"remaining": 60.0}
        c = r.route("code", quota=q)
        self.assertEqual(c.service.name, "anthropic")
        self.assertIn("burn before reset", c.why)

    def test_not_ready_pi_skips_anthropic_for_dispatch_kinds_but_not_for_api_only(self):
        with mock.patch.object(r, "paseo_providers", return_value={"claude", "codex"}):
            for kind in ("code", "bulk"):
                c = r.route(kind, quota=self.quota())
                self.assertNotEqual(c.service.name if c else None, "anthropic", kind)

    def test_anthropic_measured_only_refuses_ageless_and_approval_required_readings(self):
        """Pins M4 (`measured_only = true`): a reading without age_s or with requires_operator_approval
        must not route `api-only` or `code` to `anthropic`."""
        drained = {name: {"remaining": 0.0} for name in IDLE}
        for bad in ({"remaining": 99.0},
                    {"remaining": 99.0, "age_s": 0, "requires_operator_approval": True}):
            q = {**drained, "anthropic": bad}
            for kind in ("api-only", "code"):
                c = r.route(kind, quota=q)
                self.assertNotEqual(c.service.name if c else None, "anthropic", (bad, kind))

    def test_readiness_probe_reads_only_an_enabled_anthropic_login(self):
        import sqlite3
        import tempfile
        env = {k: v for k, v in os.environ.items() if k != "ROUTE_AGENT_OMP_READY"}
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, env, clear=True):
            os.environ["PI_CODING_AGENT_DIR"] = d
            self.assertFalse(r.omp_anthropic_ready())            # no agent.db
            con = sqlite3.connect(Path(d) / "agent.db")
            con.execute("create table auth_credentials (id integer primary key, provider text,"
                        " disabled_cause text)")
            con.execute("insert into auth_credentials(provider, disabled_cause) values"
                        " ('anthropic', 'oauth refresh failed')")
            con.commit()
            self.assertFalse(r.omp_anthropic_ready())            # disabled
            con.execute("insert into auth_credentials(provider, disabled_cause) values"
                        " ('anthropic', null)")
            con.commit()
            con.close()
            self.assertTrue(r.omp_anthropic_ready())


class TestQuotaFromAiuseAvailable(unittest.TestCase):
    """Pool state comes from `aiuse --available --json`, not the snapshot file (2026-10-20)."""

    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        r._reset_aiuse_cache()
        self.addCleanup(r._reset_aiuse_cache)
        now = datetime.now(UTC)
        self.accounts = [
            {"provider": "codex", "age_seconds": 30,
             "windows": [{"label": "weekly", "remaining_percent": 60.0, "pool_family": "default",
                          "headroom_percent": 60.0, "state": "ok"}]},
            {"provider": "omp", "age_seconds": 30, "windows": [
                {"label": "omp credits", "pool_family": "claude", "remaining_percent": 2.0, "headroom_percent": 2.0,
                 "state": "tight", "resets_at": (now + timedelta(days=19)).isoformat()}]},
        ]

    def payload(self, rows, **extra):
        return {"schema_version": "1.3", "age_seconds": 20.0, "fresh": True,
                "available": rows, **extra}

    def write(self, name, obj):
        path = self.tmp / name
        path.write_text(obj if isinstance(obj, str) else r.json.dumps(obj))
        return path

    def load(self, env):
        import io
        env = {"ROUTE_AGENT_OMP_READY": "0", **env}
        clean = {k: v for k, v in os.environ.items()
                 if k not in ("AIUSE_SNAPSHOT", "ROUTE_AGENT_AIUSE_JSON", "ROUTE_AGENT_AIUSE",
                              "ROUTE_AGENT_AIUSE_BIN", "PASEO_HOME")}
        with mock.patch.dict(os.environ, {**clean, **env}, clear=True), \
                mock.patch.object(r, "_read_snapshot_file",
                                  return_value=(self.accounts, 60.0)), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            quota, age = r.load_snapshot()
        return quota, age, err.getvalue()

    def test_override_row_wins_over_the_snapshot_file(self):
        # the file says anthropic (omp/claude) is nearly empty; aiuse's read-time override says 80% left,
        # and 3.8-only fields (expires_at, burn_before_reset, source) are tolerated
        row = {"provider": "omp", "pool_family": "claude", "age_seconds": 5, "expires_at": "2026-11-08T00:00:00Z",
               "burn_before_reset": True, "source": "override",
               "windows": [{"label": "omp credits", "pool_family": "claude", "remaining_percent": 80.0,
                            "headroom_percent": 80.0, "state": "ok", "source": "override",
                            "resets_at": "2026-11-08T00:00:00+00:00"}]}
        path = self.write("a.json", self.payload([row]))
        quota, age, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(quota["anthropic"]["remaining"], 80.0)
        self.assertEqual(r.QuotaSource.kind, "canned")
        self.assertEqual(age, 20.0)
        self.assertIsNone(r.quota_source_info()["fallback_reason"])

    def test_row_without_3_8_fields_still_loads(self):
        row = {"provider": "omp", "pool_family": "claude",
               "windows": [{"label": "omp credits", "pool_family": "claude", "headroom_percent": 55.0}]}
        path = self.write("a.json", self.payload([row]))
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(quota["anthropic"]["remaining"], 55.0)

    def test_pool_missing_from_available_reads_exhausted_not_unknown(self):
        path = self.write("a.json", self.payload([]))
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(quota["codex"]["remaining"], 0.0)
        self.assertEqual(quota["anthropic"]["remaining"], 0.0)

    def test_reading_expired_row_is_unknown(self):
        row = {"provider": "omp", "pool_family": "claude", "age_seconds": 5, "reading_expired": True,
               "windows": [{"label": "omp credits", "pool_family": "claude", "remaining_percent": 90.0,
                            "headroom_percent": 90.0, "state": "ok"}]}
        path = self.write("a.json", self.payload([row]))
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertIsNone(quota["anthropic"]["remaining"])

    def test_missing_aiuse_falls_back_to_the_file_and_says_so(self):
        with mock.patch.object(r.shutil, "which", return_value=None):
            quota, _age, err = self.load({})
        self.assertEqual(quota["codex"]["remaining"], 60.0)
        self.assertEqual(r.QuotaSource.kind, "snapshot")
        self.assertIn("aiuse not on PATH", r.quota_source_info()["fallback_reason"])
        self.assertIn("aiuse not on PATH", err)

    def test_malformed_json_falls_back(self):
        path = self.write("bad.json", "not json {")
        quota, _, err = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(quota["codex"]["remaining"], 60.0)
        self.assertIn("malformed JSON", r.quota_source_info()["fallback_reason"])
        self.assertIn("malformed JSON", err)

    def test_payload_without_available_array_falls_back(self):
        path = self.write("odd.json", {"schema_version": "1.3"})
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(quota["codex"]["remaining"], 60.0)
        self.assertEqual(r.QuotaSource.kind, "snapshot")

    def fake_aiuse(self, body, rc):
        script = self.tmp / "aiuse"
        script.write_text(f"#!/bin/sh\ncat <<'EOF'\n{body}\nEOF\nexit {rc}\n")
        script.chmod(0o755)
        return str(script)

    def test_subprocess_path_runs_argv_and_accepts_exit_3(self):
        body = r.json.dumps(self.payload([]))
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_BIN": self.fake_aiuse(body, 3)})
        self.assertEqual(r.QuotaSource.kind, "aiuse")
        self.assertEqual(quota["codex"]["remaining"], 0.0)

    def test_failing_aiuse_falls_back(self):
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_BIN": self.fake_aiuse("boom", 1)})
        self.assertEqual(r.QuotaSource.kind, "snapshot")
        self.assertIn("exited 1", r.quota_source_info()["fallback_reason"])
        self.assertEqual(quota["codex"]["remaining"], 60.0)

    def test_pinned_snapshot_never_spawns_aiuse(self):
        with mock.patch.object(r.subprocess, "run") as run:
            self.load({"AIUSE_SNAPSHOT": str(self.tmp / "x.json")})
        run.assert_not_called()
        self.assertEqual(r.QuotaSource.kind, "snapshot")

    # -- hardening (adversary review 2026-10-20) --------------------------------

    def rows_payload(self, rows, **extra):
        return self.write("rows.json", self.payload(rows, **extra))

    def test_aiuse_off_never_spawns(self):
        marker = self.tmp / "spawned"
        script = self.tmp / "aiuse"
        script.write_text(f"#!/bin/sh\ntouch {shlex.quote(str(marker))}\necho '{{}}'\n")
        script.chmod(0o755)
        import io
        with mock.patch.dict(os.environ, {"ROUTE_AGENT_AIUSE": "off",
                                          "ROUTE_AGENT_AIUSE_BIN": str(script)}), \
                mock.patch.object(r, "_read_snapshot_file", return_value=([], None)), \
                contextlib.redirect_stderr(io.StringIO()):
            os.environ.pop("AIUSE_SNAPSHOT", None)
            os.environ.pop("ROUTE_AGENT_AIUSE_JSON", None)
            r.load_snapshot()
        self.assertFalse(marker.exists())

    def test_unparseable_shapes_fall_back_to_the_file(self):
        good_w = {"label": "w", "headroom_percent": 50.0}
        shapes = {
            "windows non-dict": [{"provider": "codex", "pool_family": "default", "windows": [5]}],
            "windows object": [{"provider": "codex", "pool_family": "default", "windows": {"a": 1}}],
            "provider list": [{"provider": ["codex"], "windows": [good_w]}],
        }
        for name, rows in shapes.items():
            with self.subTest(name):
                path = self.rows_payload(rows)
                quota, _, _err = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
                self.assertEqual(r.QuotaSource.kind, "snapshot")
                self.assertRegex(r.quota_source_info()["fallback_reason"], "unparseable rows|invalid row")
                self.assertEqual(quota["codex"]["remaining"], 60.0)

    def test_non_numeric_percentage_reads_unknown_not_a_crash(self):
        row = {"provider": "codex", "pool_family": "default", "windows": [{"label": "w", "headroom_percent": "lots",
                                                 "remaining_percent": "plenty"}]}
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(self.rows_payload([row]))})
        self.assertIsNone(quota["codex"]["remaining"])

    def test_invalid_utf8_falls_back(self):
        bad = self.tmp / "bad.json"
        bad.write_bytes(b'{"available": [], "x": "\xff\xfe"}')
        _quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(bad)})
        self.assertEqual(r.QuotaSource.kind, "snapshot")
        self.assertIn("malformed JSON", r.quota_source_info()["fallback_reason"])
        script = self.tmp / "aiuse"
        script.write_bytes(b"#!/bin/sh\nprintf '{\"available\": [], \"x\": \"\\377\"}'\n")
        script.chmod(0o755)
        self.load({"ROUTE_AGENT_AIUSE_BIN": str(script)})
        self.assertEqual(r.QuotaSource.kind, "snapshot")

    def test_non_finite_percentages_never_read_as_headroom(self):
        for bad in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(bad):
                body = ('{"age_seconds": 5, "available": [{"provider": "grok", "windows": '
                        f'[{{"label": "premium", "headroom_percent": {bad}}}]}}]}}')
                path = self.write("nan.json", body)
                quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
                self.assertIsNone(quota["grok"]["remaining"])
                for kind in r.KINDS:
                    choice = r.route(kind, quota={**IDLE, **quota})
                    if choice and choice.service.name == "grok":
                        self.assertIsNone(choice.remaining, kind)   # unmeasured, never NaN read as headroom

    def test_percentages_are_clamped(self):
        row = {"provider": "codex", "pool_family": "default", "windows": [{"label": "w", "pool_family": "default", "headroom_percent": 250}]}
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(self.rows_payload([row]))})
        self.assertEqual(quota["codex"]["remaining"], 100.0)

    def test_unknown_or_nonfinite_age_does_not_zero_absent_pools_and_rows_are_stale(self):
        row = {"provider": "omp", "pool_family": "claude",
               "windows": [{"label": "c", "pool_family": "claude", "headroom_percent": 70.0}]}
        for name, extra in (("nan", {"age_seconds": float("nan")}),
                            ("none", {"age_seconds": None}),
                            ("negative", {"age_seconds": -5})):
            with self.subTest(name):
                payload = {"available": [row], **extra}
                path = self.write("age.json", r.json.dumps(payload))
                quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
                self.assertEqual(quota["codex"]["remaining"], 60.0)   # not zeroed
                self.assertIsNone(quota["anthropic"]["remaining"])     # stale row

    def test_stale_payload_does_not_zero_absent_pools(self):
        path = self.write("old.json", self.payload([], age_seconds=r.STALE_SOFT + 100))
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(quota["codex"]["remaining"], 60.0)

    def test_canned_is_labelled_and_logged_and_beats_off_and_pin(self):
        path = self.write("a.json", self.payload([]))
        quota, _, err = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path),
                                   "ROUTE_AGENT_AIUSE": "off",
                                   "AIUSE_SNAPSHOT": str(self.tmp / "pin.json")})
        self.assertEqual(r.QuotaSource.kind, "canned")
        self.assertIn("canned", err)
        self.assertEqual(quota["codex"]["remaining"], 0.0)

    def test_subprocess_with_valid_rows(self):
        body = r.json.dumps(self.payload([{"provider": "omp", "pool_family": "claude", "windows": [
            {"label": "c", "pool_family": "claude", "headroom_percent": 42.0, "state": "ok"}]}]))
        quota, _age, _ = self.load({"ROUTE_AGENT_AIUSE_BIN": self.fake_aiuse(body, 0)})
        self.assertEqual(r.QuotaSource.kind, "aiuse")
        self.assertEqual(quota["anthropic"]["remaining"], 42.0)
        self.assertEqual(quota["codex"]["remaining"], 0.0)

    def test_timeout_falls_back_quickly(self):
        import time as _t
        script = self.tmp / "aiuse"
        script.write_text("#!/bin/sh\nexec sleep 5\n")
        script.chmod(0o755)
        t0 = _t.monotonic()
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_BIN": str(script),
                                 "ROUTE_AGENT_AIUSE_TIMEOUT": "0.5"})
        self.assertLess(_t.monotonic() - t0, 4.0)
        self.assertIn("timed out", r.quota_source_info()["fallback_reason"])
        self.assertEqual(quota["codex"]["remaining"], 60.0)

    def test_timeout_env_is_clamped(self):
        for bad in ("inf", "nan", "0", "-3", "999", "x"):
            with self.subTest(bad), mock.patch.dict(os.environ, {"ROUTE_AGENT_AIUSE_TIMEOUT": bad}):
                self.assertEqual(r._aiuse_timeout(), 20.0)
        with mock.patch.dict(os.environ, {"ROUTE_AGENT_AIUSE_TIMEOUT": "7"}):
            self.assertEqual(r._aiuse_timeout(), 7.0)

    def test_spawn_is_memoised_only_within_the_ttl(self):
        body = r.json.dumps(self.payload([]))
        exe = self.fake_aiuse(body, 0)
        clock = [1000.0]
        with mock.patch.object(r.time, "monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(r.subprocess, "run", wraps=r.subprocess.run) as run:
            self.load({"ROUTE_AGENT_AIUSE_BIN": exe})
            clock[0] += r.AIUSE_MEMO_TTL - 1
            self.load({"ROUTE_AGENT_AIUSE_BIN": exe})
            self.assertEqual(run.call_count, 1)
            clock[0] += 2
            self.load({"ROUTE_AGENT_AIUSE_BIN": exe})
            self.assertEqual(run.call_count, 2)

    def counting_aiuse(self):
        counter = self.tmp / "count"
        counter.write_text("0")
        script = self.tmp / "aiuse"
        script.write_text(
            "#!/bin/sh\n"
            f"n=$(cat {shlex.quote(str(counter))}); n=$((n+1)); echo $n > {shlex.quote(str(counter))}\n"
            "cat <<EOF\n"
            '{"age_seconds": 5, "available": [{"provider": "omp", "pool_family": "claude", "age_seconds": 5, "windows": '
            '[{"label": "c", "pool_family": "claude", "headroom_percent": $((n*10))}]}]}\n'
            "EOF\n")
        script.chmod(0o755)
        return str(script)

    def test_changing_reading_is_new_after_the_ttl_and_aged_within_it(self):
        exe = self.counting_aiuse()
        clock = [1000.0]
        with mock.patch.object(r.time, "monotonic", side_effect=lambda: clock[0]):
            q1, age1, _ = self.load({"ROUTE_AGENT_AIUSE_BIN": exe})
            self.assertEqual(q1["anthropic"]["remaining"], 10.0)
            self.assertEqual(age1, 5.0)
            clock[0] += 20
            q2, age2, _ = self.load({"ROUTE_AGENT_AIUSE_BIN": exe})
            self.assertEqual(q2["anthropic"]["remaining"], 10.0)      # the old reading ...
            self.assertEqual(age2, 25.0)                         # ... aged by the elapsed time
            clock[0] += 20
            q3, age3, _ = self.load({"ROUTE_AGENT_AIUSE_BIN": exe})
            self.assertEqual(q3["anthropic"]["remaining"], 20.0)      # a fresh spawn
            self.assertEqual(age3, 5.0)

    def test_cached_reading_goes_stale_as_it_ages(self):
        r._AIUSE_MEMO.clear()
        cached = {"age_seconds": r.STALE_SOFT - 5, "available": [
            {"provider": "omp", "age_seconds": r.STALE_SOFT - 5,
             "windows": [{"label": "c", "headroom_percent": 70.0}]}]}
        aged, _ = r._aged_copy((cached, "x"), 10)
        self.assertEqual(aged["available"][0]["age_seconds"], r.STALE_SOFT + 5)
        self.assertEqual(cached["available"][0]["age_seconds"], r.STALE_SOFT - 5)  # untouched

    def test_failures_are_memoised_no_longer_than_the_ttl(self):
        clock = [1000.0]
        exe = self.fake_aiuse("boom", 1)
        with mock.patch.object(r.time, "monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(r.subprocess, "run", wraps=r.subprocess.run) as run:
            self.load({"ROUTE_AGENT_AIUSE_BIN": exe})
            self.load({"ROUTE_AGENT_AIUSE_BIN": exe})
            self.assertEqual(run.call_count, 1)
            clock[0] += r.AIUSE_MEMO_TTL + 1
            self.load({"ROUTE_AGENT_AIUSE_BIN": exe})
            self.assertEqual(run.call_count, 2)

    # -- the available-row contract: top-level fields, windows[] optional (Codex P1) ----------

    FAILOVER_FIXTURE_ROWS: ClassVar[list[dict[str, Any]]] = [   # tests/test_failover.py AIUSE, no windows[]; age added (see below)
        {"provider": "opencode-go", "pool_family": None, "usable_now": True,
         "headroom_percent": 8.0},
        {"provider": "claude", "pool_family": "default", "usable_now": True,
         "headroom_percent": 20.0},
        {"provider": "claude", "pool_family": "fable", "usable_now": True,
         "headroom_percent": 2.5},
        {"provider": "cursor", "pool_family": "third_party", "usable_now": True,
         "headroom_percent": 16.0},
        {"provider": "cursor", "pool_family": "auto", "usable_now": False,
         "headroom_percent": 0},
    ]

    def test_foreign_family_windows_never_create_or_loosen_another_pool(self):
        exhausted = {"state": "exhausted", "headroom_percent": 0.0}
        self.accounts = [
            {"provider": "cursor", "age_seconds": 30, "windows": [
                {"label": "auto", "pool_family": "auto", **exhausted},
                {"label": "tp", "pool_family": "third_party", "headroom_percent": 50.0}]},
        ]
        rows = [
            {"provider": "cursor", "pool_family": "third_party", "usable_now": True,
             "headroom_percent": 50.0, "windows": [
                 {"label": "tp", "pool_family": "third_party", "headroom_percent": 50.0},
                 {"label": "auto", "pool_family": "auto", "headroom_percent": 63.5}]},
        ]
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(self.rows_payload(rows))})
        self.assertEqual(quota["cursor-auto"]["remaining"], 0.0)   # the auto window inside the third_party row does not loosen it
        self.assertEqual(quota["cursor"]["remaining"], 50.0)

    def test_foreign_window_may_tighten_an_existing_pool(self):
        rows = [
            {"provider": "cursor", "pool_family": "third_party", "usable_now": True,
             "headroom_percent": 80.0, "windows": [
                 {"label": "auto", "pool_family": "auto", "headroom_percent": 10.0}]},
            {"provider": "cursor", "pool_family": "auto", "usable_now": True,
             "headroom_percent": 60.0},
        ]
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(self.rows_payload(rows))})
        self.assertEqual(quota["cursor-auto"]["remaining"], 10.0)

    def test_rows_without_windows_follow_the_contract_fields(self):
        # a payload with no age at all reads stale by design, so the fixture carries one
        path = self.rows_payload(self.FAILOVER_FIXTURE_ROWS)
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(quota["claude"]["remaining"], 20.0)
        self.assertEqual(quota["claude"]["sublimits"], {"fable": 2.5})
        self.assertEqual(quota["opencode-go"]["remaining"], 8.0)
        self.assertEqual(quota["cursor"]["remaining"], 16.0)
        self.assertEqual(quota["cursor-auto"]["remaining"], 0.0)

    def test_plan_refuses_the_pools_under_min_headroom(self):
        path = self.rows_payload(self.FAILOVER_FIXTURE_ROWS)
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        quota = {**{k: v for k, v in quota.items()}}
        for kind in ("code", "bulk"):
            choice = r.route(kind, quota=quota, min_headroom=25)
            for refused in ("claude", "opencode-go", "cursor", "cursor-auto"):
                self.assertFalse(choice and choice.service.name == refused, (kind, refused))

    def test_row_with_windows_keeps_detail_and_the_tighter_remaining(self):
        row = {"provider": "codex", "pool_family": "default", "usable_now": True, "headroom_percent": 40.0,
               "binding_window": "weekly",
               "windows": [{"label": "5-hour", "pool_family": "default", "headroom_percent": 55.0, "pace_ratio": 0.5,
                            "resets_at": "2026-10-25T00:00:00+00:00", "window_minutes": 300},
                           {"label": "weekly", "pool_family": "default", "headroom_percent": 40.0}]}
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(self.rows_payload([row]))})
        self.assertEqual(quota["codex"]["remaining"], 40.0)
        self.assertEqual(quota["codex"]["windows"], {"weekly": 40.0, "5-hour": 55.0})
        # windows tighter than the top-level field tighten, never loosen
        row2 = dict(row, headroom_percent=90.0)
        quota2, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(self.rows_payload([row2]))})
        self.assertEqual(quota2["codex"]["remaining"], 40.0)

    def test_usable_now_false_reads_zero_whatever_the_headroom(self):
        row = {"provider": "codex", "pool_family": "default", "usable_now": False, "headroom_percent": 60.0}
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(self.rows_payload([row]))})
        self.assertEqual(quota["codex"]["remaining"], 0.0)

    def test_row_carries_binding_window_and_operator_gate(self):
        row = {"provider": "omp", "pool_family": "claude", "usable_now": True, "headroom_percent": 33.0,
               "binding_window": "omp credits", "available_at": None,
               "requires_operator_approval": True}
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(self.rows_payload([row]))})
        self.assertEqual(quota["anthropic"]["remaining"], 33.0)
        self.assertEqual(quota["anthropic"]["binding_window"], "omp credits")
        self.assertTrue(quota["anthropic"]["requires_operator_approval"])

    def test_paseo_familyless_omp_opencode_go_report_does_not_poison_anthropic_credits(self):
        """Regression (2026-12-19): Paseo's `sourceId: omp`, `id: omp:opencode-go.<hash>` report carries
        OpenCode Go windows with no pool_family. Because `anthropic` claims `pool = ["omp", "claude"]`,
        only aiuse's `omp/claude` grant funds `anthropic` and Paseo's familyless `omp` row is ignored."""
        aiuse_row = {
            "provider": "omp", "vendor": "anthropic", "pool_id": "anthropic:claude_api",
            "pool_family": "claude", "usable_now": True, "headroom_percent": 99.3, "age_seconds": 7.0,
            "windows": [{"label": "credits", "pool_family": "claude", "remaining_percent": 99.3,
                         "headroom_percent": 99.3, "resets_at": "2027-01-08T00:00:00+00:00",
                         "window_minutes": 43800, "pace_ratio": 0.02}],
        }
        paseo_rows = [
            {
                "sourceId": "omp",
                "id": "omp:opencode-go.00000000000000000000000000000000",
                "fetchedAt": datetime.now(UTC).isoformat(),
                "report": {
                    "status": "available",
                    "windows": [{"id": "rolling-5h", "label": "5 Hour limit", "remainingPct": 20}],
                    "balances": [],
                },
            },
            {
                "sourceId": "anthropic",
                "id": "anthropic:foreign",
                "fetchedAt": datetime.now(UTC).isoformat(),
                "report": {
                    "status": "available",
                    "windows": [{"id": "foreign", "label": "foreign", "remainingPct": 90}],
                    "balances": [],
                },
            },
        ]
        paseo_file = self.write("paseo-usage.json", paseo_rows)
        quota, _, _ = self.load({
            "ROUTE_AGENT_AIUSE_JSON": str(self.rows_payload([aiuse_row])),
            "ROUTE_AGENT_PASEO_USAGE_JSON": str(paseo_file),
        })
        self.assertEqual(quota["anthropic"]["remaining"], 99.3)
        self.assertNotIn("5 Hour limit", quota["anthropic"]["windows"])
        self.assertNotIn("foreign", quota["anthropic"]["windows"])
        self.assertNotIn("omp", quota)

    def test_live_aiuse_matches_the_file_read(self):
        # opt-in: spawns the host's real aiuse and reads ~/.cache/aiuse (conftest keeps the
        # suite off both), and an hourly refresh between the two reads can differ
        if os.environ.get("ROUTE_AGENT_LIVE_TESTS") != "1":
            self.skipTest("set ROUTE_AGENT_LIVE_TESTS=1 to compare against the live aiuse")
        import shutil as _sh
        import subprocess as _sp
        exe = _sh.which("aiuse")
        snap = Path.home() / ".cache/aiuse/snapshots/latest.json"
        if not exe or not snap.is_file():
            self.skipTest("no live aiuse on this host")
        proc = _sp.run([exe, "--available", "--json"], capture_output=True, timeout=30, check=False)
        if proc.returncode not in (0, 3):
            self.skipTest("aiuse --available failed")
        live = self.tmp / "live.json"
        live.write_bytes(proc.stdout)
        payload = r.json.loads(proc.stdout)
        in_payload = {r.pool_service(row["provider"], row.get("pool_family"))
                      for row in payload.get("available", [])}
        noted = {n.get("provider") for n in payload.get("agent_notes") or []}
        got, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(live)})
        want, _ = self.fileonly(snap)
        for key, info in want.items():
            if key in in_payload and key not in noted and got[key].get("remaining") is not None \
                    and info.get("remaining") is not None:
                self.assertAlmostEqual(got[key]["remaining"], info["remaining"], delta=3.0,
                                       msg=key)

    # -- adversary round 4 ------------------------------------------------------------------

    def test_fable_cap_merges_to_the_tighter_in_either_order(self):
        fable = {"provider": "claude", "pool_family": "fable", "usable_now": True,
                 "headroom_percent": 2.0}
        default = {"provider": "claude", "pool_family": "default", "usable_now": True,
                   "headroom_percent": 30.0, "windows": [
                       {"label": "w", "pool_family": "default", "headroom_percent": 30.0},
                       {"label": "fable", "pool_family": "fable",
                        "quota_scope": "model_sublimit", "max_share_of_parent_percent": 50,
                        "headroom_percent": 45.0}]}
        for rows in ([fable, default], [default, fable]):
            quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(self.rows_payload(rows))})
            self.assertEqual(quota["claude"]["sublimits"], {"fable": 2.0})
            self.assertEqual(quota["claude"]["remaining"], 30.0)

    def test_stale_row_with_an_exhausted_window_reads_zero(self):
        row = {"provider": "codex", "pool_family": "default", "age_seconds": r.STALE_SOFT + 100, "windows": [
            {"label": "w", "pool_family": "default", "state": "exhausted", "headroom_percent": 0.0}]}
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(self.rows_payload([row]))})
        self.assertEqual(quota["codex"]["remaining"], 0.0)

    def test_non_true_usable_now_reads_zero(self):
        for val in ("false", 0, None, "no"):
            with self.subTest(val):
                row = {"provider": "codex", "pool_family": "default", "usable_now": val, "headroom_percent": 60.0}
                quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON":
                                         str(self.rows_payload([row]))})
                self.assertEqual(quota["codex"]["remaining"], 0.0)

    # -- Codex P2: excluded[] ------------------------------------------------------------

    def test_excluded_pool_without_a_snapshot_row_reads_zero_and_is_never_routed(self):
        path = self.rows_payload([self.GOOD_ROW], excluded=[
            {"provider": "grok", "pool_family": None, "reason": "operator"}])
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(quota["grok"]["remaining"], 0.0)
        self.assertTrue(quota["grok"]["excluded"])
        for kind in r.KINDS:
            choice = r.route(kind, quota={**IDLE, **quota})
            self.assertFalse(choice and choice.service.name == "grok", kind)

    def test_excluded_pool_with_a_snapshot_row_reads_zero(self):
        path = self.rows_payload([{"provider": "codex", "pool_family": "default", "usable_now": True,
                                   "headroom_percent": 60.0}],
                                 excluded=[{"provider": "codex", "pool_family": "default"}])
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(quota["codex"]["remaining"], 0.0)

    def test_excluded_sublimit_family_caps_only_that_model(self):
        path = self.rows_payload(
            [{"provider": "claude", "pool_family": "default", "usable_now": True,
              "headroom_percent": 30.0}],
            excluded=[{"provider": "claude", "pool_family": "fable"}])
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(quota["claude"]["remaining"], 30.0)
        self.assertEqual(quota["claude"]["sublimits"]["fable"], 0.0)

    def test_invalid_excluded_rows_are_ignored_not_a_fallback(self):
        path = self.rows_payload([self.GOOD_ROW], excluded=[
            "junk", {"provider": 3}, {"provider": ""}, {"provider": "grok", "pool_family": 7}])
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(r.QuotaSource.kind, "canned")
        self.assertEqual(quota["anthropic"]["remaining"], 70.0)
        self.assertNotIn("grok", quota)

    def test_excluded_is_not_consulted_on_the_file_fallback(self):
        path = self.rows_payload(["junk"], excluded=[{"provider": "grok"}])
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(r.QuotaSource.kind, "snapshot")
        self.assertNotIn("grok", quota)

    def test_excluded_is_not_applied_from_a_stale_payload(self):
        path = self.rows_payload([], excluded=[{"provider": "grok"}], fresh=False)
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertNotIn("grok", quota)

    def test_windowless_headroom_is_rounded_like_the_windowed_form(self):
        row = {"provider": "codex", "pool_family": "default", "usable_now": True, "headroom_percent": 5.345454545}
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(self.rows_payload([row]))})
        self.assertEqual(quota["codex"]["remaining"], 5.3)

    def fileonly(self, snap):
        import io
        clean = {k: v for k, v in os.environ.items()
                 if k not in ("ROUTE_AGENT_AIUSE_JSON", "ROUTE_AGENT_AIUSE")}
        with mock.patch.dict(os.environ, {**clean, "AIUSE_SNAPSHOT": str(snap),
                                          "ROUTE_AGENT_OMP_READY": "0"}, clear=True), \
                contextlib.redirect_stderr(io.StringIO()):
            return r.load_snapshot()

    # -- Codex P2s: the payload's `fresh` marker, and row validation ------------------------

    GOOD_ROW: ClassVar[dict[str, Any]] = {"provider": "omp", "pool_family": "claude", "usable_now": True, "headroom_percent": 70.0}

    def test_fresh_false_reads_every_row_unknown_and_zeroes_nothing(self):
        path = self.write("f.json", self.payload([self.GOOD_ROW], fresh=False, age_seconds=5))
        quota, age, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertIsNone(quota["anthropic"]["remaining"])
        self.assertEqual(quota["codex"]["remaining"], 60.0)        # absent pool not zeroed
        self.assertGreater(age, r.STALE_SOFT)
        self.assertIn("fresh=False", r.quota_source_info()["detail"])

    # -- staleness is per pool when the payload names them (`stale_pools`, 2026-11-13) --------

    @staticmethod
    def codex_row():
        return {"provider": "codex", "pool_family": "default", "usable_now": True, "headroom_percent": 55.0}

    @staticmethod
    def gemini_row():
        return {"provider": "antigravity", "pool_family": "gemini", "usable_now": True,
                "headroom_percent": 80.0, "age_seconds": 1424.6}

    def test_one_stale_pool_leaves_the_others_usable(self):
        stale = [{"provider": "antigravity", "account": None, "pool_family": "gemini",
                  "age_seconds": 1424.6, "stale_reason": "reading is 24 minutes old"}]
        path = self.write("sp.json", self.payload(
            [dict(self.GOOD_ROW, age_seconds=20), dict(self.codex_row(), age_seconds=20),
             self.gemini_row()], fresh=False, age_seconds=830.0,
            stale_pools=stale))
        quota, age, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(quota["anthropic"]["remaining"], 70.0)
        self.assertEqual(quota["codex"]["remaining"], 55.0)
        self.assertIsNone(quota["antigravity-neon"]["remaining"])     # the listed pool reads unknown
        self.assertEqual(age, 830.0)                                 # the payload's own age, not forced stale
        self.assertNotIn("read as stale", r.quota_source_info()["detail"])
        self.assertIn("stale_pools", r.quota_source_info()["detail"])

    # -- a reused reading inside the pool's own query gate keeps its value (2026-11-21) --------
    # Only for the gated provider, only with no agent on it live or created since the reading (adversary M1, PR 864).

    def stale_gemini_quota(self, agents=(), provider="antigravity", pool_family="gemini", ls_env=None, **row_extra):
        """Load a payload whose only stale pool is one antigravity row (aiuse's 600 s limit, 900 s gate);
        `agents` is the canned `paseo ls -a -g --json` list."""
        stale = [{"provider": provider, "account": None, "pool_family": pool_family,
                  "age_seconds": row_extra.get("age_seconds", 700.0)}]
        row = {**self.gemini_row(), "provider": provider, "pool_family": pool_family, "headroom_percent": 100.0, "age_seconds": 700.0, **row_extra}
        path = self.write("reuse.json", self.payload(
            [dict(self.GOOD_ROW, age_seconds=20), row], fresh=False, age_seconds=700.0, stale_pools=stale))
        ls = self.write("ls.json", list(agents))
        env = {"ROUTE_AGENT_AIUSE_JSON": str(path), "ROUTE_AGENT_PASEO_LS_JSON": str(ls)}
        env.update(ls_env or {})
        quota, _, _ = self.load(env)
        return quota

    @staticmethod
    def agent(provider="antigravity/gemini-4-neon", created="3 hours ago", status="closed", **extra):
        return {"id": "a1", "provider": provider, "created": created, "status": status, **extra}

    def test_a_stale_pool_inside_the_query_gate_keeps_its_reading(self):
        quota = self.stale_gemini_quota(age_seconds=700.0)
        self.assertEqual(quota["antigravity-neon"]["remaining"], 100.0)
        self.assertEqual(quota["antigravity-neon"]["age_s"], 700.0)
        self.assertEqual(quota["anthropic"]["remaining"], 70.0)
        self.assertIn("reused reading kept for antigravity/gemini", r.quota_source_info()["detail"])

    def test_a_reused_reading_opens_research_when_nothing_else_has_room(self):
        quota = self.stale_gemini_quota(age_seconds=700.0)
        spent = {s.name: {"remaining": 0.0, "age_s": 0, "windows": {"weekly": 0.0}} for s in r.SERVICES}
        spent["antigravity-neon"] = quota["antigravity-neon"]
        self.assertEqual(r.route("research", quota=spent).service.name, "antigravity-neon")

    def test_the_reuse_bounds_are_inclusive(self):
        for extra in ({"age_seconds": r.STALE_REUSE_MAX_AGE}, {"headroom_percent": r.STALE_REUSE_MIN_LEFT}):
            quota = self.stale_gemini_quota(**extra)
            self.assertIsNotNone(quota["antigravity-neon"]["remaining"], extra)

    def test_a_stale_pool_past_the_reuse_age_stays_unknown(self):
        quota = self.stale_gemini_quota(age_seconds=r.STALE_REUSE_MAX_AGE + 1)
        self.assertIsNone(quota["antigravity-neon"]["remaining"])

    def test_a_stale_pool_below_the_reuse_floor_stays_unknown(self):
        quota = self.stale_gemini_quota(age_seconds=700.0, headroom_percent=r.STALE_REUSE_MIN_LEFT - 0.1)
        self.assertIsNone(quota["antigravity-neon"]["remaining"])

    def test_a_stale_pool_with_an_expired_or_unmeasured_or_errored_reading_stays_unknown(self):
        for extra in ({"reading_expired": True}, {"headroom_percent": None}):
            quota = self.stale_gemini_quota(age_seconds=700.0, **extra)
            self.assertIsNone(quota["antigravity-neon"]["remaining"], extra)
        quota = self.stale_gemini_quota(age_seconds=700.0, error="agy failed")
        self.assertNotIn("reused reading kept", r.quota_source_info()["detail"])      # N1: no false claim
        quota = self.stale_gemini_quota(age_seconds=700.0, state="blocked")
        self.assertNotIn("reused reading kept", r.quota_source_info()["detail"])
        self.assertEqual(quota["antigravity-neon"]["remaining"], 0.0)

    def test_only_the_gated_provider_reuses_a_stale_reading(self):
        quota = self.stale_gemini_quota(provider="codex", pool_family="default")
        self.assertIsNone(quota["codex"]["remaining"])

    def test_a_live_or_just_created_agent_on_the_provider_blocks_the_reuse(self):
        for name, agents in {
                "running-long-ago": [self.agent(status="running", created="2 days ago")],
                "initializing": [self.agent(status="initializing", created="2 days ago")],
                "closed-5-min-ago": [self.agent(created="5 minutes ago")],
                "idle-just-created": [self.agent(status="idle", created="just now")],
                "pi-route": [self.agent(provider="pi/antigravity/gemini-4-neon", created="2 minutes ago")],
                "floor-is-inside-the-reading": [self.agent(created="11 minutes ago")]}.items():    # 660 s <= 700 s
            quota = self.stale_gemini_quota(age_seconds=700.0, agents=agents)
            self.assertIsNone(quota["antigravity-neon"]["remaining"], name)
        # the floor equal to the reading's age still counts (12 minutes = 720 s)
        quota = self.stale_gemini_quota(age_seconds=720.0, agents=[self.agent(created="12 minutes ago")])
        self.assertIsNone(quota["antigravity-neon"]["remaining"])

    def test_agents_that_cannot_have_spent_the_reading_do_not_block_the_reuse(self):
        old_iso = (datetime.now(UTC) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        agents = [self.agent(created="12 minutes ago"),                      # 720 s > 700 s: before the reading
                  self.agent(status="idle", created="3 days ago", lastActivityAt=old_iso),
                  self.agent(provider="pi/ade/auto", created="3 hours ago", status="closed"),
                  self.agent(provider="codex/gpt-6-astra", status="running", created="just now"),
                  self.agent(provider="cursor/composer-2.5", created="1 minute ago")]
        quota = self.stale_gemini_quota(age_seconds=700.0, agents=agents)
        self.assertEqual(quota["antigravity-neon"]["remaining"], 100.0)

    def test_pi_ade_auto_and_retasked_idle_agents_block_antigravity_stale_reuse(self):
        """Carried #101 (PR 864 re-review lows): pi/ade/auto counts as an antigravity user, and an idle agent
        re-tasked since the reading (or lacking readable lastActivityAt) fails closed and blocks stale reuse."""
        recent_iso = (datetime.now(UTC) - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        old_iso = (datetime.now(UTC) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for name, agents in {
                "pi-ade-auto-running": [self.agent(provider="pi/ade/auto", status="running", created="2 days ago")],
                "pi-ade-auto-closed-recent": [self.agent(provider="pi/ade/auto", status="closed", created="3 minutes ago")],
                "pi-ade-auto-retasked-idle": [self.agent(provider="pi/ade/auto", status="idle", created="3 days ago", lastActivityAt=recent_iso)],
                "idle-retasked-iso": [self.agent(status="idle", created="3 days ago", lastActivityAt=recent_iso)],
                "idle-retasked-relative": [self.agent(status="idle", created="3 days ago", updatedAt="5 minutes ago")],
                "idle-missing-activity-fails-closed": [self.agent(status="idle", created="3 days ago")],
                "idle-unparseable-activity-fails-closed": [self.agent(status="idle", created="3 days ago", lastActivityAt="bogus")],
                "closed-recent-activity": [self.agent(status="closed", created="3 days ago", lastActivityAt=recent_iso)],
        }.items():
            quota = self.stale_gemini_quota(age_seconds=700.0, agents=agents)
            self.assertIsNone(quota["antigravity-neon"]["remaining"], name)
        # On-disk Paseo agent state file ($PASEO_HOME/agents/<proj>/<id>.json) resolves idle agents cleanly.
        paseo_home = self.tmp / "paseo-home-101"
        proj = paseo_home / "agents" / "Users-djbclark-src-djbclark-ade"
        proj.mkdir(parents=True)
        (proj / "idle-old.json").write_text(json.dumps({"id": "idle-old", "lastActivityAt": old_iso}))
        (proj / "idle-new.json").write_text(json.dumps({"id": "idle-new", "lastActivityAt": recent_iso}))
        (proj / "idle-bad.json").write_text("{not-json")
        quota_old = self.stale_gemini_quota(
            age_seconds=700.0,
            agents=[{"id": "idle-old", "provider": "antigravity/gemini-4-neon", "status": "idle", "created": "3 days ago"}],
            ls_env={"PASEO_HOME": str(paseo_home)},
        )
        self.assertEqual(quota_old["antigravity-neon"]["remaining"], 100.0)
        for bad_id in ("idle-new", "idle-bad", "idle-missing"):
            quota_bad = self.stale_gemini_quota(
                age_seconds=700.0,
                agents=[{"id": bad_id, "provider": "antigravity/gemini-4-neon", "status": "idle", "created": "3 days ago"}],
                ls_env={"PASEO_HOME": str(paseo_home)},
            )
            self.assertIsNone(quota_bad["antigravity-neon"]["remaining"], bad_id)

    def test_an_unreadable_agent_list_fails_closed(self):
        for env in ({"ROUTE_AGENT_PASEO_LS_JSON": "/nonexistent/ls.json"}, {"ROUTE_AGENT_PASEO_LS_JSON": ""}):
            with mock.patch.dict(os.environ, {"ROUTE_AGENT_PASEO": "off"}):
                quota = self.stale_gemini_quota(age_seconds=700.0, ls_env=env)
            self.assertIsNone(quota["antigravity-neon"]["remaining"], env)

    def test_a_listed_pool_is_unknown_and_a_pool_absent_from_a_young_payload_still_reads_spent(self):
        stale = [{"provider": "omp", "pool_family": "claude"}]
        path = self.write("sp.json", self.payload(
            [self.GOOD_ROW], fresh=False, age_seconds=5, stale_pools=stale))
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertIsNone(quota["anthropic"]["remaining"])
        self.assertEqual(quota["codex"]["remaining"], 0.0)            # absent from a young payload: spent

    def test_stale_pools_does_not_stale_a_family_it_does_not_name(self):
        stale = [{"provider": "cursor", "pool_family": "auto"}]
        cursor_auto = {"provider": "cursor", "pool_family": "auto", "usable_now": True,
                       "headroom_percent": 60.0, "age_seconds": 1424.6}
        cursor_tp = {"provider": "cursor", "pool_family": "third_party", "usable_now": True,
                     "headroom_percent": 80.0, "age_seconds": 5}
        path = self.write("sp.json", self.payload(
            [cursor_auto, cursor_tp], fresh=False, age_seconds=5, stale_pools=stale))
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(quota["cursor"]["remaining"], 80.0)         # only cursor/auto was named
        self.assertIsNone(quota["cursor-auto"]["remaining"])

    def test_claude_stale_hint_applies_only_to_the_named_account(self):
        active = {"provider": "claude", "pool_family": "default", "account": "active@example.test",
                  "usable_now": True, "headroom_percent": 80.0, "age_seconds": 1200.0}
        inactive = dict(active, account="inactive@example.test", headroom_percent=60.0)
        fable = dict(active, pool_family="fable", headroom_percent=55.0)
        for account, login, headroom in (
            (" INACTIVE@example.test ", active["account"], 80.0),
            (" ACTIVE@example.test ", active["account"], None),
            (" INACTIVE@example.test ", "", None),
        ):
            with self.subTest(account=account, login=login):
                hint = {"provider": "claude", "pool_family": "default", "account": account}
                path = self.write("claude.json", self.payload(
                    [inactive, active, fable], fresh=False, stale_pools=[hint]))
                quota, age, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path),
                                           "ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT": login,
                                           "ROUTE_AGENT_PASEO": "off"})
                self.assertEqual(r.plenty_remaining(quota["claude"]), headroom)
                self.assertEqual(quota["claude"]["sublimits"]["fable"], 55.0)
                self.assertEqual(age, 20.0)
                if headroom is not None:
                    self.assertEqual(quota["claude"]["age_s"], active["age_seconds"])
                    self.assertIs(quota["claude"]["age_own"], True)

    def test_claude_stale_hint_without_an_account_covers_the_family(self):
        active = {"provider": "claude", "pool_family": "default", "account": "active@example.test",
                  "usable_now": True, "headroom_percent": 80.0, "age_seconds": 20.0}
        inactive = dict(active, account="inactive@example.test")
        for identity in ({}, {"account": None}):
            with self.subTest(identity=identity):
                hint = {"provider": "claude", "pool_family": "default", **identity}
                path = self.write("claude.json", self.payload(
                    [active, inactive, dict(self.codex_row(), age_seconds=20)],
                    fresh=False, stale_pools=[hint]))
                quota, age, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path),
                                           "ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT": active["account"],
                                           "ROUTE_AGENT_PASEO": "off"})
                self.assertIsNone(quota["claude"]["remaining"])
                self.assertEqual(quota["codex"]["remaining"], 55.0)
                self.assertEqual(age, 20.0)

    def test_invalid_claude_stale_hint_identity_keeps_the_payload_stale(self):
        active = {"provider": "claude", "pool_family": "default", "account": "active@example.test",
                  "usable_now": True, "headroom_percent": 80.0, "age_seconds": 20.0}
        inactive = dict(active, account="inactive@example.test")
        for name, account, sibling in (
            ("malformed-hint", ["inactive@example.test"], inactive),
            ("blank-hint", " ", inactive),
            ("unmatched-hint", "elsewhere@example.test", inactive),
            ("duplicate-match", active["account"], dict(inactive, account=" ACTIVE@example.test ")),
            ("unidentified-sibling", active["account"], dict(inactive, account=None)),
            ("malformed-sibling", active["account"], dict(inactive, account=42)),
        ):
            with self.subTest(name=name):
                hint = {"provider": "claude", "pool_family": "default", "account": account}
                path = self.write("claude.json", self.payload(
                    [active, sibling, dict(self.codex_row(), age_seconds=20)],
                    fresh=False, stale_pools=[hint]))
                quota, age, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path),
                                           "ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT": active["account"],
                                           "ROUTE_AGENT_PASEO": "off"})
                self.assertIsNone(quota["claude"]["remaining"])
                self.assertIsNone(quota["codex"]["remaining"])
                self.assertGreater(age, r.STALE_SOFT)

    def test_fresh_false_without_a_usable_stale_pools_list_stays_fully_stale(self):
        good = {"provider": "antigravity", "pool_family": "gemini"}
        gem_row = {"provider": "antigravity", "pool_family": "gemini", "usable_now": True}
        for name, extra in (("missing", {}), ("empty", {"stale_pools": []}),
                            ("null", {"stale_pools": None}), ("not-a-list", {"stale_pools": "x"}),
                            ("malformed-entry", {"stale_pools": [good, 7]}),
                            ("no-provider", {"stale_pools": [{"pool_family": "gemini"}]}),
                            ("old-snapshot", {"stale_pools": [good], "age_seconds": r.STALE_SOFT + 100}),
                            ("no-age", {"stale_pools": [good], "age_seconds": None}),
                            ("family-key-missing", {"stale_pools": [{"provider": "antigravity"}]}),
                            ("family-misspelled", {"stale_pools": [
                                {"provider": "antigravity", "pool_family": "gemini-argon"}]}),
                            ("names-no-available-row", {"stale_pools": [
                                {"provider": "zai", "pool_family": "5h"}]}),
                            ("one-entry-matches-one-does-not", {"stale_pools": [
                                good, {"provider": "zai", "pool_family": "5h"}]}),
                            ("fresh-garbage-string", {"fresh": "maybe", "stale_pools": [good]}),
                            ("fresh-garbage-zero", {"fresh": 0, "stale_pools": [good]}),
                            ("fresh-garbage-false-string", {"fresh": "false", "stale_pools": [good]})):
            with self.subTest(name):
                body = {"schema_version": "1.5", "fresh": False, "age_seconds": 5,
                        "available": [self.GOOD_ROW, self.codex_row(), gem_row], **extra}
                path = self.write("fs.json", r.json.dumps(body))
                quota, age, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
                self.assertIsNone(quota["anthropic"]["remaining"])
                self.assertIsNone(quota["codex"]["remaining"])
                self.assertGreater(age, r.STALE_SOFT)
                self.assertIn("read as stale", r.quota_source_info()["detail"])

    def test_a_malformed_available_row_takes_the_fallback_with_a_stale_pools_list(self):
        """Adversary 2026-11-13 F6: an unhashable provider/pool_family raised out of load_snapshot."""
        stale = [{"provider": "antigravity", "pool_family": "gemini"}]
        for name, bad in (("list-provider", {"provider": ["x"], "usable_now": True}),
                          ("dict-family", {"provider": "codex", "pool_family": {"a": 1}}),
                          ("list-family", {"provider": "codex", "pool_family": ["a"]}),
                          ("non-dict-row", "junk")):
            with self.subTest(name):
                path = self.write("bad.json", self.payload(
                    [bad, dict(self.gemini_row(), age_seconds=700)], fresh=False, age_seconds=30.0,
                    stale_pools=stale))
                quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
                self.assertEqual(r.QuotaSource.kind, "snapshot")
                self.assertIn("invalid row", r.quota_source_info()["fallback_reason"])
                self.assertNotIn("antigravity-neon", quota)

    def test_a_stale_gemini_row_never_reads_available_when_its_entry_misnames_it(self):
        """Adversary 2026-11-13 F1: an entry that matches no row marked nothing and left a stale reading fresh."""
        # older than STALE_REUSE_MAX_AGE: a named row inside the query gate keeps its reading (2026-11-21)
        gem = dict(self.gemini_row(), age_seconds=r.STALE_REUSE_MAX_AGE + 100)
        entries = {"contract-shaped": {"provider": "antigravity", "pool_family": "gemini"},
                   "family-key-missing": {"provider": "antigravity"},
                   "family-misspelled": {"provider": "antigravity", "pool_family": "gemini-bad"},
                   "family-null": {"provider": "antigravity", "pool_family": None}}
        for name, entry in entries.items():
            with self.subTest(name):
                path = self.write("gemini.json", self.payload(
                    [gem, self.codex_row()], fresh=False, age_seconds=30.0, stale_pools=[entry]))
                quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
                self.assertIsNone(quota["antigravity-neon"]["remaining"])

    def test_an_ageless_unlisted_row_reads_stale_in_per_pool_mode(self):
        """Adversary 2026-11-13 F3: it must not borrow the young snapshot's age."""
        stale = [{"provider": "antigravity", "pool_family": "gemini"}]
        ageless = {"provider": "omp", "pool_family": "claude", "usable_now": True, "headroom_percent": 70.0}
        path = self.write("ageless.json", self.payload(
            [ageless, dict(self.codex_row(), age_seconds=20), dict(self.gemini_row(), age_seconds=r.STALE_REUSE_MAX_AGE + 100)],
            fresh=False, age_seconds=30.0, stale_pools=stale))
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertIsNone(quota["anthropic"]["remaining"])
        self.assertEqual(quota["codex"]["remaining"], 55.0)   # a row with its own age keeps it
        self.assertIsNone(quota["antigravity-neon"]["remaining"])

    def test_fresh_true_with_young_age_behaves_as_before(self):
        path = self.write("f.json", self.payload([self.GOOD_ROW], fresh=True, age_seconds=5))
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertEqual(quota["anthropic"]["remaining"], 70.0)
        self.assertEqual(quota["codex"]["remaining"], 0.0)

    def test_no_fresh_key_uses_the_age_rule(self):
        base = {"available": [self.GOOD_ROW]}
        young = self.write("y.json", r.json.dumps({**base, "age_seconds": 5}))
        old = self.write("o.json", r.json.dumps({**base, "age_seconds": r.STALE_SOFT + 60}))
        q_young, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(young)})
        q_old, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(old)})
        self.assertEqual(q_young["anthropic"]["remaining"], 70.0)
        self.assertIsNone(q_old["anthropic"]["remaining"])

    def test_invalid_row_falls_back_to_the_file_with_nothing_zeroed(self):
        bad_rows = {
            "string row": [self.GOOD_ROW, "junk"],
            "no provider": [self.GOOD_ROW, {"usable_now": True, "headroom_percent": 50}],
            "empty provider": [self.GOOD_ROW, {"provider": ""}],
            "list provider": [self.GOOD_ROW, {"provider": ["codex"]}],
            "bad family": [self.GOOD_ROW, {"provider": "codex", "pool_family": 3}],
        }
        for name, rows in bad_rows.items():
            with self.subTest(name):
                quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON":
                                         str(self.rows_payload(rows))})
                self.assertEqual(r.QuotaSource.kind, "snapshot")
                self.assertIn("invalid row", r.quota_source_info()["fallback_reason"])
                self.assertEqual(quota["codex"]["remaining"], 60.0)

    def test_huge_integer_percentage_reads_unknown_not_a_crash(self):
        body = ('{"age_seconds": 5, "available": [{"provider": "codex", "pool_family": "default", "age_seconds": 1' + "0" * 400
                + ', "windows": [{"label": "w", "pool_family": "default", "headroom_percent": 1' + "0" * 400 + "}]}]}")
        path = self.write("huge.json", body)
        quota, _, _ = self.load({"ROUTE_AGENT_AIUSE_JSON": str(path)})
        self.assertIsNone(quota["codex"]["remaining"])


class TestSubstrateChain(unittest.TestCase):
    """Main-loop substrate picker: Flash-primary, cline↔opencode-go failover.

    The rule under test is the 2026-10-23 accident: a live cross-provider model
    switch broke the ◈ Dann tab. The chain keeps the model constant across a
    provider failover and ranks healthy -> lifeline -> tight -> exhausted. A pool
    the operator disabled in aiuse is never chosen, bar the configured lifeline.
    """

    LIFELINE = frozenset({"clinepass"})

    @staticmethod
    def _opencode(windows: list[tuple[str, float, str]], **extra: Any) -> list[dict[str, Any]]:
        return [{"provider": "opencode-go", **extra,
                 "windows": [{"label": label, "remaining_percent": rem, "state": state}
                             for (label, rem, state) in windows]}]

    def _chain(self, accounts: list[dict[str, Any]] | None = None, quota: Any = None,
               disabled: Any = frozenset(), lifeline: Any = None,
               file_age: float | None = 60.0) -> list[dict[str, Any]]:
        return r.substrate_chain(quota or {}, accounts or [], file_age=file_age,
                                 disabled=disabled,
                                 lifeline=self.LIFELINE if lifeline is None else lifeline)

    HEALTHY: ClassVar[list[tuple[str, float, str]]] = [
        ("OpenCode Go 5-hour", 98.0, "ok"),
        ("OpenCode Go weekly", 96.0, "ok"),
        ("OpenCode Go monthly", 55.0, "ok")]

    def test_healthy_opencode_go_is_primary_with_cline_fallback(self):
        chain = self._chain(self._opencode(self.HEALTHY))
        self.assertEqual(chain[0]["role"], "primary")
        self.assertEqual(chain[0]["provider"], "opencode")
        self.assertEqual(chain[0]["model"], "opencode-go/deepseek-v4.1-flash")
        self.assertEqual(chain[1]["provider"], "cline")   # unmeasured lifeline
        self.assertEqual(len(chain), 2)
        self.assertNotIn("opencode-go/deepseek-v4-pro", [entry["model"] for entry in chain])

    def test_monthly_budget_binds_even_with_open_rate_windows(self):
        chain = self._chain(self._opencode(self.HEALTHY))
        self.assertAlmostEqual(chain[0]["remaining"], 55.0)
        spent = self._chain(self._opencode([
            ("OpenCode Go 5-hour", 98.0, "ok"),
            ("OpenCode Go weekly", 96.0, "ok"),
            ("OpenCode Go monthly", 0.6, "exhausted")]))
        self.assertEqual(spent[0]["provider"], "cline")
        self.assertEqual(spent[1]["remaining"], 0.0)
        self.assertEqual(spent[1]["monthly"], 0.6)

    def test_tight_opencode_go_yields_to_the_unmeasured_lifeline(self):
        chain = self._chain(self._opencode([
            ("OpenCode Go 5-hour", 4.0, "ok"), ("OpenCode Go weekly", 5.0, "ok")]))
        self.assertEqual(chain[0]["provider"], "cline")
        self.assertEqual(chain[1]["provider"], "opencode")

    def test_exhausted_opencode_go_falls_to_the_lifeline(self):
        chain = self._chain(self._opencode([
            ("OpenCode Go 5-hour", 0.0, "exhausted"),
            ("OpenCode Go weekly", 0.0, "exhausted")]))
        self.assertEqual(chain[0]["provider"], "cline")
        self.assertEqual(chain[1]["provider"], "opencode")
        self.assertFalse(chain[1]["usable"])
        self.assertEqual(chain[1]["role"], "exhausted")

    def test_exhausted_pool_is_not_named_primary_and_nothing_is_usable(self):
        chain = self._chain(self._opencode([("OpenCode Go monthly", 0.0, "exhausted")]),
                            quota={"clinepass": {"remaining": 0.0}})
        self.assertEqual({e["role"] for e in chain}, {"exhausted"})
        self.assertFalse(any(e["usable"] for e in chain))

    # F2: operator-disabled pools
    def test_disabled_pool_is_never_chosen_even_when_healthy(self):
        chain = self._chain(self._opencode(self.HEALTHY), disabled={"opencode-go"})
        self.assertEqual([e["pool"] for e in chain], ["clinepass"])
        self.assertEqual(chain[0]["role"], "primary")

    def test_disabled_without_data_is_dropped_not_kept_by_tuple_order(self):
        # both pools unmeasured (aiuse does not collect a disabled pool): opencode-go
        # used to win the tie by tuple order
        chain = self._chain([], disabled={"opencode-go", "clinepass"})
        self.assertEqual([e["pool"] for e in chain], ["clinepass"])

    def test_only_the_configured_lifeline_may_be_disabled(self):
        chain = self._chain([], disabled={"opencode-go", "clinepass"}, lifeline=frozenset())
        self.assertEqual(chain, [])
        chain = self._chain([], disabled={"clinepass"}, lifeline=frozenset())
        self.assertEqual([e["pool"] for e in chain], ["opencode-go"])

    def test_default_lifeline_comes_from_the_policy_and_default_disabled_from_aiuse(self):
        with mock.patch.object(r, "operator_disabled",
                               return_value={"opencode-go", "clinepass"}):
            chain = r.substrate_chain({}, [], file_age=60.0)
        self.assertEqual([e["pool"] for e in chain], ["clinepass"])

    # the lifeline is not collected by aiuse while disabled: absent from --available != exhausted
    ABSENT: ClassVar[dict[str, Any]] = {"clinepass": {"remaining": 0.0, "absent_from_available": True}}

    def test_disabled_lifeline_absent_from_available_is_listed_unmeasured(self):
        chain = self._chain(self._opencode(self.HEALTHY), quota=self.ABSENT,
                            disabled={"opencode-go", "clinepass"})
        self.assertEqual([(e["role"], e["pool"], e["remaining"], e["usable"]) for e in chain],
                         [("primary", "clinepass", None, True)])
        both = self._chain(self._opencode(self.HEALTHY), quota=self.ABSENT,
                           disabled={"clinepass"})
        self.assertEqual([e["pool"] for e in both], ["opencode-go", "clinepass"])
        self.assertIsNone(both[1]["remaining"])

    def test_enabled_pool_absent_from_available_is_still_exhausted(self):
        chain = self._chain(self._opencode(self.HEALTHY), quota=self.ABSENT, disabled=set())
        cline = next(e for e in chain if e["pool"] == "clinepass")
        self.assertEqual((cline["remaining"], cline["usable"]), (0.0, False))

    def test_disabled_lifeline_still_obeys_a_real_zero_reading(self):
        chain = self._chain([], quota={"clinepass": {"remaining": 0.0}},
                            disabled={"opencode-go", "clinepass"})
        self.assertEqual([(e["pool"], e["usable"]) for e in chain], [("clinepass", False)])

    # F3: the same guards load_snapshot applies
    def test_stale_snapshot_file_measures_nothing(self):
        chain = self._chain(self._opencode(self.HEALTHY), file_age=9 * 86400.0)
        self.assertIsNone(next(e for e in chain if e["pool"] == "opencode-go")["remaining"])

    def test_row_older_than_soft_stale_reads_unmeasured_but_keeps_an_exhausted_window(self):
        old = r.STALE_SOFT + 60
        chain = self._chain(self._opencode(self.HEALTHY, age_seconds=old))
        self.assertIsNone(next(e for e in chain if e["pool"] == "opencode-go")["remaining"])
        spent = self._chain(self._opencode(
            [("OpenCode Go monthly", 0.0, "exhausted")], age_seconds=old))
        self.assertEqual(next(e for e in spent if e["pool"] == "opencode-go")["remaining"], 0.0)

    def test_expired_reading_is_unmeasured(self):
        chain = self._chain(self._opencode(self.HEALTHY, reading_expired=True))
        self.assertIsNone(next(e for e in chain if e["pool"] == "opencode-go")["remaining"])

    def test_row_with_an_error_is_skipped(self):
        chain = self._chain(self._opencode(self.HEALTHY, error="auth expired"))
        self.assertIsNone(next(e for e in chain if e["pool"] == "opencode-go")["remaining"])

    def test_fresh_available_reading_can_only_tighten_the_file(self):
        chain = self._chain(self._opencode(self.HEALTHY),
                            quota={"opencode-go": {"remaining": 0.0,
                                                   "absent_from_available": True}})
        oc = next(e for e in chain if e["pool"] == "opencode-go")
        self.assertEqual(oc["remaining"], 0.0)
        self.assertEqual(chain[0]["pool"], "clinepass")
        loose = self._chain(self._opencode(self.HEALTHY),
                            quota={"opencode-go": {"remaining": 99.0}})
        self.assertAlmostEqual(next(e for e in loose if e["pool"] == "opencode-go")["remaining"],
                               55.0)

    # F6: _pct on every percentage
    def test_nonfinite_oversized_and_string_percentages(self):
        chain = self._chain(self._opencode([("OpenCode Go 5-hour", float("inf"), "ok")]))
        self.assertIsNone(next(e for e in chain if e["pool"] == "opencode-go")["remaining"])
        chain = self._chain(self._opencode([("OpenCode Go 5-hour", 250.0, "ok")]))
        self.assertEqual(next(e for e in chain if e["pool"] == "opencode-go")["remaining"], 100.0)
        chain = self._chain(self._opencode([("OpenCode Go 5-hour", "50", "ok")]))   # no TypeError
        self.assertEqual(next(e for e in chain if e["pool"] == "opencode-go")["remaining"], 50.0)


class TestSubstrateCommand(unittest.TestCase):
    """`route_agent.py substrate` end to end: output, exit codes, --apply."""

    HEALTHY_ROWS: ClassVar[list[dict[str, Any]]] = [{"provider": "opencode-go", "windows": [
        {"label": "OpenCode Go monthly", "remaining_percent": 55.0, "state": "ok"}]}]

    def _run(self, argv: list[str], *, disabled: set[str] | None = None,
             rows: list[dict[str, Any]] | None = None, lifeline: Any = None,
             apply: Any = None, quota: Any = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        patches = [
            mock.patch.object(r, "load_snapshot", return_value=(quota or {}, 60.0)),
            mock.patch.object(r, "_read_snapshot_file",
                              return_value=(self.HEALTHY_ROWS if rows is None else rows, 60.0)),
            mock.patch.object(r, "operator_disabled", return_value=set(disabled or ())),
            mock.patch.object(r, "SUBSTRATE_LIFELINE",
                              frozenset({"clinepass"}) if lifeline is None else lifeline),
        ]
        if apply is not None:
            patches.append(mock.patch.object(r, "apply_substrate", side_effect=apply))
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(err))
            rc = r.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_plain_text_form_prints_the_chain(self):
        # the documented command used to raise NameError after building the chain
        rc, out, _ = self._run(["substrate"])
        self.assertEqual(rc, 0)
        self.assertIn("primary", out)
        self.assertIn("opencode/opencode-go/deepseek-v4.1-flash", out)
        self.assertIn("fallback", out)

    def test_disabled_pools_leave_only_the_lifeline(self):
        rc, out, _ = self._run(["substrate", "--json"], disabled={"opencode-go", "clinepass"})
        self.assertEqual(rc, 0)
        chain = json.loads(out)["chain"]
        self.assertEqual([(e["role"], e["pool"]) for e in chain], [("primary", "clinepass")])

    def test_nothing_usable_says_so_and_exits_nonzero(self):
        rc, out, _ = self._run(["substrate"], disabled={"opencode-go", "clinepass"},
                               lifeline=frozenset())
        self.assertEqual(rc, r.SUBSTRATE_EXIT_NONE_USABLE)
        self.assertIn("no usable substrate", out)
        rc, out, err = self._run(["substrate", "--json"], disabled={"opencode-go", "clinepass"},
                                 lifeline=frozenset())
        self.assertEqual(rc, r.SUBSTRATE_EXIT_NONE_USABLE)
        doc = json.loads(out)
        self.assertEqual((doc["usable"], doc["chain"]), (False, []))
        self.assertIn("no usable substrate", err)

    def test_all_exhausted_exits_nonzero_and_apply_is_not_attempted(self):
        rows = [{"provider": "opencode-go", "usable_now": False, "windows": []}]
        calls: list[Any] = []
        rc, out, _ = self._run(["substrate", "--apply", "ab1"], rows=rows,
                               quota={"clinepass": {"remaining": 0.0}},
                               apply=lambda *a: calls.append(a) or (0, "x"))
        self.assertEqual(rc, r.SUBSTRATE_EXIT_NONE_USABLE)
        self.assertIn("no usable substrate", out)
        self.assertEqual(calls, [])

    def test_lifeline_omitted_from_available_still_runs_the_command(self):
        rc, out, _ = self._run(["substrate", "--json"], disabled={"opencode-go", "clinepass"},
                               quota={"clinepass": {"remaining": 0.0,
                                                    "absent_from_available": True}})
        self.assertEqual(rc, 0)
        self.assertEqual([(e["pool"], e["remaining"]) for e in json.loads(out)["chain"]],
                         [("clinepass", None)])

    def test_apply_failure_exit_code_reaches_the_caller(self):
        rc, _, _ = self._run(["substrate", "--apply", "ab1"],
                             apply=lambda agent, chain: (5, "cross-provider: ..."))
        self.assertEqual(rc, 5)
        rc, _, _ = self._run(["substrate", "--apply", "ab1"],
                             apply=lambda agent, chain: (0, "ok"))
        self.assertEqual(rc, 0)


class TestApplySubstrate(unittest.TestCase):
    """`apply_substrate`: one agent, checked and set by the same id; failures carry exit codes."""

    CHAIN: ClassVar[list[dict[str, Any]]] = [
        {"role": "primary", "usable": True, "pool": "opencode-go",
         "provider": "opencode", "model": "opencode-go/deepseek-v4.1-flash",
         "remaining": 55.0, "monthly": 55.0}]

    @staticmethod
    def _helper(agents: Any, *, list_rc: int = 0, set_rc: int = 0, set_out: str = "ok", set_err: str = ""):
        calls: list[list[str]] = []

        def run(argv, **kw):
            calls.append(list(argv))
            if argv[1] == "list":
                return subprocess.CompletedProcess(
                    argv, list_rc, stdout=agents if isinstance(agents, str) else json.dumps(agents),
                    stderr="boom")
            return subprocess.CompletedProcess(argv, set_rc, stdout=set_out, stderr=set_err)
        return run, calls

    AGENTS: ClassVar[list[dict[str, str]]] = [
        {"id": "ab1-full-id", "provider": "opencode", "model": "x"},
        {"id": "cd2-full-id", "provider": "claude", "model": "y"}]

    def _apply(self, agent: str, agents: Any = None, chain: Any = None, **kw: Any):
        run, calls = self._helper(self.AGENTS if agents is None else agents, **kw)
        with mock.patch.object(r.subprocess, "run", side_effect=run):
            rc, msg = r.apply_substrate(agent, self.CHAIN if chain is None else chain)
        return rc, msg, calls

    def test_within_provider_move_sets_the_checked_agents_full_id(self):
        rc, _, calls = self._apply("ab1")
        self.assertEqual(rc, 0)
        self.assertEqual(calls[-1][1:], ["set", "ab1-full-id", "opencode-go/deepseek-v4.1-flash"])

    def test_cross_provider_is_refused_with_its_own_exit_code_and_no_set(self):
        rc, msg, calls = self._apply("cd2")
        self.assertEqual(rc, r.SUBSTRATE_EXIT_CROSS_PROVIDER)
        self.assertIn("NEW session", msg)
        self.assertEqual([c[1] for c in calls], ["list"])

    def test_unknown_agent_exits_3(self):
        rc, msg, _ = self._apply("zz9")
        self.assertEqual(rc, r.SUBSTRATE_EXIT_NO_AGENT)
        self.assertIn("no such agent", msg)

    def test_set_failure_passes_the_helpers_exit_code_through(self):
        for code in (1, 3, 4, 8):
            rc, _, _ = self._apply("ab1", set_rc=code, set_out="")
            self.assertEqual(rc, code)

    def test_unresolved_set_exit_8_does_not_collide_with_cross_provider_and_preserves_stderr(self):
        rc, msg, _ = self._apply(
            "ab1",
            set_rc=8,
            set_out="agent ab1 provider=opencode status=idle model=x",
            set_err="post-mutation readback unavailable: socket reset",
        )
        self.assertEqual(rc, r.SUBSTRATE_EXIT_SET_UNRESOLVED)
        self.assertNotEqual(rc, r.SUBSTRATE_EXIT_CROSS_PROVIDER)
        self.assertIn("post-mutation readback unavailable", msg)
        self.assertIn("agent ab1", msg)
        self.assertNotIn("NEW session", msg)

    def test_within_provider_helper_exit_5_is_remapped_away_from_cross_provider(self):
        rc, msg, _ = self._apply(
            "ab1",
            set_rc=5,
            set_out="agent ab1 provider=opencode status=idle model=x",
            set_err="unresolved post-mutation error",
        )
        self.assertEqual(rc, r.SUBSTRATE_EXIT_SET_UNRESOLVED)
        self.assertNotEqual(rc, r.SUBSTRATE_EXIT_CROSS_PROVIDER)
        self.assertIn("unresolved post-mutation error", msg)

    def test_empty_or_ambiguous_prefix_is_refused_without_a_set(self):
        agents = [{"id": "ab1-x", "provider": "opencode", "model": "m"},
                  {"id": "ab1-y", "provider": "claude", "model": "m"}]
        for agent in ("", "ab1"):
            rc, _, calls = self._apply(agent, agents=agents)
            self.assertEqual(rc, r.SUBSTRATE_EXIT_BAD_AGENT, agent)
            self.assertNotIn("set", [c[1] for c in calls])

    def test_an_exact_id_beats_a_longer_id_it_prefixes(self):
        agents = [{"id": "ab1", "provider": "opencode", "model": "m"},
                  {"id": "ab1-longer", "provider": "claude", "model": "m"}]
        rc, _, calls = self._apply("ab1", agents=agents)
        self.assertEqual(rc, 0)
        self.assertEqual(calls[-1][2], "ab1")

    def test_unlistable_or_unparseable_agents_exit_7(self):
        self.assertEqual(self._apply("ab1", list_rc=1)[0], r.SUBSTRATE_EXIT_CANNOT_LIST)
        self.assertEqual(self._apply("ab1", agents="not json")[0], r.SUBSTRATE_EXIT_CANNOT_LIST)

    def test_valid_json_that_is_not_a_list_exits_7_not_3(self):
        for body in ({"id": "ab1-full-id", "provider": "opencode"}, '"ab1-full-id"', "null", 7):
            rc, msg, calls = self._apply("ab1", agents=body)
            self.assertEqual(rc, r.SUBSTRATE_EXIT_CANNOT_LIST, body)
            self.assertIn("not a JSON list", msg)
            self.assertEqual([c[1] for c in calls], ["list"])

    def test_no_usable_primary_never_touches_paseo(self):
        rc, _, calls = self._apply("ab1", chain=[])
        self.assertEqual(rc, r.SUBSTRATE_EXIT_NONE_USABLE)
        self.assertEqual(calls, [])


class TestQuotaFromPaseoUsage(unittest.TestCase):
    """`paseo usage ls --json` is the second quota source (2026-11-07, slim-down E7): an `available` report gives windows and
    balances, anything else is unknown (never a pass); it merges with aiuse by the tightest-known rule, and the source of each
    pool is reported."""

    NOW = datetime(2026, 11, 7, 12, 0, tzinfo=UTC)

    def row(self, source, status="available", windows=(), balances=(), age_min=1.0, **report):
        rep = {"status": status, **report}
        if status == "available":
            rep["windows"] = list(windows)
            rep["balances"] = list(balances)
        return {"id": f"{source}:default", "sourceId": source,
                "pool_family": {"claude": "default", "cursor": "third_party", "codex": "default"}.get(source), "sourceLabel": source, "icon": "<svg>x</svg>", "account": "a",
                "fetchedAt": (self.NOW - timedelta(minutes=age_min)).strftime("%Y-%m-%dT%H:%M:%SZ"), "report": rep,
                "loginErrors": [{"message": "x"}]}

    @staticmethod
    def win(label, used=None, left=None, resets="2026-11-10T00:00:00Z"):
        return {"id": label, "label": label, "usedPct": used, "remainingPct": left, "resetsAt": resets}

    def test_an_overlapping_window_keeps_the_tighter_reading_from_either_source(self):
        # Codex P2 on PR 297 (2026-11-07): the merge overlaid the second source's windows, so aiuse 20% on 5-hour and
        # Paseo 80% left windows['5-hour'] = 80 while remaining = 20, and window_fit admitted a 30% slice.
        into = {"codex": {"remaining": 20.0, "windows": {"5-hour": 20.0, "Weekly": 60.0}}}
        r._merge_pool(into, "codex", {"remaining": 80.0, "windows": {"5-hour": 80.0, "Weekly": 50.0, "Monthly": 90.0}})
        self.assertEqual(into["codex"]["remaining"], 20.0)
        self.assertEqual(into["codex"]["windows"], {"5-hour": 20.0, "Weekly": 50.0, "Monthly": 90.0})
        self.assertIsNotNone(r.window_fit({"5-hour": 30.0}, into["codex"]["windows"])[0])

    def test_an_available_report_gives_windows_balances_the_tightest_and_its_reset(self):
        pools = r.usage_from_paseo([self.row("codex", windows=[self.win("5-hour", used=30.0, left=70.0),
                                                                 self.win("Weekly", used=55.0, resets="2026-11-12T00:00:00Z")],
                                             balances=[{"remaining": 5.0, "limit": 20.0, "unit": "USD"}])], now=self.NOW)
        codex = pools["codex"]
        self.assertEqual(codex["windows"], {"5-hour": 70.0, "Weekly": 45.0, "USD balance": 25.0})
        self.assertEqual((codex["remaining"], codex["resets_at"], codex["source"]), (25.0, None, "paseo"))
        self.assertNotIn("icon", codex)
        self.assertEqual(codex["age_s"], 60.0)

    def test_a_non_available_report_is_unknown_never_a_pass(self):
        for status in ("unavailable", "error", None):
            with self.subTest(status=status):
                pools = r.usage_from_paseo([self.row("claude", status=status, problem={"kind": "rejected", "status": 403})],
                                           now=self.NOW)
                self.assertIsNone(pools["claude"]["remaining"])
                self.assertIn(f"report {status or 'missing'}", pools["claude"]["unknown"])

    def test_the_fable_window_is_a_sublimit_and_opencode_is_the_go_pool(self):
        pools = r.usage_from_paseo([self.row("claude", windows=[self.win("Weekly", left=80.0), self.win("Weekly Fable", left=12.0)]),
                                    self.row("opencode", windows=[self.win("Monthly", used=40.0)])], now=self.NOW)
        self.assertEqual((pools["claude"]["remaining"], pools["claude"]["sublimits"]), (80.0, {"fable": 12.0}))
        self.assertEqual(pools["opencode-go"]["remaining"], 60.0)

    def test_a_report_whose_windows_or_balances_is_not_a_list_is_not_read_and_never_raises(self):
        """Adversary 2026-11-07: `windows: 5` raised TypeError into load_snapshot; now the pool is Paseo "not read"."""
        for over in ({"windows": 5}, {"windows": {"w": 1}}, {"balances": "x"}):
            with self.subTest(over=over):
                row = self.row("codex", windows=[self.win("w", left=50.0)])
                row["report"].update(over)
                pools = r.usage_from_paseo([row], now=self.NOW)
                self.assertIsNone(pools["codex"]["remaining"])
                self.assertIn("not read", pools["codex"]["unknown"])
        aiuse = [{"provider": "codex", "pool_family": "default", "usable_now": True, "headroom_percent": 40.0, "age_seconds": 20}]
        row = self.row("codex", windows=[])
        row["report"]["windows"] = 5
        quota, _, _info = self.load(aiuse, [row])
        self.assertEqual(quota["codex"]["remaining"], 40.0)          # aiuse's reading stands
        self.assertIn("not read", quota["codex"]["paseo_unknown"])

    def test_a_stale_report_keeps_only_an_exhausted_window(self):
        pools = r.usage_from_paseo([self.row("codex", windows=[self.win("5-hour", left=0.0), self.win("Weekly", left=90.0)],
                                             age_min=40)], now=self.NOW)
        self.assertEqual(pools["codex"]["windows"], {"5-hour": 0.0, "Weekly": None})
        self.assertEqual(pools["codex"]["remaining"], 0.0)

    def load(self, aiuse_rows, usage_rows, accounts=()):
        tmp = Path(tempfile.mkdtemp(prefix="ra-usage-"))
        (tmp / "aiuse.json").write_text(json.dumps({"fresh": True, "age_seconds": 20.0, "available": aiuse_rows}))
        now = datetime.now(UTC)
        for row in usage_rows:
            row["fetchedAt"] = (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        (tmp / "usage.json").write_text(json.dumps(usage_rows))
        env = {"ROUTE_AGENT_AIUSE_JSON": str(tmp / "aiuse.json") if aiuse_rows is not None else "",
               "ROUTE_AGENT_PASEO_USAGE_JSON": str(tmp / "usage.json"), "ROUTE_AGENT_OMP_READY": "0"}
        r._reset_aiuse_cache()
        with mock.patch.dict(os.environ, env), mock.patch.object(r, "_read_snapshot_file", return_value=(list(accounts), 60.0)), \
                contextlib.redirect_stderr(io.StringIO()):
            quota, age = r.load_snapshot()
            info = r.quota_source_info()
        r._reset_aiuse_cache()
        return quota, age, info

    def test_the_tighter_source_wins_per_pool_and_each_pool_names_its_source(self):
        aiuse = [{"provider": "codex", "pool_family": "default", "usable_now": True, "headroom_percent": 80.0, "age_seconds": 20},
                 {"provider": "claude", "pool_family": "default", "usable_now": True, "headroom_percent": 40.0, "age_seconds": 20}]
        usage = [self.row("codex", windows=[self.win("5-hour", left=35.0)]), self.row("claude", windows=[self.win("Weekly", left=90.0)]),
                 self.row("cursor", windows=[self.win("Monthly", left=66.0)])]
        quota, _, info = self.load(aiuse, usage)
        self.assertEqual((quota["codex"]["remaining"], quota["claude"]["remaining"], quota["cursor"]["remaining"]), (35.0, 40.0, 66.0))
        self.assertEqual(info["pools"]["codex"], "canned+paseo")
        self.assertEqual(info["pools"]["cursor"], "paseo")
        self.assertTrue(info["paseo"].startswith("ROUTE_AGENT_PASEO_USAGE_JSON="))

    def test_an_unknown_paseo_report_never_loosens_an_aiuse_reading_or_stands_in_for_one(self):
        aiuse = [{"provider": "codex", "pool_family": "default", "usable_now": True, "headroom_percent": 12.0, "age_seconds": 20}]
        usage = [self.row("codex", status="unavailable"), self.row("claude", status="error")]
        quota, _, _ = self.load(aiuse, usage)
        self.assertEqual(quota["codex"]["remaining"], 12.0)
        self.assertIn("report unavailable", quota["codex"]["paseo_unknown"])
        self.assertIsNone(quota["claude"]["remaining"])
        self.assertIn("report error", quota["claude"]["unknown"])
        self.assertIsNone(r.route("judgment", quota={"claude": quota["claude"]}))   # unmeasured, not 100%

    def test_paseo_alone_fills_the_snapshot_when_aiuse_is_absent(self):
        quota, age, info = self.load(None, [self.row("claude", windows=[self.win("Weekly", left=77.0)])])
        self.assertEqual(quota["claude"]["remaining"], 77.0)
        self.assertEqual(info["pools"]["claude"], "paseo")
        self.assertIsNotNone(age)

    def test_paseo_usage_failures_leave_the_aiuse_reading(self):
        with fake_paseo(FAKE_PASEO_USAGE_RC="1"), mock.patch.dict(os.environ, {"ROUTE_AGENT_PASEO_USAGE_JSON": ""}):
            rows, why = r.paseo_usage()
        self.assertIsNone(rows)
        self.assertIn("exited 1", why)
        with fake_paseo(FAKE_PASEO_USAGE=json.dumps([self.row("codex", windows=[self.win("w", left=50.0)])])), \
                mock.patch.dict(os.environ, {"ROUTE_AGENT_PASEO_USAGE_JSON": ""}) as _:
            rows, why = r.paseo_usage()
            again, _ = r.paseo_usage()
        self.assertEqual((len(rows), why), (1, "paseo usage ls --json"))
        self.assertEqual(again, rows)                     # memoised for PASEO_MEMO_TTL


class TestAntigravityNeonAndCarbonFrontierSlices(unittest.TestCase):
    """Gemini 4 Neon and Gemini 4 Carbon sit behind codex and claude on frontier (2026-11-30)."""

    def test_neon_and_carbon_map_to_gemini_and_other_antigravity_models_to_none(self):
        self.assertEqual(r.map_agent_to_provider("antigravity", "gemini-4-neon"), ("antigravity", "gemini"))
        self.assertEqual(r.map_agent_to_provider("antigravity", "gemini-4-carbon"), ("antigravity", "gemini"))
        self.assertEqual(r.dispatch_service_name("antigravity", "gemini-4-neon"), "antigravity-neon")
        self.assertEqual(r.dispatch_service_name("antigravity", "gemini-4-carbon"), "antigravity-carbon")
        self.assertIsNone(r.map_agent_to_provider("antigravity", "gemini-4-argon"))
        self.assertIsNone(r.map_agent_to_provider("antigravity", "gemini-4-hydrogen"))
        self.assertIsNone(r.map_agent_to_provider("antigravity", "gemini-3.8-flash"))
        self.assertIsNone(r.map_agent_to_provider("antigravity", "gemini-pro-orchestrator-neon"))
        self.assertEqual(r.map_agent_to_provider("antigravity", "claude-opus-5-5"), ("antigravity", "claude_gpt"))
        self.assertEqual(r.dispatch_service_name("antigravity", "claude-sonnet-5-5-low"), "antigravity-claude-gpt")
        self.assertNotIn("gemini-*-argon", r.POLICY["dispatch"]["frontier_models"])
        self.assertNotIn("antigravity", {s.name for s in r.discover(IDLE)})      # the provider's other pools stay unrouted

    def test_neon_then_carbon_take_frontier_behind_codex_and_claude(self):
        q = {**IDLE, "antigravity-neon": {"remaining": 90.0}, "antigravity-carbon": {"remaining": 90.0}}
        self.assertNotIn(r.route("frontier", quota=q).service.name, ("antigravity-neon", "antigravity-carbon"))
        q.update(codex={"remaining": 0.0}, claude={"remaining": 0.0})
        c_neon = r.route("frontier", quota=q)
        self.assertEqual(
            (c_neon.service.name, c_neon.dispatch),
            ("antigravity-neon",
             ("paseo run --provider antigravity/gemini-4-neon --thinking high --mode full-access "
              "--label ade.kind=frontier --no-wait")),
        )
        c_carbon = r.route("frontier", quota=q, exclude={"antigravity-neon"})
        self.assertEqual(
            (c_carbon.service.name, c_carbon.dispatch),
            ("antigravity-carbon",
             ("paseo run --provider antigravity/gemini-4-carbon --thinking high --mode full-access "
              "--label ade.kind=frontier --no-wait")),
        )
        # Pool-level exclude_pools propagates across shares_pool (Neon <-> Carbon on google:gemini),
        # while per-service exclude keeps sibling/parent slots routable.
        q_with_grok = {**q, "cursor-grok": {"remaining": 60.0}}
        for excluded in ("antigravity-neon", "antigravity-carbon"):
            self.assertIsNone(r.route("frontier", quota=q_with_grok, exclude_pools={excluded}))
        q_no_grok = {**q, "cursor": {"remaining": 0.0}, "cursor-grok": {"remaining": 0.0}}
        for excluded in ("antigravity-neon", "antigravity-carbon"):
            self.assertIsNone(r.route("frontier", quota=q_no_grok, exclude_pools={excluded}))
            self.assertEqual(r.plan(["frontier"], quota=q_no_grok, exclude_pools={excluded}), [("frontier", None)])
        # Even if an overlay never-routes antigravity-neon (dropping it from discover()), route() still expands
        # exclude_pools over _known_services() so google:gemini / antigravity-neon still excludes Carbon.
        with mock.patch.object(r, "NEVER_ROUTE", r.NEVER_ROUTE | {"antigravity-neon"}):
            self.assertNotIn("antigravity-neon", [s.name for s in r.discover(q_no_grok)])
            self.assertEqual(r.route("frontier", quota=q_no_grok).service.name, "antigravity-carbon")
            for excluded in ("google:gemini", "antigravity-neon"):
                self.assertIsNone(r.route("frontier", quota=q_no_grok, exclude_pools={excluded}), excluded)
        self.assertEqual(r.shared_pool_peers({"cursor-cloud"}), {"cursor", "cursor-cloud", "cursor-grok"})
        q_cursor = {**IDLE, "codex": {"remaining": 0.0}, "claude": {"remaining": 0.0},
                    "cursor": {"remaining": 80.0}, "cursor-grok": {"remaining": 80.0}, "cursor-cloud": {"remaining": 80.0}}
        self.assertEqual(r.plan(["frontier"], quota=q_cursor, exclude={"cursor-cloud"}), [("frontier", None)])
        with fake_paseo(), \
                mock.patch.object(r, "load_snapshot", return_value=(q_no_grok, 5.0)), \
                mock.patch.object(r, "operator_disabled", return_value=set()):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = r.main(["plan", "--kinds", "frontier", "--exclude-pool", "antigravity-neon", "--json"])
            self.assertEqual(rc, 0)
            self.assertIsNone(json.loads(buf.getvalue())["slices"][0]["service"])
            self.assertEqual(r.shared_pool_peers({"google:gemini"}, strict=True),
                             {"antigravity-neon", "antigravity-carbon"})
            self.assertEqual(r.shared_pool_peers({"antigravity:gemini"}, strict=True),
                             {"antigravity-neon", "antigravity-carbon"})
            # since 2026-12-31 `antigravity` spans two quota pools (Gemini, and the Claude & GPT pool), so it is ambiguous
            with self.assertRaises(ValueError):
                r.shared_pool_peers({"antigravity"}, strict=True)
            self.assertEqual(r.shared_pool_peers({"antigravity:claude_gpt"}, strict=True), {"antigravity-claude-gpt"})
            self.assertEqual(r.shared_pool_peers({"openai:codex"}, strict=True), {"codex"})
            self.assertEqual(r.shared_pool_peers({"codex:default"}, strict=True), {"codex"})
            self.assertEqual(r.shared_pool_peers({"anthropic:subscription"}, strict=True), {"claude"})
            self.assertEqual(r.shared_pool_peers({"claude:default"}, strict=True), {"claude"})
            self.assertEqual(r.shared_pool_peers({"cursor:third_party"}, strict=True),
                             {"cursor", "cursor-grok", "cursor-cloud"})
            self.assertEqual(r.shared_pool_peers({"opencode:go"}, strict=True), {"opencode-go", "go"})
            self.assertEqual(r.shared_pool_peers({"zai:default"}, strict=True), {"zai"})
            for bad_pool in ("typo-nope", "pi", "google:claude_gpt", "anthropic:fable", "cursor:grok_bot"):
                with self.assertRaises(ValueError, msg=bad_pool):
                    r.shared_pool_peers({bad_pool}, strict=True)
            for bad_pool in ("typo-nope", "pi"):
                with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(io.StringIO()):
                    r.main(["plan", "--kinds", "frontier", "--exclude-pool", bad_pool])
                self.assertEqual(cm.exception.code, 2)
        disc = r.Service("disc-prov", "disc-prov", {"bulk": 1}, "subscription", models={"bulk": "m"})
        q_disc = {s.name: {"remaining": 0.0} for s in r.SERVICES}
        q_disc["disc-prov"] = {"remaining": 90.0}
        with fake_paseo(), \
                mock.patch.object(r, "discover", return_value=[*r.SERVICES, disc]), \
                mock.patch.object(r, "load_snapshot", return_value=(q_disc, 5.0)), \
                mock.patch.object(r, "operator_disabled", return_value=set()):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = r.main(["plan", "--kinds", "bulk", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["slices"][0]["service"], "disc-prov")
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = r.main(["plan", "--kinds", "bulk", "--exclude-pool", "disc-prov", "--json"])
            self.assertEqual(rc2, 0)
            self.assertIsNone(json.loads(buf2.getvalue())["slices"][0]["service"])
        q.pop("antigravity-neon")
        q.pop("antigravity-carbon")
        self.assertIsNone(r.route("frontier", quota=q))          # no reading fails closed

    def test_unmeasured_carbon_inherits_neon_measured_pool_fits_on_shared_window(self):
        q = {**IDLE, "codex": {"remaining": 0.0}, "claude": {"remaining": 0.0},
             "antigravity-neon": {"remaining": 20.0}, "antigravity-carbon": {"remaining": 20.0}}
        neon_rows: list[dict[str, Any]] = [{"measured_usage_pct": 25.0}] * 3
        carbon_rows: list[dict[str, Any]] = []
        def fake_rows(svc, kind, info=None):
            if svc.name == "antigravity-neon":
                return list(neon_rows)
            if svc.name == "antigravity-carbon":
                return list(carbon_rows)
            return []
        with mock.patch.object(r, "kind_rows", side_effect=fake_rows):
            self.assertFalse(r.pool_fits(r.BY_NAME["antigravity-neon"], "frontier", q["antigravity-neon"]))
            self.assertFalse(r.pool_fits(r.BY_NAME["antigravity-carbon"], "frontier", q["antigravity-carbon"]))
            self.assertIsNone(r.route("frontier", quota=q))
            carbon_rows.extend([{"measured_usage_pct": 18.0}] * 3)
            self.assertTrue(r.pool_fits(r.BY_NAME["antigravity-carbon"], "frontier", q["antigravity-carbon"]))
            carbon_rows[:] = [{"measured_usage_pct": 30.0}] * 3
            self.assertFalse(r.pool_fits(r.BY_NAME["antigravity-carbon"], "frontier", q["antigravity-carbon"]))

            # Multi-window readings: 3 scalar rows or 3 samples of one window ("5h") do not drop Neon's
            # bound on another shared window ("weekly") where Carbon still has fewer than 3 samples.
            win_info = {"remaining": 20.0, "windows": {"5h": 40.0, "weekly": 20.0}}
            neon_rows[:] = [{"measured_usage_windows": {"5h": 15.0, "weekly": 25.0}}] * 3
            carbon_rows[:] = [{"measured_usage_pct": 10.0}] * 3
            self.assertFalse(r.pool_fits(r.BY_NAME["antigravity-carbon"], "frontier", win_info))
            carbon_rows[:] = [{"measured_usage_windows": {"5h": 10.0}}] * 3
            self.assertFalse(r.pool_fits(r.BY_NAME["antigravity-carbon"], "frontier", win_info))
            # Carbon's calibrated "5h" (10%) overrides Neon's over-budget "5h" (45%) while Neon's "weekly" (15%) fits.
            neon_rows[:] = [{"measured_usage_windows": {"5h": 45.0, "weekly": 15.0}}] * 3
            self.assertTrue(r.pool_fits(r.BY_NAME["antigravity-carbon"], "frontier", win_info))
            # Uncalibrated on "5h": Neon's 45% still blocks Carbon.
            carbon_rows[:] = []
            self.assertFalse(r.pool_fits(r.BY_NAME["antigravity-carbon"], "frontier", win_info))
            # Calibrated on all shared windows: Carbon's own weekly (18%) governs even when Neon weekly is 25%.
            neon_rows[:] = [{"measured_usage_windows": {"5h": 15.0, "weekly": 25.0}}] * 3
            carbon_rows[:] = [{"measured_usage_windows": {"5h": 10.0, "weekly": 18.0}}] * 3
            self.assertTrue(r.pool_fits(r.BY_NAME["antigravity-carbon"], "frontier", win_info))

    def test_fallback_block_refuses_fallback_after_pool_while_predecessors_usable_and_admits_when_short(self):
        fb = replace(r.BY_NAME["antigravity-carbon"], fallback_after=("codex", "claude"))
        services = tuple(fb if s.name == "antigravity-carbon" else s for s in r.SERVICES)
        with mock.patch.object(r, "KEEPER_RESERVE", None), mock.patch.object(r, "SERVICES", services), \
                mock.patch.dict(r.BY_NAME, {"antigravity-carbon": fb}):
            q = {**IDLE, "antigravity-carbon": {"remaining": 90.0}}
            reason = r.fallback_block(fb, "frontier", q)
            self.assertIsNotNone(reason)
            self.assertIn("is a fallback behind codex, claude", reason)
            self.assertIsNone(
                r.route("frontier", quota=q, exclude={"codex", "claude", "antigravity-neon", "cursor-grok"})
            )

            q_short = {**q, "codex": {"remaining": 0.0}}
            self.assertIsNone(r.fallback_block(fb, "frontier", q_short))
            chosen = r.route("frontier", quota=q_short, exclude={"claude", "antigravity-neon", "cursor-grok"})
            self.assertIsNotNone(chosen)
            self.assertEqual(chosen.service.name, "antigravity-carbon")

            q_missing = dict(q_short)
            q_missing.pop("antigravity-carbon")
            self.assertIsNone(
                r.route("frontier", quota=q_missing, exclude={"claude", "antigravity-neon", "cursor-grok"})
            )


class TestFableWaitsNeverDegrades2026_11_13(unittest.TestCase):
    """Operator 2026-11-13: "If we are out of Fable use for a time period we should wait, not automatically degrade." A claude
    frontier slice is Fable or nothing; other frontier families (astra, Neon, Carbon) are not a degrade and keep their order."""
    RESET = "2026-11-20T10:00:00+00:00"
    SHORT: ClassVar[dict[str, Any]] = {"remaining": 90.0, "sublimits": {"fable": 4.0}, "sublimit_resets": {"fable": RESET}}
    NO_OTHER: ClassVar[dict[str, Any]] = {**IDLE, "codex": {"remaining": 0.0}}

    def test_suggest_model_never_substitutes_opus(self):
        for left in (97.0, 14.9, 0.0):
            model = r.suggest_model(r.BY_NAME["claude"], "frontier", {"sublimits": {"fable": left}})
            self.assertEqual(model, "claude-mythos-5-2 --effort high", left)

    def test_claude_is_not_a_frontier_candidate_while_fable_is_short(self):
        q = {**self.NO_OTHER, "claude": dict(self.SHORT)}
        self.assertIsNone(r.route("frontier", quota=q, role="keeper"))
        self.assertTrue(r.fable_short(q["claude"]))
        self.assertEqual([c for k, c in r.plan(["frontier", "frontier"], quota=q, role="keeper")], [None, None])
        # judgment still goes to Opus: that is the judgment role, not a degraded frontier slice
        self.assertEqual(r.route("judgment", quota={**q, "claude": {"remaining": 90.0, "sublimits": {"fable": 4.0}}}, role="keeper").model,
                         "opus --effort medium")

    def test_another_frontier_family_still_takes_the_slice(self):
        q = {**IDLE, "claude": dict(self.SHORT)}                    # codex has room
        c = r.route("frontier", quota=q)
        self.assertEqual(c.service.name, "codex")
        self.assertNotIn("claude", [s for s in c.alternatives])

    def test_the_wait_reason_names_the_fable_reset(self):
        why = r.unrouted_why("frontier", {**self.NO_OTHER, "claude": dict(self.SHORT)})
        self.assertIn("WAIT for Fable 5.2", why)
        self.assertIn("do not run this on Opus", why)
        self.assertIn("4% left", why)
        self.assertIn("2026-11-20T10:00:00Z", why)
        self.assertIn("bin/fable-wait add", why)

    def test_the_wait_reason_when_the_reset_is_unknown_or_past(self):
        short = {"remaining": 90.0, "sublimits": {"fable": 4.0}}
        self.assertIn("reset time is not in the quota reading", r.fable_wait_why(short))
        self.assertIn("has passed", r.fable_wait_why({**short, "sublimit_resets": {"fable": "2026-11-01T00:00:00Z"}}))
        self.assertIn("is not in the quota", r.fable_wait_why({**short, "sublimit_resets": {"fable": "garbage"}}))
        self.assertIsNone(r.fable_wait_why({"remaining": 90.0, "sublimits": {"fable": 80.0}}))
        self.assertIsNone(r.fable_wait_why({"remaining": 90.0}))
        self.assertIsNone(r.fable_wait_why(None))

    def test_the_wait_reason_is_only_for_frontier(self):
        q = {**self.NO_OTHER, "claude": dict(self.SHORT)}
        self.assertNotIn("WAIT for Fable", r.unrouted_why("code", q))
        self.assertNotIn("WAIT for Fable", r.unrouted_why("frontier", {**self.NO_OTHER}))

    def test_plan_prints_the_wait_line(self):
        q = {**self.NO_OTHER, "claude": dict(self.SHORT)}
        for extra in ([], ["--json"]):
            out = io.StringIO()
            with mock.patch.object(r, "load_snapshot", return_value=(q, 10.0)), contextlib.redirect_stdout(out):
                rc = r.main(["plan", "--kinds", "frontier", *extra])
            self.assertEqual(rc, 0, extra)
            text = out.getvalue()
            self.assertIn("WAIT for Fable 5.2", text)
            self.assertIn("2026-11-20T10:00:00Z", text)
            self.assertNotIn("--provider claude", text)

    def test_paseo_usage_carries_the_fable_reset(self):
        rows = [{"sourceId": "claude", "fetchedAt": r.datetime.now(r.UTC).isoformat(), "report": {"status": "available", "windows": [
            {"id": "weekly", "label": "Weekly", "remainingPct": 84, "resetsAt": "2026-11-20T10:00:00.130048+00:00"},
            {"id": "weekly_model_fable", "label": "Weekly · Fable", "remainingPct": 5,
             "resetsAt": "2026-11-20T10:00:00.130176+00:00"}]}}]
        pool = r.usage_from_paseo(rows)["claude"]
        self.assertEqual(pool["sublimits"], {"fable": 5.0})
        self.assertEqual(pool["sublimit_resets"], {"fable": "2026-11-20T10:00:00.130176+00:00"})
        self.assertIn("2026-11-20T10:00:00Z", r.fable_wait_why(pool))

    def test_aiuse_snapshot_carries_the_fable_reset(self):
        q = TestFableSublimitAndCursorSplit.load(self, [{"provider": "claude", "windows": [
            {"label": "Claude Code weekly", "pool_family": "default", "remaining_percent": 96.0, "headroom_percent": 96.0,
             "state": "ok", "quota_scope": "shared", "resets_at": "2099-01-01T09:59:59+00:00"},
            {"label": "Claude Code weekly - Fable", "pool_family": "fable", "remaining_percent": 0.0, "headroom_percent": 0.0,
             "state": "exhausted", "quota_scope": "model_sublimit", "shared_pool_family": "default",
             "max_share_of_parent_percent": 50.0, "resets_at": "2099-01-01T10:00:00+00:00"}]}])
        self.assertEqual(q["claude"]["sublimits"], {"fable": 0.0})
        self.assertEqual(q["claude"]["sublimit_resets"], {"fable": "2099-01-01T10:00:00+00:00"})

    def test_an_exhausted_window_reads_refilled_once_its_reset_has_passed(self):
        # a 0% window whose reset is already in the past is stale, not exhausted: re-probe (2026-11-20).
        q = TestFableSublimitAndCursorSplit.load(self, [{"provider": "claude", "windows": [
            {"label": "Claude Code weekly", "pool_family": "default", "remaining_percent": 0.0, "headroom_percent": 0.0,
             "state": "exhausted", "quota_scope": "shared", "resets_at": "2020-01-01T00:00:00+00:00"}]}])
        self.assertIsNone(q["claude"]["remaining"])

    def test_a_merge_keeps_the_reset(self):
        into = {"claude": {"remaining": 80.0, "windows": {}, "sublimits": {"fable": 3.0},
                           "sublimit_resets": {"fable": self.RESET}}}
        r._merge_pool(into, "claude", {"remaining": 70.0, "windows": {}, "sublimits": {}})
        self.assertEqual(into["claude"]["sublimit_resets"], {"fable": self.RESET})
        self.assertEqual(into["claude"]["remaining"], 70.0)

    def test_a_merge_takes_the_later_reset_whichever_entry_is_tighter(self):
        old_reset, new_reset = "2026-11-13T10:00:00+00:00", "2026-11-20T10:00:00+00:00"
        for first, second in ((old_reset, new_reset), (new_reset, old_reset)):
            into = {"claude": {"remaining": 80.0, "windows": {}, "sublimits": {}, "sublimit_resets": {"fable": first}}}
            r._merge_pool(into, "claude", {"remaining": 70.0, "windows": {}, "sublimits": {}, "sublimit_resets": {"fable": second}})
            self.assertEqual(into["claude"]["sublimit_resets"], {"fable": new_reset})
        into = {"claude": {"remaining": 80.0, "windows": {}, "sublimits": {}, "sublimit_resets": {"fable": "garbage"}}}
        r._merge_pool(into, "claude", {"remaining": 70.0, "windows": {}, "sublimits": {}, "sublimit_resets": {"fable": new_reset}})
        self.assertEqual(into["claude"]["sublimit_resets"], {"fable": new_reset})        # a readable stamp beats an unreadable one

    def test_the_wait_reason_does_not_claim_other_pools_were_full(self):
        why = r.fable_wait_why(dict(self.SHORT))
        self.assertIn("no other frontier pool was eligible", why)
        self.assertNotIn("has room", why)

    def test_the_frontier_fallback_pool_replaces_claude_without_naming_it(self):
        """Before 2026-11-13 claude was dropped only when a fallback listed it; now it is dropped whatever the fallbacks say."""
        q = {**IDLE, "claude": dict(self.SHORT), "codex": {"remaining": 0.0}}
        with mock.patch.dict(os.environ, {"ROUTE_AGENT_CALIBRATED_FLOOR": "off"}):
            names = [s.name for s in r.discover(q) if s.eligible("frontier", q)]
        self.assertIn("claude", names)                       # eligible on paper ...
        self.assertIsNone(r.route("frontier", quota=q))      # ... never offered while Fable is short
