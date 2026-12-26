"""Model-family resolution (bin/model_family.py, route_agent integration; operator 2026-11-21: newest version always)."""
from __future__ import annotations

import json
import sys
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import model_family as mf  # noqa: E402
import route_agent as r  # noqa: E402

AGY = {
    "antigravity": [
        {"id": "gemini-4-neon", "thinkingOptionIds": ["low", "medium", "high", "xhigh"]},
        {"id": "gemini-4-carbon", "thinkingOptionIds": ["low", "medium", "high"]},
    ]
}
AGY_LEGACY = {"antigravity": ["gemini-4-neon-high", "gemini-4-carbon-high"]}
CODEX = ["gpt-6-astra", "gpt-6.1-sol", "gpt-6-sol", "gpt-6.2-sol", "gpt-6.2-astra", "gpt-6.1-terra", "gpt-5.6-sol",
         "gpt-6-luna"]


class TestVersionOrdering:
    def test_newer_minor_wins_not_lexical(self):
        assert mf.newest("gpt-*-sol", ["gpt-6-sol", "gpt-6.1-sol", "gpt-6.2-sol"]) == "gpt-6.2-sol"
        assert mf.newest("gpt-*-astra", ["gpt-6-astra", "gpt-6.2-astra"]) == "gpt-6.2-astra"

    def test_two_digit_minor_beats_one_digit(self):
        assert mf.newest("gpt-*-sol", ["gpt-6.9-sol", "gpt-6.10-sol"]) == "gpt-6.10-sol"

    def test_major_beats_minor_and_bare_beats_older_major(self):
        assert mf.newest("gemini-*-flash", ["gemini-3.8-flash", "gemini-4-flash"]) == "gemini-4-flash"
        assert mf.newest("gpt-*-sol", ["gpt-5.6-sol", "gpt-6-sol"]) == "gpt-6-sol"

    def test_bare_major_is_older_than_its_minor(self):
        assert mf.version_key(("6",)) < mf.version_key(("6.1",)) < mf.version_key(("6.2",))

    def test_family_does_not_match_other_families_or_suffixes(self):
        assert mf.newest("gpt-*-sol", CODEX) == "gpt-6.2-sol"
        assert mf.newest("gpt-*-sol", ["gpt-6.1-terra", "gpt-6.2-sol-mini"]) is None
        ids = ["gemini-4-neon-high", "gemini-4-neon-xhigh", "gemini-pro-orchestrator-neon"]
        assert mf.newest("gemini-*-neon-high", ids) == "gemini-4-neon-high"

    def test_literal_is_not_a_family(self):
        assert not mf.is_family("gpt-6-astra")
        assert mf.resolve("gpt-6-astra", ["gpt-6.2-astra"]) == mf.Resolution("gpt-6-astra", "gpt-6-astra", "literal")

    def test_tie_is_deterministic(self):
        assert mf.newest("gpt-*-sol", ["gpt-6-sol", "gpt-06-sol"]) == "gpt-6-sol"


class TestResolve:
    def test_catalog_newest(self):
        res = mf.resolve("gpt-*-astra", CODEX)
        assert (res.model, res.source, res.newest) == ("gpt-6.2-astra", "catalog", "gpt-6.2-astra")

    def test_hold_honoured_until_its_last_day(self):
        hold = mf.Hold("gpt-6.1-sol", date(2026, 12, 1), "regression in 6.2")
        for today in (date(2026, 11, 21), date(2026, 12, 1)):
            res = mf.resolve("gpt-*-sol", CODEX, holds={"gpt-*-sol": hold}, today=today)
            assert (res.model, res.source, res.newest) == ("gpt-6.1-sol", "hold", "gpt-6.2-sol")
            assert "until 2026-12-01" in res.note
            assert "regression in 6.2" in res.note
            assert "newest catalog id is gpt-6.2-sol" in res.note

    def test_hold_expired_returns_newest_and_says_so(self):
        hold = mf.Hold("gpt-6.1-sol", date(2026, 12, 1))
        res = mf.resolve("gpt-*-sol", CODEX, holds={"gpt-*-sol": hold}, today=date(2026, 12, 2))
        assert (res.model, res.source) == ("gpt-6.2-sol", "catalog")
        assert "expired 2026-12-01" in res.note

    def test_hold_for_another_family_is_ignored(self):
        hold = mf.Hold("gpt-6.1-sol", date(2999, 1, 1))
        assert mf.resolve("gpt-*-astra", CODEX, holds={"gpt-*-sol": hold}).model == "gpt-6.2-astra"

    def test_catalog_missing_falls_back_to_state(self):
        res = mf.resolve("gpt-*-astra", None, last="gpt-6.2-astra")
        assert (res.model, res.source) == ("gpt-6.2-astra", "state")
        assert "catalog unreadable" in res.note
        assert "last resolved id gpt-6.2-astra from state" in res.note

    def test_no_match_falls_back_to_state(self):
        res = mf.resolve("gpt-*-astra", ["gpt-6-luna"], last="gpt-6-astra")
        assert (res.model, res.source) == ("gpt-6-astra", "state")
        assert "no catalog id matches" in res.note

    def test_catalog_missing_and_no_state_is_unresolved(self):
        res = mf.resolve("gpt-*-astra", None)
        assert (res.model, res.source, res.resolved) == ("gpt-*-astra", "unresolved", False)
        assert "no id recorded in state" in res.note

    def test_a_hold_applies_even_with_the_catalog_unreadable(self):
        hold = mf.Hold("gpt-6.1-sol", date(2999, 1, 1))
        res = mf.resolve("gpt-*-sol", None, holds={"gpt-*-sol": hold})
        assert (res.model, res.source) == ("gpt-6.1-sol", "hold")


class TestHoldParsing:
    def test_parse(self):
        holds = mf.parse_holds({"gpt-*-sol": {"model": "gpt-6.1-sol", "until": "2026-12-01", "reason": "why"}})
        assert holds == {"gpt-*-sol": mf.Hold("gpt-6.1-sol", date(2026, 12, 1), "why")}

    def test_toml_date_value(self):
        assert mf.parse_holds({"f-*": {"model": "f-1", "until": date(2026, 1, 2)}})["f-*"].until == date(2026, 1, 2)

    @pytest.mark.parametrize("row", [{"until": "2026-12-01"}, {"model": "x"}, {"model": "x", "until": "soon"}, "x"])
    def test_malformed_rows_are_refused(self, row):
        with pytest.raises(ValueError, match="gpt-"):
            mf.parse_holds({"gpt-*-sol": row})

    def test_empty_is_no_hold(self):
        assert mf.parse_holds(None) == {} == mf.parse_holds({})


class TestState:
    def test_first_sighting_is_not_a_change_then_a_newer_id_is(self, tmp_path):
        path = tmp_path / "state.json"
        t0 = datetime(2026, 11, 21, 12, 0, tzinfo=UTC)
        assert mf.record("codex", "gpt-*-astra", "gpt-6-astra", now=t0, path=path) is False
        assert mf.record("codex", "gpt-*-astra", "gpt-6-astra", now=t0, path=path) is False
        assert mf.record("codex", "gpt-*-astra", "gpt-6.2-astra", now=t0, path=path) is True
        row = mf.load_state(path)["codex:gpt-*-astra"]
        assert (row["id"], row["previous"], row["changed_at"]) == ("gpt-6.2-astra", "gpt-6-astra", "2026-11-21T12:00:00Z")
        assert mf.last_id("codex", "gpt-*-astra", path) == "gpt-6.2-astra"

    def test_unreadable_or_garbage_state_reads_empty(self, tmp_path):
        assert mf.load_state(tmp_path / "missing.json") == {}
        bad = tmp_path / "bad.json"
        bad.write_text("not json")
        assert mf.load_state(bad) == {}

    def test_unwritable_state_directory_is_ignored(self, tmp_path):
        blocker = tmp_path / "file"
        blocker.write_text("x")
        assert mf.record("codex", "f-*", "f-1", path=blocker / "state.json") is False


# --- route_agent integration ------------------------------------------------------------------------------------------

@pytest.fixture
def catalog(tmp_path, monkeypatch):
    """Point route_agent at a per-test catalog and state file; returns a setter for the catalog."""
    path = tmp_path / "catalog.json"
    monkeypatch.setenv("ROUTE_AGENT_MODEL_CATALOG_JSON", str(path))
    monkeypatch.setenv("ROUTE_AGENT_MODEL_STATE", str(tmp_path / "state.json"))

    def put(data):
        path.write_text(json.dumps(data))
        r.MODEL_RESOLUTIONS.clear()

    r.reload_policy()           # config/ade.toml: earlier tests may leave the legacy fixture policy loaded
    r.MODEL_RESOLUTIONS.clear()
    yield put
    r.MODEL_RESOLUTIONS.clear()


def svc(name):
    return r.BY_NAME[name]


class TestRouteAgentResolution:
    def test_roster_families_resolve_to_the_newest_catalog_id(self, catalog):
        catalog({"codex": CODEX, **AGY})
        assert r.suggest_model(svc("codex"), "frontier", {}) == "gpt-6.2-astra --effort high"
        assert r.suggest_model(svc("codex"), "judgment", {}) == "gpt-6.2-sol --effort high"
        assert r.suggest_model(svc("codex"), "code", {}) == "gpt-6.2-sol --effort medium"
        assert r.suggest_model(svc("codex"), "bulk", {}) == "gpt-6-luna --effort low"
        assert r.suggest_model(svc("antigravity-neon"), "frontier", {}) == "gemini-4-neon --effort high"
        assert r.suggest_model(svc("antigravity-carbon"), "frontier", {}) == "gemini-4-carbon --effort high"

    def test_a_release_during_a_wave_needs_no_config_edit(self, catalog):
        catalog({"codex": ["gpt-6-astra", "gpt-6.1-sol"]})
        assert r.suggest_model(svc("codex"), "frontier", {}).startswith("gpt-6-astra ")
        catalog({"codex": ["gpt-6-astra", "gpt-6.2-astra", "gpt-6.1-sol"]})
        assert r.suggest_model(svc("codex"), "frontier", {}).startswith("gpt-6.2-astra ")

    def test_literal_ids_pass_through(self, catalog):
        catalog({"codex": CODEX})
        assert r.suggest_model(svc("zai"), "mechanical", {}) == "zai/glm-5.3-flash --effort low"
        assert r.suggest_model(svc("claude"), "judgment", {}) == "opus --effort high"

    def test_dispatch_line_carries_the_resolved_id(self, catalog):
        catalog({"codex": CODEX})
        c = r.Choice(svc("codex"), 50.0, 0.0, model=r.suggest_model(svc("codex"), "frontier", {}), kind="frontier")
        assert "--provider codex/gpt-6.2-astra --thinking high" in c.dispatch

    def test_catalog_missing_uses_state_and_the_note_says_so(self, catalog, tmp_path):
        catalog({"codex": CODEX})
        assert r.suggest_model(svc("codex"), "frontier", {}).startswith("gpt-6.2-astra")
        catalog({})                                           # the provider key is gone: the catalog cannot say
        assert r.suggest_model(svc("codex"), "frontier", {}).startswith("gpt-6.2-astra")
        note = r.model_note(svc("codex"), "frontier")
        assert "catalog unreadable" in note and "from state" in note

    def test_unresolved_family_is_a_dispatch_warning(self, catalog):
        catalog({})
        model = r.suggest_model(svc("codex"), "frontier", {})
        assert model.startswith("gpt-*-astra")
        c = r.Choice(svc("codex"), 50.0, 0.0, model=model, kind="frontier",
                     placement=r.Placement(lead="cad27907-8a41-4216-bd80-7851fb86aca6", slice="s", cwd="/tmp/x"))
        assert any("did not resolve" in w for w in c.dispatch_warnings)

    def test_hold_in_policy_is_honoured_then_expires(self, catalog, monkeypatch):
        catalog({"codex": CODEX})
        routing = dict(r.POLICY["routing"])
        monkeypatch.setitem(r.POLICY, "routing", routing)
        routing["model_holds"] = {"gpt-*-sol": {"model": "gpt-6.1-sol", "until": "2999-01-01", "reason": "test"}}
        assert r.suggest_model(svc("codex"), "judgment", {}) == "gpt-6.1-sol --effort high"
        assert "held at gpt-6.1-sol" in r.model_note(svc("codex"), "judgment")
        r.MODEL_RESOLUTIONS.clear()
        routing["model_holds"] = {"gpt-*-sol": {"model": "gpt-6.1-sol", "until": "2000-01-01", "reason": "test"}}
        assert r.suggest_model(svc("codex"), "judgment", {}) == "gpt-6.2-sol --effort high"
        assert "expired 2000-01-01" in r.model_note(svc("codex"), "judgment")

    def test_models_command_reports_a_changed_family(self, catalog, capsys):
        catalog({"codex": ["gpt-6-astra", "gpt-6.1-sol", "gpt-6-luna"], "cursor": ["grok-4.7"], **AGY})
        assert r.main(["models"]) == 0
        assert "CHANGED" not in capsys.readouterr().out
        catalog({"codex": ["gpt-6-astra", "gpt-6.2-astra", "gpt-6.1-sol", "gpt-6-luna"], "cursor": ["grok-4.7"], **AGY})
        assert r.main(["models"]) == 0
        out = capsys.readouterr().out
        assert "gpt-*-astra" in out and "gpt-6.2-astra" in out
        assert "CHANGED from gpt-6-astra" in out

    def test_models_json_and_unresolved_exit(self, catalog, capsys):
        catalog({})
        assert r.main(["models", "--json"]) == 1
        fams = {f["family"]: f for f in json.loads(capsys.readouterr().out)["families"]}
        assert fams["gpt-*-astra"]["source"] == "unresolved"

    def test_frontier_token_family_matches_a_newer_release(self, catalog):
        assert r.is_frontier_model("gpt-6.2-astra")
        assert r.is_frontier_model("gpt-6-astra")
        assert not r.is_frontier_model("gpt-6.2-sol")
        assert not r.is_frontier_model("gemini-4-argon-high")
        assert not r.is_frontier_model("gemini-4-carbon-high")
    def test_a_newer_frontier_family_token_does_not_match_a_variant_line(self, catalog):
        assert not r.is_frontier_model("gpt-7-mini-astra")


# --- repair round 1 (adversary 2026-11-21): version-only wildcards, adjust vs Neon, state lock ------------------------------

class TestWildcardIsVersionOnly:
    """MED-2: a `*` stands for a version, so a different line of the family never wins as 'newest'."""

    def test_sol_ignores_mini_lite_flash_and_preview_lines(self):
        ids = ["gpt-6.1-sol", "gpt-7-mini-sol", "gpt-9-lite-sol", "gpt-8-flash-sol", "gpt-9-preview-sol"]
        assert mf.newest("gpt-*-sol", ids) == "gpt-6.1-sol"

    def test_neon_ignores_variant_lines_and_dates(self):
        ids = ["gemini-4-neon-high", "gemini-4.5-flash-lite-neon-high", "gemini-5-preview-neon-high",
               "gemini-20261121-neon-high", "gemini-4-neon-high-preview"]
        assert mf.newest("gemini-*-neon-high", ids) == "gemini-4-neon-high"

    def test_a_variant_alone_is_no_match_so_state_is_used(self):
        res = mf.resolve("gpt-*-sol", ["gpt-7-mini-sol"], last="gpt-6.1-sol")
        assert (res.source, res.model) == ("state", "gpt-6.1-sol")

    def test_real_versions_still_order_numerically(self):
        ids = ["gpt-6.9-sol", "gpt-6.10-sol", "gpt-7-mini-sol"]
        assert mf.newest("gpt-*-sol", ids) == "gpt-6.10-sol"
        assert mf.newest("gpt-*-sol", [*ids, "gpt-7-sol"]) == "gpt-7-sol"

    def test_question_mark_is_one_digit(self):
        assert mf.newest("gpt-?-sol", ["gpt-6-sol", "gpt-x-sol", "gpt-7-sol", "gpt-6.2-sol"]) == "gpt-7-sol"

    def test_family_ids_in_the_roster_resolve_the_same_way(self, catalog):
        catalog({"codex": [*CODEX, "gpt-7-mini-sol", "gpt-8-mini-astra"]})
        assert r.suggest_model(svc("codex"), "judgment", {}).startswith("gpt-6.2-sol")
        assert r.suggest_model(svc("codex"), "frontier", {}).startswith("gpt-6.2-astra")


class TestAdjustAcceptsAServiceOwnFrontierModel:
    """MED-1: Neon is frontier r3 (ruling 2026-11-21) but not a `[dispatch].frontier_models` token; adjust must not refuse it."""

    CFG = {"never_target": ["omp"]}

    def refusal(self, name, model):
        import route_adjust as ra
        choice = r.Choice(svc(name), 50.0, 0.0, model=model, kind="frontier")
        return ra._refusal(r, "frontier", choice, self.CFG)

    def test_neon_frontier_slice_is_not_refused(self, catalog):
        catalog(AGY)
        assert self.refusal("antigravity-neon", "gemini-4-neon-high --effort high") is None
        assert self.refusal("antigravity-neon", "gemini-5-neon-high") is None          # a newer release, still its own model

    def test_other_frontier_models_still_pass(self, catalog):
        catalog({"codex": CODEX, **AGY})
        assert self.refusal("codex", "gpt-6.2-astra --effort high") is None
        assert self.refusal("antigravity-carbon", "gemini-4-carbon-high --effort high") is None

    def test_a_cheaper_model_on_a_frontier_ranked_pool_is_still_refused(self, catalog):
        catalog({"codex": CODEX})
        assert "cheaper tier" in (self.refusal("codex", "gpt-6.2-sol --effort high") or "")
        assert "cheaper tier" in (self.refusal("claude", "opus --effort high") or "")
        assert "cheaper tier" in (self.refusal("antigravity-neon", "gemini-4-flash-high") or "")

    def test_a_pool_that_does_not_rank_frontier_is_refused_even_on_its_own_model(self, catalog):
        assert "frontier" not in svc("zai").good_at
        assert "cheaper tier" in (self.refusal("zai", svc("zai").models.get("research", "glm-5").split()[0]) or "")

    def test_is_frontier_slice_model(self, catalog):
        assert r.is_frontier_slice_model("gemini-4.1-neon-high --effort high")
        assert r.is_frontier_slice_model("gemini-4-carbon-high --effort high")
        assert r.is_frontier_slice_model("gpt-6.2-astra")
        assert not r.is_frontier_slice_model("gemini-4-flash-high")
        assert not r.is_frontier_slice_model("gemini-4.5-flash-lite-neon-high")
        assert not r.is_frontier_slice_model("")

    def test_neon_is_not_a_frontier_model_for_floors_and_gates(self, catalog):
        """Putting it in `frontier_models` would floor and gate every Neon/Carbon judgment/code/research slice as a frontier one."""
        assert not r.is_frontier_model("gemini-4-neon-high")
        assert not r.is_frontier_model("gemini-4-carbon-high")


class TestLowRepairs:
    def test_provider_map_follows_the_version(self):
        for model in ("gemini-4.1-neon-high", "gemini-5-neon-high",
                      "gemini-4-carbon-high", "gemini-5-carbon-high",
                      "gemini-4-carbon --effort high"):
            assert r.map_agent_to_provider("antigravity", model) == ("antigravity", "gemini"), model
        for unrouted in ("gemini-4-argon-high", "gemini-4-hydrogen-high", "gemini-5-flash-high",
                         "gemini-pro-orchestrator-neon", "gemini-4-neon-high-preview", "claude-opus-5-5"):
            assert r.map_agent_to_provider("antigravity", unrouted) is None, unrouted

    def test_unresolved_family_warns_on_a_placement_less_route_too(self, catalog):
        catalog({})
        model = r.suggest_model(svc("codex"), "frontier", {})
        c = r.Choice(svc("codex"), 50.0, 0.0, model=model, kind="frontier")      # `route`: no placement
        warns = c.dispatch_warnings
        assert any("did not resolve" in w for w in warns)
        assert any("no placement" in w for w in warns)

    def test_resolved_family_adds_no_family_warning(self, catalog):
        catalog({"codex": CODEX})
        model = r.suggest_model(svc("codex"), "frontier", {})
        c = r.Choice(svc("codex"), 50.0, 0.0, model=model, kind="frontier")
        assert not any("did not resolve" in w for w in c.dispatch_warnings)


class TestStateLock:
    def test_record_waits_for_the_lock_then_keeps_both_rows(self, tmp_path):
        import threading
        path = tmp_path / "state.json"
        assert mf.record("codex", "a-*", "a-1", path=path) is False
        done = threading.Event()
        result: list[bool] = []

        def other():
            result.append(mf.record("codex", "b-*", "b-1", path=path))
            done.set()

        with mf._locked(path):
            t = threading.Thread(target=other)
            t.start()
            assert not done.wait(0.4), "record() wrote while another writer held the state lock"
        assert done.wait(5)
        t.join()
        assert result == [False]
        assert set(mf.load_state(path)) == {"codex:a-*", "codex:b-*"}

    def test_many_writers_lose_no_family(self, tmp_path):
        import threading
        path = tmp_path / "state.json"
        fams = [f"f{i}-*" for i in range(24)]
        threads = [threading.Thread(target=mf.record, args=("p", f, f"{f[:-1]}1"), kwargs={"path": path}) for f in fams]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert set(mf.load_state(path)) == {f"p:{f}" for f in fams}

    def test_failed_write_leaves_no_temp_file(self, tmp_path, monkeypatch):
        path = tmp_path / "state.json"

        def boom(*_a, **_k):
            raise OSError("disk full")

        monkeypatch.setattr(mf.os, "replace", boom)
        assert mf.record("p", "f-*", "f-1", path=path) is False
        assert [p.name for p in tmp_path.iterdir() if p.name != "state.json.lock"] == []


class TestUnresolvedFamilyStaysFrontier:
    """PR 881 r2 LOW-1: with no catalog and no state the family string stays in the line; it keeps its frontier floor/refusal."""

    def test_unresolved_family_string_is_still_frontier(self, catalog):
        assert r.is_frontier_model("gpt-*-astra --effort high")
        assert not r.is_frontier_model("gemini-*-argon-high")
        assert r.is_frontier_slice_model("gemini-*-carbon-high")
        assert not r.is_frontier_model("gpt-*-sol --effort high")
        assert not r.is_frontier_model("gemini-*-neon-high")

    def test_unresolved_neon_and_astra_slices_are_not_refused_by_adjust(self, catalog):
        import route_adjust as ra
        catalog({})
        for name, model in (("antigravity-neon", "gemini-*-neon-high"), ("codex", "gpt-*-astra --effort high")):
            choice = r.Choice(svc(name), 50.0, 0.0, model=model, kind="frontier")
            assert ra._refusal(r, "frontier", choice, {"never_target": ["omp"]}) is None, name

    def test_frontier_floor_survives_an_unresolved_family(self, catalog):
        frontier = r.is_frontier_model("gpt-*-astra")
        assert r.floor_lookup({"codex": 10.0, "codex:frontier": 60.0}, "codex", "frontier", frontier) == 60.0


class TestNoPiToAntigravityInstruction:
    """PR 881 r2 MED-1: no instruction tells an agent to switch a Pi agent onto an antigravity/* model."""

    ROOT = Path(__file__).resolve().parent.parent

    def test_model_routing_skill_names_no_antigravity_pi_switch_target(self):
        text = (self.ROOT / "skills" / "model-routing" / "SKILL.md").read_text()
        e1b = text[text.index("E1b."):text.index("E1c.")]
        assert "never an `antigravity/*` model" in e1b
        # every `antigravity/` left in E1b is the prohibition or the new-native-agent route, never a switch target
        rest = e1b.replace("never an `antigravity/*` model", "").replace("--provider antigravity/<newest gemini family id>", "")
        assert "antigravity/" not in rest, rest


class TestCursorGrokRoute:
    """Operator 2026-11-21 (skills/research 1b): the newest Grok on Cursor's native provider, as a family, never pinned."""

    CURSOR = ["default", "grok-4.5", "grok-4.7", "grok-4.6", "grok-4.7-fast", "composer-2.5", "kimi-k3"]

    def test_the_newest_grok_resolves_from_the_native_cursor_catalog(self, catalog):
        catalog({"cursor": self.CURSOR})
        for kind in ("research", "frontier"):
            assert r.suggest_model(svc("cursor-grok"), kind, {}) == "grok-4.7", kind
        catalog({"cursor": [*self.CURSOR, "grok-4.10", "grok-5"]})
        assert r.suggest_model(svc("cursor-grok"), "research", {}) == "grok-5"          # no config edit for a release

    def test_no_grok_listed_is_unresolved_not_invented(self, catalog):
        catalog({"cursor": ["default", "composer-2.5"]})
        res = r.resolve_family("cursor", "grok-*")
        assert res.source == "unresolved" and res.model == "grok-*"

    def test_the_service_is_the_cursor_third_party_pool_not_grok_bot(self, catalog):
        s = svc("cursor-grok")
        assert (s.acp_agent, s.pool, s.shares_pool) == ("cursor", None, "cursor")
        assert set(s.good_at) == {"frontier", "research"}
        assert not s.retired
        assert r.map_agent_to_provider("cursor", "grok-4.7") == ("cursor", "third_party")
        for name in ("grok", "grok-bot"):
            assert name not in r.BY_NAME
            assert name in r.POLICY["routing"]["never_route"]

    def test_it_is_a_frontier_slice_model_but_not_a_frontier_model(self, catalog):
        assert r.is_frontier_slice_model("grok-4.7")
        assert not r.is_frontier_model("grok-4.7")           # no frontier floor/gate on it, like Neon
        assert not r.is_frontier_slice_model("grok-code-fast-1x-mini")

    def test_slice_tokens_match_the_whole_model_id(self, catalog):
        """Adversary PR 899 LOW-2: `grok-*` must not make a fast or mini Grok, or a namespaced one, a frontier-slice model."""
        for model in ("grok-4.7", "grok-4.10", "grok-5 --effort high", "grok-*", "GROK-4.7", "Gemini-4-Neon-High"):    # the id family, the unresolved glob, any case
            assert r.is_frontier_slice_model(model), model
        for model in ("grok-4.7-fast", "grok-3-mini", "cursor/grok-4", "xgrok-4", "grok-4-mini --effort high", "grok-bot"):
            assert not r.is_frontier_slice_model(model), model
        for model in ("gemini-4-neon", "gemini-4-neon --effort high", "gemini-*-neon", "gemini-*-neon --effort high",
                      "gemini-4-neon-high", "gemini-4.1-neon-high --effort high", "gemini-*-neon-high"):
            assert r.is_frontier_slice_model(model), model
        for model in ("gemini-4-neon-xhigh", "gemini-4-neon-preview", "antigravity/gemini-4-neon",
                      "antigravity/gemini-4-neon-high"):
            assert not r.is_frontier_slice_model(model), model

    def test_an_underspent_cursor_pool_does_not_lift_grok_to_the_first_frontier_pick(self, catalog):
        """Adversary PR 899 MED-1: the burn-first bonus (4.0) used to put cursor-grok (r4) ahead of Astra/Fable r1/r2 on a month of
        unspent Cursor quota; a frontier slice is not spent to burn quota on a pool outside `frontier_models`."""
        from datetime import UTC, datetime, timedelta
        catalog({"cursor": self.CURSOR, "codex": CODEX})
        resets = (datetime.now(UTC) + timedelta(days=20)).isoformat()
        month = 30 * 24 * 60
        q = {s.name: {"remaining": 70.0, "age_s": 0, "windows": {"weekly": 70.0}} for s in r.SERVICES}
        q["cursor-grok"] = {"remaining": 85.0, "age_s": 0, "windows": {"monthly": 85.0}, "pace_ratio": 0.3,
                            "resets_at": resets, "window_minutes": month}
        assert r.expected_waste(85.0, 0.3, resets, month) >= r.BURN_FIRST_WASTE_MIN       # the bonus WOULD have applied
        got = r.route("frontier", quota=q)
        assert got is not None and got.service.name in {"codex", "claude"}, got and got.service.name
        # still reachable by rank when the better frontier pools have no room
        for name in ("codex", "claude"):
            q[name] = {"remaining": 0.0, "age_s": 0, "windows": {"weekly": 0.0}}
        assert r.route("frontier", quota=q).service.name == "antigravity-neon"       # tail: Neon r3, Carbon r4, cursor-grok r6

    def test_a_hot_astra_pool_still_beats_a_slice_only_frontier_pool(self, catalog):
        """Adversary PR 899 r2 MED-1: the pace penalty (3.0 on frontier) must not carry a frontier slice across the tier line to
        Neon (r3) or cursor-grok (r4) while a `frontier_models` pool has room."""
        catalog({"cursor": self.CURSOR, "codex": CODEX, **AGY})

        def reading(pct, pace=None):
            d = {"remaining": pct, "age_s": 0, "windows": {"weekly": pct}}
            if pace is not None:
                d["pace_ratio"] = pace
            return d
        q = {s.name: reading(0.0) for s in r.SERVICES}
        q.update({"codex": reading(70.0, 1.6), "cursor-grok": reading(95.0)})          # claude and Neon out
        got = r.route("frontier", quota=q)
        assert got is not None and got.service.name == "codex", got and got.service.name
        assert r.plan(["frontier"], quota=q)[0][1].service.name == "codex"
        q.update({"claude": reading(70.0, 1.6), "antigravity-neon": reading(95.0)})      # Neon has room too
        assert r.route("frontier", quota=q).service.name in {"codex", "claude"}
        # the other way round: the slice-only pools still take frontier when no frontier_models pool has room
        q["codex"] = q["claude"] = reading(0.0)
        assert r.route("frontier", quota=q).service.name in {"antigravity-neon", "cursor-grok"}
        q["antigravity-neon"] = reading(0.0)
        assert r.route("frontier", quota=q).service.name == "cursor-grok"
        # and the order only binds kind frontier: research keeps its ranks
        assert r._frontier_slice_only(svc("cursor-grok"), "frontier") and not r._frontier_slice_only(svc("cursor-grok"), "research")
        assert not r._frontier_slice_only(svc("codex"), "frontier") and not r._frontier_slice_only(svc("claude"), "frontier")

    def test_a_repo_frontier_order_overrides_the_slice_only_sort(self, catalog, monkeypatch):
        """Adversary PR 899 r3 note 1: a repo's declared `frontier_order` is an operator override and is checked before the
        slice-only tier term; without it the same quota routes codex."""
        catalog({"cursor": self.CURSOR, "codex": CODEX})
        q = {s.name: {"remaining": 0.0, "age_s": 0, "windows": {"weekly": 0.0}} for s in r.SERVICES}
        q["codex"] = q["cursor-grok"] = {"remaining": 80.0, "age_s": 0, "windows": {"weekly": 80.0}}
        assert r.route("frontier", quota=q, repo="x").service.name == "codex"
        monkeypatch.setattr(r, "repo_frontier_order", lambda repo: ("cursor-grok", "codex") if repo == "x" else ())
        assert r.route("frontier", quota=q, repo="x").service.name == "cursor-grok"
        assert r.route("frontier", quota=q, repo="y").service.name == "codex"

    def test_the_frontier_tail_is_neon_then_carbon_then_grok(self, catalog):
        """2026-11-30: Antigravity Gemini pool routes Neon (r3) then Carbon (r4), ahead of cursor-grok (r6).
        The tail is ordered by static rank, so pressure cannot swap it."""
        catalog({"cursor": self.CURSOR, "codex": CODEX, **AGY})

        def reading(pct):
            return {"remaining": pct, "age_s": 0, "windows": {"weekly": pct}}
        q = {s.name: reading(0.0) for s in r.SERVICES}
        q.update({"antigravity-neon": reading(100.0), "antigravity-carbon": reading(100.0), "cursor-grok": reading(100.0)})
        assert r.route("frontier", quota=q).service.name == "antigravity-neon"
        q["antigravity-neon"] = reading(0.0)
        assert r.route("frontier", quota=q).service.name == "antigravity-carbon"
        q["antigravity-carbon"] = reading(0.0)
        assert r.route("frontier", quota=q).service.name == "cursor-grok"
        # a thin Carbon and a full Grok: pressure does not reorder the tail (Carbon at the frontier floor)
        q["antigravity-carbon"] = reading(60.0)
        assert r.route("frontier", quota=q).service.name == "antigravity-carbon"
        q["antigravity-neon"] = reading(60.0)
        assert r.route("frontier", quota=q).service.name == "antigravity-neon"
        q["antigravity-carbon"] = reading(100.0)
        assert [r.plan(["frontier"], quota=q)[0][1].service.name] == ["antigravity-neon"]

    def test_a_repo_frontier_order_does_not_lift_a_fallback_after_service(self, catalog, monkeypatch):
        """Adversary PR 911 LOW-1: `fallback_after` sorts ahead of the repo position, so a fallback listed first is still behind
        a codex that has room."""
        import dataclasses
        catalog({"cursor": self.CURSOR, "codex": CODEX, **AGY})
        fb = dataclasses.replace(svc("antigravity-carbon"), fallback_after=("codex", "claude"))
        monkeypatch.setattr(r, "SERVICES", tuple(fb if s.name == "antigravity-carbon" else s for s in r.SERVICES))
        q = {s.name: {"remaining": 0.0, "age_s": 0, "windows": {"weekly": 0.0}} for s in r.SERVICES}
        q["codex"] = q["antigravity-carbon"] = {"remaining": 80.0, "age_s": 0, "windows": {"weekly": 80.0}}
        monkeypatch.setattr(r, "repo_frontier_order", lambda repo: ("antigravity-carbon", "codex"))
        assert r.route("frontier", quota=q, repo="x").service.name == "codex"
        q["codex"] = {"remaining": 0.0, "age_s": 0, "windows": {"weekly": 0.0}}
        assert r.route("frontier", quota=q, repo="x").service.name == "antigravity-carbon"

    def test_a_lapsed_login_falls_back_to_the_last_resolved_grok_from_state(self, catalog):
        """A5: an unreadable catalog or one with no match keeps the last good id from state (docs B4a said `unresolved`)."""
        catalog({"cursor": self.CURSOR})
        assert r.suggest_model(svc("cursor-grok"), "research", {}) == "grok-4.7"           # records it in the state file
        catalog({"cursor": ["default", "composer-2.5"]})
        res = r.resolve_family("cursor", "grok-*")
        assert res.model == "grok-4.7" and res.source != "unresolved", res

    def test_the_static_burn_first_flag_does_not_lift_a_non_frontier_model_either(self, catalog, monkeypatch):
        catalog({"cursor": self.CURSOR, "codex": CODEX})
        import dataclasses
        grok = dataclasses.replace(svc("cursor-grok"), burn_first=True)
        monkeypatch.setattr(r, "SERVICES", tuple(grok if s.name == "cursor-grok" else s for s in r.SERVICES))
        q = {s.name: {"remaining": 70.0, "age_s": 0, "windows": {"weekly": 70.0}} for s in r.SERVICES}
        q["cursor-grok"] = {"remaining": 95.0, "age_s": 0, "windows": {"weekly": 95.0}}
        got = r.route("frontier", quota=q)
        assert got is not None and got.service.name != "cursor-grok", got.service.name

    def test_adjust_does_not_refuse_it_for_frontier(self, catalog):
        import route_adjust as ra
        catalog({"cursor": self.CURSOR})
        choice = r.Choice(svc("cursor-grok"), 50.0, 0.0, model="grok-4.7", kind="frontier")
        assert ra._refusal(r, "frontier", choice, {"never_target": ["omp"]}) is None

    def test_routes_for_research_and_frontier_only_when_its_pool_has_room(self, catalog):
        catalog({"cursor": self.CURSOR})
        reading = {"remaining": 80.0, "age_s": 0, "windows": {"weekly": 80.0}}
        q = {s.name: {"remaining": 0.0, "age_s": 0, "windows": {"weekly": 0.0}} for s in r.SERVICES}
        for kind in ("research", "frontier"):
            assert r.route(kind, quota=q) is None or r.route(kind, quota=q).service.name != "cursor-grok"
            q["cursor-grok"] = reading
            got = r.route(kind, quota=q)
            assert got is not None and got.service.name == "cursor-grok", kind
            assert got.model.split()[0] == "grok-4.7"
            q["cursor-grok"] = {"remaining": 0.0, "age_s": 0, "windows": {"weekly": 0.0}}


class TestThinkingOptionIdsCatalog:
    """Paseo separated effort out of antigravity model ids into `thinkingOptionIds` (2026-11-23)."""

    def test_parse_catalog_accepts_strings_dicts_and_mixed(self):
        parsed = mf.parse_catalog([
            "gpt-6-astra",
            {"id": "gemini-4-neon", "model": "Gemini 4 Neon", "thinkingOptionIds": ["low", "medium", "high", "xhigh"]},
            {"id": "gemini-4-carbon", "thinkingOptionIds": []},
            {"model": "fallback-name-only", "thinkingOptionIds": ["high", "high"]},
        ])
        assert parsed is not None
        ids, thinking = parsed
        assert ids == ["gpt-6-astra", "gemini-4-neon", "gemini-4-carbon", "fallback-name-only"]
        assert thinking == {
            "gemini-4-neon": ("low", "medium", "high", "xhigh"),
            "fallback-name-only": ("high",),
        }
        assert mf.parse_catalog("not-a-list") is None

    def test_new_catalog_with_separated_effort_emits_provider_and_thinking(self, catalog):
        catalog(AGY)
        model = r.suggest_model(svc("antigravity-neon"), "frontier", {})
        assert model == "gemini-4-neon --effort high"
        c = r.Choice(svc("antigravity-neon"), 50.0, 0.0, model=model, kind="frontier")
        assert "--provider antigravity/gemini-4-neon --thinking high" in c.dispatch
        assert not any("thinkingOptionIds" in w for w in c.dispatch_warnings)
        assert not any("did not resolve" in w for w in c.dispatch_warnings)

    def test_legacy_suffix_family_maps_via_thinking_options_not_state_fallback(self, catalog):
        catalog(AGY)
        spec, res = r.resolve_spec("antigravity", "gemini-*-neon-high")
        assert res is not None
        assert (res.model, res.source, res.thinking, res.newest) == ("gemini-4-neon", "catalog", "high", "gemini-4-neon")
        assert spec == "gemini-4-neon --effort high"
        c = r.Choice(svc("antigravity-neon"), 50.0, 0.0, model=spec, kind="frontier")
        assert "--provider antigravity/gemini-4-neon --thinking high" in c.dispatch
        # works for other thinking options like -low too
        spec_low, res_low = r.resolve_spec("antigravity", "gemini-*-carbon-low")
        assert (spec_low, res_low.model, res_low.thinking, res_low.source) == (
            "gemini-4-carbon --effort low", "gemini-4-carbon", "low", "catalog"
        )
        # state fallback after a catalog outage preserves inferred thinking
        catalog({})
        spec_state, res_state = r.resolve_spec("antigravity", "gemini-*-neon-high")
        assert (spec_state, res_state.source, res_state.thinking) == ("gemini-4-neon --effort high", "state", "high")

    def test_legacy_catalog_shape_still_matches_directly(self, catalog):
        catalog(AGY_LEGACY)
        spec, res = r.resolve_spec("antigravity", "gemini-*-neon-high")
        assert res is not None
        assert (spec, res.model, res.source, res.thinking) == ("gemini-4-neon-high", "gemini-4-neon-high", "catalog", None)
        c = r.Choice(svc("antigravity-neon"), 50.0, 0.0, model=spec, kind="frontier")
        assert "--provider antigravity/gemini-4-neon-high" in c.dispatch
        assert "--thinking" not in c.dispatch

    def test_suffix_not_in_thinking_options_does_not_falsely_strip_or_match(self):
        ids, thinking = mf.parse_catalog([
            {"id": "gemini-4-neon", "thinkingOptionIds": ["low", "medium", "high"]},
            {"id": "gemini-4-carbon", "thinkingOptionIds": []},
        ])
        assert mf.newest_with_thinking("gemini-*-neon-preview", ids, thinking) == (None, None)
        assert mf.newest_with_thinking("gemini-*-neon-xhigh", ids, thinking) == (None, None)
        assert mf.newest_with_thinking("gemini-*-carbon-high", ids, thinking) == (None, None)
        res = mf.resolve("gemini-*-neon-preview", ids, thinking_options=thinking)
        assert res.source == "unresolved" and res.model == "gemini-*-neon-preview" and res.thinking is None

    def test_legacy_suffix_picks_newest_entry_that_supports_that_thinking_option(self):
        ids, thinking = mf.parse_catalog([
            {"id": "gemini-4-neon", "thinkingOptionIds": ["low", "medium", "high", "xhigh"]},
            {"id": "gemini-4.5-neon", "thinkingOptionIds": ["low", "medium"]},
        ])
        assert mf.newest_with_thinking("gemini-*-neon-high", ids, thinking) == ("gemini-4-neon", "high")
        assert mf.newest_with_thinking("gemini-*-neon-medium", ids, thinking) == ("gemini-4.5-neon", "medium")

    def test_version_ordering_ignores_preview_in_bare_id_catalog(self):
        ids, thinking = mf.parse_catalog([
            {"id": "gemini-4-neon", "thinkingOptionIds": ["low", "medium", "high", "xhigh"]},
            {"id": "gemini-4.5-neon", "thinkingOptionIds": ["low", "medium", "high", "xhigh"]},
            {"id": "gemini-4-neon-preview", "thinkingOptionIds": ["low", "medium", "high", "xhigh"]},
            {"id": "gemini-5-preview-neon", "thinkingOptionIds": ["low", "medium", "high", "xhigh"]},
            {"id": "gemini-4.5-neon-preview", "thinkingOptionIds": ["low", "medium", "high", "xhigh"]},
        ])
        assert mf.newest("gemini-*-neon", ids) == "gemini-4.5-neon"
        assert mf.newest_with_thinking("gemini-*-neon-high", ids, thinking) == ("gemini-4.5-neon", "high")

    def test_unsupported_effort_warns_without_poisoning_cached_family_resolution(self, catalog):
        catalog(AGY)
        spec_bad, res_bad = r.resolve_spec("antigravity", "gemini-*-neon --effort ultra")
        assert spec_bad == "gemini-4-neon --effort ultra"
        assert res_bad is not None and "thinkingOptionIds" in res_bad.note and "'ultra'" in res_bad.note
        c = r.Choice(svc("antigravity-neon"), 50.0, 0.0, model=spec_bad, kind="frontier")
        assert any("thinkingOptionIds" in w and "'ultra'" in w for w in c.dispatch_warnings)
        # subsequent valid effort on the same family is clean (cache was not polluted)
        spec_ok, res_ok = r.resolve_spec("antigravity", "gemini-*-neon --effort high")
        assert spec_ok == "gemini-4-neon --effort high"
        assert res_ok is not None and res_ok.note == ""

    def test_frontier_matching_for_separated_effort_and_legacy_ids(self, catalog):
        assert r.is_frontier_slice_model("gemini-*-neon --effort high")
        assert r.is_frontier_slice_model("gemini-4-neon --effort high")
        assert r.is_frontier_slice_model("gemini-4.5-neon --effort high")
        assert r.is_frontier_slice_model("gemini-4-neon-high")
        assert r.is_frontier_slice_model("gemini-*-carbon --effort high")
        assert r.is_frontier_slice_model("gemini-4-carbon --effort high")
        assert r.is_frontier_slice_model("gemini-4-carbon-high")
        assert not r.is_frontier_slice_model("gemini-4-neon-xhigh")
        assert not r.is_frontier_slice_model("gemini-4-neon-preview")
        assert not r.is_frontier_model("gemini-*-neon --effort high")
        assert not r.is_frontier_model("gemini-4-neon --effort high")
        assert not r.is_frontier_model("gemini-*-carbon --effort high")
        assert not r.is_frontier_model("gemini-4-carbon --effort high")
        assert not r.is_frontier_model("gemini-*-argon --effort high")
        assert not r.is_frontier_model("gemini-4-argon --effort high")
        assert not r.is_frontier_model("gemini-4-argon-high")

    def test_models_and_show_stay_quiet_against_new_antigravity_catalog(self, catalog, capsys):
        catalog({"codex": CODEX, "cursor": ["grok-4.7"], **AGY})
        assert r.main(["models"]) == 0
        out = capsys.readouterr().out
        assert "gemini-*-neon" in out and "gemini-4-neon" in out and "[catalog, antigravity]" in out
        assert "gemini-*-carbon" in out and "gemini-4-carbon" in out
        assert "state" not in out and "unresolved" not in out
        assert r.model_family_lines(changed_only=True) == []

    def test_active_hold_on_legacy_suffix_family_preserves_thinking_and_state(self, catalog, monkeypatch):
        """PR 950 LOW-1: an active hold on a legacy `-<effort>` family keeps thinking on a compatible bare hold id and
        never erases `thinking` when recording `res.newest` in state."""
        agy_two = {"antigravity": [
            {"id": "gemini-4-neon", "thinkingOptionIds": ["low", "medium", "high", "xhigh"]},
            {"id": "gemini-4.5-neon", "thinkingOptionIds": ["low", "medium", "high", "xhigh"]},
        ]}
        # 1. Normal resolution records newest + thinking
        catalog(agy_two)
        spec, res = r.resolve_spec("antigravity", "gemini-*-neon-high")
        assert (spec, res.model, res.thinking, res.newest, res.newest_thinking) == (
            "gemini-4.5-neon --effort high", "gemini-4.5-neon", "high", "gemini-4.5-neon", "high"
        )
        assert mf.last_entry("antigravity", "gemini-*-neon-high") == ("gemini-4.5-neon", "high")

        # 2. Active hold to bare id supporting `high` preserves `--effort high` and keeps state's `thinking`
        hold = {"gemini-*-neon-high": mf.Hold("gemini-4-neon", date(2999, 1, 1), "testing hold")}
        monkeypatch.setattr(r, "model_holds", lambda: hold)
        r.MODEL_RESOLUTIONS.clear()
        spec_h, res_h = r.resolve_spec("antigravity", "gemini-*-neon-high")
        assert (spec_h, res_h.source, res_h.model, res_h.thinking, res_h.newest, res_h.newest_thinking) == (
            "gemini-4-neon --effort high", "hold", "gemini-4-neon", "high", "gemini-4.5-neon", "high"
        )
        assert mf.last_entry("antigravity", "gemini-*-neon-high") == ("gemini-4.5-neon", "high")

        # 3. Active hold to legacy embedded-effort id (not in thinking_options) omits thinking on hold but STILL keeps
        # `thinking` in state for `res.newest`
        legacy_hold = {"gemini-*-neon-high": mf.Hold("gemini-4-neon-high", date(2999, 1, 1), "legacy id")}
        monkeypatch.setattr(r, "model_holds", lambda: legacy_hold)
        r.MODEL_RESOLUTIONS.clear()
        spec_lh, res_lh = r.resolve_spec("antigravity", "gemini-*-neon-high")
        assert (spec_lh, res_lh.source, res_lh.model, res_lh.thinking, res_lh.newest_thinking) == (
            "gemini-4-neon-high", "hold", "gemini-4-neon-high", None, "high"
        )
        assert mf.last_entry("antigravity", "gemini-*-neon-high") == ("gemini-4.5-neon", "high")

        # 4. After hold expiry + catalog outage, state fallback still emits `--effort high`
        expired_hold = {"gemini-*-neon-high": mf.Hold("gemini-4-neon", date(2020, 1, 1), "expired")}
        monkeypatch.setattr(r, "model_holds", lambda: expired_hold)
        catalog({})
        spec_fb, res_fb = r.resolve_spec("antigravity", "gemini-*-neon-high")
        assert (spec_fb, res_fb.source, res_fb.model, res_fb.thinking) == (
            "gemini-4.5-neon --effort high", "state", "gemini-4.5-neon", "high"
        )


# --- Wave 1 hardening tests: safe I/O, JSON guards, validation, sanitizer, O(N) perf -----------------------------------

def _join(*parts: str) -> str:
    return "".join(parts)


class TestValidationGuards:
    def test_is_family_handles_non_str_and_keeps_bad_wildcard_flagged(self):
        assert mf.is_family(123) is False
        assert mf.is_family("gpt-*-astra\x1b[31m") is True
        assert mf.is_family("gpt-6.2-astra") is False

    @pytest.mark.parametrize("bad", [
        "",
        123,
        "a" * 257,
        "gpt-*-astra\x00",
        "gpt-*-astra\x1b[31m",
        "gpt-*-astra\u200b",
        "gpt-*-astra\ud800",
        "gpt-*-astra\u2028",
        "gpt-*-astra\u2029",
        "gpt-**-astra",
        "gpt-*?-astra",
        "gpt-?*-astra",
        "a*b*c*d*e*",
        "a" + "?" * 9,
    ])
    def test_family_regex_rejects_invalid_globs(self, bad):
        with pytest.raises(ValueError):
            mf.family_regex(bad)

    def test_family_regex_accepts_bounded_wildcards(self):
        rx = mf.family_regex("gpt-?-sol-*")
        assert rx.fullmatch("gpt-6-sol-1.2") is not None
        assert mf.family_regex("gpt-??-sol").fullmatch("gpt-12-sol") is not None

    def test_version_key_rejects_invalid_inputs_and_unicode_digits(self):
        with pytest.raises(ValueError):
            mf.version_key("6.2")
        with pytest.raises(ValueError):
            mf.version_key(("6.2\x00",))
        with pytest.raises(ValueError):
            mf.version_key(("9" * 19,))
        with pytest.raises(ValueError):
            mf.version_key(("1" * 257,))
        # ASCII-only digits: Arabic-Indic digit two is ignored
        assert mf.version_key(("\u0662.3",)) == (3,)

    def test_matches_and_newest_validate_and_skip_bad_ids(self):
        with pytest.raises(ValueError):
            mf.matches("gpt-*-sol", "gpt-6-sol")
        with pytest.raises(ValueError):
            mf.matches("gpt-*-sol", ["gpt-6-sol"] * 10_001)
        ids = [
            "gpt-6-sol",
            "gpt-9-sol\x1b[31m",
            "gpt-9-sol\x00",
            "gpt-9-sol\u200b",
            "gpt-9-sol" + "0" * 260,
            123,
            "gpt-6.2-sol",
        ]
        assert mf.newest("gpt-*-sol", ids) == "gpt-6.2-sol"

    def test_parse_catalog_bounds_and_bad_char_filtering(self):
        assert mf.parse_catalog(["x"] * 10_001) is None
        parsed = mf.parse_catalog([
            "gpt-6-sol",
            "gpt-7-sol\x1b[31m",
            "gpt-8-sol\x00",
            "gpt-9-sol\u200b",
            "gpt-9-sol\ud800",
            "gpt-9-sol\u2028",
            "gpt-9-sol\u2029",
            "x" * 257,
            {"id": "bad\x1b", "thinkingOptionIds": ["high"]},
            {"id": "gemini-4-neon", "thinkingOptionIds": ["low", "high\x1b[31m", "high\n", "  medium  ", "x" * 257]},
            {"id": "many-opts", "thinkingOptionIds": [f"o{i}" for i in range(100)]},
        ])
        assert parsed is not None
        ids, thinking = parsed
        assert ids == ["gpt-6-sol", "gemini-4-neon", "many-opts"]
        assert thinking["gemini-4-neon"] == ("low", "medium")
        assert len(thinking["many-opts"]) == 64

    def test_newest_with_thinking_rejects_string_option_values(self):
        assert mf.newest_with_thinking("gemini-*-neon-h", ["gemini-4-neon"], {"gemini-4-neon": "high"}) == (None, None)
        assert mf.newest_with_thinking("gemini-*-neon-h", ["gemini-4-neon"], "bad") == (None, None)

    def test_check_effort_sanitizes_untrusted_values(self):
        secret = _join("Be", "arer ", "tok_", "9876543210")
        warn = mf.check_effort(
            f"model-\x1b[31m{secret}",
            f"ultra\x1b[0m {secret}",
            {f"model-\x1b[31m{secret}": (f"low\x1b[32m {secret}", "high")},
        )
        assert "tok_9876543210" not in warn
        assert "\x1b" not in warn
        assert "[REDACTED]" in warn
        assert mf.check_effort("m", 123, {"m": ("low",)}) == ""
        assert mf.check_effort("m", "high", "not-a-dict") == ""

    def test_parse_holds_rejects_invalid_entries_and_sanitizes_errors(self):
        too_many = {f"f{i}-*": {"model": f"f{i}-1", "until": "2026-12-01"} for i in range(257)}
        with pytest.raises(ValueError, match="maximum"):
            mf.parse_holds(too_many)
        for bad_date in ("20261201", "2026-W01-1", "2026-02-30", "2026-12-01\x1b[31m", "2026-12-01\n"):
            with pytest.raises(ValueError, match="YYYY-MM-DD"):
                mf.parse_holds({"gpt-*-sol": {"model": "gpt-6.1-sol", "until": bad_date}})
        for bad_reason in (123, "bad\x00reason", "bad\x1b[31m", "bad\nline", "r" * 513):
            with pytest.raises(ValueError, match="reason"):
                mf.parse_holds({"gpt-*-sol": {"model": "gpt-6.1-sol", "until": "2026-12-01", "reason": bad_reason}})
        dirty_fam = _join("fam\x1b[31m ", "Be", "arer ", "abc_", "123456")
        with pytest.raises(ValueError) as exc:
            mf.parse_holds({dirty_fam: {"model": "x", "until": "2026-12-01"}})
        assert "\x1b" not in str(exc.value)
        assert "abc_123456" not in str(exc.value)
        assert "[REDACTED]" in str(exc.value)

    def test_resolve_validates_inputs_and_sanitizes_hold_reason(self):
        with pytest.raises(ValueError):
            mf.resolve("gpt-*-sol\x00", [])
        with pytest.raises(ValueError):
            mf.resolve("gpt-*-sol", "not-a-list")
        with pytest.raises(ValueError):
            mf.resolve("gpt-*-sol", None, last="bad\x1b")
        with pytest.raises(ValueError):
            mf.resolve("gpt-*-sol", None, today="2026-12-01")
        assert mf.resolve("", []).source == "literal"
        secret = _join("Be", "arer ", "xyz_", "secret999")
        hold = mf.Hold("gpt-6.1-sol", date(2999, 1, 1), f"oops\x1b[31m {secret}")
        res = mf.resolve("gpt-*-sol", CODEX, holds={"gpt-*-sol": hold}, today=date(2026, 12, 1))
        assert "\x1b" not in res.note
        assert "xyz_secret999" not in res.note
        assert "[REDACTED]" in res.note
        # Invalid last_thinking is dropped cleanly
        res_state = mf.resolve("gpt-*-sol", None, last="gpt-6.1-sol", last_thinking="high\x1b")
        assert res_state.thinking is None

    @pytest.mark.parametrize("bad_env", [
        "/tmp/st\x00.json",
        "/tmp/st\n.json",
        "/tmp/st\x1b[31m.json",
        "/tmp/st\u200b.json",
        "/tmp/st\ud800.json",
        "/tmp/st\u2028.json",
        "/tmp/st\u2029.json",
        "/" + "a" * 4096,
    ])
    def test_state_path_rejects_bad_env_and_home(self, monkeypatch, bad_env):
        monkeypatch.setattr(mf.os, "environ", {mf.STATE_ENV: bad_env})
        with pytest.raises(ValueError) as exc:
            mf.state_path()
        assert bad_env not in str(exc.value)
        monkeypatch.setattr(mf.os, "environ", {"HOME": bad_env})
        with pytest.raises(ValueError) as exc2:
            mf.state_path()
        assert bad_env not in str(exc2.value)

    def test_state_key_rejects_invalid_parts(self):
        assert mf.state_key("codex", "gpt-*-sol") == "codex:gpt-*-sol"
        for bad in ("", 123, "a\x00b", "a\x1bb", "a" * 257):
            with pytest.raises(ValueError):
                mf.state_key(bad, "gpt-*-sol")
            with pytest.raises(ValueError):
                mf.state_key("codex", bad)


class TestSafeIOAndJsonGuards:
    def test_load_state_refuses_symlink_fifo_dir_and_oversized(self, tmp_path):
        import os
        target = tmp_path / "real.json"
        target.write_text(json.dumps({"codex:f-*": {"id": "f-1"}}), encoding="utf-8")
        link = tmp_path / "state.json"
        link.symlink_to(target)
        assert mf.load_state(link) == {}

        fifo = tmp_path / "state.fifo"
        os.mkfifo(fifo)
        assert mf.load_state(fifo) == {}

        subdir = tmp_path / "adir"
        subdir.mkdir()
        assert mf.load_state(subdir) == {}

        big = tmp_path / "big.json"
        big.write_bytes(b" " * (mf._MAX_STATE_BYTES + 1))
        assert mf.load_state(big) == {}

    def test_load_state_refuses_wrong_uid(self, tmp_path, monkeypatch):
        path = tmp_path / "state.json"
        path.write_text(json.dumps({"codex:f-*": {"id": "f-1"}}), encoding="utf-8")
        monkeypatch.setattr(mf.os, "getuid", lambda: 999999)
        assert mf.load_state(path) == {}
        assert mf.record("codex", "f-*", "f-2", path=path) is False

    def test_load_state_rejects_bad_utf8_nul_depth_nodes_dup_key_non_finite(self, tmp_path):
        p = tmp_path / "s.json"
        p.write_bytes(b"\xff\xfe")
        assert mf.load_state(p) == {}

        p.write_bytes(b'{"a:b":{"id":"f-1"}}\x00')
        assert mf.load_state(p) == {}

        p.write_text("{" * 40 + "}" * 40, encoding="utf-8")
        assert mf.load_state(p) == {}

        with pytest.raises(ValueError, match="depth"):
            mf._check_json_limits("[" * 33 + "]" * 33)
        with pytest.raises(ValueError, match="node"):
            mf._check_json_limits("[1," * 100 + "1]", max_nodes=50)
        with pytest.raises(ValueError, match="unbalanced"):
            mf._check_json_limits("{}}")
        with pytest.raises(ValueError, match="incomplete"):
            mf._check_json_limits('{"a": 1')

        # Duplicate keys (top-level and nested)
        p.write_text('{"codex:f-*":{"id":"f-1"},"codex:f-*":{"id":"f-2"}}', encoding="utf-8")
        assert mf.load_state(p) == {}
        p.write_text('{"codex:f-*":{"id":"f-1","id":"f-2"}}', encoding="utf-8")
        assert mf.load_state(p) == {}

        # Non-finite floats
        for tok in ("NaN", "Infinity", "-Infinity"):
            p.write_text(f'{{"codex:f-*":{{"id":"f-1","n":{tok}}}}}', encoding="utf-8")
            assert mf.load_state(p) == {}

    def test_load_state_filters_invalid_rows_and_fields(self, tmp_path):
        p = tmp_path / "s.json"
        p.write_text(json.dumps({
            "codex:ok-*": {"id": "ok-1", "thinking": "high", "bad": 42, "ctrl": "x\x1b"},
            "codex:badid-*": {"id": "bad\x1b"},
            "bad\x00key": {"id": "ok-2"},
            "codex:nonobj-*": "nope",
        }), encoding="utf-8")
        assert mf.load_state(p) == {"codex:ok-*": {"id": "ok-1", "thinking": "high"}}

    def test_record_refuses_symlinks_fifo_oversized_and_writes_0600(self, tmp_path):
        import os
        import stat
        real = tmp_path / "real.json"
        real.write_text('{"codex:a-*":{"id":"a-1"}}', encoding="utf-8")
        link = tmp_path / "state.json"
        link.symlink_to(real)
        assert mf.record("codex", "b-*", "b-1", path=link) is False
        assert json.loads(real.read_text(encoding="utf-8")) == {"codex:a-*": {"id": "a-1"}}

        lock_target = tmp_path / "lock-target"
        lock_target.write_text("keep", encoding="utf-8")
        s2 = tmp_path / "s2.json"
        (tmp_path / "s2.json.lock").symlink_to(lock_target)
        assert mf.record("codex", "b-*", "b-1", path=s2) is False
        assert lock_target.read_text(encoding="utf-8") == "keep"

        fifo = tmp_path / "s.fifo"
        os.mkfifo(fifo)
        assert mf.record("codex", "b-*", "b-1", path=fifo) is False

        big = tmp_path / "big.json"
        big.write_bytes(b"{" + b" " * mf._MAX_STATE_BYTES + b"}")
        assert mf.record("codex", "b-*", "b-1", path=big) is False

        good = tmp_path / "good.json"
        assert mf.record("codex", "f-*", "f-1", path=good) is False
        assert stat.S_IMODE(good.stat().st_mode) == 0o600
        # Corrupt small regular file is repaired atomically
        good.write_text("not json", encoding="utf-8")
        assert mf.record("codex", "f-*", "f-2", path=good) is False
        assert mf.last_id("codex", "f-*", good) == "f-2"

    def test_record_validates_args_and_handles_poisoned_env(self, tmp_path, monkeypatch):
        path = tmp_path / "s.json"
        with pytest.raises(ValueError):
            mf.record("codex\x00", "f-*", "f-1", path=path)
        with pytest.raises(ValueError):
            mf.record("codex", "f-*", "f-1\x1b", path=path)
        with pytest.raises(ValueError):
            mf.record("codex", "f-*", "f-1", thinking="high\n", path=path)
        with pytest.raises(ValueError):
            mf.record("codex", "f-*", "f-1", now="2026-12-01", path=path)

        monkeypatch.setenv(mf.STATE_ENV, "/tmp/bad\x1b.json")
        assert mf.load_state() == {}
        assert mf.record("codex", "f-*", "f-1") is False

    def test_record_refuses_oversized_payload_without_temp_file(self, tmp_path, monkeypatch):
        path = tmp_path / "s.json"
        monkeypatch.setattr(mf, "_MAX_STATE_BYTES", 32)
        assert mf.record("codex", "f-*", "f-1", path=path) is False
        assert [p.name for p in tmp_path.iterdir() if p.name != "s.json.lock"] == []


class TestDiagnosticSanitizer:
    def test_preserves_clean_diagnostics(self):
        msg = "gpt-*-sol held at gpt-6.1-sol until 2026-12-01: regression in 6.2; newest catalog id is gpt-6.2-sol"
        assert mf._sanitize_diag(msg) == msg
        assert mf._sanitize_diag("requested effort 'ultra' is not in gemini-4-neon thinkingOptionIds (low, medium)") == (
            "requested effort 'ultra' is not in gemini-4-neon thinkingOptionIds (low, medium)"
        )

    def test_strips_ansi_and_controls_before_redacting(self):
        raw = _join("x\x1b[31m\x1b]0;title\x07\x1bPfoo\x1b\\ ", "Bea\u200brer ", "sec_", "val123\u2028\u2029\ud800")
        out = mf._sanitize_diag(raw)
        assert "\x1b" not in out
        assert "\u200b" not in out
        assert "\u2028" not in out
        assert "\u2029" not in out
        assert "\ud800" not in out
        assert "sec_val123" not in out
        assert "[REDACTED]" in out

    def test_redacts_auth_schemes_quoted_json_esc_and_smuggling(self):
        cases = [
            (_join("Authorization: Be", "arer ", "s3cr3t_tok_1"), "s3cr3t_tok_1"),
            (_join("Authorization: Ba", "sic ", "dXNlcjpwYXNz"), "dXNlcjpwYXNz"),
            (_join("Authorization: Di", "gest username=\"u\", response=\"dig_", "resp_9\""), "dig_resp_9"),
            (_join("Authorization: Ha", "wk id=\"h\", mac=\"hawk_", "mac_9\""), "hawk_mac_9"),
            (_join("Authorization: ", "aws", "4-hmac-sha256 ", "Cred", "ential=abc/20261201, ", "Sig", "nature=deadbeef"), "deadbeef"),
            (_join("Authorization: CustomScheme ", "cust_", "998877"), "cust_998877"),
            (_join("Authorization: \"Be", "arer ", "quoted_tok_1\""), "quoted_tok_1"),
            (_join("Authorization: 'Be", "arer ", "squote_tok_1'"), "squote_tok_1"),
            (_join("Authorization: Be", "arer \"", "auth_quote_tok 2\""), "auth_quote_tok"),
            (_join("{\\\"Authorization\\\":\\\"Be", "arer ", "jesc_tok_1\\\",\\\"ok\\\":1}"), "jesc_tok_1"),
            (_join("{\\\"Authorization\\\":\\\"Be", "arer a\\\\\\\"b ", "jesc_inner_2\\\",\\\"ok\\\":1}"), "jesc_inner_2"),
            (_join("[[Authorization: Be", "arer ", "dbl_brack_1]]"), "dbl_brack_1"),
            (_join("Authorization: [[", "dbl_brack_2]]"), "dbl_brack_2"),
            (_join("token=[[", "dbl_brack_3]]&ok=1"), "dbl_brack_3"),
            (_join("[[token=", "dbl_brack_4]]"), "dbl_brack_4"),
            (_join("token=\"", "qsmug 5\"&ok=1"), "qsmug"),
            (_join("token=a\"", "qsmug6&ok=1"), "qsmug6"),
            (_join("Cookie: sid=", "cook_val_1; other=", "cook_val_2"), "cook_val_1"),
            (_join("X-Custom-Token: ", "xcust_tok_7"), "xcust_tok_7"),
            (_join("X-Amz-Sig", "nature: ", "xsig_88"), "xsig_88"),
            (_join("{\"", "pass", "word\":\"", "pw_json_9\"}"), "pw_json_9"),
        ]
        for raw, secret in cases:
            out = mf._sanitize_diag(raw)
            assert secret not in out, f"leaked {secret!r} in {out!r} from {raw!r}"
            assert "REDACTED" in out, f"missing REDACTED marker for {raw!r} -> {out!r}"

    def test_redacts_url_userinfo_encoded_keys_matrix_pct23_and_dbl_slash(self):
        cases = [
            (_join("ht", "tp://", "alice", ":", "pw_123", "@example.com/a"), "pw_123"),
            (_join("ht", "tps://", "alice", ":", "p@ss_123", "@example.com/a"), "p@ss_123"),
            (_join("tok_", "bare_1", "@example.com/api"), "tok_bare_1"),
            (_join("tok_", "bare_2", "@example.com%2fapi"), "tok_bare_2"),
            (_join("alice", ":", "pw_bare_3", "@example.com"), "pw_bare_3"),
            (_join("next=//", "alice", ":", "pw_dbl_4", "@example.com/path"), "pw_dbl_4"),
            (_join("token=//", "dbl_tok_5", "&ok=1"), "dbl_tok_5"),
            (_join("?api%5f", "key=", "pct5f_val_6&ok=1"), "pct5f_val_6"),
            (_join("?access%255f", "token=", "pct255f_val_7&ok=1"), "pct255f_val_7"),
            (_join("?api%5f", "key%3d", "pct3d_val_8&ok=1"), "pct3d_val_8"),
            (_join("/app;jse", "ssionid=", "jsess_val_9?ok=1"), "jsess_val_9"),
            (_join("/app;JSE", "SSIONID=", "jsess_val_10;v=1"), "jsess_val_10"),
            (_join("ht", "tps://example.com/p%23", "token=", "pct23_val_11"), "pct23_val_11"),
            (_join("ht", "tps://example.com/p%2523", "access_token=", "pct2523_val_12"), "pct2523_val_12"),
            (_join("?pass", "phrase=", "pp_val_13&ok=1"), "pp_val_13"),
        ]
        for raw, secret in cases:
            out = mf._sanitize_diag(raw)
            assert secret not in out, f"leaked {secret!r} in {out!r} from {raw!r}"
            assert "[REDACTED]" in out, f"missing [REDACTED] for {raw!r} -> {out!r}"
        # Non-sensitive trailing parameter preserved
        out_keep = mf._sanitize_diag(_join("/app;jse", "ssionid=", "jsess_x?ok=1"))
        assert "?ok=1" in out_keep
        out_keep2 = mf._sanitize_diag(_join("?api%5f", "key=", "sec_x&ok=1"))
        assert "&ok=1" in out_keep2
        out_keep3 = mf._sanitize_diag(_join("url=\"ht", "tps://x/?token=", "sec_y\", \"ok\": 1"))
        assert "sec_y" not in out_keep3 and '"ok": 1' in out_keep3

    def test_redacts_pem_jwt_known_tokens_and_truncates(self):
        pem = _join("-----", "BEGIN ", "PRIVATE ", "KEY", "-----\n", "MI", "IE", "fakebody\n", "-----", "END ", "PRIVATE ", "KEY", "-----")
        assert "fakebody" not in mf._sanitize_diag(pem)
        assert "[REDACTED_PEM]" in mf._sanitize_diag(pem)

        pem_unterm = _join("-----", "BEGIN ", "RSA ", "KEY", "-----", "body_unterm_123")
        assert "body_unterm_123" not in mf._sanitize_diag(pem_unterm)

        jwt = _join("e", "yJ", "hbGciOiJIUzI1NiJ9", ".", "c3ViIjoidGVzdCJ9", ".", "sigpart123456")
        assert "sigpart123456" not in mf._sanitize_diag(f"hdr {jwt}")

        for tok in (
            _join("gh", "p_", "1234567890abcdef"),
            _join("github", "_pat_", "1234567890abcdef"),
            _join("sk", "-", "1234567890abcdef"),
            _join("AK", "IA", "1234567890ABCDEF"),
            _join("AS", "IA", "1234567890ABCDEF"),
            _join("hooks.", "slack.com/", "services/", "T00/B00/XXXX"),
        ):
            out = mf._sanitize_diag(f"err {tok}")
            assert tok not in out and "[REDACTED]" in out

        assert mf._sanitize_diag("a" * 300, limit=32).endswith("...")
        assert len(mf._sanitize_diag("a" * 300, limit=32)) == 32
        assert mf._sanitize_diag("a" * (mf._MAX_SANITIZE_INPUT + 10), limit=32).endswith("...")
        assert mf._sanitize_diag(12345) == "12345"


class TestSanitizerAndRegexPerformance:
    @pytest.mark.parametrize("name,factory", [
        ("token_eq_x5000", lambda: "token=" * 5000),
        ("token_eq_amp_x5000", lambda: "token=&" * 5000),
        ("50k_pem_hdr", lambda: _join("-----", "BEGIN ", "RSA ", "KEY", "-----") * 2000),
        ("50k_pem_body", lambda: _join("-----", "BEGIN ", "KEY", "-----", "A" * 50000)),
        ("50k_query", lambda: "?" + "a=1&" * 12500),
        ("50k_query_tok", lambda: "?token=" + "a" * 50000),
        ("50k_param_key", lambda: "a" * 50000 + "=1"),
        ("50k_auth_nl", lambda: "Authorization:\n" * 5000),
        ("50k_bearer_nl", lambda: _join("Be", "arer \n") * 5000),
        ("https_ats", lambda: "https://" + "@" * 50000),
        ("dbl_slash_ats", lambda: "//" + "@" * 50000),
        ("50k_ansi_osc", lambda: "\x1b]" * 25000),
        ("50k_ansi_csi", lambda: "\x1b[31m" * 10000),
        ("50k_quotes", lambda: _join("Be", "arer ") + 'a"' * 25000),
        ("50k_brackets", lambda: "Authorization: [[" + "a" * 50000),
        ("50k_json_esc", lambda: r'{\"Authorization\":\"' + "a" * 50000),
    ])
    def test_sanitizer_50k_inputs_under_100ms(self, name, factory):
        import time
        payload = factory()
        t0 = time.perf_counter()
        _ = mf._sanitize_diag(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"{name} took {elapsed:.3f}s (>= 0.1s)"

    def test_family_regex_bounded_matching_is_fast(self):
        import time
        rx = mf.family_regex("a*b*c*d")
        t0 = time.perf_counter()
        assert rx.fullmatch("a" + "1." * 120 + "x") is None
        assert time.perf_counter() - t0 < 0.1
        assert mf.matches("*.*.*.*", ["1." * 130 + "x"]) == []


class TestWave2Hardening:
    def test_idempotency_and_git_ssh_and_benign_preservation(self):
        preserved = [
            "git@github.com:org/repo.git",
            "[git@github.com:org/repo.git]",
            "contact user@example.com for help",
            "mailto:user@example.com",
            "https://api.example.com/v1/items?page=2&limit=50",
            "https://example.com:8080/@alice",
            "https://example.com:8080/posts/@alice",
            "https://example.com/@alice/bio",
            "http status error_code=404 exit_code=1",
            "--provider codex/gpt-6.2-astra --thinking high --effort high",
            "--token --verbose",
            "fooAuthorization: keep_val_1",
        ]
        for msg in preserved:
            o1 = mf._sanitize_diag(msg)
            assert o1 == msg, f"over-redacted {msg!r} -> {o1!r}"
            assert mf._sanitize_diag(o1) == o1

        already_redacted = [
            "https://[REDACTED]@api.example.com/v1",
            "next=//[REDACTED]@example.com/v1",
            "token=[REDACTED]",
            "token=[REDACTED]&ok=1",
            "token=[[REDACTED]]",
            "[[Authorization: [REDACTED]]]",
            "[[token=[REDACTED]]]",
            "[REDACTED]@example.com/api",
            "https%3A%2F%2F[REDACTED]%40example.com%2Fapi",
            "https%253A%252F%252F[REDACTED]%2540example.com%252Fapi",
            'token="[REDACTED]"&ok=1',
            'Authorization: "[REDACTED]", "ok": 1',
            r'{\"Authorization\":\"[REDACTED]\",\"ok\":1}',
            "--token [REDACTED]",
            "token=[REDACTED_PEM]",
            "token=[REDACTED], ok=1",
            _join("Authorization: Bea", "rer [REDACTED], ok=1"),
        ]
        for raw in already_redacted:
            o1 = mf._sanitize_diag(raw)
            o2 = mf._sanitize_diag(o1)
            assert o1 == o2, f"not idempotent: {raw!r} -> {o1!r} -> {o2!r}"
            assert "[REDACTED][REDACTED]" not in o1
            assert "token=[REDACTED]]" not in o1 or raw.startswith("[[")

    def test_wave2_sanitizer_leaks_closed_and_idempotent(self):
        cases = [
            (_join("https://", "alice:", "/", "@example.com/api"), "alice:/"),
            (_join("https://", ":", "/", "@example.com/api"), ":/@"),
            (_join("https://", "alice:", "pa/ss", "@example.com/api"), "pa/ss"),
            (_join("https://", "alice:", "123/456", "@example.com/api"), "123/456"),
            (_join("https%3A%2F%2F", "alice%3A", "sec_pct1", "%40example.com%2Fapi"), "sec_pct1"),
            (_join("https%253A%252F%252F", "alice%253A", "sec_pct2", "%2540example.com%252Fapi"), "sec_pct2"),
            ("?code=oauth_sec_99&state=ok", "oauth_sec_99"),
            (_join("?next=https%3A%2F%2F", "alice%3A", "sec_np1", "%40example.com%2Fcb"), "sec_np1"),
            (_join("?next=https%253A%252F%252F", "alice%253A", "sec_np2", "%2540example.com%252Fcb"), "sec_np2"),
            ("?next=https%3A%2F%2Fexample.com%2Fcb%3Fcode%3Dsec_np1c%26a%3D1", "sec_np1c"),
            ("?next=https%253A%252F%252Fexample.com%252Fcb%253Fcode%253Dsec_np2c%2526a%253D1", "sec_np2c"),
            (_join("foo%3A", "token%3D", "sec_bq1"), "sec_bq1"),
            (_join("foo+", "token%3D", "sec_bq2"), "sec_bq2"),
            (_join("foo%2C", "token%3D", "sec_bq3"), "sec_bq3"),
            (_join("foo%3F", "pass%3D", "sec_bq4"), "sec_bq4"),
            (_join("foo%3D1%26", "code%3D", "sec_bq5"), "sec_bq5"),
            (_join("x", "ai-", "1234567890", "abcdef"), "1234567890abcdef"),
            (_join("gl", "pat-", "1234567890", "abcdef"), "1234567890abcdef"),
            (_join("h", "f_", "1234567890", "abcdef"), "1234567890abcdef"),
            (_join("np", "m_", "1234567890", "abcdef"), "1234567890abcdef"),
            (_join("MTAw", "MTIzNDU2Nzg5MDEyMzQ1Njc4", ".", "AbCdEf", ".", "1234567890abcdefghij1234567"), "1234567890abcdefghij1234567"),
            (_join("https://discord.com/", "api/webhooks/", "123456789012345678/", "AbCdEfGhIjKlMnOpQr"), "AbCdEfGhIjKlMnOpQr"),
            (_join("sk_", "live_", "1234567890", "abcdef"), "1234567890abcdef"),
            ("token=[[sec_db1]]", "sec_db1"),
            ("token=[[sec_db2]]tail_db2", "tail_db2"),
            ("token=[[REDACTED]]tail_s1", "tail_s1"),
            ("token=[[REDACTED]][REDACTED]tail_s2", "tail_s2"),
            ("token=[REDACTED]tail_s3", "tail_s3"),
            ("token=[REDACTED]]tail_s4", "tail_s4"),
            (_join("Bea", "rer [REDACTED]tail_ba1"), "tail_ba1"),
            (_join("Bea", "rer [REDACTED]]tail_ba2"), "tail_ba2"),
            ('Authorization: "[REDACTED]"tail_aq1', "tail_aq1"),
            ('Authorization: "[REDACTED]""tail_aq2"', "tail_aq2"),
            (_join('Authorization: \\"[REDACTED]\\"', "tail_aq3"), "tail_aq3"),
            ("token=//[REDACTED]tail_ds1", "tail_ds1"),
            ("next=//[REDACTED]tail_ds2@example.com/p", "tail_ds2"),
            ("//[REDACTED] tail_dsp1@example.com/p", "tail_dsp1"),
            ("//[REDACTED] tail_dsp2@example.com", "tail_dsp2"),
            ("https://[REDACTED] tail_dsp3@example.com", "tail_dsp3"),
            (_join("https://[REDACTED]/", "alice:", "pw_smug@example.com/p"), "pw_smug"),
            (_join("--tok", "en ", "cli_sec_123"), "cli_sec_123"),
            (_join("--api-", "key ", "cli_sec_456"), "cli_sec_456"),
            (_join("--tok", "en [REDACTED]", "cli_smug_1"), "cli_smug_1"),
            (_join("Authorization: Bea", "rer\n  fold_sec_789"), "fold_sec_789"),
            (_join("Authorization: Bea", "rer\r\n\tfold_sec_crlf"), "fold_sec_crlf"),
            (_join("Bea", "rer\n  fold_sec_000"), "fold_sec_000"),
            (_join("Authorization:\n  Bea", "rer fold_hdr_sec"), "fold_hdr_sec"),
        ]
        for raw, secret in cases:
            o1 = mf._sanitize_diag(raw)
            o2 = mf._sanitize_diag(o1)
            assert secret not in o1, f"leaked {secret!r} in {o1!r} from {raw!r}"
            assert "REDACTED" in o1, f"missing REDACTED marker for {raw!r} -> {o1!r}"
            assert o1 == o2, f"not idempotent for {raw!r}: {o1!r} -> {o2!r}"

    def test_parent_dir_fsync_errno_allowlist(self, tmp_path, monkeypatch):
        import errno
        import os
        real_fsync = os.fsync
        path = tmp_path / "state.json"
        for err in (errno.EIO, errno.ENOSPC, errno.EACCES):
            calls: list[int] = []

            def fail_dir(fd, _err=err, _calls=calls):
                _calls.append(fd)
                if len(_calls) == 2:
                    raise OSError(_err, os.strerror(_err))
                return real_fsync(fd)

            monkeypatch.setattr(mf.os, "fsync", fail_dir)
            with pytest.raises(OSError) as exc:
                mf._write_atomic_bytes(path, b"{}")
            assert exc.value.errno == err

        for err in (
            errno.EINVAL,
            errno.EROFS,
            getattr(errno, "ENOTSUP", errno.EINVAL),
            getattr(errno, "EOPNOTSUPP", errno.EINVAL),
            errno.EBADF,
        ):
            calls = []

            def ignore_dir(fd, _err=err, _calls=calls):
                _calls.append(fd)
                if len(_calls) == 2:
                    raise OSError(_err, os.strerror(_err))
                return real_fsync(fd)

            monkeypatch.setattr(mf.os, "fsync", ignore_dir)
            mf._write_atomic_bytes(path, b"{}")

    def test_parse_state_text_rejects_lone_surrogates_and_keeps_valid_pair(self, tmp_path):
        for bad_json in (
            r'{"codex:f-*":{"id":"f-1","x":"\uD800"}}',
            r'{"codex:f-*":{"id":"\uDFFF"}}',
            r'{"\uD800":{"id":"f-1"}}',
            '{"codex:f-*":{"id":"f-1","x":"\ud800"}}',
            r'{"codex:f-*":{"id":"f-1","arr":["\uDC00"]}}',
        ):
            with pytest.raises(ValueError, match="surrogate"):
                mf._parse_state_text(bad_json)
        p = tmp_path / "surrogate.json"
        p.write_text(r'{"codex:f-*":{"id":"f-1","x":"\uD800"}}', encoding="utf-8")
        assert mf.load_state(p) == {}
        assert mf._parse_state_text(r'{"codex:f-*":{"id":"f-1","ok":"\uD83D\uDE00"}}') == {
            "codex:f-*": {"id": "f-1", "ok": "\U0001f600"},
        }

    @pytest.mark.parametrize("name,factory", [
        ("50k_eq", lambda: "a=" * 25000),
        ("https_a_at_50k", lambda: "https://a@" * 5000),
        ("enc_https_bare_at_50k", lambda: "https%3A%2F%2F%40" * 2941),
        ("50k_rbrackets", lambda: "token=" + "]" * 50000),
        ("50k_red_rbrackets", lambda: "Authorization: [REDACTED]" + "]" * 50000),
        ("50k_cli_flags", lambda: _join("--tok", "en ") * 6250),
    ])
    def test_wave2_sanitizer_50k_under_100ms(self, name, factory):
        import time
        payload = factory()
        t0 = time.perf_counter()
        _ = mf._sanitize_diag(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"{name} took {elapsed:.3f}s (>= 0.1s)"
