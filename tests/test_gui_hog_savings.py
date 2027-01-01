"""Savings, suggestions and the always-freeze list (docs/gui-hog-dialog.md Q1 and Q3, operator ruling 2026-11-21).

Linux CI runs all of it on a fake process table and a temp state directory; nothing signals a real process and no live state file is read.
"""
import hashlib
import json
import os
import stat
import subprocess
import sys
import time
import unicodedata
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import gui_hog as gh  # noqa: E402
import gui_hog_freeze as gf  # noqa: E402
import gui_hog_savings as sv  # noqa: E402
from test_gui_hog_auto import BEEPER, GROK, OTHER, World, auto_cfg, held  # noqa: E402
from test_gui_hog_freeze import ME, T0, world  # noqa: E402,F401,F811 (a fixture imported by name)

REPO = Path(__file__).resolve().parent.parent
NOLOCAL = Path("/nonexistent")


def shipped():
    return gh.load_config(local=NOLOCAL)


@pytest.fixture(autouse=True)
def _sampler_is_loaded(monkeypatch):
    monkeypatch.setattr(gf, "sampler_loaded", lambda uid: True)


# ---- the ring of system readings -------------------------------------------------------------------------------------------------------------
def ring_of(rows):
    ring = []
    for t, load, comp, pi, sw in rows:
        sv.hist_add(ring, t, load, {"compress": comp, "pageins": pi, "swapins": sw})
    return ring


def test_the_ring_keeps_the_last_180_readings_and_ignores_a_clock_that_goes_back():
    ring = []
    for i in range(200):
        sv.hist_add(ring, 1000.0 + i * 20, 1.0, {})
    assert len(ring) == sv.HIST_MAX and ring[0][0] == 1000.0 + 20 * 20
    n = len(ring)
    sv.hist_add(ring, 1000.0, 9.0, {})
    sv.hist_add(ring, float("nan"), 9.0, {})
    assert len(ring) == n and all(r[1] == 1.0 for r in ring)


def test_clean_hist_drops_every_malformed_row():
    good = [100.0, 1.0, 5.0, None, 2.0]
    raw = [good, "x", [1, 2], [float("inf"), 1, 1, 1, 1], [100.0, 1, 1, 1, 1], [90.0, 1, 1, 1, 1], [200.0, True, 1, 1, 1][:4] + ["s"], [300.0, 2.0, 1, 1, 1]]
    assert sv.clean_hist(raw) == [good, [300.0, 2.0, 1.0, 1.0, 1.0]]
    assert sv.clean_hist("junk") == [] and sv.clean_hist(None) == []


def test_window_metrics_are_means_and_rates_over_the_window_only():
    ring = ring_of([(0, 2.0, 0, 0, 0), (20, 4.0, 2000, 100, 0), (40, 6.0, 6000, 100, 40), (200, 9.0, 99999, 9999, 9999)])   # the last pair is a 160 s gap: no rate
    m = sv.window_metrics(ring, 0, 40)
    assert m == {"n": 3, "span_s": 40, "load": 4.0, "compress_s": 150.0, "pageins_s": 2.5, "swapins_s": 1.0}
    assert sv.window_metrics(ring, 500, 600) is None
    assert sv.window_metrics(ring, 200, 200)["compress_s"] is None   # one reading is no rate
    back = ring_of([(0, 1.0, 100, 0, 0), (20, 1.0, 50, 0, 0)])   # a counter that went back (a reboot) is no rate
    assert sv.window_metrics(back, 0, 20)["compress_s"] is None
    unread = ring_of([(0, None, None, None, None), (20, None, None, None, None)])
    assert sv.window_metrics(unread, 0, 20) == {"n": 2, "span_s": 20, "load": None, "compress_s": None, "pageins_s": None, "swapins_s": None}


def test_a_pair_of_readings_across_a_sleep_counts_toward_no_rate():
    ring = ring_of([(0, 1.0, 0, 0, 0), (20, 1.0, 2000, 0, 0), (400, 1.0, 10 ** 9, 0, 0)])   # 380 s with no reading: a sleep or a stall, inside the window
    m = sv.window_metrics(ring, 0, 400)
    assert m["n"] == 3 and m["compress_s"] == 100.0   # only the 20 s pair counts, never the jump over the gap


def test_the_window_before_a_freeze_is_its_own_length_within_two_to_thirty_minutes():
    assert sv.window_for(600) == 600 and sv.window_for(30) == 120 and sv.window_for(86400) == 1800 and sv.window_for(None) == 600 and sv.window_for(float("nan")) == 600


# ---- a freeze records what it takes off the CPU, its resume writes the result ----------------------------------------------------------------
def test_a_freeze_and_its_resume_write_a_freeze_result_with_the_before_and_during_windows(world):
    before = [(T0 - 600 + i * 20, 4.0, 1000 + 100 * i, 50 * i, 0) for i in range(30)]   # 10 minutes of load 4: compressor 5 pages/s, pageins 2.5/s
    sv.write_hist(world.state, ring_of(before))
    e = world.freeze(minutes=10, by="dialog")
    assert e["measure"]["cores"] == 1.5 and e["measure"]["rss_mb"] == 300 and e["measure"]["w"] == 600   # root + 2 helpers, 0.5 cores and 100 MB each (FakeOps)
    assert e["measure"]["sys"]["load"] == 4.0 and e["measure"]["sys"]["compress_s"] == 5.0 and e["measure"]["sys"]["n"] == 30
    assert world.entries()[0]["measure"]["cores"] == 1.5   # persisted: a resume from another process can still judge it
    during = [(T0 + i * 20, 2.0, 3900 + 20 * (i + 1), 1450 + 10 * (i + 1), 0) for i in range(32)]   # compressor 1 pages/s, pageins 0.5/s, load 2
    sv.write_hist(world.state, ring_of(before + during))
    r = gf.thaw_due(world.state, ops=world.ops, now=T0 + 640, by="sampler")
    assert r["resumed"] == [e["id"]]
    res = [x for x in world.events() if x["event"] == "freeze-result"]
    assert len(res) == 1
    x = res[0]
    assert (x["entry"], x["by"], x["froze_by"], x["mode"], x["held_s"], x["window_s"]) == (e["id"], "sampler", "dialog", "timed", 640, 600)
    assert (x["cores_before"], x["cores_freed_est"], x["rss_mb"], x["rss_freed_mb"], x["bundle_id"]) == (1.5, 1.5, 300, 0, "com.example.fake")   # SIGSTOP frees CPU, never RSS
    assert x["before"]["load"] == 4.0 and x["during"]["load"] == 2.0
    assert x["delta"] == {"load": -2.0, "compress_s": -4.0, "pageins_s": -2.0, "swapins_s": 0.0}


def test_a_freeze_without_any_history_still_records_cores_and_a_result_without_pressure_numbers(world):
    e = world.freeze(minutes=5)
    assert e["measure"]["sys"] is None and e["measure"]["cores"] == 1.5
    gf.thaw_all(world.state, ops=world.ops, now=T0 + 400)
    x = [y for y in world.events() if y["event"] == "freeze-result"][0]
    assert x["before"] is None and x["during"] is None and x["delta"] == {} and x["cores_before"] == 1.5


def test_a_failure_to_measure_never_undoes_a_freeze_or_fails_a_resume(world, monkeypatch):
    with monkeypatch.context() as m:
        m.setattr(sv, "before_measure", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
        e = world.freeze(minutes=5)
        assert "measure" not in e and e["state"] == "frozen" and world.ops.sent
        assert gf.thaw_all(world.state, ops=world.ops, now=T0 + 400) == ([e["id"]], [])
        assert not [y for y in world.events() if y["event"] == "freeze-result"]   # an entry without a measure resumes silently
    e = world.freeze(minutes=5)
    assert "measure" in e
    with monkeypatch.context() as m:
        m.setattr(sv, "result", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
        assert gf.thaw_all(world.state, ops=world.ops, now=T0 + 400) == ([e["id"]], [])   # the resume went through, the result did not
    assert world.entries() == [] and world.ops.procs[5000]["state"] == "S"


def test_a_hand_edited_measure_is_dropped_but_the_entry_survives(world):
    e = world.freeze(minutes=5)
    for bad in ({"w": float("nan"), "cores": 1, "rss_mb": 1}, {"w": 60, "cores": "1", "rss_mb": 1}, {"w": 60}, "x", [1]):
        n = gf.norm_entry(dict(e, measure=bad))
        assert n and "measure" not in n
    ok = gf.norm_entry(dict(e, measure={"w": 99999, "cores": 1.234, "rss_mb": 7, "sys": {"n": 3, "load": float("inf"), "compress_s": 4, "junk": 1}}))["measure"]
    assert ok["w"] == 1800 and ok["cores"] == 1.23 and ok["sys"]["load"] is None and ok["sys"]["compress_s"] == 4 and "junk" not in ok["sys"]


def test_the_history_file_is_read_through_the_directory_fd_and_a_symlink_is_no_history(world):
    gdir = world.state / "gui-hog"
    gdir.mkdir(mode=0o700, exist_ok=True)
    real = world.tmp / "elsewhere.json"
    real.write_text(json.dumps({"v": 1, "rows": [[T0 - 10, 99.0, 1, 1, 1], [T0 - 5, 99.0, 2, 2, 2]]}))
    os.symlink(real, gdir / sv.HIST_FILE)
    assert sv.read_hist(world.state) == []
    e = world.freeze(minutes=5)
    assert e["measure"]["sys"] is None   # the freeze did not follow the link either


# ---- suggest ----------------------------------------------------------------------------------------------------------------------------------
def fr(bid, cores, held_s=600, rss=500, load=None, name=None):
    return {"event": "freeze-result", "bundle_id": bid, "app": {"name": name or bid}, "cores_before": cores, "held_s": held_s, "rss_mb": rss,
            "delta": {} if load is None else {"load": load}}


def show(bid, cores, hb=False, name=None):
    return {"event": "would-show", "apps": [{"name": name or bid, "bundle_id": bid, "cores_5m": cores, "rss_mb": 300, "hosts_build": hb}]}


def test_suggest_proposes_large_savings_for_always_and_negligible_savings_for_never_auto():
    c = shipped()
    results = [fr("com.example.big", x, load=-0.3) for x in (1.2, 0.9, 1.6)] + [fr("com.example.tiny", 0.01) for _ in range(3)] + [fr("com.example.few", 2.0)] * 2
    s = sv.suggest(c, results, [])
    assert [p["bundle_id"] for p in s["always"]] == ["com.example.big"] and [p["bundle_id"] for p in s["never_auto"]] == ["com.example.tiny"]
    ev = " ".join(s["always"][0]["evidence"])
    assert "3 freezes" in ev and "median 1.20" in ev and "a freeze frees none of it" in ev and "load during minus before: median -0.30" in ev
    assert "negligible" in s["never_auto"][0]["why"] and "com.example.few" not in json.dumps([s["always"], s["never_auto"]])   # two events are not enough


def test_suggest_uses_dialog_sightings_for_an_app_that_was_never_frozen_and_ignores_short_freezes():
    c = shipped()
    s = sv.suggest(c, [fr("com.example.q", 5.0, held_s=20)] * 5, [show("com.example.chat", 0.02)] * 4 + [show("com.example.heavy", 2.0)] * 3)
    assert [p["bundle_id"] for p in s["never_auto"]] == ["com.example.chat"] and "dialog sightings" in s["never_auto"][0]["why"]
    assert [p["bundle_id"] for p in s["always"]] == ["com.example.heavy"]
    assert "com.example.q" not in s["apps"]   # a freeze held under a minute says nothing


def test_suggest_never_proposes_a_dependency_a_protected_app_or_a_build_host_for_always():
    c = shipped()
    big = [fr(b, 2.0) for _ in range(4) for b in (BEEPER, "com.mitchellh.ghostty", "com.example.ide")]
    s = sv.suggest(c, big, [show("com.example.ide", 2.0, hb=True)] * 3)
    assert s["always"] == []   # Beeper depends, Ghostty is protected, the IDE hosted a build
    assert "com.mitchellh.ghostty" not in json.dumps(s["never_auto"])
    c["freeze"]["depends"]["com.example.ide"] = ["its language server answers the agents"]
    s = sv.suggest(c, [], [])
    assert [p["bundle_id"] for p in s["never_auto"]] == ["com.example.ide"] and s["never_auto"][0]["evidence"] == ["its language server answers the agents"]


def test_suggest_never_proposes_always_for_an_app_with_a_dependency_note_that_is_not_on_skip():
    c = shipped()
    c["freeze"]["depends"]["com.example.dep"] = ["its server answers the agents"]
    s = sv.suggest(c, [fr("com.example.dep", 3.0) for _ in range(4)], [])
    assert s["always"] == []   # large savings, but something depends on it
    assert [p["bundle_id"] for p in s["never_auto"]] == ["com.example.dep"]


def test_suggest_reports_conflicts_and_keeps_listed_apps_quiet():
    c = shipped()
    c["freeze"]["auto"]["always"] = [BEEPER, "com.mitchellh.ghostty", "com.example.x"]
    c["freeze"]["depends"]["com.example.x"] = ["a thing"]
    s = sv.suggest(c, [], [])
    notes = " ".join(s["notes"])
    assert "com.automattic.beeper.desktop is on the always-freeze list but also on the never-auto list" in notes
    assert "com.mitchellh.ghostty is protected" in notes and "com.example.x is on the always-freeze list but something depends on it (a thing)" in notes
    assert [p["bundle_id"] for p in s["never_auto"]] == ["com.example.x"]   # Beeper and CodexBar are on skip already: not proposed again


def test_suggest_lines_say_the_source_and_that_nothing_was_edited():
    text = "\n".join(sv.suggest_lines(sv.suggest(shipped(), [fr("com.example.big", 1.0)] * 3, []), 30))
    assert "to adopt, add \"com.example.big\" to always in config/gui-hog.toml" in text and "Nothing was edited" in text and "frees CPU, not memory" in text


def test_the_suggest_command_prints_and_edits_nothing(tmp_path):
    state = tmp_path / "state"
    gdir = state / "gui-hog"
    gdir.mkdir(parents=True, mode=0o700)
    with open(gdir / "events.jsonl", "w") as f:
        for _ in range(3):
            f.write(json.dumps({"t": gh._iso(__import__("time").time() - 3600), "event": "freeze-result", "bundle_id": "com.example.big", "app": {"name": "Big"},
                                "cores_before": 1.4, "held_s": 600, "rss_mb": 900, "delta": {}}) + "\n")
    def snap():
        return sorted((p.name, hashlib.sha256(p.read_bytes()).hexdigest()) for p in list(state.rglob("*")) + [REPO / "config" / "gui-hog.toml"] if p.is_file())
    before = snap()
    env = dict(os.environ, LW_STATE_DIR=str(state), LW_GUI_HOG_LOCAL=str(NOLOCAL))
    r = subprocess.run([sys.executable, str(REPO / "bin" / "gui-hog"), "suggest", "--json"], capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr
    assert [p["bundle_id"] for p in json.loads(r.stdout)["always"]] == ["com.example.big"]
    r = subprocess.run([sys.executable, str(REPO / "bin" / "gui-hog"), "suggest", "--days", "1"], capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0 and "Nothing was edited" in r.stdout and "com.example.big" in r.stdout
    assert snap() == before


# ---- the always-freeze list (Q3) ----------------------------------------------------------------------------------------------------------------
def test_the_shipped_always_list_has_no_protected_or_never_auto_entry_and_every_skip_entry_has_a_dependency_note():
    c = shipped()
    assert c["freeze"]["auto"]["always"] == [] and gh.always_problems(c) == []
    assert all(b in c["freeze"]["depends"] for b in c["freeze"]["auto"]["skip"])   # the two known cases are written down: Beeper's MCP port, the quota feeder
    assert c["suggest"] == {"min_events": 3, "negligible_cores": 0.10, "large_cores": 0.50, "days": 30}


def test_skip_wins_and_a_protected_app_is_ignored_on_the_always_list():
    c = shipped()   # the shipped file carries the protected list (auto_cfg reads none)
    c["freeze"]["auto"].update(order=[], skip=[BEEPER], always=[BEEPER, "com.mitchellh.ghostty", "com.jetbrains.intellij", OTHER])
    assert gh.always_apps(c) == frozenset({OTHER.casefold()})
    assert sorted(gh.always_problems(c)) == [(BEEPER, "on the never-auto list (skip wins)"), ("com.jetbrains.intellij", "protected"),
                                             ("com.mitchellh.ghostty", "protected")]


def test_the_always_list_is_off_when_the_auto_freeze_or_freeze_is_off(monkeypatch):
    c = auto_cfg(order=())
    c["freeze"]["auto"]["always"] = [OTHER]
    assert gh.always_apps(c) == frozenset({OTHER.casefold()})
    monkeypatch.setenv("LW_GUI_HOG_AUTO", "0")
    assert gh.always_apps(c) == frozenset()
    monkeypatch.delenv("LW_GUI_HOG_AUTO")
    c["freeze"]["auto"]["enabled"] = False
    assert gh.always_apps(c) == frozenset()
    c["freeze"]["auto"]["enabled"], c["freeze"]["enabled"] = True, False
    assert gh.always_apps(c) == frozenset()   # the apps become ordinary dialog rows again: switching auto-freeze off never hides one


def test_the_overlay_adds_to_the_always_list_and_to_depends_but_never_removes(tmp_path):
    base = tmp_path / "shipped.toml"
    base.write_text('[freeze.auto]\nalways = ["com.example.a"]\n[freeze.depends]\n"com.example.a" = ["one"]\n')
    over = tmp_path / "gui-hog.toml"
    over.write_text('[freeze.auto]\nalways = ["com.example.b", "com.EXAMPLE.a", 7, ""]\n[freeze.depends]\n"com.example.a" = ["two", "one", 3]\n')
    c = gh.load_config(path=base, local=over)
    assert c["freeze"]["auto"]["always"] == ["com.example.a", "com.example.b"] and c["freeze"]["depends"]["com.example.a"] == ["one", "two"]


def test_an_always_app_gets_no_dialog_and_no_row_but_an_app_hosting_a_build_does():
    c = auto_cfg(order=())
    c["freeze"]["auto"]["always"] = [OTHER]
    apps = [{"id": "400", "name": "Other", "bundle_id": OTHER, "cores_5m": 3.0, "rss_mb": 500, "protected": None, "hosts_build": False, "excluded": None,
             "present": True, "cpu_now": 3.0, "bundle_path": "/x"}]
    hold = held()
    d = gh.should_show(hold, apps, T0, None, None, c)
    assert not d["show"] and d["reason"] == "below-threshold" and d["sum_cores"] == 0.0
    c["freeze"]["auto"]["enabled"] = False
    assert gh.should_show(hold, apps, T0, None, None, c)["show"]   # auto-freeze off: an ordinary row again
    c["freeze"]["auto"]["enabled"] = True
    apps[0]["hosts_build"] = True
    assert gh.should_show(hold, apps, T0, None, None, c)["show"]   # it cannot be frozen, so the operator is asked
    snap = gh.build_snapshot(apps, hold, T0, c)
    assert [r["name"] for r in snap["rows"]] == ["Other"]
    apps[0]["hosts_build"] = False
    assert gh.build_snapshot(apps, hold, T0, c)["rows"] == []
    assert gh.would_show_line({"reason": "show", "holds": [], "sum_cores": 0, "sum_rss_mb": 0}, apps, T0, 1.0, c, 1)["apps"] == []


def test_the_sampler_freezes_an_always_app_before_the_order(w):
    c = auto_cfg(order=(GROK,), always=[OTHER])
    r = w.step(c)
    assert r["bundle_id"] == OTHER and r.get("entry") and w.stopped() == [400]   # the always list first, one app per tick
    assert w.step(c, now=T0 + 20)["bundle_id"] == GROK


def test_never_auto_wins_over_the_always_list_in_the_sampler(w):
    c = auto_cfg(order=(), skip=(OTHER,), always=[OTHER])
    assert w.step(c) is None and w.stopped() == []


def test_an_always_only_config_still_runs_the_auto_step(w):
    assert w.step(auto_cfg(order=(), always=[OTHER]))["bundle_id"] == OTHER


def test_suggest_cleans_a_hand_edited_bundle_id_and_survives_a_bad_threshold():   # adversary N4 of #872
    c = shipped()
    c["suggest"] = {"min_events": "three", "negligible_cores": None, "large_cores": [1]}
    evil = "com.evil\x1b]0;pwned\x07.app"
    results = [{"bundle_id": evil, "name": "Evil", "cores_before": 2.0, "held_s": 300, "rss_mb": 10, "delta": {}} for _ in range(5)]
    sug = sv.suggest(c, results, [])
    text = json.dumps(sug) + "\n".join(sv.suggest_lines(sug, 30))
    assert "\\u001b" not in text and "\x1b" not in text and "\x07" not in text and "\\u0007" not in text


# ---- an always app is quiet only when frozen or about to be (adversary L2 of #872) ----------------------------------------------------------
def _means(**kw):
    rec = {"id": "400", "name": "Other", "bundle_id": OTHER, "cores_5m": 3.0, "rss_mb": 500, "protected": False, "hosts_build": False, "excluded": None,
           "present": True, "cpu_now": 3.0, "bundle_path": "/x"}
    rec.update(kw)
    return [rec]


def _cfg():
    c = auto_cfg(order=())
    c["freeze"]["auto"]["always"] = [OTHER]
    return c


def test_an_always_app_the_sampler_will_not_freeze_is_a_dialog_row_again():
    c, key = _cfg(), OTHER.casefold()
    assert gh.quiet_ids(c, _means(), T0) == frozenset({key})   # active, no state: the sampler freezes it next hold tick
    assert gh.quiet_ids(c, _means(cpu_now=0.0), T0) == frozenset()   # idle: a freeze would free nothing, it is not asked about but also not "dealt with"
    assert gh.quiet_ids(c, _means(present=False), T0) == frozenset()
    assert gh.quiet_ids(c, _means(hosts_build=True), T0) == frozenset()
    assert gh.quiet_ids(c, _means(protected=True), T0) == frozenset()
    for state, now, want in (({"t": T0 - 100, "ok": True}, T0, False),    # the operator Resumed it: cooling-down for refreeze_s
                             ({"t": T0 - 100, "ok": False}, T0, False),   # a refused freeze: retry-wait
                             ({"t": T0 - 100, "ok": False}, T0 + 100, True),   # retry window over
                             ({"t": T0 - 4000, "ok": True}, T0, True)):   # cooldown over (refreeze_s 3600)
        got = gh.quiet_ids(c, _means(), now, {"auto": {key: state}})
        assert (got == frozenset({key})) is want, (state, now)


def test_a_frozen_always_app_stays_quiet_but_a_resumed_one_shows_again(w):
    c = _cfg()
    hold = held()
    assert w.step(c)["bundle_id"] == OTHER and w.stopped() == [400]
    means = _means()
    assert gh.quiet_for(c, means, T0 + 1, w.state, w.gh_state) == frozenset({OTHER.casefold()})   # frozen by us: no row, no trigger sum
    assert not gh.should_show(hold, means, T0 + 1, None, None, c, quiet_set=gh.quiet_for(c, means, T0 + 1, w.state, w.gh_state))["show"]
    gf.thaw_all(w.state, ops=w.ops, now=T0 + 30)   # the operator pressed Resume
    assert w.stopped() == []
    q = gh.quiet_for(c, means, T0 + 31, w.state, w.gh_state)
    assert q == frozenset()   # cooling-down: the sampler will not refreeze it, so it must not hide
    assert gh.should_show(hold, means, T0 + 31, None, None, c, quiet_set=q)["show"]
    assert [r["name"] for r in gh.build_snapshot(means, hold, T0 + 31, c, quiet_set=q)["rows"]] == ["Other"]
    assert gh.would_show_line({"reason": "show", "holds": [], "sum_cores": 0, "sum_rss_mb": 0}, means, T0 + 31, 1.0, c, 1, quiet_set=q)["apps"][0]["name"] == "Other"


def test_an_always_app_is_hidden_only_while_the_sampler_may_act_a_hold_and_no_snooze():   # adversary L2r of #872
    c, key = _cfg(), OTHER.casefold()
    assert gh.quiet_ids(c, _means(), T0, act=False) == frozenset()   # no live hold: `gui-hog show` must list a busy app the sampler will not freeze
    assert gh.quiet_ids(c, _means(), T0, frozen={OTHER}, act=False) == frozenset({key})   # frozen already: still dealt with
    assert gh.quiet_ids(c, _means(), T0, act=True) == frozenset({key})


def test_quiet_for_reads_the_hold_and_the_ignore_snooze(tmp_path):
    c, key = _cfg(), OTHER.casefold()
    state = tmp_path / "state"
    state.mkdir()
    assert gh.quiet_for(c, _means(), T0, state, {}, held=[]) == frozenset()   # no hold at all
    assert gh.quiet_for(c, _means(), T0, state, {}, held=held(age=5)) == frozenset()   # a hold younger than hold_s: the sampler waits
    assert gh.quiet_for(c, _means(), T0, state, {}, held=held()) == frozenset({key})
    gh.write_snooze(state, T0, 60)   # "Ignore 1 h": the sampler leaves the apps alone, so the busy app must show
    assert gh.quiet_for(c, _means(), T0, state, {}, held=held()) == frozenset()
    assert gh.quiet_for(c, _means(), T0 + 4000, state, {}, held=held()) == frozenset({key})   # the snooze is over


def test_the_tick_and_status_hand_the_quiet_set_to_the_decision_the_snapshot_and_the_line(w, monkeypatch):   # a mutant that drops `quiet_set=` must die
    c = _cfg()
    assert w.step(c)["bundle_id"] == OTHER   # frozen by us: its bundle id is quiet whatever the window says
    want, seen = frozenset({OTHER.casefold()}), {}

    def spy(name):
        orig = getattr(gh, name)

        def f(*a, **k):
            seen.setdefault(name, []).append(k.get("quiet_set"))
            return orig(*a, **k)
        monkeypatch.setattr(gh, name, f)
    for n in ("should_show", "build_snapshot", "would_show_line"):
        spy(n)
    monkeypatch.setattr(gh, "read_holds", lambda *a, **k: held())
    table, rss, ttys, _s = w.ops.table()
    gh.tick({}, T0 + 5, table, rss, ttys, state_dir=w.state, my_uid=ME, cfg=c, lsapps=w.lsapps(), exe_of=w.ops.exe, out=lambda x: None, auto_freeze=False,
            gui_ok=False, load_avg=(1, 2, 3), ncpu=10)
    assert seen["should_show"] == [want] and seen["build_snapshot"] == [want]
    assert seen["would_show_line"] == [want]   # the other busy apps make the dialog fire, so the dry-run line is built too
    seen.clear()
    gh.status_lines({}, w.state, T0 + 5, c)
    assert seen["should_show"] == [want]


def test_only_a_hold_the_sampler_can_act_on_makes_an_unfrozen_always_app_quiet(tmp_path, monkeypatch):   # R8 and R13 of the #872 re-review
    c, key = _cfg(), OTHER.casefold()
    state = tmp_path / "state"
    state.mkdir()
    old_not_live = held(refused=("not-a-relievable-gate",))   # old enough, but no gate that desktop apps can relieve: `hold_active` has no live hold
    assert gh.hold_active(old_not_live, T0, c)[0] and not gh.hold_active(old_not_live, T0, c)[1]
    assert gh.quiet_for(c, _means(), T0, state, {}, held=old_not_live) == frozenset()
    assert gh.quiet_for(c, _means(), T0, state, {}, held=held()) == frozenset({key})

    def boom(*a, **k):
        raise OSError("unreadable")
    monkeypatch.setattr(gh, "read_snooze", boom)   # a failed hold or snooze read must mean "the sampler may not act", never "it may"
    assert gh.quiet_for(c, _means(), T0, state, {}, held=held()) == frozenset()


def test_an_unreadable_state_never_hides_an_always_app(tmp_path):
    c = _cfg()
    assert gf.frozen_bundle_ids(tmp_path / "nowhere") == set()
    bad = tmp_path / "state"
    (bad / "gui-hog").mkdir(parents=True)
    (bad / "gui-hog" / "frozen.json").write_text("{not json")
    assert gf.frozen_bundle_ids(bad) == set()
    # no frozen entry readable and an idle app: still a row
    assert gh.quiet_for(c, _means(cpu_now=0.0), T0, bad, {}) == frozenset()


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


# ---- hardening: I/O, pre-parse JSON gate, exact type/numeric/path guards, and O(N) sanitizer ---------------------------------------------------
def _join(*parts):
    return "".join(parts)


class _SubInt(int):
    pass


class _SubFloat(float):
    pass


class _SubStr(str):
    pass


class _SubList(list):
    pass


class _SubDict(dict):
    pass


def test_io_hardening_rejects_symlinks_fifos_world_writable_and_oversized_files(tmp_path):
    real_state = tmp_path / "real-state"
    gdir = real_state / "gui-hog"
    gdir.mkdir(parents=True, mode=0o700)
    rows = [[1000.0, 1.0, 10.0, 2.0, 0.0], [1020.0, 2.0, 30.0, 4.0, 0.0]]
    sv.write_hist(real_state, rows)
    hist_path = gdir / sv.HIST_FILE
    assert stat.S_IMODE(hist_path.lstat().st_mode) == 0o600
    assert not list(gdir.glob("*.tmp"))
    assert sv.read_hist(real_state) == rows

    # Symlinked state_dir and symlinked gui-hog are refused on both read and write.
    link_state = tmp_path / "link-state"
    os.symlink(real_state, link_state)
    assert sv.read_hist(link_state) == []
    with pytest.raises(OSError):
        sv.write_hist(link_state, rows)

    alt_state = tmp_path / "alt-state"
    alt_state.mkdir(mode=0o700)
    os.symlink(gdir, alt_state / "gui-hog")
    assert sv.read_hist(alt_state) == []
    with pytest.raises(OSError):
        sv.write_hist(alt_state, rows)

    # World-writable gui-hog dir is refused.
    ww_state = tmp_path / "ww-state"
    ww_gdir = ww_state / "gui-hog"
    ww_gdir.mkdir(parents=True, mode=0o700)
    os.chmod(ww_gdir, 0o777)
    try:
        assert sv.read_hist(ww_state) == []
        with pytest.raises(OSError):
            sv.write_hist(ww_state, rows)
    finally:
        os.chmod(ww_gdir, 0o700)

    # Non-list ring refused on write.
    with pytest.raises(ValueError):
        sv.write_hist(real_state, "not-a-list")

    # FIFO does not block and returns empty history / events.
    if hasattr(os, "mkfifo"):
        fifo_state = tmp_path / "fifo-state"
        fg = fifo_state / "gui-hog"
        fg.mkdir(parents=True, mode=0o700)
        os.mkfifo(fg / sv.HIST_FILE)
        os.mkfifo(fg / "events.jsonl")
        assert sv.read_hist(fifo_state) == []
        assert sv.read_events(fifo_state, 30, 1000.0) == []

    # Oversized hist and invalid UTF-8 hist return [].
    hist_path.write_text(" " * (sv._HIST_MAX_BYTES + 10), encoding="utf-8")
    assert sv.read_hist(real_state) == []
    hist_path.write_bytes(b"\xff\xfe" + json.dumps({"v": 1, "rows": rows}).encode("utf-8"))
    assert sv.read_hist(real_state) == []

    # Symlinked events.jsonl.1 is ignored while valid events.jsonl line survives a bad UTF-8 line.
    outside = tmp_path / "outside.jsonl"
    valid_ev = {"t": "2026-12-01T00:00:00Z", "event": "freeze-result", "bundle_id": "com.example.ok"}
    outside.write_text(json.dumps(dict(valid_ev, bundle_id="com.example.leak")) + "\n", encoding="utf-8")
    os.symlink(outside, gdir / "events.jsonl.1")
    (gdir / "events.jsonl").write_bytes(b"\xff\xfe\n" + json.dumps(valid_ev).encode("utf-8") + b"\n")
    got = sv.read_events(real_state, 3650, 1800000000.0)
    assert [r["bundle_id"] for r in got] == ["com.example.ok"]

    # Oversized events.jsonl skipped.
    (gdir / "events.jsonl").write_text("x" * 1024, encoding="utf-8")
    assert list(sv._lines(gdir / "events.jsonl", cap=128)) == []


def test_json_preparse_gate_blocks_before_json_loads(tmp_path, monkeypatch):
    calls = []
    real_loads = json.loads

    def spy_loads(*a, **k):
        calls.append(a[0])
        return real_loads(*a, **k)

    monkeypatch.setattr(json, "loads", spy_loads)

    bad_payloads = [
        "[" * 65 + "0" + "]" * 65,                       # depth > 64
        "[" + ",".join(["0"] * 20_005) + "]",             # node count exceeded
        "[" + ("1" * 4301) + "]",                         # int digits > 4300
        '{"v":1,"rows":[[1e309,1,1,1,1]]}',               # float overflow +inf
        '{"v":1,"rows":[[-1e309,1,1,1,1]]}',              # float overflow -inf
        '{"v":1,"rows":[[\ud800]]}',                      # raw literal surrogate
        '{"v":1,"rows":["\\ud800"]}',                     # lone high surrogate escape
        '{"v":1,"rows":["\\udc00"]}',                     # lone low surrogate escape
        '{"v":1,"rows":["\\ud800\\u0041"]}',              # unpaired high surrogate escape
        '{"v":1,"rows":[NaN]}',                           # non-JSON constant
        '{"v":1,"rows":[Infinity]}',                      # non-JSON constant
    ]
    for bad in bad_payloads:
        with pytest.raises(ValueError):
            sv._safe_json_loads(bad)
    assert calls == []

    # Duplicate keys and bool/float version are rejected.
    with pytest.raises(ValueError):
        sv._safe_json_loads('{"v":1,"v":1,"rows":[]}')
    state = tmp_path / "state"
    gdir = state / "gui-hog"
    gdir.mkdir(parents=True, mode=0o700)
    for raw in ('{"v":true,"rows":[[1,1,1,1,1]]}', '{"v":1.0,"rows":[[1,1,1,1,1]]}', '{"v":1,"v":1,"rows":[]}'):
        (gdir / sv.HIST_FILE).write_text(raw, encoding="utf-8")
        assert sv.read_hist(state) == []

    # Valid paired emoji surrogate escape is permitted.
    emoji_obj = sv._safe_json_loads('{"name":"App \\ud83d\\ude00"}')
    assert emoji_obj == {"name": "App \U0001f600"}


def test_exact_type_numeric_and_path_home_validation(monkeypatch):
    bad_nums = [True, False, float("nan"), float("inf"), float("-inf"), 10 ** 400, _SubInt(1), _SubFloat(1.0), "1", None]
    for bad in bad_nums:
        ring = []
        sv.hist_add(ring, bad, 1.0, {})
        assert ring == []
        assert sv.clean_hist([[bad, 1.0, 1.0, 1.0, 1.0]]) == []
        assert sv.clean_hist([[100.0, bad, 1.0, 1.0, 1.0]]) == [] if bad is not None else True
        assert sv.window_for(bad) == sv.DEFAULT_WINDOW_S
        with pytest.raises(ValueError):
            sv.before_measure([], 100.0, 300.0, bad, 100)
        assert sv.norm_measure({"w": 120, "cores": bad, "rss_mb": 10}) is None
        assert sv._stats([bad]) is None

    # Exact dict/list/str checks reject subclasses.
    assert sv.clean_hist(_SubList([[100.0, 1.0, 1.0, 1.0, 1.0]])) == []
    assert sv.clean_hist([_SubList([100.0, 1.0, 1.0, 1.0, 1.0])]) == []
    assert sv.norm_measure(_SubDict(w=120, cores=1.0, rss_mb=10)) is None
    ring = []
    sv.hist_add(ring, 100.0, 1.0, _SubDict(compress=5.0))
    assert ring == [[100.0, 1.0, None, None, None]]
    assert sv.collect([{"bundle_id": _SubStr("com.example.a"), "cores_before": 1.0, "held_s": 120}], []) == {}
    assert sv.collect([], [{"apps": [{"bundle_id": "com.example.a", "cores_5m": 1.0, "hosts_build": "false"}]}])["com.example.a"]["hosts_build"] == 0

    with pytest.raises(ValueError):
        sv.suggest(shipped(), [], [], my_uid=True)
    with pytest.raises(ValueError):
        sv.suggest(_SubDict(shipped()), [], [])
    with pytest.raises(ValueError):
        sv.result(_SubDict(id="e1"), [], 100.0)
    with pytest.raises(ValueError):
        sv.suggest_lines(_SubDict(), 30)

    # Bad suggest thresholds (including bool, inf, negative, overflow int) fall back to defaults.
    cfg = shipped()
    cfg["suggest"] = {"min_events": True, "negligible_cores": -1.0, "large_cores": 10 ** 400}
    res = sv.suggest(cfg, [fr("com.example.big", 1.0)] * 3, [])
    assert [p["bundle_id"] for p in res["always"]] == ["com.example.big"]

    # Path and HOME validation reject StrSub and Cc/Cf/Cs/Zl/Zp characters.
    forbidden = ["\x00", "\n", "\r", "\t", "\x85", "\ud800", "\u202e", "\ufeff", "\u2028", "\u2029", "\u200b"]
    for ch in forbidden:
        bad_path = "/tmp/a" + ch + "b"
        with pytest.raises(ValueError):
            sv.validate_path(bad_path)
        with monkeypatch.context() as mp:
            mp.setattr(os, "environ", {"HOME": bad_path})
            with pytest.raises(ValueError):
                sv.validate_home_env()
        assert sv.read_hist(bad_path) == []
        assert sv.read_events(bad_path, 30, 1000.0) == []
        assert sv.read_would_show(bad_path, 30, 1000.0) == []
        with pytest.raises(ValueError):
            sv.write_hist(bad_path, [])
    with pytest.raises(ValueError):
        sv.validate_path(_SubStr("/tmp/ok"))
    with pytest.raises(ValueError):
        sv.validate_path("")
    monkeypatch.setattr(os, "environ", {"HOME": _SubStr("/tmp/ok")})
    with pytest.raises(ValueError):
        sv.validate_home_env()
    for rel_home in ("relative/path", "./home", "../home", "~"):
        monkeypatch.setattr(os, "environ", {"HOME": rel_home})
        with pytest.raises(ValueError):
            sv.validate_home_env()
    monkeypatch.undo()
    monkeypatch.setenv("HOME", "/tmp/clean-home")
    assert sv.validate_home_env() == "/tmp/clean-home"
    monkeypatch.delenv("HOME", raising=False)
    assert sv.validate_home_env() is None


def test_sanitizer_core_secrets_url_smuggling_ansi_and_benign_preservation():
    s = sv.sanitize_diagnostic
    core_probes = [
        ("at_slash_bare_1", _join("usr", ":", "CORE_01", "@", "/path"), "CORE_01"),
        ("at_slash_bare_2", _join("CORE_02", "@", "/"), "CORE_02"),
        ("at_slash_bare_3", _join("http", "://", "u", ":", "CORE_03", "@", "/"), "CORE_03"),
        ("at_slash_bare_4", _join("//", "u", ":", "CORE_04", "@", "/api"), "CORE_04"),
        ("q_pct5f", _join("https", "://ex.test/a?api", "%5f", "key=CORE_05&ok=1"), "CORE_05"),
        ("q_pct255f", _join("https", "://ex.test/a?api", "%255f", "key=CORE_06&ok=1"), "CORE_06"),
        ("matrix_jsess", _join("https", "://ex.test/app;jsessionid=", "CORE_07", ";v=1"), "CORE_07"),
        ("bare_pct23_id", _join("ex.test/cb", "%23", "id_token=", "CORE_08"), "CORE_08"),
        ("bare_pct2523_id", _join("ex.test/cb", "%2523", "id_token=", "CORE_09"), "CORE_09"),
        ("bare_q_acc_pct", _join("cb?access", "%5f", "token", "%3D", "CORE_10", "%26ok=1"), "CORE_10"),
        ("semi_clean_cred", _join("ok=1;pass", "word", "=CORE_11;z=2"), "CORE_11"),
        ("nested_path_url", _join("https", "://outer.test/https", "://adm:", "CORE_12", "@inner.test/x"), "CORE_12"),
        ("auth_quoted", _join("Authorization: ", '"', "Bearer ", "CORE_13", '"'), "CORE_13"),
        ("auth_json_esc", _join("{\\", '"Authorization\\', '":\\', '"Bearer ', "CORE_14", '\\', '"}'), "CORE_14"),
        ("auth_hawk", _join("Authorization: Hawk id=\"H1\", ts=\"1\", nonce=\"N\", mac=\"", "CORE_15", "\""), "CORE_15"),
        ("auth_custom", _join("Authorization: CustomScheme ", "CORE_16"), "CORE_16"),
        ("pauth_hawk", _join("Proxy-Authorization: Hawk id=\"PH\", mac=\"", "CORE_17", "\""), "CORE_17"),
        ("pauth_custom", _join("Proxy-Authorization: CustomProxy ", "CORE_18"), "CORE_18"),
        ("slash_only_pw", _join("https", "://CORE_19", ":", "/", "@", "ex.test/p"), "CORE_19"),
        ("q_next_pct1", _join("?next=https%3A%2F%2Fex.test%2Fcb%3Faccess_token%3D", "CORE_20", "%26ok%3D1"), "CORE_20"),
        ("q_next_pct2", _join("?next=https%253A%252F%252Fex.test%252Fcb%253Faccess_token%253D", "CORE_21", "%2526ok%253D1"), "CORE_21"),
        ("q_next_pct1_url", _join("?next=https%3A%2F%2Fu%3A", "CORE_22", "%40ex.test%2F"), "CORE_22"),
        ("q_next_pct2_url", _join("?next=https%253A%252F%252Fu%253A", "CORE_23", "%2540ex.test%252F"), "CORE_23"),
        ("gh_classic", _join("gh", "p_", "a" * 24), _join("gh", "p_", "a" * 24)),
        ("gh_fine", _join("github", "_pat_", "b" * 24), _join("github", "_pat_", "b" * 24)),
        ("aws_akia", _join("AK", "IA", "IOSFODNN7EXAMPL1"), _join("AK", "IA", "IOSFODNN7EXAMPL1")),
        ("aws_asia", _join("AS", "IA", "IOSFODNN7EXAMPL2"), _join("AS", "IA", "IOSFODNN7EXAMPL2")),
        ("slack_tok", _join("xox", "b-", "123456-abcdef-xyz"), _join("xox", "b-", "123456-abcdef-xyz")),
        ("slack_hook", _join("https://hooks.slack", ".com/services/", "T00/B00/CORE29"), "CORE29"),
        ("sk_key", _join("sk", "-ant-", "c" * 24), "c" * 24),
        ("gapi_key", _join("AI", "za", "d" * 24), "d" * 24),
        ("stripe_key", _join("sk", "_live_", "e" * 20), "e" * 20),
        ("jwt_tok", _join("ey", "JhbGciOiJIUzI1NiJ9.", "ey", "JzdWIiOiJjb3JlMzMifQ.", "sigpart33"), "sigpart33"),
        ("pem_block", _join("-----BEGIN PRIVATE ", "KEY-----\n", "MI", "IE", "CORE34\n-----END PRIVATE ", "KEY-----"), "CORE34"),
        ("pem_unterm", _join("-----BEGIN RSA PRIVATE ", "KEY-----\n", "MI", "IE", "CORE35"), "CORE35"),
        ("sigv4_cred", _join("Cred", "ential=", "CORE36KEY/20261221/us-east-1/s3/aws4", "_request"), "CORE36KEY"),
        ("sigv4_sig", _join("Sign", "ature=", "abcdef0123456789CORE37"), "CORE37"),
        ("x_amz_tok", _join("X-Amz-Security-Token=", "CORE_38"), "CORE_38"),
        ("x_goog_sig", _join("X-Goog-Sign", "ature=", "CORE_39"), "CORE_39"),
        ("cookie_multi", _join("Cookie: a=1; session=", "CORE_40", "; other=", "CORE_41"), "CORE_41"),
        ("set_cookie", _join("Set-Cookie: sid=", "CORE_42", "; HttpOnly"), "CORE_42"),
        ("kv_passwd", _join("passwd", "=", "CORE_43"), "CORE_43"),
        ("kv_api_key", _join("api_key", "=", "CORE_44"), "CORE_44"),
        ("kv_client_secret", _join("client_secret", "=", "CORE_45"), "CORE_45"),
        ("kv_refresh_token", _join("refresh_token", "=", "CORE_46"), "CORE_46"),
        ("kv_json_pw", _join('{"pass', 'word":"', "CORE_47", '"}'), "CORE_47"),
        ("bearer_raw", _join("Bearer ", "CORE_48_TOK"), "CORE_48_TOK"),
        ("basic_raw", _join("Basic ", "dXNlcjpwdy1jb3JlNDk="), "dXNlcjpwdy1jb3JlNDk="),
    ]
    assert len(core_probes) >= 46
    for name, inp, secret in core_probes:
        out = s(inp)
        assert secret not in out, f"{name} leaked: {out!r}"
        assert s(out) == out, f"{name} not idempotent: {out!r}"

    # 15+ extra URL / [REDACTED] smuggling probes and zero `]]` doubling.
    smug_probes = [
        ("eq_dbl_slash_bare", "token=//", "token=//"),
        ("eq_dbl_slash_val", "token=//SMUG_01", "SMUG_01"),
        ("eq_dbl_slash_url", _join("token=//u:", "SMUG_02", "@host/p"), "SMUG_02"),
        ("eq_dbl_slash_next", _join("next=//u:", "SMUG_03", "@host/p"), "SMUG_03"),
        ("eq_dbl_slash_q", "https://ex.test/?token=//&ok=1", "token=//"),
        ("eq_dbl_slash_hdr", "X-Api-Key: //SMUG_04", "SMUG_04"),
        ("eq_dbl_slash_red", "token=//[REDACTED]]", "]]"),
        ("red_smug_auth", "Authorization: [REDACTED] SMUG_05", "SMUG_05"),
        ("red_smug_bare", _join("//[REDACTED]:", "SMUG_06", "@host/p"), "SMUG_06"),
        ("red_smug_scheme", _join("https", "://[REDACTED]:", "SMUG_07", "@host/p"), "SMUG_07"),
        ("red_smug_pauth", "Proxy-Authorization: [REDACTED] SMUG_08", "SMUG_08"),
        ("red_smug_json_auth", _join("{\\", '"Authorization\\', '":\\', '"[REDACTED] ', "SMUG_09", '\\', '"}'), "SMUG_09"),
        ("red_smug_dbl_slash", "token=//[REDACTED]SMUG_10", "SMUG_10"),
        ("red_smug_next_at", _join("next=https", "://[REDACTED]@", "SMUG_11", "@host/p"), "SMUG_11"),
        ("red_smug_auth_quote", 'Authorization: "[REDACTED] SMUG_12"', "SMUG_12"),
        ("red_smug_bearer", "Bearer [REDACTED] SMUG_13", "SMUG_13"),
        ("red_smug_stray_br", "token=[REDACTED]]", "]]"),
    ]
    assert len(smug_probes) >= 15
    for name, inp, bad in smug_probes:
        out = s(inp)
        assert bad not in out, f"{name} failed: {out!r}"
        assert "]]" not in out, f"{name} doubled bracket: {out!r}"
        assert s(out) == out, f"{name} not idempotent: {out!r}"
    assert s("log[token=abc]") == "log[token=[REDACTED]]"
    assert s(s("log[token=abc]")) == "log[token=[REDACTED]]"

    # 22+ ANSI / control / BiDi / Unicode line separator sequences.
    ansi_seqs = [
        "\x1b]0;title\x07",
        "\x1b]8;;https://ex.test\x1b\\",
        "\x9d0;c1title\x9c",
        "\x1bP1$q\x1b\\",
        "\x1b_apc\x1b\\",
        "\x1b^pm\x1b\\",
        "\x1bXsos\x1b\\",
        "\x90dcs\x9c",
        "\x1b[31m",
        "\x1b[38;2;255;0;0m",
        "\x1b[?25l",
        "\x9b31;1m",
        "\x1b(B",
        "\x1bc",
        "\x00",
        "\x07",
        "\x08",
        "\x7f",
        "\x85",
        "\r\n",
        "\t",
        "\u200b",
        "\u202e",
        "\u2066",
        "\ufeff",
        "\u2028",
        "\u2029",
        "\ud800",
        "\U000e0001",
    ]
    assert len(ansi_seqs) >= 22
    for seq in ansi_seqs:
        cleaned = s("a" + seq + "b")
        assert all(unicodedata.category(ch) not in {"Cc", "Cf", "Cs", "Zl", "Zp"} for ch in cleaned), repr(seq)
        assert s(cleaned) == cleaned

    # 9+ benign preservation probes.
    pres_probes = [
        ("pres_ipv6_at", _join("http", "://", "[::1]:8080/@scope/pkg")),
        ("pres_intranet_at", _join("http", "://", "intranet/@team/docs")),
        ("pres_intranet_port_at", _join("http", "://", "intranet:8080/@team/docs")),
        ("pres_email", "alice@example.com"),
        ("pres_email_plus", "first.last+tag@sub.example.org"),
        ("pres_mailto", "mailto:alice@example.com"),
        ("pres_owner_email", "owner:alice@example.com"),
        ("pres_pkg", "org/pkg@1.2.3"),
        ("pres_scoped_pkg", "@scope/pkg@1.2.3"),
        ("pres_git_ssh", "git@github.com:org/repo.git"),
        ("pres_kv", "token_count=42 max_tokens=100 password_policy=strict"),
    ]
    assert len(pres_probes) >= 9
    for name, inp in pres_probes:
        assert s(inp) == inp, f"{name} mutated: {inp!r} -> {s(inp)!r}"


def test_sanitizer_adversarial_50k_to_66k_inputs_stay_linear():
    adv_inputs = [
        ("osc_unterm", "\x1b]" + "a" * 60000),
        ("csi_unterm", "\x1b[" + "1;" * 30000),
        ("osc_repeat", "\x1b]0;" * 15000),
        ("plain_a", "a" * 60000),
        ("not_a_token", "not_a_token=" * 5000),
        ("x_token", "x-token=" * 7500),
        ("access_token_no_eq", "access_token" * 5000),
        ("huge_tok_val", "token=" + "a" * 60000),
        ("huge_auth_val", "Authorization: " + "a" * 60000),
        ("repeat_auth", "Authorization: " * 4000),
        ("auth_bearer_spaces", "Authorization: Bearer " + "a " * 30000),
        ("https_colons", "https://" + "a:" * 25000 + "b"),
        ("https_slashes", "https://a:" + "/" * 60000),
        ("bare_colons", "a:b:" * 15000),
        ("bare_ats", "a@" * 30000),
        ("huge_bearer", "Bearer " + "a" * 60000),
        ("huge_jwt", _join("ey", "J") + "a" * 30000 + _join(".ey", "J") + "b" * 30000),
        ("huge_pem", _join("-----BEGIN PRIVATE ", "KEY-----\n") + "A" * 60000),
        ("pct25_spam", "%25" * 20000),
        ("pct255f_spam", "%255f" * 12000),
        ("redacted_spam", "[REDACTED]" * 6000),
        ("tok_repeat", "token=a " * 8000),
        ("tok_eq_dbl", "token=//a " * 6000),
        ("bracket_tok", "[" * 30000 + "token=a" + "]" * 30000),
        ("https_bare_at_50k", "https://@" * 5555),
        ("https_a_at_50k", "https://a@" * 5000),
        ("https_ats_50k", "https://" + "@" * 50000),
        ("https_ats_up_4k", "https://u:p@" * 4000),
        ("q_key_50k", "?key=a&" * 7142),
        ("key_eq_50k", "key=" * 12500),
        ("auth_quote_50k", 'Authorization: "[REDACTED]" ' * 1785),
        ("hawk_rep_50k", "Hawk id=1," * 5000),
    ]
    assert len(adv_inputs) >= 18
    for name, payload in adv_inputs:
        t0 = time.perf_counter()
        sv.sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"{name} took {elapsed:.4f}s (len={len(payload)})"

    # Linear scaling checks at 2x size (50k -> 100k, 4k -> 8k) for https_ats variants.
    for name, small, large in (
        ("https_bare_at", "https://@" * 5555, "https://@" * 11111),
        ("https_a_at", "https://a@" * 5000, "https://a@" * 10000),
        ("https_ats", "https://" + "@" * 50000, "https://" + "@" * 100000),
        ("https_ats_up", "https://u:p@" * 4000, "https://u:p@" * 8000),
    ):
        t0 = time.perf_counter()
        sv.sanitize_diagnostic(small)
        t_small = time.perf_counter() - t0
        t0 = time.perf_counter()
        sv.sanitize_diagnostic(large)
        t_large = time.perf_counter() - t0
        assert t_small < 0.1, f"{name} small took {t_small:.4f}s"
        assert t_large <= max(0.05, t_small * 3.0), f"{name} non-linear: {t_small:.4f}s -> {t_large:.4f}s"


def test_sanitizer_wave2_q_key_auth_quote_and_hawk_regressions():
    s = sv.sanitize_diagnostic
    probes = [
        ("q_key_plain", _join("https://ex.test/a?", "k", "ey=", "W2_KEY_01", "&ok=1"), "W2_KEY_01"),
        ("q_key_amp", _join("https://ex.test/a?x=1&", "k", "ey=", "W2_KEY_02"), "W2_KEY_02"),
        ("q_key_pct1", _join("https://ex.test/a%3F", "k", "ey%3D", "W2_KEY_03", "%26ok%3D1"), "W2_KEY_03"),
        ("q_key_pct2", _join("https://ex.test/a%253F", "k", "ey%253D", "W2_KEY_04", "%2526ok%253D1"), "W2_KEY_04"),
        ("q_key_semi", _join("https://ex.test/a;", "k", "ey=", "W2_KEY_05", ";ok=1"), "W2_KEY_05"),
        ("q_key_json", _join('{"k', 'ey":"', "W2_KEY_06", '"}'), "W2_KEY_06"),
        ("auth_quote_sp", _join("Authorization: ", '"[REDACTED]"', " ", "W2_SMUG_01"), "W2_SMUG_01"),
        ("auth_quote_sq", _join("Authorization: ", "'[REDACTED]'", " ", "W2_SMUG_02"), "W2_SMUG_02"),
        ("auth_quote_multi", _join("Authorization: ", '"[REDACTED]"', " ", "W2_SMUG_03A", " ", "W2_SMUG_03B"), "W2_SMUG_03B"),
        ("auth_quote_json", _join('{"Authorization": ', '"[REDACTED]"', " ", "W2_SMUG_04", "}"), "W2_SMUG_04"),
        ("auth_quote_q2", _join("Authorization: ", '"[REDACTED]"', ' "', "W2_SMUG_05", '"'), "W2_SMUG_05"),
        ("auth_quote_esc", _join("Authorization: ", '\\"[REDACTED]\\"', " ", "W2_SMUG_06"), "W2_SMUG_06"),
        ("auth_quote_msg", _join('{"msg": "Authorization: ', '\\"[REDACTED]\\"', " ", "W2_SMUG_07", '", "ok": 1}'), "W2_SMUG_07"),
        ("auth_quote_msg_q2", _join('{"msg": "Authorization: ', '\\"[REDACTED]\\"', ' \\"', "W2_SMUG_08", '\\"", "ok": 1}'), "W2_SMUG_08"),
        ("pauth_quote_sp", _join("Proxy-Authorization: ", '"[REDACTED]"', " ", "W2_SMUG_09"), "W2_SMUG_09"),
        ("auth_quote_nosp", _join("Authorization: ", '"[REDACTED]"', "W2_SMUG_10"), "W2_SMUG_10"),
        ("auth_quote_br", _join("Authorization: ", '"[REDACTED]"', " [REDACTED]] ", "W2_SMUG_11"), "W2_SMUG_11"),
        ("auth_quote_mac", _join("Authorization: ", '"[REDACTED]"', ', mac="', "W2_SMUG_12", '"'), "W2_SMUG_12"),
        ("auth_quote_nl", _join("Authorization: ", '"[REDACTED]"', "\n", "W2_SMUG_13"), "W2_SMUG_13"),
        ("auth_basic_pad", _join("Authorization: ", "Basic ", "W2Jhc2lj", "LXBhZA=="), "W2Jhc2ljLXBhZA=="),
        ("st_hawk_full", _join('Hawk id="H1", ts="1", nonce="N", mac="', "W2_HAWK_01", '"'), "W2_HAWK_01"),
        ("st_hawk_bare", _join("Hawk id=H1, ts=1, nonce=N, mac=", "W2_HAWK_02"), "W2_HAWK_02"),
        ("st_hawk_json", _join('{"h": "Hawk id=\\"H1\\", mac=\\"', "W2_HAWK_03", '\\""}'), "W2_HAWK_03"),
        ("st_hawk_red", _join('Hawk [REDACTED], mac="', "W2_HAWK_04", '"'), "W2_HAWK_04"),
        ("st_hawk_kv_mac", _join('Hawk id="H1", mac="', "k", "ey=", "W2_HAWK_06", '"'), "W2_HAWK_06"),
    ]
    for name, inp, secret in probes:
        out = s(inp)
        assert secret not in out, f"{name} leaked: {out!r}"
        assert s(out) == out, f"{name} not idempotent: {out!r}"
        assert "]]" not in out, f"{name} doubled bracket: {out!r}"

    # Verify outer JSON/kv/prose structure is preserved while redacting trailing tokens.
    preserved = [
        (_join('{"Authorization": "[REDACTED]", ', '"other": "ok"}'), _join('{"Authorization": "[REDACTED]", ', '"other": "ok"}')),
        (_join('{"msg": "Authorization: \\"[REDACTED]\\"", ', '"ok": 1}'), _join('{"msg": "Authorization: \\"[REDACTED]\\"", ', '"ok": 1}')),
        ('Authorization: "[REDACTED]" ok=1', 'Authorization: "[REDACTED]" ok=1'),
        ('Authorization: "[REDACTED]", user=alice', 'Authorization: "[REDACTED]", user=alice'),
        ('Authorization: "[REDACTED]" Next: val', 'Authorization: "[REDACTED]" Next: val'),
        ('log[Authorization: "[REDACTED]"]', 'log[Authorization: "[REDACTED]"]'),
        ('Hawk is a bird', 'Hawk is a bird'),
        ('public_key=abc monkey=1 key_name=foo', 'public_key=abc monkey=1 key_name=foo'),
    ]
    for inp, want in preserved:
        got = s(inp)
        assert got == want, f"mutated {inp!r} -> {got!r}"
        assert s(got) == got
    assert s(_join("log[https://ex.test/?", "k", "ey=", "W2_KEY_07", "]")) == "log[https://ex.test/?key=[REDACTED]]"
    assert s(s(_join("log[https://ex.test/?", "k", "ey=", "W2_KEY_07", "]"))) == "log[https://ex.test/?key=[REDACTED]]"
    assert s(_join('log[Hawk id="H1", mac="', "W2_HAWK_05", '"]')) == "log[Hawk [REDACTED]]"
    assert s(s(_join('log[Hawk id="H1", mac="', "W2_HAWK_05", '"]'))) == "log[Hawk [REDACTED]]"
    assert s(_join('log[Authorization: "[REDACTED]" ', "W2_SMUG_BR", "]")) == 'log[Authorization: "[REDACTED]" [REDACTED]]'
    assert s(_join('{"msg": "Authorization: \\"[REDACTED]\\" ', "W2_SMUG_MSG", '", "ok": 1}')) == '{"msg": "Authorization: \\"[REDACTED]\\" [REDACTED]", "ok": 1}'
