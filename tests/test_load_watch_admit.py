"""bin/load-watch admit: the dispatcher-facing "may new work start now?" predicate (operator 2026-10-19).
No launchd, no ps; the load comes from LW_FAKE_LOAD1 so a busy host cannot change the answer."""
import argparse
import importlib.machinery
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

LW = Path(__file__).resolve().parent.parent / "bin" / "load-watch"
CORES = os.cpu_count() or 1


def clean_lw_env(**env):
    """Copy os.environ with EVERY LW_* variable removed, then apply `env`."""
    e = {k: v for k, v in os.environ.items() if not k.startswith("LW_")}
    e.update(env)
    return e


def admit(tmp_path, *args, load1=None, **env):
    e = clean_lw_env(LW_STATE_DIR=str(tmp_path / "state"), LW_REGISTRY=str(tmp_path / "ci-only.tsv"),
                     LW_ADMIT_POLL_S="1", LW_ADMIT_STAGGER_S="0,0", LW_BOOST_CALM_S="0", LW_RESERVE_S="0",  # 0: the hysteresis has its own tests
                     LW_MIN_FREE_MB="1000")  # the default floor scales with the host's RAM since 2026-11-14 (tests/test_load_watch_pr2.py): pin it here
    if load1 is not None:
        e["LW_FAKE_LOAD1"] = str(load1)
    e.update(env)
    return subprocess.run([sys.executable, str(LW), "admit", *args], capture_output=True, text=True, env=e,
                          timeout=30)


def load_module(**env):
    """The module with every LW_* variable unset at import, when it reads them (adversary A10: a host that sets one
    must not fail the tests). Optional keyword args set explicit LW_* overrides for the import."""
    saved = {k: os.environ.pop(k) for k in [k for k in os.environ if k.startswith("LW_")]}
    os.environ.update(env)
    try:
        loader = importlib.machinery.SourceFileLoader("load_watch", str(LW))
        spec = importlib.util.spec_from_loader("load_watch", loader)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
    finally:
        for k in [k for k in os.environ if k.startswith("LW_")]:
            os.environ.pop(k, None)
        os.environ.update(saved)
    return mod


def test_admit_ok_under_the_threshold(tmp_path):
    r = admit(tmp_path, load1=0.1)
    assert r.returncode == 0, r.stderr
    assert r.stdout.startswith("admit ok load1=0.1 per_core=")
    assert f"cores={CORES}" in r.stdout
    assert len(r.stdout.strip().splitlines()) == 1


def test_admit_hot_with_wait_zero_is_a_pure_check(tmp_path):
    t0 = time.monotonic()
    r = admit(tmp_path, "--wait", "0", load1=CORES * 5.1)
    assert r.returncode == 75, r.stderr
    assert r.stdout.startswith("admit hot load1=")
    assert f"cores={CORES}" in r.stdout
    assert time.monotonic() - t0 < 10  # no waiting at --wait 0


def test_admit_default_limit_is_five_per_core(tmp_path):
    """5.0 per core since 2026-11-21 (operator: load 50 is usable on bigmac's 10 cores); was 2.0, 1.5 before."""
    assert admit(tmp_path, load1=CORES * 4.9).returncode == 0
    assert admit(tmp_path, load1=CORES * 5.1).returncode == 75
    # the base alone, not the watcher's blame step (LW_LOAD_PER_CORE, 5.0 since 2026-11-21): the two lines agree
    assert admit(tmp_path, load1=CORES * 4.5).returncode == 0
    assert admit(tmp_path, load1=CORES * 5.5).returncode == 75
    # a lower explicit base (bg's 3.0): a faked load without a measured churn never boosts to 5.0
    assert admit(tmp_path, "--max-per-core", "3.0", load1=CORES * 4.0).returncode == 75


def test_admit_default_limit_env_override_and_floor(tmp_path):
    """LW_ADMIT_PER_CORE moves the default base; a value under the 0.01 floor is ignored (0 would make every default call exit 2)."""
    assert admit(tmp_path, load1=CORES * 2.5, LW_ADMIT_PER_CORE="2.0").returncode == 75
    assert admit(tmp_path, load1=CORES * 1.5, LW_ADMIT_PER_CORE="2.0").returncode == 0
    for bad in ("0", "-1", "nan", "abc"):
        assert admit(tmp_path, load1=CORES * 4.9, LW_ADMIT_PER_CORE=bad).returncode == 0, bad


def test_admit_max_per_core_override(tmp_path):
    assert admit(tmp_path, "--max-per-core", "0.5", load1=CORES * 1.0).returncode == 75
    assert admit(tmp_path, "--max-per-core", "3", load1=CORES * 2.5).returncode == 0


def test_admit_json_fields(tmp_path):
    r = admit(tmp_path, "--json", load1=0.25)
    assert r.returncode == 0, r.stderr
    rec = json.loads(r.stdout)
    assert rec["status"] == "ok" and rec["load1"] == 0.25 and rec["cores"] == CORES
    assert rec["per_core"] == round(0.25 / CORES, 2) and rec["max_per_core"] == 5.0 and rec["waited_s"] == 0
    hot = admit(tmp_path, "--json", "--wait", "0", load1=CORES * 5.1)
    assert hot.returncode == 75
    assert json.loads(hot.stdout)["status"] == "hot"


def test_admit_reports_a_sustained_hot_machine_from_fresh_state(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    t = time.time()
    (state / "state.json").write_text(json.dumps({"t": t, "hot_since": t - 400, "streak": 20, "samples": []}))
    r = admit(tmp_path, "--json", load1=CORES * 4)
    rec = json.loads(r.stdout)
    assert rec["streak"] == 20 and 399 <= rec["hot_for_s"] <= 420
    assert "streak=20 hot_for_s=" in admit(tmp_path, load1=CORES * 4).stdout
    # a stale state.json says nothing about the machine now
    (state / "state.json").write_text(json.dumps({"t": t - 3600, "hot_since": t - 7200, "streak": 99}))
    assert "streak" not in json.loads(admit(tmp_path, "--json", load1=CORES * 4).stdout)


def test_admit_waits_until_the_load_drops(tmp_path):
    # two hot reads, then cool: waits, staggers (0 s here), re-checks, admits
    r = admit(tmp_path, "--json", "--wait", "20", load1=f"{CORES * 9},{CORES * 9},0.1")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["status"] == "ok"


def test_admit_stagger_never_runs_past_the_wait_budget(tmp_path):
    # a hot read, then cool: the 5-30 s stagger would have reported waited_s >= 6 for a --wait of 3
    for wait in ("1", "3"):
        t0 = time.monotonic()
        r = admit(tmp_path, "--json", "--wait", wait, load1=f"{CORES * 9},0.1", LW_ADMIT_STAGGER_S="5,30")
        assert r.returncode == 0, r.stderr
        rec = json.loads(r.stdout)
        assert rec["status"] == "ok" and rec["waited_s"] <= int(wait), (wait, rec)
        assert time.monotonic() - t0 < int(wait) + 5  # and it really did not sleep the stagger


def test_admit_gives_up_after_the_wait_budget(tmp_path):
    r = admit(tmp_path, "--json", "--wait", "1", load1=CORES * 9)
    assert r.returncode == 75
    assert json.loads(r.stdout)["status"] == "hot"


def test_admit_usage_errors_exit_2(tmp_path):
    assert admit(tmp_path, "--wait", "-1", load1=0.1).returncode == 2
    assert admit(tmp_path, "--max-per-core", "0", load1=0.1).returncode == 2
    assert admit(tmp_path, "--bogus", load1=0.1).returncode == 2
    assert admit(tmp_path, load1="abc").returncode == 2


def test_admit_prints_one_progress_line_per_waited_minute(tmp_path, monkeypatch, capsys):
    for k in [k for k in os.environ if k.startswith("LW_")]:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("LW_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LW_FAKE_LOAD1", str(CORES * 9))
    monkeypatch.setenv("LW_ADMIT_POLL_S", "15")
    lw = load_module(LW_STATE_DIR=str(tmp_path / "state"))
    clock = [0.0]
    monkeypatch.setattr(lw.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(lw.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    rc = lw.cmd_admit(argparse.Namespace(wait=130.0, max_per_core=1.5, json=False))
    out = capsys.readouterr()
    assert rc == 75
    assert out.out.startswith("admit hot ")
    assert out.err.count("waiting,") == 2  # at 60 s and 120 s


def test_admit_survives_a_corrupt_state_file(tmp_path):
    # adversary review of e6c538c, finding 2: a crash here ended a wait that had measured a hot machine
    state = tmp_path / "state"
    state.mkdir()
    t = time.time()
    for body in ("[]", '"x"', "null", "{not json", '{"t": 1e12, "hot_since": "x"}', '{"t": "x", "hot_since": 5}',
                 json.dumps({"t": t, "hot_since": True}), json.dumps({"t": t, "hot_since": None}),
                 json.dumps({"t": t, "hot_since": t - 50, "streak": "many"})):
        (state / "state.json").write_text(body)
        hot = admit(tmp_path, "--json", "--wait", "0", load1=CORES * 5.1)
        assert hot.returncode == 75, (body, hot.stderr)
        assert json.loads(hot.stdout)["status"] == "hot"
        ok = admit(tmp_path, "--json", load1=0.1)
        assert ok.returncode == 0, (body, ok.stderr)
    # the last body has good times and a non-numeric streak: read as 0, not an error
    assert json.loads(hot.stdout)["streak"] == 0


def test_admit_rejects_non_finite_numbers(tmp_path):
    for flag, value in (("--wait", "nan"), ("--wait", "inf"), ("--wait", "-inf"),
                        ("--max-per-core", "nan"), ("--max-per-core", "inf")):
        r = admit(tmp_path, flag, value, load1=0.1)
        assert r.returncode == 2, (flag, value, r.stdout, r.stderr)


def test_admit_rejects_bad_hook_values(tmp_path):
    for env in ({"LW_ADMIT_POLL_S": "nan"}, {"LW_ADMIT_STAGGER_S": "5,99999"}, {"LW_ADMIT_STAGGER_S": "-1,3"},
                {"LW_ADMIT_STAGGER_S": "9,3"}, {"LW_ADMIT_STAGGER_S": "nan,3"}):
        assert admit(tmp_path, load1=0.1, **env).returncode == 2, env


def test_admit_never_busy_loops(tmp_path, monkeypatch):
    for k in [k for k in os.environ if k.startswith("LW_")]:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("LW_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LW_FAKE_LOAD1", str(CORES * 9))
    monkeypatch.setenv("LW_ADMIT_POLL_S", "0")
    lw = load_module(LW_STATE_DIR=str(tmp_path / "state"))
    clock, sleeps = [0.0], []
    monkeypatch.setattr(lw.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(lw.time, "sleep", lambda s: (sleeps.append(s), clock.__setitem__(0, clock[0] + s)))
    assert lw.cmd_admit(argparse.Namespace(wait=10.0, max_per_core=1.5, json=False)) == 75
    assert sleeps and min(sleeps) >= 1.0 and len(sleeps) <= 10


def test_admit_hot_on_compressor_churn_even_when_load_is_low(tmp_path):
    r = admit(tmp_path, "--wait", "0", "--json", load1=0.1, LW_FAKE_CHURN="90000")
    assert r.returncode == 75, r.stderr
    rec = json.loads(r.stdout)
    assert rec["status"] == "hot" and rec["mem_churn_pages_s"] == 90000 and rec["max_mem_churn_pages_s"] == 30000
    assert rec["refused"] == ["compressor"]


def test_admit_ok_when_churn_is_under_the_limit(tmp_path):
    r = admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_CHURN="5000")
    assert r.returncode == 0, r.stderr
    assert "mem_churn=5000" in r.stdout


def test_admit_max_mem_churn_override(tmp_path):
    assert admit(tmp_path, "--wait", "0", "--max-mem-churn", "120000", load1=0.1, LW_FAKE_CHURN="90000").returncode == 0
    assert admit(tmp_path, "--wait", "0", "--max-mem-churn", "0", load1=0.1).returncode == 2


def test_admit_faked_load_alone_reads_zero_churn(tmp_path):
    r = admit(tmp_path, "--wait", "0", "--json", load1=0.1)
    assert json.loads(r.stdout)["mem_churn_pages_s"] == 0


def test_admit_waits_out_a_churn_spike(tmp_path):
    r = admit(tmp_path, "--wait", "20", load1=0.1, LW_FAKE_CHURN="90000,90000,1000")
    assert r.returncode == 0, r.stderr


def test_calm_boost_raises_the_limit_while_churn_is_low(tmp_path):
    """2026-11-21: the boost line is 5.0 per core, equal to the default base (was 2.0 base, 4.0 boost), so only a caller
    that passes a lower base (bg's 3.0, 2.5 from 2026-11-01) sees it: while the compressor is calm its limit is the boost."""
    calm = {"LW_FAKE_CHURN": "10000"}
    assert admit(tmp_path, "--max-per-core", "3.0", load1=CORES * 4.9, **calm).returncode == 0
    rec = json.loads(admit(tmp_path, "--json", "--max-per-core", "3.0", load1=CORES * 4.9, **calm).stdout)
    assert rec["status"] == "ok" and rec["max_per_core"] == 5.0
    assert admit(tmp_path, "--max-per-core", "3.0", load1=CORES * 5.1, **calm).returncode == 75  # still above the boosted limit
    assert admit(tmp_path, "--max-per-core", "2.5", load1=CORES * 4.9, **calm).returncode == 0
    # at the default base the boost changes nothing
    assert json.loads(admit(tmp_path, "--json", load1=CORES * 4.9, **calm).stdout)["max_per_core"] == 5.0


def test_a_load_below_the_base_is_admitted_at_churn_under_the_limit(tmp_path):
    """2026-11-21: the base is 5.0 per core. Churn up to the 30000 limit does not matter, because the boost equals the base;
    above it the corroborated-churn gate refuses (load over LW_CHURN_THRASH_PER_CORE, 1.5), well below the 60000 hard line."""
    assert admit(tmp_path, load1=CORES * 4.5, LW_FAKE_CHURN="10000").returncode == 0
    assert admit(tmp_path, load1=CORES * 4.5, LW_FAKE_CHURN="29999").returncode == 0   # moderate churn: base holds, no boost gate
    assert admit(tmp_path, load1=CORES * 4.5, LW_FAKE_CHURN="30001").returncode == 75   # corroborated churn over the limit
    assert admit(tmp_path, load1=CORES * 5.1, LW_FAKE_CHURN="10000").returncode == 75   # above the base


def test_calm_boost_off_when_churn_is_high_unreadable_or_disabled(tmp_path):
    busy = {"LW_FAKE_CHURN": "40000"}  # above the 30000 line (with load over 1.5 per core): refused, and no boost
    assert admit(tmp_path, load1=CORES * 5.5, **busy).returncode == 75
    assert json.loads(admit(tmp_path, "--json", "--wait", "0", load1=CORES * 5.5, **busy).stdout)["max_per_core"] == 5.0
    assert admit(tmp_path, "--boost-per-core", "0", load1=CORES * 5.1, LW_FAKE_CHURN="1000").returncode == 75
    # a faked load without a faked churn reads churn 0 but is not a measurement: no boost
    assert admit(tmp_path, load1=CORES * 5.1).returncode == 75
    assert admit(tmp_path, "--boost-per-core", "nan", load1=1, LW_FAKE_CHURN="1").returncode == 2


def test_admit_limit_unit():
    lw = load_module()
    assert lw.admit_limit(1.5, 30000) == 5.0 and lw.admit_limit(1.5, 30001) == 1.5
    assert lw.admit_limit(1.5, None) == 1.5
    assert lw.admit_limit(1.5, 0, boost=0) == 1.5 and lw.admit_limit(5.0, 0, boost=4.0) == 5.0


# ---- 2026-11-01 memory gates: free floor, compressor, pageins, agent cap, boost hysteresis -------------------------

def refused(r):
    """The `refused` list of a --json admit result."""
    return json.loads(r.stdout).get("refused", [])


def test_free_memory_floor_refuses_below_and_passes_at_the_boundary(tmp_path):
    low = admit(tmp_path, "--wait", "0", "--json", load1=0.1, LW_FAKE_FREE_MB="999.9")
    assert low.returncode == 75, low.stderr
    rec = json.loads(low.stdout)
    assert rec["refused"] == ["free_mem"] and rec["free_mb"] == 999 and rec["min_free_mb"] == 1000
    assert "refused=free_mem" in admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_FREE_MB="64").stdout
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_FREE_MB="1000").returncode == 0
    # tunable by flag and env
    assert admit(tmp_path, "--wait", "0", "--min-free-mb", "100", load1=0.1, LW_FAKE_FREE_MB="200").returncode == 0
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_FREE_MB="1500", LW_MIN_FREE_MB="2000").returncode == 75


def test_churn_over_the_limit_refuses_only_with_load_or_pageins_or_over_the_hard_line(tmp_path):
    """djbclark 2026-11-02: standing 30-65k churn with idle CPU refused nearly every launch for hours. Over 30000 refuses only
    together with load above 1.5/core or pageins over their limit; over 60000 (the pre-2026-11-01 limit) refuses on its own."""
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_CHURN="30000").returncode == 0
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_CHURN="38000").returncode == 0                 # standing pressure, idle CPU
    r = admit(tmp_path, "--wait", "0", "--json", load1=CORES * 1.6, LW_FAKE_CHURN="30001")
    assert "compressor" in refused(r)                                                                   # with load: thrash
    r = admit(tmp_path, "--wait", "0", "--json", load1=0.1, LW_FAKE_CHURN="30001", LW_FAKE_PAGEINS="4001")
    assert refused(r) == ["compressor", "pageins"]                                                      # with pageins: thrash
    r = admit(tmp_path, "--wait", "0", "--json", load1=0.1, LW_FAKE_CHURN="60001")
    assert r.returncode == 75 and refused(r) == ["compressor"]                                          # hard line alone
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_CHURN="60001", LW_MAX_COMPRESSOR_HARD_S="70000").returncode == 0
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_CHURN="35000", LW_MAX_COMPRESSOR_S="40000",
                 LW_FAKE_PAGEINS="4001").returncode == 75                                                # pageins alone still refuse


def test_pageins_limit_is_4000_per_second(tmp_path):
    """2026-11-13: 4000/s (was 1000) refuses on its own; measured here p90 1280/s, max 1916/s."""
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_PAGEINS="4000").returncode == 0
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_PAGEINS="1760").returncode == 0   # the old limit does not refuse alone
    r = admit(tmp_path, "--wait", "0", "--json", load1=0.1, LW_FAKE_PAGEINS="4001")
    rec = json.loads(r.stdout)
    assert r.returncode == 75 and rec["refused"] == ["pageins"] and rec["pageins_s"] == 4001 and rec["max_pageins_s"] == 4000
    assert admit(tmp_path, "--wait", "0", "--max-pageins", "5000", load1=0.1, LW_FAKE_PAGEINS="4500").returncode == 0
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_PAGEINS="4500", LW_MAX_PAGEINS_S="3500").returncode == 75


def test_the_old_1000_pageins_line_refuses_only_with_memory_pressure(tmp_path):
    """The corroboration rule (2026-11-13): pageins over 1000/s but under 4000/s refuse only together with free memory below the
    floor or compressor churn above its admit limit (swap-ins, the better corroboration, are not measured yet)."""
    ok = {"LW_FAKE_PAGEINS": "1001"}
    assert admit(tmp_path, "--wait", "0", load1=0.1, **ok).returncode == 0
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_PAGEINS="1000", LW_FAKE_FREE_MB="500").returncode == 75  # free_mem alone
    # low free memory corroborates
    r = admit(tmp_path, "--wait", "0", "--json", load1=0.1, LW_FAKE_FREE_MB="999", **ok)
    assert refused(r) == ["free_mem", "pageins"] and json.loads(r.stdout)["max_pageins_s"] == 1000  # the line that decided
    # churn above the admit limit corroborates (idle CPU: the compressor gate itself stays open below the hard line)
    r = admit(tmp_path, "--wait", "0", "--json", load1=0.1, LW_FAKE_CHURN="30001", **ok)
    assert refused(r) == ["pageins"]
    # churn at the limit, or free memory at the floor, does not
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_CHURN="30000", **ok).returncode == 0
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_FREE_MB="1000", **ok).returncode == 0
    # at or under 1000 even pressure adds no pageins refusal
    r = admit(tmp_path, "--wait", "0", "--json", load1=0.1, LW_FAKE_FREE_MB="500", LW_FAKE_PAGEINS="1000")
    assert refused(r) == ["free_mem"]
    # the corroborated line is tunable, and never above the admit limit
    r = admit(tmp_path, "--wait", "0", "--json", load1=0.1, LW_FAKE_CHURN="30001", LW_FAKE_PAGEINS="1500",
              LW_MAX_PAGEINS_CORROBORATED_S="2000")
    assert refused(r) == [] and r.returncode == 0
    r = admit(tmp_path, "--wait", "0", "--json", "--max-pageins", "800", load1=0.1, LW_FAKE_FREE_MB="999", LW_FAKE_PAGEINS="900")
    assert refused(r) == ["free_mem", "pageins"]


def test_agent_cap_is_off_unless_the_caller_passes_it(tmp_path):
    """A1 of PR 210: admit without --max-agents (what `bg` runs) ignores the cap however many agents are live."""
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_AGENTS="31").returncode == 0
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_FAKE_AGENTS="31", LW_MAX_AGENTS="5").returncode == 0
    rec = json.loads(admit(tmp_path, "--wait", "0", "--json", "--max-per-core", "2.5", load1=0.1, LW_FAKE_AGENTS="31").stdout)
    assert rec["max_agents"] == 0 and "refused" not in rec


def test_agent_cap_refuses_at_the_cap_and_zero_turns_it_off(tmp_path):
    assert admit(tmp_path, "--wait", "0", "--max-agents", load1=0.1, LW_FAKE_AGENTS="19").returncode == 0
    r = admit(tmp_path, "--wait", "0", "--json", "--max-agents", load1=0.1, LW_FAKE_AGENTS="20")
    rec = json.loads(r.stdout)
    assert r.returncode == 75 and rec["refused"] == ["agents"] and rec["agents"] == 20 and rec["max_agents"] == 20
    assert "refused=agents" in admit(tmp_path, "--wait", "0", "--max-agents", load1=0.1, LW_FAKE_AGENTS="31").stdout
    assert admit(tmp_path, "--wait", "0", "--max-agents", "25", load1=0.1, LW_FAKE_AGENTS="24").returncode == 0
    assert admit(tmp_path, "--wait", "0", "--max-agents", "25", load1=0.1, LW_FAKE_AGENTS="25").returncode == 75
    # bare --max-agents takes LW_MAX_AGENTS (the number a dispatcher that starts agents also passes explicitly)
    assert admit(tmp_path, "--wait", "0", "--max-agents", load1=0.1, LW_FAKE_AGENTS="25", LW_MAX_AGENTS="25").returncode == 75
    assert admit(tmp_path, "--wait", "0", "--max-agents", load1=0.1, LW_FAKE_AGENTS="99", LW_MAX_AGENTS="0").returncode == 0
    assert admit(tmp_path, "--wait", "0", "--max-agents=0", load1=0.1, LW_FAKE_AGENTS="99").returncode == 0
    assert admit(tmp_path, "--wait", "0", "--max-agents", "-1", load1=0.1).returncode == 2


def test_every_gate_is_reported_together_and_each_alone_decides(tmp_path):
    r = admit(tmp_path, "--wait", "0", "--json", "--max-agents", load1=CORES * 9, LW_FAKE_CHURN="50000", LW_FAKE_FREE_MB="64",
              LW_FAKE_PAGEINS="5000", LW_FAKE_AGENTS="31")
    assert refused(r) == ["load", "compressor", "free_mem", "pageins", "agents"]
    line = admit(tmp_path, "--wait", "0", "--max-agents", load1=CORES * 9, LW_FAKE_CHURN="50000", LW_FAKE_FREE_MB="64",
                 LW_FAKE_PAGEINS="5000", LW_FAKE_AGENTS="31").stdout
    for part in ("mem_churn=50000", "free_mb=64", "pageins=5000", "agents=31", "max_mem_churn=30000", "min_free_mb=1000",
                 "max_pageins=4000", "max_agents=20"):
        assert part in line, line


def test_admit_waits_out_a_memory_dip(tmp_path):
    r = admit(tmp_path, "--wait", "20", "--json", load1=0.1, LW_FAKE_FREE_MB="64,64,2000")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["status"] == "ok"


def test_a_bad_memory_hook_value_exits_2(tmp_path):
    for k in ("LW_FAKE_FREE_MB", "LW_FAKE_PAGEINS", "LW_FAKE_AGENTS"):
        assert admit(tmp_path, load1=0.1, **{k: "nan"}).returncode == 2, k
        assert admit(tmp_path, load1=0.1, **{k: "abc"}).returncode == 2, k


def calm_file(tmp_path, calm_for, last_age=5):
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    t = time.time()
    (state / "calm.json").write_text(json.dumps({"calm_since": t - calm_for, "last_t": t - last_age}))
    return state / "calm.json"


def boost_env(**kw):
    return dict(LW_BOOST_CALM_S="600", LW_FAKE_CHURN="10000", **kw)


def test_the_boost_waits_out_the_hysteresis(tmp_path):
    heavy = CORES * 3.5  # above the 2.5 base, below the 5.0 boost
    # no history: this reading starts the clock, the base limit holds
    r = admit(tmp_path, "--max-per-core", "2.5", "--json", load1=heavy, **boost_env())
    assert r.returncode == 75, r.stderr
    assert json.loads(r.stdout)["max_per_core"] == 2.5
    calm_file(tmp_path, 570)
    assert admit(tmp_path, "--max-per-core", "2.5", load1=heavy, **boost_env()).returncode == 75
    calm_file(tmp_path, 650)
    r = admit(tmp_path, "--max-per-core", "2.5", "--json", load1=heavy, **boost_env())
    rec = json.loads(r.stdout)
    assert r.returncode == 0, r.stderr
    assert rec["max_per_core"] == 5.0 and rec["calm_for_s"] >= 650


def test_a_hot_reading_resets_the_calm_clock(tmp_path):
    heavy = CORES * 3.5
    f = calm_file(tmp_path, 3600)
    # a compressor spike, even one that admit then refuses, restarts the run
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_BOOST_CALM_S="600", LW_FAKE_CHURN="70000").returncode == 75
    assert json.loads(f.read_text())["calm_since"] is None
    # the next calm reading starts a NEW run: 10 minutes are still owed
    assert admit(tmp_path, "--max-per-core", "2.5", load1=heavy, **boost_env()).returncode == 75
    since = json.loads(f.read_text())["calm_since"]
    assert since is not None and time.time() - since < 60
    # low free memory and high pageins are hot readings too
    for hot in ({"LW_FAKE_FREE_MB": "100"}, {"LW_FAKE_PAGEINS": "5000"}):
        calm_file(tmp_path, 3600)
        admit(tmp_path, "--wait", "0", load1=0.1, LW_BOOST_CALM_S="600", LW_FAKE_CHURN="10000", **hot)
        assert json.loads(f.read_text())["calm_since"] is None, hot


def test_a_gap_in_the_readings_is_not_calm(tmp_path):
    f = calm_file(tmp_path, 3600, last_age=600)  # nobody looked for ten minutes
    r = admit(tmp_path, "--max-per-core", "2.5", load1=CORES * 3.5, **boost_env())
    assert r.returncode == 75
    assert time.time() - json.loads(f.read_text())["calm_since"] < 60


def test_a_corrupt_calm_file_is_no_history(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    for body in ("[]", "{not json", '{"calm_since": "x", "last_t": 5}', '{"calm_since": 1e300, "last_t": 1e300}'):
        (state / "calm.json").write_text(body)
        assert admit(tmp_path, "--max-per-core", "2.5", load1=CORES * 3.5, **boost_env()).returncode == 75, body


def test_sampler_feeds_the_calm_clock(tmp_path, monkeypatch):
    for k in [k for k in os.environ if k.startswith("LW_")]:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("LW_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("LW_FAKE_COMPRESSOR", "0")  # tests: no vm_stat
    lw = load_module(LW_STATE_DIR=str(tmp_path))
    st = {}
    lw.sample_calm(st, 1000.0, 5000, False)
    lw.sample_calm(st, 1020.0, 5000, False)
    assert json.loads((tmp_path / "calm.json").read_text()) == {"calm_since": 1000.0, "last_t": 1020.0}
    lw.sample_calm(st, 1040.0, 31000, False)  # churn over the line: hot
    assert json.loads((tmp_path / "calm.json").read_text())["calm_since"] is None
    lw.sample_calm(st, 1060.0, 5000, False)
    lw.sample_calm(st, 1080.0, None, False)   # an unreadable reading is not calm
    assert json.loads((tmp_path / "calm.json").read_text())["calm_since"] is None
    before = (tmp_path / "calm.json").read_text()
    lw.sample_calm(st, 1100.0, 5000, True)    # --dry-run records nothing
    assert (tmp_path / "calm.json").read_text() == before


# Wave 6: count_agents reads `paseo ls -g --background --json` (live = running|initializing).
# Fixture strings that *name* acp-run / acp-dispatch stay as negative examples: they must never inflate the count.
PASEO_LS_LIVE = [
    {"id": "aaaaaaaa-1111", "shortId": "aaaaaaa", "name": "ade-build", "provider": "claude/opus",
     "status": "running", "cwd": "/w/a"},
    {"id": "bbbbbbbb-2222", "shortId": "bbbbbbb", "name": "idle-one", "provider": "codex/gpt",
     "status": "idle", "cwd": "/w/b"},  # not live: not counted
    {"id": "cccccccc-3333", "shortId": "ccccccc", "name": "init-one", "provider": "claude/opus",
     "status": "initializing", "cwd": "/w/c"},
    {"id": "dddddddd-4444", "shortId": "ddddddd", "name": "done-one", "provider": "omp/x",
     "status": "completed", "cwd": "/w/d"},  # not live
    {"id": "", "status": "running"},  # no id: skipped
    "not a row",
]


def test_count_agents_counts_paseo_live_statuses_only(monkeypatch):
    monkeypatch.setenv("ADE_PASEO_TRANSPORT", "cli")
    monkeypatch.delenv("ADE_PASEO_URL", raising=False)
    lw = load_module()
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(PASEO_LS_LIVE), stderr="")

    monkeypatch.setattr(lw.subprocess, "run", run)
    assert lw.count_agents() == 2  # running + initializing; idle/completed/junk skipped
    assert calls and calls[0][1:] == list(lw.PASEO_LS)
    assert "ps" not in calls[0][0] and calls[0][-1] == "--json"


def test_retired_acp_run_and_acp_dispatch_names_are_not_counted_as_agents(monkeypatch):
    """Wave 6 checklist B6: retired shim process names are never a live agent class."""
    monkeypatch.setenv("ADE_PASEO_TRANSPORT", "cli")
    monkeypatch.delenv("ADE_PASEO_URL", raising=False)
    lw = load_module()
    assert "acp-run" not in lw.AGENT_CLIS and "acp-dispatch" not in lw.AGENT_CLIS
    assert lw.RETIRED_AGENT_NAMES == frozenset({"acp-run", "acp-dispatch"})
    assert "paseo" in lw.AGENT_CLIS
    # Even a paseo ls row that *names* a retired shim in metadata does not get a special positive match;
    # only status running|initializing with an id counts. An empty list (no Paseo agents) is 0 even when
    # a caller might still have leftover acp-run processes on the machine.
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        # Named like the old positive matcher fixtures; paseo lists nobody live.
        body = [
            {"id": "legacy-1", "name": "acp-run-slice", "provider": "acp-run/omp", "status": "idle", "cwd": "/w"},
            {"id": "legacy-2", "name": "acp-dispatch", "provider": "cursor/default", "status": "completed", "cwd": "/w"},
        ]
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(body), stderr="")

    monkeypatch.setattr(lw.subprocess, "run", run)
    assert lw.count_agents() == 0
    assert calls[0][1:4] == ["ls", "-g", "--background"]
    assert not hasattr(lw, "is_acp_run")  # the ps argv matcher is gone


def test_paseo_that_exists_but_fails_raises_and_an_absent_paseo_does_not(monkeypatch):
    monkeypatch.setenv("ADE_PASEO_TRANSPORT", "cli")
    monkeypatch.delenv("ADE_PASEO_URL", raising=False)
    lw = load_module()
    for kw in ({"returncode": 1}, {"exc": subprocess.TimeoutExpired("paseo", 30)}, {"exc": PermissionError("no")}):
        fake_run(monkeypatch, lw, **kw)
        try:
            lw.count_agents()
        except lw.ReadFailed:
            pass
        else:
            raise AssertionError(kw)
    fake_run(monkeypatch, lw, exc=FileNotFoundError("paseo"))
    assert lw.count_agents() is None
    # paseo "succeeds" but prints nothing usable: no count was taken
    for out in ("", "not json\n", "{}", "null"):
        fake_run(monkeypatch, lw, stdout=out)
        try:
            lw.count_agents()
        except lw.ReadFailed:
            pass
        else:
            raise AssertionError(out)
    fake_run(monkeypatch, lw, stdout='[{"status": "running"}]')  # no id → not an agent
    assert lw.count_agents() == 0
    fake_run(monkeypatch, lw, stdout="[]")
    assert lw.count_agents() == 0


VM_STAT = """\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                3969.
Pages active:                            300000.
Pages inactive:                           2000.
Pages speculative:                        1000.
Pages purgeable:                           500.
Pageins:                                 50000.
Compressions:                           700000.
Decompressions:                         300000.
File-backed pages:                        1500.
Anonymous pages:                        301500.
"""


def fake_run(monkeypatch, lw, **kw):
    """Make subprocess.run return/raise `kw`: stdout, returncode, or exc (an exception to raise)."""
    def run(argv, **_):
        if "exc" in kw:
            raise kw["exc"]
        return subprocess.CompletedProcess(argv, kw.get("returncode", 0), stdout=kw.get("stdout", ""), stderr="")

    monkeypatch.setattr(lw.subprocess, "run", run)


def test_vm_stat_snapshot_counts_free_file_backed_and_purgeable(monkeypatch):
    lw = load_module()
    fake_run(monkeypatch, lw, stdout=VM_STAT)
    s = lw.vm_snapshot()
    assert s == {"free_mb": (3969 + 1500 + 500) * 16384 / 1048576, "compress": 1000000, "pageins": 50000, "swapins": None}


def mb_pages(mb, page=16384):
    return mb * 1048576 // page


def vm_stat_with(**mb):
    """VM_STAT with some counters replaced by megabyte amounts (keys: free, spec, inactive, purgeable, file, anon)."""
    names = {"free": "Pages free", "spec": "Pages speculative", "inactive": "Pages inactive", "purgeable": "Pages purgeable",
             "file": "File-backed pages", "anon": "Anonymous pages"}
    out = VM_STAT
    for key, value in mb.items():
        out = re.sub(rf"^{re.escape(names[key])}:\s+\d+\.$", f"{names[key]}: {mb_pages(value)}.", out, flags=re.M)
    return out


def test_file_cache_is_available_memory_on_an_idle_mac(monkeypatch):
    """2026-11-01 regression: free + speculative read 82 MB on an idle Mac with ~3.1 GB of file cache, and the 600 MB floor
    refused every launch for ~1.5 h. File-backed pages are dropped at no cost, so they count as available."""
    lw = load_module()
    fake_run(monkeypatch, lw, stdout=vm_stat_with(free=77, spec=530, inactive=3662, file=3103, anon=5269, purgeable=27))
    assert lw.vm_snapshot()["free_mb"] > lw.ADMIT_MIN_FREE_MB


def test_anonymous_inactive_memory_is_not_counted_as_available(monkeypatch):
    """Adversary F1 on PR 230: the inactive queue holds anonymous pages, which can only be reclaimed by compressing or
    swapping. A host with little free memory, little file cache and a large (anonymous) inactive queue is short of memory."""
    lw = load_module()
    fake_run(monkeypatch, lw, stdout=vm_stat_with(free=60, spec=20, inactive=4000, file=150, anon=9000, purgeable=5))
    assert lw.vm_snapshot()["free_mb"] < lw.ADMIT_MIN_FREE_MB


def test_a_vm_stat_without_file_backed_pages_falls_back_to_free_plus_speculative(monkeypatch):
    lw = load_module()
    fake_run(monkeypatch, lw, stdout=VM_STAT.replace("File-backed pages:                        1500.\n", ""))
    assert lw.vm_snapshot()["free_mb"] == (3969 + 1000) * 16384 / 1048576


def test_vm_stat_that_exists_but_fails_raises_and_an_absent_one_does_not(monkeypatch):
    lw = load_module()
    for kw in ({"stdout": "junk"}, {"stdout": VM_STAT, "returncode": 1}, {"exc": subprocess.TimeoutExpired("vm_stat", 5)},
               {"exc": PermissionError("no")}, {"stdout": VM_STAT.replace("Pageins:", "Pagein:")}):
        fake_run(monkeypatch, lw, **kw)
        try:
            lw.vm_snapshot()
        except lw.ReadFailed:
            pass
        else:
            raise AssertionError(kw)
    fake_run(monkeypatch, lw, exc=FileNotFoundError("vm_stat"))  # no vm_stat binary: fall through to /proc
    monkeypatch.setattr(lw, "_proc_snapshot", lambda: None)
    assert lw.vm_snapshot() is None
    assert lw._compressor_pages() is None
    fake_run(monkeypatch, lw, stdout="junk")  # the sampler never refuses: a failed read is just no reading
    assert lw._compressor_pages() is None


def test_linux_proc_equivalents(monkeypatch):
    lw = load_module()
    files = {"/proc/meminfo": "MemTotal: 16000000 kB\nMemFree: 100 kB\nMemAvailable: 2048000 kB\n",
             "/proc/vmstat": "pgmajfault 7\npswpin 30\npswpout 12\n"}

    def read_text(self, *a, **k):
        if str(self) not in files:
            raise FileNotFoundError(str(self))
        return files[str(self)]

    monkeypatch.setattr(lw.Path, "read_text", read_text)
    assert lw._proc_snapshot() == {"free_mb": 2000.0, "compress": 42, "pageins": 7, "swapins": 30}
    files["/proc/meminfo"] = "MemFree: 512 kB\n"
    assert lw._proc_snapshot()["free_mb"] == 0.5  # no MemAvailable: MemFree
    del files["/proc/vmstat"]  # /proc/meminfo exists, /proc/vmstat does not: the source is broken, not absent
    try:
        lw._proc_snapshot()
    except lw.ReadFailed:
        pass
    else:
        raise AssertionError("a half-present /proc must not read as absent")
    files["/proc/vmstat"] = "pgmajfault 7\n"
    try:
        lw._proc_snapshot()
    except lw.ReadFailed:
        pass
    else:
        raise AssertionError("missing counters")
    del files["/proc/meminfo"]  # no /proc at all (macOS): absent
    assert lw._proc_snapshot() is None


def real_admit(lw, monkeypatch, capsys, snaps, agents, tmp_path, cap=20):
    """cmd_admit on the real (non-faked) path: vm_snapshot returns (or, for an Exception item, raises) `snaps` in order,
    count_agents says `agents` (an Exception instance is raised). `cap` is the --max-agents the caller passed (0: not passed)."""
    for k in [k for k in os.environ if k.startswith("LW_")]:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("LW_STATE_DIR", str(tmp_path))
    lw.STATE_DIR = tmp_path
    seq = iter(snaps)
    sleeps, ps_calls = [], []

    def snap():
        x = next(seq)
        if isinstance(x, Exception):
            raise x
        return x

    def ps():
        ps_calls.append(1)
        if isinstance(agents, Exception):
            raise agents
        return agents

    monkeypatch.setattr(lw, "vm_snapshot", snap)
    monkeypatch.setattr(lw, "count_agents", ps)
    monkeypatch.setattr(lw, "power_probe", lambda ncpu=None, **kw: lw.power_healthy_default(ncpu))
    monkeypatch.setattr(lw.os, "getloadavg", lambda: (0.1, 0.1, 0.1))
    monkeypatch.setattr(lw.time, "sleep", sleeps.append)
    ticks = iter(range(0, 1000, 2))  # monotonic advances 2 s per call: the sample window
    monkeypatch.setattr(lw.time, "monotonic", lambda: float(next(ticks)))
    rc = lw.cmd_admit(argparse.Namespace(wait=0.0, max_per_core=1.5, json=True, max_agents=cap))
    real_admit.ps_calls = len(ps_calls)
    return rc, json.loads(capsys.readouterr().out), sleeps


def test_real_path_computes_rates_over_the_two_second_sample(tmp_path, monkeypatch, capsys):
    lw = load_module()
    a = {"free_mb": 1500.0, "compress": 1000, "pageins": 100}
    b = {"free_mb": 1000.0, "compress": 1000 + 2 * 30000, "pageins": 100 + 2 * 4000}  # exactly the limits, over 2 s
    rc, rec, sleeps = real_admit(lw, monkeypatch, capsys, [a, b], 19, tmp_path)
    assert rc == 0, rec
    assert rec["mem_churn_pages_s"] == 30000 and rec["pageins_s"] == 4000 and rec["free_mb"] == 1000 and rec["agents"] == 19
    assert sleeps == [lw.ADMIT_MEM_WINDOW_S] and lw.ADMIT_MEM_WINDOW_S == 2.0
    over = {"free_mb": lw.ADMIT_MIN_FREE_MB - 1, "compress": 1000 + 2 * 30002, "pageins": 100 + 2 * 4002}
    rc, rec, _ = real_admit(lw, monkeypatch, capsys, [a, over], 20, tmp_path)
    assert rc == 75 and rec["refused"] == ["compressor", "free_mem", "pageins", "agents"]


def test_the_agent_cap_is_off_unless_the_caller_passes_it_and_count_is_not_even_run(tmp_path, monkeypatch, capsys):
    """A1 of PR 210: `bg` test runs call admit without --max-agents; at the cap they must still be admitted, or the
    sessions the cap counts could never finish their tests."""
    lw = load_module()
    a = {"free_mb": 1500.0, "compress": 1000, "pageins": 100}
    rc, rec, _ = real_admit(lw, monkeypatch, capsys, [a, a], 31, tmp_path, cap=0)
    assert rc == 0, rec
    assert real_admit.ps_calls == 0 and "agents" not in rec and rec["max_agents"] == 0 and "unreadable" not in rec
    rc, rec, _ = real_admit(lw, monkeypatch, capsys, [a, a], 31, tmp_path, cap=20)
    assert rc == 75 and rec["refused"] == ["agents"] and real_admit.ps_calls == 1


def test_unreadable_when_the_tools_are_absent_fails_open_and_says_so(tmp_path, monkeypatch, capsys):
    lw = load_module()
    rc, rec, _ = real_admit(lw, monkeypatch, capsys, [None], None, tmp_path)  # no vm_stat, no /proc, no ps
    assert rc == 0 and rec["status"] == "ok" and rec["unreadable"] == ["memory", "agents"]
    assert "mem_churn_pages_s" not in rec and "free_mb" not in rec
    assert "unreadable=memory,agents" in lw.admit_line(rec)
    rc, rec, _ = real_admit(lw, monkeypatch, capsys, [None], None, tmp_path, cap=0)  # cap off: ps is not wanted
    assert rc == 0 and rec["unreadable"] == ["memory"]


def test_a_failed_reading_on_a_host_that_has_the_tool_refuses(tmp_path, monkeypatch, capsys):
    """A3 of PR 210: a vm_stat/ps that times out, exits non-zero or prints nonsense is likeliest when the machine is
    starving; admit waits, it does not say ok."""
    lw = load_module()
    good = {"free_mb": 1500.0, "compress": 1000, "pageins": 100}
    # the first vm_stat read fails
    rc, rec, _ = real_admit(lw, monkeypatch, capsys, [lw.ReadFailed("timeout")], 3, tmp_path)
    assert rc == 75 and rec["refused"] == ["memory_unreadable"] and "mem_churn_pages_s" not in rec
    assert "refused=memory_unreadable" in lw.admit_line(rec)
    # the second read (after the 2 s window) is missing
    rc, rec, _ = real_admit(lw, monkeypatch, capsys, [good, None], 3, tmp_path)
    assert rc == 75 and rec["refused"] == ["memory_unreadable"]
    # the second read fails
    rc, rec, _ = real_admit(lw, monkeypatch, capsys, [good, lw.ReadFailed("exit 1")], 3, tmp_path)
    assert rc == 75 and rec["refused"] == ["memory_unreadable"]
    # ps fails while the cap is wanted
    rc, rec, _ = real_admit(lw, monkeypatch, capsys, [good, good], lw.ReadFailed("ps timed out"), tmp_path)
    assert rc == 75 and rec["refused"] == ["agents_unreadable"]
    # ...but a caller that does not want the cap never runs ps, so a ps failure cannot hold its test run
    rc, rec, _ = real_admit(lw, monkeypatch, capsys, [good, good], lw.ReadFailed("ps timed out"), tmp_path, cap=0)
    assert rc == 0 and rec["status"] == "ok"


def test_a_failed_read_is_never_calm(tmp_path, monkeypatch, capsys):
    lw = load_module()
    f = tmp_path / "calm.json"
    f.write_text(json.dumps({"calm_since": time.time() - 3600, "last_t": time.time() - 5}))
    real_admit(lw, monkeypatch, capsys, [lw.ReadFailed("x")], 3, tmp_path)
    assert json.loads(f.read_text())["calm_since"] is None


def test_one_callers_loose_flags_do_not_start_the_shared_calm_clock(tmp_path):
    """A6 of PR 210: calm.json is judged with the module defaults, whatever thresholds the calling admit passed. Each
    case has exactly one reading the defaults call hot and the caller's flag calls fine: no calm run may start."""
    f = tmp_path / "state" / "calm.json"
    cases = ((("--min-free-mb", "0"), {"LW_FAKE_CHURN": "1000", "LW_FAKE_FREE_MB": "100"}),
             (("--max-pageins", "999999"), {"LW_FAKE_CHURN": "1000", "LW_FAKE_PAGEINS": "5000"}),
             (("--max-mem-churn", "999999", "--boost-max-churn", "999999"), {"LW_FAKE_CHURN": "30001"}))
    for loose, env in cases:
        r = admit(tmp_path, "--wait", "0", "--max-per-core", "2.5", *loose, load1=0.1, **env)
        assert r.returncode == 0, (loose, r.stdout, r.stderr)  # the caller's own thresholds admit it...
        assert json.loads(f.read_text())["calm_since"] is None, loose  # ...but it is not calm for everyone else


def test_calm_note_serialises_on_a_lock(tmp_path, monkeypatch):
    """A5 of PR 210: the read-modify-write waits for another process holding calm.lock, so a hot reading is not lost."""
    lw = load_module()
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    code = ("import fcntl, sys, time\n"
            "f = open(sys.argv[1], 'a'); fcntl.flock(f, fcntl.LOCK_EX); print('locked', flush=True); time.sleep(1.0)\n")
    holder = subprocess.Popen([sys.executable, "-c", code, str(tmp_path / "calm.lock")], stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout is not None and holder.stdout.readline().strip() == "locked"
        t0 = time.monotonic()
        assert lw.calm_note(1000.0, False) is None
        assert time.monotonic() - t0 >= 0.5  # it waited for the holder
    finally:
        holder.wait(timeout=10)
    assert json.loads((tmp_path / "calm.json").read_text()) == {"calm_since": None, "last_t": 1000.0}


def test_concurrent_admissions_cannot_all_pass_under_the_cap(tmp_path):
    """Codex P2 on PR 210: with 19 of 20 agents alive, simultaneous dispatchers must not all be admitted."""
    env = clean_lw_env(LW_STATE_DIR=str(tmp_path / "state"), LW_REGISTRY=str(tmp_path / "ci-only.tsv"),
                       LW_ADMIT_POLL_S="1", LW_ADMIT_STAGGER_S="0,0", LW_RESERVE_S="90", LW_FAKE_LOAD1="0.1", LW_FAKE_AGENTS="19")
    procs = [subprocess.Popen([sys.executable, str(LW), "admit", "--wait", "0", "--max-agents", "--json"], env=env,
                              stdout=subprocess.PIPE, text=True) for _ in range(6)]
    outs = [(p.communicate(timeout=30)[0], p.returncode) for p in procs]
    assert sorted(rc for _, rc in outs) == [0, 75, 75, 75, 75, 75], outs
    assert all(json.loads(o)["refused"] == ["agents"] for o, rc in outs if rc == 75)
    assert len(json.loads((tmp_path / "state" / "agent-reservations.json").read_text())["r"]) == 1
    assert sum("reservation" in json.loads(o) for o, rc in outs if rc == 0) == 1


def res_rows(tmp_path):
    return json.loads((tmp_path / "state" / "agent-reservations.json").read_text())["r"]


def test_reservations_count_with_live_agents_expire_release_and_can_be_skipped(tmp_path):
    f = tmp_path / "state" / "agent-reservations.json"
    res = dict(LW_RESERVE_S="1200", LW_FAKE_AGENTS="12")
    first = admit(tmp_path, "--wait", "0", "--max-agents", "14", "--json", load1=0.1, **res)          # 12 + 0 < 14, reserves
    assert first.returncode == 0 and json.loads(first.stdout)["reservation"]
    assert admit(tmp_path, "--wait", "0", "--max-agents", "14", load1=0.1, **res).returncode == 0     # 12 + 1 < 14
    r = admit(tmp_path, "--wait", "0", "--max-agents", "14", "--json", load1=0.1, **res)               # 12 + 2 >= 14
    rec = json.loads(r.stdout)
    assert r.returncode == 75 and rec["refused"] == ["agents"] and rec["reserved"] == 2 and "reservation" not in rec, rec
    # a reservation survives a long pre-spawn wait: still counted 10 minutes later (Codex P2: the old TTL was 90 s)
    rows = res_rows(tmp_path)
    f.write_text(json.dumps({"r": [{**x, "until": time.time() + 600} for x in rows]}))
    assert admit(tmp_path, "--wait", "0", "--max-agents", "14", load1=0.1, **res).returncode == 75
    # releasing one (its agent is spawned) shortens it to a grace period; once that is over it no longer counts
    lwr = subprocess.run([sys.executable, str(LW), "release", rows[0]["id"]], capture_output=True, text=True,
                         env=clean_lw_env(LW_STATE_DIR=str(tmp_path / "state")))
    assert lwr.returncode == 0 and "released" in lwr.stdout, lwr
    held = {x["id"]: x["until"] for x in res_rows(tmp_path)}
    assert held[rows[0]["id"]] < time.time() + 31 and len(held) == 2
    assert admit(tmp_path, "--wait", "0", "--max-agents", "14", load1=0.1, **res).returncode == 75   # grace still counts
    f.write_text(json.dumps({"r": [{**x, "until": time.time() - 1} for x in rows]}))                 # expired: pruned on reserve
    assert admit(tmp_path, "--wait", "0", "--max-agents", "14", load1=0.1, **res).returncode == 0
    assert len(res_rows(tmp_path)) == 1
    unknown = subprocess.run([sys.executable, str(LW), "release", "nope"], capture_output=True, text=True,
                             env=clean_lw_env(LW_STATE_DIR=str(tmp_path / "state")))
    assert unknown.returncode == 66 and "no reservation nope" in unknown.stdout   # EX_NOINPUT: no such reservation (1 is a lock or write failure)
    # --no-reserve is a pure check: it records nothing; LW_RESERVE_S=0 turns reservations off
    before = f.read_text()
    assert admit(tmp_path, "--wait", "0", "--max-agents", "14", "--no-reserve", load1=0.1, **res).returncode == 0
    assert f.read_text() == before
    for _ in range(3):
        assert admit(tmp_path, "--wait", "0", "--max-agents", "14", load1=0.1, LW_FAKE_AGENTS="12", LW_RESERVE_S="0").returncode == 0
    assert f.read_text() == before
    # no cap requested (bg): nothing is reserved, however many have been
    f.write_text(json.dumps({"r": [{"id": "x", "until": time.time() + 600}] * 30}))
    assert admit(tmp_path, "--wait", "0", load1=0.1, LW_RESERVE_S="1200", LW_FAKE_AGENTS="1").returncode == 0
    assert len(res_rows(tmp_path)) == 30


def test_the_reservation_recounts_live_agents_inside_the_lock_and_fails_toward_waiting(tmp_path, monkeypatch):
    lw = load_module()
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    why, rid = lw.agent_reserve(14, lambda: 13, 90)            # the count taken under the lock decides, not an earlier one
    assert why is None and rid
    assert lw.agent_reserve(14, lambda: 13, 90) == ("agents", None)
    assert lw.agent_reserve(14, lambda: 12, 90)[0] is None

    def boom():
        raise lw.ReadFailed("ps timed out")

    assert lw.agent_reserve(99, boom, 90) == ("agents_unreadable", None)
    (tmp_path / "agent-reservations.json").unlink()
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path / "file")
    (tmp_path / "file").write_text("x")                           # the state dir cannot be created
    assert lw.agent_reserve(14, 0, 90) == ("agents_reserve_failed", None)
    assert lw.release_reservation("x") is False and lw.release_reservation_status("x") is None   # a lock or write failure is None, not "not found"


def test_a_hot_reading_resets_the_calm_clock_even_when_the_caller_disables_the_boost(tmp_path):
    """Codex P2 on PR 210: a `--boost-per-core 0` caller used to skip calm_note, so its hot reading was lost."""
    f = calm_file(tmp_path, 3600)
    r = admit(tmp_path, "--wait", "0", "--boost-per-core", "0", load1=0.1, LW_FAKE_CHURN="1000", LW_FAKE_FREE_MB="100")
    assert r.returncode == 75
    assert json.loads(f.read_text())["calm_since"] is None
    # nothing measured (a faked load alone, or a plain caller): no observation, the clock is untouched
    f2 = calm_file(tmp_path, 3600)
    before = f2.read_text()
    admit(tmp_path, "--wait", "0", "--boost-per-core", "0", load1=0.1)
    assert f2.read_text() == before


def test_an_older_observation_arriving_late_does_not_break_the_calm_run(tmp_path, monkeypatch):
    """Codex P2 on PR 210: the sampler stamps before it reads and admit after, so their writes can arrive out of order."""
    lw = load_module()
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    f = tmp_path / "calm.json"
    assert lw.calm_note(1000.0, True) == 1000.0
    assert lw.calm_note(1030.0, True) == 1000.0               # a newer reading first
    assert lw.calm_note(1020.0, True) == 1000.0               # the older calm one: the run is unbroken, last_t stays
    assert json.loads(f.read_text()) == {"calm_since": 1000.0, "last_t": 1030.0}
    assert lw.calm_note(1025.0, False) is None                # an older HOT one still clears it, without moving last_t back
    assert json.loads(f.read_text()) == {"calm_since": None, "last_t": 1030.0}
    assert lw.calm_note(1010.0, True) is None                 # a stale calm reading cannot restart a cleared run
    assert lw.calm_note(1040.0, True) == 1040.0


def test_no_reserve_still_counts_the_reservations_others_hold(tmp_path):
    """Codex P2 on PR 210: a pure capacity check at 13 live + 1 reserved with cap 14 must say no."""
    f = tmp_path / "state" / "agent-reservations.json"
    f.parent.mkdir()
    f.write_text(json.dumps({"r": [{"id": "held", "until": time.time() + 600}]}))
    res = dict(LW_RESERVE_S="1200", LW_FAKE_AGENTS="13")
    before = f.read_text()
    r = admit(tmp_path, "--wait", "0", "--max-agents", "14", "--no-reserve", "--json", load1=0.1, **res)
    rec = json.loads(r.stdout)
    assert r.returncode == 75 and rec["refused"] == ["agents"] and rec["reserved"] == 1, rec
    assert f.read_text() == before                                   # and it records nothing
    assert admit(tmp_path, "--wait", "0", "--max-agents", "15", "--no-reserve", load1=0.1, **res).returncode == 0
    f.write_text(json.dumps({"r": [{"id": "old", "until": time.time() - 1}]}))
    assert admit(tmp_path, "--wait", "0", "--max-agents", "14", "--no-reserve", load1=0.1, **res).returncode == 0  # expired
    f.write_text(before)
    assert admit(tmp_path, "--wait", "0", "--max-agents", "14", "--no-reserve", load1=0.1,
                 LW_RESERVE_S="0", LW_FAKE_AGENTS="13").returncode == 0                                          # reservations off


def test_renew_extends_a_live_reservation_and_never_resurrects_or_shortens(tmp_path):
    """Codex P2 on PR 210: a dispatcher still waiting for capacity must keep its place beyond LW_RESERVE_S."""
    f = tmp_path / "state" / "agent-reservations.json"
    f.parent.mkdir()
    now = time.time()
    f.write_text(json.dumps({"r": [{"id": "soon", "until": now + 30}, {"id": "far", "until": now + 5000},
                                   {"id": "dead", "until": now - 5}]}))
    env = clean_lw_env(LW_STATE_DIR=str(tmp_path / "state"), LW_RESERVE_S="1200")

    def renew(rid):
        return subprocess.run([sys.executable, str(LW), "renew", rid], capture_output=True, text=True, env=env)

    r = renew("soon")
    assert r.returncode == 0 and "renewed" in r.stdout, r
    rows = {x["id"]: x["until"] for x in json.loads(f.read_text())["r"]}
    assert rows["soon"] >= now + 1190 and rows["far"] == now + 5000 and "dead" not in rows   # never shortened; expired pruned
    assert renew("far").returncode == 0
    assert {x["id"]: x["until"] for x in json.loads(f.read_text())["r"]}["far"] == now + 5000
    assert renew("dead").returncode == 1 and renew("nope").returncode == 1                    # a lapsed one stays gone
    assert "dead" not in {x["id"] for x in json.loads(f.read_text())["r"]}


def test_the_text_line_carries_the_reservation_id_so_it_can_be_released(tmp_path):
    """Codex P2 on PR 210: a non-JSON `admit --max-agents` reserved but never said which reservation."""
    res = dict(LW_RESERVE_S="1200", LW_FAKE_AGENTS="3")
    r = admit(tmp_path, "--wait", "0", "--max-agents", "14", load1=0.1, **res)
    assert r.returncode == 0, r
    rid = re.search(r"reservation=(\S+)", r.stdout).group(1)
    assert rid in [x["id"] for x in res_rows(tmp_path)]
    env = clean_lw_env(LW_STATE_DIR=str(tmp_path / "state"))
    assert subprocess.run([sys.executable, str(LW), "release", rid], capture_output=True, text=True, env=env).returncode == 0
    # no reservation text for a pure check, for a refusal, or without a cap
    assert "reservation=" not in admit(tmp_path, "--wait", "0", "--max-agents", "14", "--no-reserve", load1=0.1, **res).stdout
    assert "reservation=" not in admit(tmp_path, "--wait", "0", "--max-agents", "2", load1=0.1, **res).stdout
    assert "reservation=" not in admit(tmp_path, "--wait", "0", load1=0.1, **res).stdout


def test_calm_note_without_the_lock_may_reset_but_never_extend_the_run(tmp_path, monkeypatch):
    """GitHub Codex thread on PR 210: the whole read-modify-write is serialized; when the lock cannot be taken a calm
    reading is dropped (it could restore a superseded run) while a hot one still clears it."""
    import fcntl
    lw = load_module()
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    assert lw.calm_note(1000.0, True) == 1000.0
    monkeypatch.setattr(fcntl, "flock", lambda *a, **k: (_ for _ in ()).throw(OSError("no lock")))
    assert lw.calm_note(1010.0, True) is None
    assert json.loads((tmp_path / "calm.json").read_text()) == {"calm_since": 1000.0, "last_t": 1000.0}   # untouched
    assert lw.calm_note(1020.0, False) is None
    assert json.loads((tmp_path / "calm.json").read_text()) == {"calm_since": None, "last_t": 1020.0}


def test_concurrent_hot_and_calm_writers_never_leave_a_matured_run_after_a_hot_reading(tmp_path):
    """The thread's race, with real processes: a calm writer that read an old calm_since before a hot reading landed
    must not restore it. Whatever the interleaving, once any hot reading (newest timestamp) is recorded, calm_since
    stays None until a later calm reading starts a NEW run."""
    code = ("import importlib.machinery, importlib.util, sys\n"
            "l = importlib.machinery.SourceFileLoader('m', sys.argv[1]); sp = importlib.util.spec_from_loader('m', l)\n"
            "m = importlib.util.module_from_spec(sp); l.exec_module(m)\n"
            "from pathlib import Path\n"
            "m.STATE_DIR = Path(sys.argv[2])\n"
            "t0 = float(sys.argv[3])\n"
            "calm = sys.argv[4] == 'calm'\n"
            "for i in range(20 if calm else 40):\n"
            "    m.calm_note(t0 + i, calm or i < 20)\n")
    (tmp_path / "calm.json").write_text(json.dumps({"calm_since": 1.0, "last_t": 1.0}))
    env = {k: v for k, v in os.environ.items() if not k.startswith("LW_")}
    ps = [subprocess.Popen([sys.executable, "-c", code, str(LW), str(tmp_path), "1000", kind], env=env)
          for kind in ("calm", "hot", "calm", "hot")]
    for p in ps:
        assert p.wait(timeout=60) == 0
    s = json.loads((tmp_path / "calm.json").read_text())
    # the hot writers' last reading (t=1039) is the newest and only hot writers go that far: no calm one may survive it
    assert s["last_t"] == 1039.0 and s["calm_since"] is None, s


def test_admit_and_load_module_scrub_every_lw_env_var(tmp_path, monkeypatch):
    """Queue #99: both admit() and load_module() scrub every LW_* env var so host overrides cannot taint tests."""
    stray = {
        "LW_ADMIT_PER_CORE": "0.01",
        "LW_LOAD_PER_CORE": "0.01",
        "LW_MAX_PAGEINS_CORROBORATED_S": "1",
        "LW_STARVE_REFUSED_SINCE_MAX_S": "1",
        "LW_REFUSED_SINCE": "not-a-timestamp",
        "LW_ADMIT_LOG": "1",
        "LW_GUI_HOG": "1",
        "LW_SUSTAIN_S": "1",
        "LW_MIN_CORES": "99",
        "LW_FAKE_SWAPINS": "9999",
    }
    for k, v in stray.items():
        monkeypatch.setenv(k, v)
    lw = load_module()
    assert lw.LOAD_PER_CORE == 5.0 and lw.ADMIT_PER_CORE == 5.0
    assert lw.SUSTAIN_S == 300.0 and lw.MIN_CORES == 1.5
    assert lw.ADMIT_PAGEINS_CORROBORATED_S == 1000
    assert lw.STARVE_REFUSED_SINCE_MAX_S == 3600.0
    # Idle CPU + churn > 30000 corroborates pageins against 1000/s (not the stray LW_MAX_PAGEINS_CORROBORATED_S=1).
    r = admit(tmp_path, "--wait", "0", "--json", load1=0.1, LW_FAKE_CHURN="30001", LW_FAKE_PAGEINS="500")
    assert r.returncode == 0, (r.stdout, r.stderr)
    rec = json.loads(r.stdout)
    assert rec["status"] == "ok" and rec["max_per_core"] == 5.0
    # Load 4.5/core passes under default 5.0 (not the stray LW_ADMIT_PER_CORE=0.01 / LW_LOAD_PER_CORE=0.01).
    r2 = admit(tmp_path, "--wait", "0", "--json", load1=CORES * 4.5)
    assert r2.returncode == 0, (r2.stdout, r2.stderr)
    assert json.loads(r2.stdout)["max_per_core"] == 5.0
