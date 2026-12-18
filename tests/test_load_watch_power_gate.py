"""Tests for the macOS power gate in bin/load-watch (2026-12-06 bigmac incident)."""
import argparse
import importlib.machinery
import importlib.util
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

LW = Path(__file__).resolve().parent.parent / "bin" / "load-watch"


@pytest.fixture(autouse=True)
def _scrub_power_env(monkeypatch):
    for var in ("LOAD_WATCH_POWER_GATE", "LOAD_WATCH_MIN_AC_WATTS", "LOAD_WATCH_MIN_BATT_PCT",
                "LW_MIN_AC_WATTS", "LW_MIN_BATT_PCT"):
        monkeypatch.delenv(var, raising=False)


def load_module(**env):
    saved = {k: os.environ.pop(k) for k in [k for k in os.environ if k.startswith(("LW_", "LOAD_WATCH_"))]}
    os.environ.update(env)
    try:
        loader = importlib.machinery.SourceFileLoader("load_watch_pg", str(LW))
        spec = importlib.util.spec_from_loader("load_watch_pg", loader)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
    finally:
        for k in [k for k in os.environ if k.startswith(("LW_", "LOAD_WATCH_"))]:
            os.environ.pop(k, None)
        os.environ.update(saved)
    return mod


# ---- 1. pmset -g ac parsing ----

def test_parse_pmset_ac_wattages_and_edge_cases():
    lw = load_module()
    for w in (25, 60, 140):
        out = f" Wattage = {w}W\n Current = 2990mA\n Voltage = 20000mV\n AdapterID = 0\n Family Code = 0xe000400a\n"
        assert lw.parse_pmset_ac(out) == {"ac_attached": True, "wattage_w": w}
    assert lw.parse_pmset_ac("No adapter attached.\n") == {"ac_attached": False, "wattage_w": None}
    assert lw.parse_pmset_ac(" AdapterID = 0\n Family Code = 0xe000400a\n") == {"ac_attached": True, "wattage_w": None}
    assert lw.parse_pmset_ac("") == {"ac_attached": None, "wattage_w": None}
    assert lw.parse_pmset_ac("garbage output without fields") == {"ac_attached": None, "wattage_w": None}


def test_power_probe_degrades_on_timeout_and_errors(tmp_path, monkeypatch):
    lw = load_module()
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    monkeypatch.setattr(lw.sys, "platform", "darwin")

    def boom(argv, **kw):
        raise subprocess.TimeoutExpired(argv, 2.0)

    monkeypatch.setattr(lw.subprocess, "run", boom)
    p = lw.power_probe(10, t=1000.0)
    assert p["power_starved"] is False
    assert p["wattage_w"] is None
    assert p["battery_pct"] is None
    assert p["recommended_cores"] is None
    assert p["effective_cores"] == 10
    assert p["reasons"] == []


# ---- 2. pmset -g batt parsing ----

def test_parse_pmset_batt_states_and_desktop():
    lw = load_module()
    ac_charging = (
        "Now drawing from 'AC Power'\n"
        " -InternalBattery-0 (id=24379491)\t6%; charging; 4:21 remaining present: true\n"
    )
    assert lw.parse_pmset_batt(ac_charging) == {
        "source": "ac", "has_battery": True, "battery_pct": 6, "battery_state": "charging",
    }

    ac_discharging = (
        "Now drawing from 'AC Power'\n"
        " -InternalBattery-0 (id=24379491)\t18%; discharging; 0:45 remaining present: true\n"
    )
    assert lw.parse_pmset_batt(ac_discharging) == {
        "source": "ac", "has_battery": True, "battery_pct": 18, "battery_state": "discharging",
    }

    ac_not_charging = (
        "Now drawing from 'AC Power'\n"
        " -InternalBattery-0 (id=24379491)\t80%; AC attached; not charging present: true\n"
    )
    assert lw.parse_pmset_batt(ac_not_charging) == {
        "source": "ac", "has_battery": True, "battery_pct": 80, "battery_state": "not_charging",
    }

    ac_finishing = (
        "Now drawing from 'AC Power'\n"
        " -InternalBattery-0 (id=24379491)\t99%; finishing charge; 0:04 remaining present: true\n"
    )
    assert lw.parse_pmset_batt(ac_finishing) == {
        "source": "ac", "has_battery": True, "battery_pct": 99, "battery_state": "finishing_charge",
    }

    batt_discharging = (
        "Now drawing from 'Battery Power'\n"
        " -InternalBattery-0 (id=24379491)\t74%; discharging; 4:10 remaining present: true\n"
    )
    assert lw.parse_pmset_batt(batt_discharging) == {
        "source": "battery", "has_battery": True, "battery_pct": 74, "battery_state": "discharging",
    }

    charged = (
        "Now drawing from 'AC Power'\n"
        " -InternalBattery-0 (id=24379491)\t100%; charged; 0:00 remaining present: true\n"
    )
    assert lw.parse_pmset_batt(charged) == {
        "source": "ac", "has_battery": True, "battery_pct": 100, "battery_state": "charged",
    }

    desktop = "Now drawing from 'AC Power'\n"
    assert lw.parse_pmset_batt(desktop) == {
        "source": "ac", "has_battery": False, "battery_pct": None, "battery_state": None,
    }


# ---- 3. sysctl kern.sched_recommended_cores parsing ----

@pytest.mark.parametrize("raw,ncpu,exp_mask,exp_cores,exp_withheld", [
    ("1023\n", 10, 1023, 10, False),
    ("547\n", 10, 547, 4, True),    # 0b1000100011 -> 4 cores
    ("683\n", 10, 683, 6, True),    # 0b1010101011 -> 6 cores
    ("751\n", 10, 751, 8, True),    # 0b1011101111 -> 8 cores
    ("0x223\n", 10, 547, 4, True),
    ("1023\n", 3, None, None, False),     # mask > full_mask (7) rejected (e.g. PYTHON_CPU_COUNT=3 under bgrun)
    ("2047\n", 10, None, None, False),    # mask > full_mask (1023) rejected
    ("0\n", 10, None, None, False),
    ("-1\n", 10, None, None, False),
    ("not-an-int\n", 10, None, None, False),
    ("", 10, None, None, False),
])
def test_parse_recommended_cores(raw, ncpu, exp_mask, exp_cores, exp_withheld):
    lw = load_module()
    res = lw.parse_recommended_cores(raw, ncpu)
    assert res["recommended_mask"] == exp_mask
    assert res["recommended_cores"] == exp_cores
    assert res["full_mask"] == (1 << ncpu) - 1
    assert res["cores_withheld"] is exp_withheld


# ---- 4. Battery falling on AC state tracking ----

def test_track_falling_on_ac_drop_rise_and_unplug(tmp_path, monkeypatch):
    lw = load_module()
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)

    # First sample on AC at 80%: establishes peak, not falling
    falling, peak = lw.track_falling_on_ac(True, "ac", 80, "charging", t=1000.0)
    assert falling is False and peak is None

    # Drops by 1% -> still below 2% threshold
    falling, peak = lw.track_falling_on_ac(True, "ac", 79, "charging", t=1060.0)
    assert falling is False

    # Drops by 2% from peak (80 -> 78) on AC -> flagged!
    falling, peak = lw.track_falling_on_ac(True, "ac", 78, "charging", t=1120.0)
    assert falling is True and peak == 80

    # Read-only check (persist=False) still sees it
    falling, peak = lw.track_falling_on_ac(True, "ac", 78, "charging", t=1140.0, persist=False)
    assert falling is True and peak == 80

    # Battery rises (78 -> 79) -> clears falling_on_ac and resets peak
    falling, peak = lw.track_falling_on_ac(True, "ac", 79, "charging", t=1200.0)
    assert falling is False and peak is None

    # Explicit discharging on AC -> immediately flagged even on first reading
    falling, _ = lw.track_falling_on_ac(True, "ac", 79, "discharging", t=1260.0)
    assert falling is True

    # Unplugged -> not falling_on_ac and peak cleared
    falling, peak = lw.track_falling_on_ac(True, "battery", 75, "discharging", t=1320.0)
    assert falling is False and peak is None


def test_track_falling_on_ac_rolling_baseline_after_flat_hour(tmp_path, monkeypatch):
    """Codex P2 regression: flat 80% across >60 min then 2% drop in 200s still flags falling_on_ac."""
    lw = load_module()
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)

    assert lw.track_falling_on_ac(True, "ac", 80, "not_charging", t=1000.0) == (False, None)
    assert lw.track_falling_on_ac(True, "ac", 80, "not_charging", t=4500.0) == (False, None)
    assert lw.track_falling_on_ac(True, "ac", 79, "not_charging", t=4610.0) == (False, None)
    assert lw.track_falling_on_ac(True, "ac", 78, "not_charging", t=4700.0) == (True, 80)


def test_transient_pmset_batt_failure_preserves_power_state(tmp_path, monkeypatch):
    """Adversary M1 regression: transient pmset -g batt timeout/error must not wipe saved AC history."""
    lw = load_module()
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    monkeypatch.setattr(lw.sys, "platform", "darwin")

    batt_80 = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t80%; not charging; present: true\n"
    batt_78 = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t78%; not charging; present: true\n"

    # 1. Establish 80% on AC
    _mock_probe_outputs(lw, monkeypatch, HEALTHY_AC, batt_80, FULL_MASK)
    p1 = lw.power_probe(10, t=1000.0)
    assert p1["falling_on_ac"] is False

    # 2. Transient pmset -g batt timeout (returns None) must NOT wipe power.json
    def fail_batt(argv, **kw):
        if argv == [lw.PMSET_BIN, "-g", "batt"]:
            raise subprocess.TimeoutExpired(argv, 2.0)
        if argv == [lw.PMSET_BIN, "-g", "ac"]:
            return SimpleNamespace(returncode=0, stdout=HEALTHY_AC, stderr="")
        return SimpleNamespace(returncode=0, stdout=FULL_MASK, stderr="")

    monkeypatch.setattr(lw.subprocess, "run", fail_batt)
    p2 = lw.power_probe(10, t=1060.0)
    assert p2["falling_on_ac"] is False

    # 3. Also unparseable pmset -g batt output must NOT wipe power.json
    _mock_probe_outputs(lw, monkeypatch, HEALTHY_AC, "unexpected garbage", FULL_MASK)
    p3 = lw.power_probe(10, t=1080.0)
    assert p3["falling_on_ac"] is False

    # 4. Next valid reading at 78% still sees the 80% peak and flags falling_on_ac!
    _mock_probe_outputs(lw, monkeypatch, HEALTHY_AC, batt_78, FULL_MASK)
    p4 = lw.power_probe(10, t=1120.0)
    assert p4["falling_on_ac"] is True
    assert "falling_on_ac" in p4["reasons"]


# ---- 5. load / recommended_cores normalization ----

def test_effective_core_count_and_admit_reading(monkeypatch):
    lw = load_module()
    monkeypatch.setattr(lw.os, "cpu_count", lambda: 10)
    monkeypatch.setattr(lw.os, "getloadavg", lambda: (16.0, 16.0, 16.0))

    withheld = {"recommended_cores": 4}
    load1, cores, per_core = lw.admit_reading([], 0, power=withheld)
    assert load1 == 16.0
    assert cores == 10
    assert per_core == pytest.approx(4.0)  # 16 / 4, not 16 / 10 = 1.6

    # Invalid / out-of-range recommended_cores falls back to ncpu
    assert lw.effective_core_count(10, {"recommended_cores": 0}) == 10
    assert lw.effective_core_count(10, {"recommended_cores": 12}) == 10
    assert lw.effective_core_count(10, {"recommended_cores": None}) == 10


# ---- 6. admit integration ----

def _mock_probe_outputs(lw, monkeypatch, ac_text, batt_text, sysctl_text, *, platform="darwin"):
    monkeypatch.setattr(lw.sys, "platform", platform)

    def fake_run(argv, **kw):
        if argv == [lw.PMSET_BIN, "-g", "ac"]:
            out = ac_text
        elif argv == [lw.PMSET_BIN, "-g", "batt"]:
            out = batt_text
        elif argv == [lw.SYSCTL_BIN, "-n", "kern.sched_recommended_cores"]:
            out = sysctl_text
        else:
            raise AssertionError(f"unexpected subprocess call: {argv}")
        return SimpleNamespace(returncode=0, stdout=out, stderr="")

    monkeypatch.setattr(lw.subprocess, "run", fake_run)


def _run_admit_with_power(tmp_path, monkeypatch, capsys, ac_text, batt_text, sysctl_text,
                          *, load1=1.0, ncpu=10, platform="darwin", ignore_power=False, json_out=True,
                          max_per_core=5.0, env=None):
    lw = load_module(**(env or {}))
    for k in [k for k in os.environ if k.startswith(("LW_", "LOAD_WATCH_"))]:
        monkeypatch.delenv(k, raising=False)
    for k, v in (env or {}).items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    monkeypatch.setattr(lw.os, "cpu_count", lambda: ncpu)
    monkeypatch.setattr(lw.os, "getloadavg", lambda: (load1, load1, load1))
    monkeypatch.setattr(lw, "vm_snapshot", lambda: {"free_mb": 8192.0, "compress": 1000, "pageins": 10, "swapins": 0})
    monkeypatch.setattr(lw.time, "sleep", lambda _s: None)
    ticks = iter(range(0, 1000, 2))
    monkeypatch.setattr(lw.time, "monotonic", lambda: float(next(ticks)))
    _mock_probe_outputs(lw, monkeypatch, ac_text, batt_text, sysctl_text, platform=platform)
    ns = argparse.Namespace(wait=0.0, max_per_core=max_per_core, json=json_out, max_agents=0, ignore_power=ignore_power)
    rc = lw.cmd_admit(ns)
    out = capsys.readouterr().out.strip()
    return rc, (json.loads(out) if json_out else out)


HEALTHY_AC = " Wattage = 140W\n"
HEALTHY_BATT = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t80%; charging; 0:30 remaining present: true\n"
FULL_MASK = "1023\n"


def test_admit_passes_when_healthy_desktop_or_non_macos(tmp_path, monkeypatch, capsys):
    # Healthy 140W, 80% charging, 10/10 cores
    rc, rec = _run_admit_with_power(tmp_path, monkeypatch, capsys, HEALTHY_AC, HEALTHY_BATT, FULL_MASK)
    assert rc == 0 and rec["status"] == "ok"
    assert rec["cores"] == 10 and rec["recommended_cores"] == 10 and rec["recommended_mask"] == 1023
    assert rec["power"]["power_starved"] is False
    assert rec["power"]["warnings"] == []

    # 60W USB-C PD adapter at 100% charged with all cores active -> NOT power-starved (advisory warning only)
    full_batt = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t100%; charged; 0:00 remaining present: true\n"
    rc, rec = _run_admit_with_power(tmp_path / "pd60_full", monkeypatch, capsys, " Wattage = 60W\n", full_batt, FULL_MASK)
    assert rc == 0 and rec["status"] == "ok"
    assert rec["power"]["power_starved"] is False
    assert rec["power"]["reasons"] == []
    assert rec["power"]["warnings"] == ["low_watts"]
    assert "60W < 90W" in rec["power"]["warning_summary"]

    # 60W adapter while charging cleanly above 20% with all cores active -> NOT power-starved
    rc, rec = _run_admit_with_power(tmp_path / "pd60_chg", monkeypatch, capsys, " Wattage = 60W\n", HEALTHY_BATT, FULL_MASK)
    assert rc == 0 and rec["status"] == "ok"
    assert rec["power"]["power_starved"] is False
    assert rec["power"]["warnings"] == ["low_watts"]

    # Desktop Mac (no battery, no adapter wattage)
    rc, rec = _run_admit_with_power(tmp_path / "desk", monkeypatch, capsys,
                                    "No adapter attached.\n", "Now drawing from 'AC Power'\n", FULL_MASK)
    assert rc == 0 and rec["status"] == "ok" and rec["power"]["has_battery"] is False

    # Non-macOS (Linux)
    rc, rec = _run_admit_with_power(tmp_path / "linux", monkeypatch, capsys,
                                    " Wattage = 25W\n", HEALTHY_BATT, "547\n", platform="linux")
    assert rc == 0 and rec["status"] == "ok" and rec["power"]["power_starved"] is False


def test_admit_refuses_each_power_trigger_and_reports_details(tmp_path, monkeypatch, capsys):
    # 1. Low watts corroborated by discharging on AC (60W < 90W + falling_on_ac)
    ac_dis = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t55%; discharging; 2:00 remaining present: true\n"
    rc, rec = _run_admit_with_power(tmp_path / "w", monkeypatch, capsys, " Wattage = 60W\n", ac_dis, FULL_MASK)
    assert rc == 75 and rec["status"] == "hot"
    assert "power-starved" in rec["refused"]
    assert rec["power_reasons"] == ["low_watts", "falling_on_ac"]
    assert "60W < 90W" in rec["power_summary"] and "discharging on AC" in rec["power_summary"]

    # 2. Low battery (6% < 20%)
    low_batt = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t6%; charging; 4:21 remaining present: true\n"
    rc, rec = _run_admit_with_power(tmp_path / "b", monkeypatch, capsys, HEALTHY_AC, low_batt, FULL_MASK)
    assert rc == 75 and "power-starved" in rec["refused"]
    assert rec["power_reasons"] == ["low_battery"]
    assert "6%" in rec["power_summary"]

    # 3. Discharging on AC (falling_on_ac) even on 140W adapter
    rc, rec = _run_admit_with_power(tmp_path / "f", monkeypatch, capsys, HEALTHY_AC, ac_dis, FULL_MASK)
    assert rc == 75 and "power-starved" in rec["refused"]
    assert rec["power_reasons"] == ["falling_on_ac"]

    # 4. Withheld cores (547 -> 4/10) + effective per_core load calculation (load 24 / 4 = 6.0 > 5.0)
    rc, rec = _run_admit_with_power(tmp_path / "c", monkeypatch, capsys, HEALTHY_AC, HEALTHY_BATT, "547\n", load1=24.0)
    assert rc == 75 and "power-starved" in rec["refused"] and "load" in rec["refused"]
    assert rec["cores"] == 10 and rec["recommended_cores"] == 4 and rec["recommended_mask"] == 547
    assert rec["per_core"] == 6.0
    assert rec["power_reasons"] == ["cores_withheld"]

    # Text line includes corroborated low_watts summary and recommended_cores
    rc, text = _run_admit_with_power(tmp_path / "t", monkeypatch, capsys, " Wattage = 25W\n", low_batt, "547\n",
                                     load1=16.0, json_out=False)
    assert rc == 75
    assert "refused=power-starved" in text
    assert "recommended_cores=4/10 mask=547/1023" in text
    assert "power_starved=(" in text and "25W < 90W" in text


def test_admit_power_gate_override_and_env_thresholds(tmp_path, monkeypatch, capsys):
    low_batt = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t6%; charging; 4:21 remaining present: true\n"
    # --ignore-power allows admission despite low battery + 60W adapter
    rc, rec = _run_admit_with_power(tmp_path / "ign", monkeypatch, capsys,
                                    " Wattage = 60W\n", low_batt, FULL_MASK, ignore_power=True)
    assert rc == 0 and rec["status"] == "ok" and rec["power"]["gate_enabled"] is False

    # LOAD_WATCH_POWER_GATE=0 disables power gate
    rc, rec = _run_admit_with_power(tmp_path / "off", monkeypatch, capsys,
                                    " Wattage = 60W\n", low_batt, FULL_MASK,
                                    env={"LOAD_WATCH_POWER_GATE": "0"})
    assert rc == 0 and rec["status"] == "ok"

    # LOAD_WATCH_MIN_AC_WATTS=60 clears the low_watts advisory on a 60W adapter
    rc, rec = _run_admit_with_power(tmp_path / "tune", monkeypatch, capsys,
                                    " Wattage = 60W\n", HEALTHY_BATT, FULL_MASK,
                                    env={"LOAD_WATCH_MIN_AC_WATTS": "60"})
    assert rc == 0 and rec["status"] == "ok"
    assert rec["power"]["warnings"] == []
    assert rec["power"]["warning_summary"] == ""

    # LOAD_WATCH_MIN_AC_WATTS=60 also omits low_watts from corroborated reasons
    rc, rec = _run_admit_with_power(tmp_path / "tune_stress", monkeypatch, capsys,
                                    " Wattage = 60W\n", low_batt, FULL_MASK,
                                    env={"LOAD_WATCH_MIN_AC_WATTS": "60"})
    assert rc == 75 and rec["power_reasons"] == ["low_battery"]


def test_power_starved_is_hard_refusal():
    lw = load_module()
    m = {"churn": 0.0, "free_mb": 8192.0, "pageins_s": 0.0, "swapins_s": 0.0, "agents": 0, "failed": set()}
    lim = {"churn": 30000.0, "min_free_mb": 1000.0, "max_pageins": 4000.0, "max_swapins": 300.0, "max_agents": 20}
    assert "power-starved" in lw.hard_refusals(["power-starved"], 0.5, m, lim, 5.0)


# ---- 7. status (text and --json) ----

def test_status_text_and_json_show_power_state(tmp_path, monkeypatch, capsys):
    lw = load_module()
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    monkeypatch.setattr(lw.os, "cpu_count", lambda: 10)
    (tmp_path / "state.json").write_text(json.dumps({"load1": 24.0, "streak": 5, "samples": [], "cooldown": {}}))
    low_batt = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t6%; charging; 4:21 remaining present: true\n"
    _mock_probe_outputs(lw, monkeypatch, " Wattage = 60W\n", low_batt, "547\n")

    assert lw.cmd_status(argparse.Namespace(json=False)) == 0
    txt = capsys.readouterr().out
    assert "10 cores (4 recommended, mask 547/1023)" in txt
    assert "AC 60W" in txt and "battery 6% charging" in txt
    assert "POWER-STARVED" in txt

    assert lw.cmd_status(argparse.Namespace(json=True)) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["cores"] == 10
    assert data["recommended_cores"] == 4
    assert data["recommended_mask"] == 547
    assert data["full_mask"] == 1023
    assert data["effective_cores"] == 4
    assert data["per_core"] == 6.0
    assert data["power_starved"] is True
    assert set(data["power_reasons"]) == {"low_watts", "low_battery", "cores_withheld"}


def test_status_low_watts_healthy_shows_advisory_not_power_starved(tmp_path, monkeypatch, capsys):
    lw = load_module()
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    monkeypatch.setattr(lw.os, "cpu_count", lambda: 10)
    (tmp_path / "state.json").write_text(json.dumps({"load1": 4.9, "streak": 0, "samples": [], "cooldown": {}}))
    full_batt = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t100%; charged; 0:00 remaining present: true\n"
    _mock_probe_outputs(lw, monkeypatch, " Wattage = 60W\n", full_batt, FULL_MASK)

    assert lw.cmd_status(argparse.Namespace(json=False)) == 0
    txt = capsys.readouterr().out
    assert "AC 60W" in txt and "battery 100% charged" in txt
    assert "advisory: adapter 60W < 90W" in txt
    assert "POWER-STARVED" not in txt

    assert lw.cmd_status(argparse.Namespace(json=True)) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["power_starved"] is False
    assert data["power"]["warnings"] == ["low_watts"]
    assert data["power"]["warning_summary"] == "adapter 60W < 90W"
    assert "power_reasons" not in data


def test_evaluate_power_rejects_bool_and_nonfinite_inputs():
    lw = load_module()
    res = lw.evaluate_power(
        {
            "has_battery": True,
            "ac_attached": True,
            "wattage_w": True,
            "source": "ac",
            "battery_pct": False,
            "battery_state": "charged",
            "falling_on_ac": False,
            "recommended_cores": 10,
            "recommended_mask": 1023,
            "full_mask": 1023,
            "cores_withheld": False,
        },
        10,
        min_ac_watts=float("nan"),
        min_batt_pct=-5.0,
    )
    assert res["power_starved"] is False
    assert res["warnings"] == []
    assert res["min_ac_watts"] == 90
    assert res["min_batt_pct"] == 20


# ---- 8. Incident brief / notify / cmd_sample labeling ----

def test_incident_brief_notify_and_sample_label_power_starved(tmp_path, monkeypatch):
    lw = load_module()
    clock = {"t": 1000.0}
    pings, watcher_msgs, sends = [], [], []
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    monkeypatch.setattr(lw, "now", lambda: clock["t"])
    monkeypatch.setattr(lw.os, "cpu_count", lambda: 10)
    # load 24 on 4 recommended cores = 6.0/core >= 5.0 (would be only 2.4/core on 10 cores!)
    monkeypatch.setattr(lw.os, "getloadavg", lambda: (24.0, 24.0, 24.0))
    monkeypatch.setattr(lw, "ps_table", lambda: {"101": (1, lw.MY_UID, 2.0, "python3 worker.py")})
    monkeypatch.setattr(lw, "guard", lambda *a: None)
    monkeypatch.setattr(lw, "sample_calm", lambda *a: None)
    monkeypatch.setattr(lw, "gui_hog_thaw_due", lambda *a: None)
    monkeypatch.setattr(lw, "gui_hog_tick", lambda *a: None)
    monkeypatch.setattr(lw, "churn_alert", lambda *a: None)
    monkeypatch.setattr(lw, "chrome_alert", lambda *a: None)
    monkeypatch.setattr(lw, "mds_probe", lambda *a: None)
    monkeypatch.setattr(lw, "hermes_ping", lambda msg: pings.append(msg) or True)
    monkeypatch.setattr(lw, "tell_watcher", lambda msg, dry, skip=(): watcher_msgs.append(msg) or "sent")
    monkeypatch.setattr(lw, "paseo_send", lambda ch, line: sends.append(line) or "sent")
    monkeypatch.setattr(lw, "git_top", lambda _p: "")
    monkeypatch.setattr(lw, "work_repos", lambda *a: {"repos": [], "guess": True, "unmapped": 0.0})

    group = {
        "session": {"id": "aaaaaaaa-1111", "agent": "codex", "name": "test-worker", "cwd": str(tmp_path)},
        "cores": 2.0,
        "procs": [{"pid": "101", "cores": 2.0, "cmd": "python3 worker.py"}],
    }
    monkeypatch.setattr(lw, "attribute", lambda *a: ({"aaaaaaaa-1111": group}, [], [], None))

    batt_dis = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t6%; discharging; 0:12 remaining present: true\n"
    _mock_probe_outputs(lw, monkeypatch, " Wattage = 25W\n", batt_dis, "547\n")

    args = SimpleNamespace(dry_run=False, verbose=False)
    assert lw.cmd_sample(args) == 0
    clock["t"] = 1350.0  # > SUSTAIN_S (300s)
    assert lw.cmd_sample(args) == 0

    rows = [json.loads(ln) for ln in (tmp_path / "incidents.jsonl").read_text().splitlines() if ln.strip()]
    assert len(rows) == 1
    inc = rows[0]
    assert inc["power_starved"] is True
    assert inc["cause_label"] == "power-starved"
    assert inc["recommended_cores"] == 4
    assert "25W < 90W" in inc["power_summary"]

    brief_text = Path(inc["brief"]).read_text()
    assert "**POWER-STARVED:**" in brief_text
    assert "25W < 90W" in brief_text
    assert "recommended cores 4/10 (mask 547/1023)" in brief_text
    assert "rather than this session's processes being the primary cause" in brief_text

    assert pings and "power-starved:" in pings[0]
    assert "likely secondary to power starvation" in pings[0]
    assert sends and "power-starved" in sends[0]
    assert watcher_msgs and "power-starved" in watcher_msgs[0]


def test_unattributed_operator_notice_labels_power_starved(tmp_path, monkeypatch):
    lw = load_module()
    clock = {"t": 2000.0}
    notices = []
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    monkeypatch.setattr(lw, "now", lambda: clock["t"])
    monkeypatch.setattr(lw.os, "cpu_count", lambda: 10)
    monkeypatch.setattr(lw.os, "getloadavg", lambda: (24.0, 24.0, 24.0))
    monkeypatch.setattr(lw, "ps_table", lambda: {"101": (1, lw.MY_UID, 0.2, "safari")})
    for hook in ("guard", "sample_calm", "gui_hog_thaw_due", "gui_hog_tick", "churn_alert", "chrome_alert", "mds_probe"):
        monkeypatch.setattr(lw, hook, lambda *a: None)
    monkeypatch.setattr(lw, "attribute", lambda *a: ({}, [], [], None))
    monkeypatch.setattr(lw, "not_cpu", lambda *a: "processes used ~0.2 of 10 cores")
    monkeypatch.setattr(lw, "operator_notice", lambda st, t, key, msg: notices.append((key, msg)))

    batt_dis = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t6%; discharging; 0:12 remaining present: true\n"
    _mock_probe_outputs(lw, monkeypatch, " Wattage = 25W\n", batt_dis, "547\n")

    args = SimpleNamespace(dry_run=False, verbose=False)
    assert lw.cmd_sample(args) == 0
    clock["t"] = 2350.0
    assert lw.cmd_sample(args) == 0

    assert len(notices) == 1
    key, msg = notices[0]
    assert key == "nocpu"
    assert msg.startswith("power-starved: ")
    assert "25W < 90W" in msg
    assert "recommended cores 4/10 (mask 547/1023)" in msg
