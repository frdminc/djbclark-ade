"""bin/ade_gates.py and config/ade.toml [gates.frontier]: the frontier allowance (2026-10-27; trimmed to the frontier half 2026-11-07, slim-down E7).

The loader is driven with a copy of the shipped gates.toml (GATES_TOML); the Claude reading `read_guard_state` builds comes from
route_agent's merged quota snapshot, fed here with canned `aiuse --available --json` and `paseo usage ls --json` output. Nothing
touches the real ~/.local/state, aiuse or Paseo."""
from __future__ import annotations

import json
import math
import os
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
LEGACY_ROOT = REPO / "tests" / "fixtures" / "config" / "legacy"
LEGACY_CONFIG = LEGACY_ROOT / "config"
BIN = REPO / "bin"
sys.path.insert(0, str(BIN))
import ade_gates as g  # noqa: E402

NOW = datetime(2026, 10, 26, 16, 0, 0, tzinfo=UTC)      # 12:00 PM EDT, a Monday
STANDING = {"frontier1_judged": 1.0, "frontier2_judged": 1.0,
            "frontier1_agent_calls_per_day": 4.0, "frontier1_min_left": 15.0, "frontier1_window_min_left": 30.0,
            "frontier2_min_left": 60.0}     # the 2026-10-27 ruling; the window floor since 2026-11-07


def close_frontier_baseline(text: str) -> str:
    """The shipped file with its `[frontier]` BASELINE set to the all-closed code defaults (floors unchanged)."""
    def close(m):
        body = m.group(0)
        for k, v in g.FRONTIER_DEFAULTS.items():
            body = re.sub(rf"(?m)^{k} = [0-9.]+", f"{k} = {v:g}", body, count=1)
        return body
    out = re.sub(r"(?ms)^\[frontier\]\n.*?(?=^\[|\Z)", close, text, count=1)
    assert out != text
    return out


@pytest.fixture
def fenv(tmp_path, monkeypatch):
    """A copy of the SHIPPED gates.toml; returns its path."""
    toml = tmp_path / "gates.toml"
    toml.write_text((LEGACY_CONFIG / "gates.toml").read_text())
    monkeypatch.setenv("GATES_TOML", str(toml))
    g._LOGGED.clear()
    return toml


@pytest.fixture
def fenv_closed(fenv):
    fenv.write_text(close_frontier_baseline(fenv.read_text()))
    return fenv


def front(now=NOW):
    return g.load_frontier(now)


def test_the_shipped_frontier_baseline_is_the_ruled_standing_allowance_and_its_floors_equal_it():
    import tomllib
    # Production baseline, not only the frozen legacy-equivalence fixture (B4).
    cfg = tomllib.loads((REPO / "config" / "ade.toml").read_text())["gates"]
    assert cfg["frontier"] == pytest.approx(STANDING)
    assert set(cfg) == {"frontier", "floors"} and set(cfg["floors"]) == {"frontier"}      # the quota-gate tables are gone
    for k, v in STANDING.items():
        if not k.endswith("_min_left"):
            assert cfg["floors"]["frontier"][k] == {"loosen": "higher", "bound": v}, k
        else:
            assert cfg["frontier"][k] == g.FRONTIER_DEFAULTS[k], k        # a min_left baseline equals the code default
    assert all(g.FRONTIER_DEFAULTS[k] == 0 for k in ("frontier1_judged", "frontier2_judged", "frontier1_agent_calls_per_day"))


def test_the_shipped_baseline_loads_as_the_standing_allowance(fenv):
    t, info = front()
    assert t == STANDING and info["profile"] is None and info["baseline_guarded"] == {} and info["toml_error"] is None
    assert info["source"] == "gates.toml"


def test_a_closed_frontier_baseline_is_the_code_default(fenv_closed):
    t, info = front()
    assert t == g.FRONTIER_DEFAULTS and info["profile"] is None
    assert t["frontier1_min_left"] == 15


def test_a_gates_toml_baseline_past_its_floor_bound_is_replaced_by_the_code_default(fenv):
    fenv.write_text(fenv.read_text().replace("frontier1_agent_calls_per_day = 4 ", "frontier1_agent_calls_per_day = 5 ", 1)
                    .replace("frontier1_min_left = 15.0 ", "frontier1_min_left = 1.0 ", 1)
                    .replace("frontier1_window_min_left = 30.0 ", "frontier1_window_min_left = 5.0 ", 1))
    t, info = front()
    assert (t["frontier1_agent_calls_per_day"], t["frontier1_min_left"]) == (0, 15)
    assert t["frontier1_window_min_left"] == 30
    assert (t["frontier1_judged"], t["frontier2_judged"]) == (1, 1)
    assert set(info["baseline_guarded"]) == {"frontier1_agent_calls_per_day", "frontier1_min_left",
                                             "frontier1_window_min_left"}


def test_a_min_left_baseline_may_tighten(fenv):
    fenv.write_text(fenv.read_text().replace("frontier2_min_left = 60.0 ", "frontier2_min_left = 70.0 ", 1)
                    .replace("frontier1_window_min_left = 30.0 ", "frontier1_window_min_left = 45.0 ", 1))
    t, info = front()
    assert (t["frontier2_min_left"], t["frontier1_window_min_left"]) == (70, 45) and info["baseline_guarded"] == {}


def test_a_missing_frontier_floor_table_still_guards_every_frontier_key(fenv):
    fenv.write_text(fenv.read_text().replace("[floors.frontier]", "[floors.unused]", 1))
    t, info = front()
    assert t == g.FRONTIER_DEFAULTS
    assert set(info["baseline_guarded"]) == {"frontier1_judged", "frontier2_judged",
                                             "frontier1_agent_calls_per_day"}


def test_a_flipped_floor_direction_does_not_loosen_the_baseline(fenv):
    """The code direction rules: a floor entry whose `loosen` disagrees changes nothing; its bound (0) still caps the baseline."""
    fenv.write_text(fenv.read_text().replace('frontier1_judged = { loosen = "higher", bound = 1 }',
                                             'frontier1_judged = { loosen = "lower", bound = 0 }'))
    t, info = front()
    assert t["frontier1_judged"] == 0 and set(info["baseline_guarded"]) == {"frontier1_judged"}


@pytest.mark.parametrize("bound", ["nan", "inf", '"4"', "true", "[4]", "{}"])
def test_a_non_numeric_floor_bound_closes_that_key(fenv, bound):
    floor = 'frontier1_agent_calls_per_day = { loosen = "higher", bound = 4 }'
    fenv.write_text(fenv.read_text().replace(floor, f'frontier1_agent_calls_per_day = {{ loosen = "higher", bound = {bound} }}', 1))
    t, info = front()
    assert t["frontier1_agent_calls_per_day"] == 0 and set(info["baseline_guarded"]) == {"frontier1_agent_calls_per_day"}


def test_a_gates_toml_that_is_a_fifo_is_unusable_not_a_hang(tmp_path, monkeypatch):
    fifo = tmp_path / "gates.toml"
    os.mkfifo(fifo)
    monkeypatch.setenv("GATES_TOML", str(fifo))
    cfg, err = g.read_toml()
    assert cfg is None and "not a regular file" in err
    assert g.load_frontier()[0] == g.FRONTIER_DEFAULTS


def test_no_environment_variable_changes_the_frontier_gate(fenv_closed, monkeypatch):
    for var in ("CLAUDE_GOVERNOR_THRESHOLDS", "CLAUDE_QUOTA_GUARD_THRESHOLDS", "FRONTIER_GATE_THRESHOLDS"):
        monkeypatch.setenv(var, json.dumps({"frontier1_judged": 1, "frontier1_agent_calls_per_day": 99}))
    assert front()[0] == g.FRONTIER_DEFAULTS


def test_a_missing_gates_toml_is_the_frontier_code_default(monkeypatch):
    monkeypatch.setenv("GATES_TOML", "/nonexistent/gates.toml")
    t, info = front()
    assert t == g.FRONTIER_DEFAULTS and info["source"] == "code" and info["toml_error"]


@pytest.mark.parametrize("text", ["[frontier\n", "[frontier]\nfrontier1_judged = \"1\"\n", "", "[governor]\na = 1\n"])
def test_an_unreadable_or_invalid_gates_toml_leaves_the_frontier_gate_closed(fenv, text):
    fenv.write_text(text)
    t, info = front()
    assert t == g.FRONTIER_DEFAULTS and info["toml_error"] is not None


# -- the Claude reading -------------------------------------------------------------------------------------------

STATE_OK = {"checked_at": g.iso(NOW - timedelta(minutes=1)), "source": "aiuse", "remaining": 55.0, "fable_left": 50.0,
            "windows": {"weekly": 55.0, "5-hour": 80.0}, "unknown": None}


def test_judged_guard_block_passes_a_fresh_reading_above_both_floors():
    assert g.judged_guard_block(STATE_OK, STANDING, NOW) is None


@pytest.mark.parametrize("over, why", [
    ({"unknown": "paseo usage claude: report unavailable (rejected)"}, "unknown (paseo usage claude"),
    ({"remaining": 29.9}, "tightest window"), ({"remaining": None}, "no window percentage"), ({"remaining": True}, "no window"),
    ({"fable_left": 14.99}, "frontier-1 cap has"), ({"fable_left": None}, "missing"),
    ({"checked_at": None}, "no usable time"), ({"checked_at": "2026-10-26T11:59:00"}, "no usable time"),
])
def test_judged_guard_block_refuses(over, why):
    assert why in g.judged_guard_block({**STATE_OK, **over}, STANDING, NOW)


def test_judged_guard_block_age_and_floor_boundaries():
    at = lambda secs: {**STATE_OK, "checked_at": g.iso(NOW - timedelta(seconds=secs))}      # noqa: E731
    assert g.judged_guard_block(at(1800), STANDING, NOW) is None and "min old" in g.judged_guard_block(at(1801), STANDING, NOW)
    assert g.judged_guard_block(at(-60), STANDING, NOW) is None and "min old" in g.judged_guard_block(at(-61), STANDING, NOW)
    assert g.judged_guard_block({**STATE_OK, "remaining": 30.0}, STANDING, NOW) is None
    assert g.judged_guard_block({**STATE_OK, "fable_left": 15.0}, STANDING, NOW) is None
    assert g.judged_guard_block({**STATE_OK, "remaining": 40.0}, {**STANDING, "frontier1_window_min_left": 45.0}, NOW)
    for bad in (None, [], "ok", 7):
        assert "missing or unreadable" in g.judged_guard_block(bad, STANDING, NOW)


@pytest.mark.parametrize("text, ok", [("a" * 9, False), ("a" * 10, True), ("  " + "a" * 200 + "  ", True), ("a" * 201, False),
                                      ("", None), ("   ", None), (None, None), ("ten chars\nmore", False), ("tab\tin the reason", False),
                                      (12345, False), ("ten chars more", False), ("ten chars\u0085more", False),
                                      ("ten chars\u009bmore", False), ("ten chars\u202emore", False), ("zero\u200dwidth joiner", False)])
def test_frontier_reason_form(text, ok):
    reason, problem = g.frontier_reason(text)
    if ok is None:
        assert (reason, problem) == (None, None)
    elif ok:
        assert reason == text.strip() and problem is None
    else:
        assert reason is None and problem


def _usage(tmp_path: Path, rows: list) -> str:
    path = tmp_path / "usage.json"
    path.write_text(json.dumps(rows))
    return str(path)


def _claude_report(fetched: datetime, status: str = "available", weekly_left: float = 70.0, fable_left: float = 60.0) -> dict:
    report = {"status": status}
    if status == "available":
        report["windows"] = [{"id": "w", "label": "Weekly", "usedPct": 100 - weekly_left, "remainingPct": weekly_left,
                              "resetsAt": "2026-11-10T00:00:00Z"},
                             {"id": "f", "label": "Weekly (Fable)", "usedPct": 100 - fable_left, "remainingPct": fable_left,
                              "resetsAt": "2026-11-10T00:00:00Z"}]
    else:
        report["problem"] = {"kind": "rejected", "status": 403}
    return {"id": "claude:default", "sourceId": "claude", "pool_family": "default", "sourceLabel": "Claude", "icon": "<svg/>", "account": "x",
            "fetchedAt": g.iso(fetched), "report": report, "loginErrors": []}


def _read_guard(env: dict) -> dict:
    """`read_guard_state()` in a child (a fresh module state, a 10 s kill) with only the given quota sources."""
    script = ("import sys, json; sys.path.insert(0, sys.argv[1]); import ade_gates as g; "
              "print(json.dumps(g.read_guard_state()))")
    base = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/"), "ROUTE_AGENT_AIUSE": "off",
            "ROUTE_AGENT_PASEO": "off", "AIUSE_SNAPSHOT": "/nonexistent/aiuse.json"}
    r = subprocess.run([sys.executable, "-I", "-c", script, str(BIN)], env={**base, **env},
                       capture_output=True, text=True, timeout=10, check=True)
    return json.loads(r.stdout)


def test_read_guard_state_is_the_paseo_claude_reading_with_its_fable_cap(tmp_path):
    now = datetime.now(UTC)
    st = _read_guard({"ROUTE_AGENT_PASEO_USAGE_JSON": _usage(tmp_path, [_claude_report(now - timedelta(minutes=2))])})
    assert (st["remaining"], st["fable_left"], st["source"], st["unknown"]) == (70.0, 60.0, "paseo", None)
    assert g.judged_guard_block(st, STANDING, datetime.now(UTC)) is None


def test_read_guard_state_with_an_unavailable_paseo_report_and_no_aiuse_is_unknown_and_blocks(tmp_path):
    st = _read_guard({"ROUTE_AGENT_PASEO_USAGE_JSON": _usage(tmp_path, [_claude_report(datetime.now(UTC), "unavailable")])})
    assert st["remaining"] is None and "report unavailable" in st["unknown"]
    assert "unknown" in g.judged_guard_block(st, STANDING, datetime.now(UTC))


def test_read_guard_state_with_nothing_readable_blocks():
    st = _read_guard({})
    assert "no Claude reading" in st["unknown"]
    assert "unknown" in g.judged_guard_block(st, STANDING, datetime.now(UTC))


# -- hardening guards ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [10**400, -10**400, 1e300, -1e300, float("nan"), float("inf"), float("-inf"), True, False, "1", None])
def test_is_num_rejects_overflow_non_finite_and_non_numeric(bad):
    assert g.is_num(bad) is False


@pytest.mark.parametrize("good", [0, 0.0, -0.0, 15, 15.5, -1.25])
def test_is_num_accepts_finite_numbers(good):
    assert g.is_num(good) is True


@pytest.mark.parametrize("raw", ["", "   ", "\t\n", "gates\x00.toml"])
def test_toml_path_falls_back_on_blank_or_nul_env(raw, monkeypatch):
    default = REPO / "config" / "gates.toml"
    monkeypatch.setattr(g.os, "environ", {"GATES_TOML": raw})
    assert g.toml_path() == default


def test_toml_path_strips_valid_override(tmp_path, monkeypatch):
    target = tmp_path / "gates.toml"
    monkeypatch.setenv("GATES_TOML", f"  {target}  ")
    assert g.toml_path() == target


@pytest.mark.parametrize("value", [
    "9999-12-31T23:59:59-23:59",
    "0001-01-01T00:00:00+23:59",
    "9999-12-31T23:59:59+24:00",
    "0001-01-01T00:00:00+00:00+bad",
    "not-a-date",
    12345,
    None,
])
def test_parse_utc_rejects_extreme_offset_and_invalid_values(value):
    assert g.parse_utc(value) is None


def test_parse_utc_catches_overflow_from_astimezone(monkeypatch):
    class _OverflowDT:
        tzinfo = UTC

        def utcoffset(self):
            return timedelta(0)

        def astimezone(self, _tz):
            raise OverflowError("date value out of range")

    class _FakeDateTime:
        @staticmethod
        def fromisoformat(_value):
            return _OverflowDT()

    monkeypatch.setattr(g, "datetime", _FakeDateTime)
    assert g.parse_utc("2026-10-26T16:00:00Z") is None


def test_read_toml_rejects_oversized_file_and_allows_exact_limit(tmp_path, monkeypatch):
    path = tmp_path / "gates.toml"
    monkeypatch.setenv("GATES_TOML", str(path))

    header = b"[frontier]\nfrontier1_judged = 0.0\n"
    path.write_bytes(header + b"#" * (g._MAX_TOML_BYTES - len(header) + 1))
    cfg, err = g.read_toml()
    assert cfg is None and f"exceeds {g._MAX_TOML_BYTES} byte limit" in err

    path.write_bytes(header + b"#" * (g._MAX_TOML_BYTES - len(header)))
    cfg, err = g.read_toml()
    assert err is None and cfg == {"frontier": {"frontier1_judged": 0.0}}


def test_read_toml_rejects_file_growing_past_fstat_size(tmp_path, monkeypatch):
    path = tmp_path / "gates.toml"
    path.write_bytes(b"a = 1\n" + b"#" * g._MAX_TOML_BYTES)
    monkeypatch.setenv("GATES_TOML", str(path))
    real_fstat = os.fstat

    class _FakeStat:
        def __init__(self, st):
            self.st_mode = st.st_mode
            self.st_size = 1

    monkeypatch.setattr(os, "fstat", lambda fd: _FakeStat(real_fstat(fd)))
    cfg, err = g.read_toml()
    assert cfg is None and f"exceeds {g._MAX_TOML_BYTES} byte limit" in err


def test_read_toml_rejects_invalid_utf8(tmp_path, monkeypatch):
    path = tmp_path / "gates.toml"
    path.write_bytes(b"[frontier]\nkey = \"\xff\xfe\"\n")
    monkeypatch.setenv("GATES_TOML", str(path))
    cfg, err = g.read_toml()
    assert cfg is None and "not valid TOML" in err


def test_read_toml_rejects_symlink(tmp_path, monkeypatch):
    target = tmp_path / "real.toml"
    target.write_text("[frontier]\nfrontier1_judged = 0.0\n")
    link = tmp_path / "gates.toml"
    link.symlink_to(target)
    monkeypatch.setenv("GATES_TOML", str(link))
    cfg, err = g.read_toml()
    assert cfg is None and err


@pytest.mark.parametrize("bad_guarded", ["not-a-dict", 123, ["a", "b"], None])
def test_load_frontier_normalizes_negative_zero_and_guards_baseline_guarded(monkeypatch, bad_guarded):
    import ade_config

    class _FakeEff:
        data = {
            "gates": {
                "frontier": {
                    "frontier1_judged": -0.0,
                    "frontier2_judged": 1.0,
                }
            }
        }
        provenance = {
            "gates_source": "fake",
            "gates_info": {
                "source": "gates.toml",
                "toml_error": None,
                "baseline_guarded": bad_guarded,
            },
        }

    monkeypatch.setattr(ade_config, "load_effective", lambda **_kw: _FakeEff())
    out, info = g.load_frontier()
    assert out["frontier1_judged"] == 0.0
    assert math.copysign(1.0, out["frontier1_judged"]) == 1.0
    assert out["frontier2_judged"] == 1.0
    assert info["baseline_guarded"] == {}


def test_judged_guard_block_empty_and_invalid_thresholds_fail_closed():
    assert g.judged_guard_block(STATE_OK, {}, NOW) is None
    msg_fable = g.judged_guard_block({**STATE_OK, "fable_left": 14.0}, {}, NOW)
    assert msg_fable == "the frontier-1 cap has 14% left (floor 15%)"
    msg_win = g.judged_guard_block({**STATE_OK, "remaining": 29.0}, {}, NOW)
    assert "floor 30%" in msg_win

    for bad_t in (None, "bad", [], 7):
        assert g.judged_guard_block({**STATE_OK, "fable_left": 14.0}, bad_t, NOW) == "the frontier-1 cap has 14% left (floor 15%)"
        assert "floor 30%" in g.judged_guard_block({**STATE_OK, "remaining": 29.0}, bad_t, NOW)

    for bad_val in (float("nan"), float("inf"), True, 10**400, "10", None):
        t = {"frontier1_window_min_left": bad_val, "frontier1_min_left": bad_val}
        assert "floor 30%" in g.judged_guard_block({**STATE_OK, "remaining": 29.0}, t, NOW)
        assert g.judged_guard_block({**STATE_OK, "fable_left": 14.0}, t, NOW) == "the frontier-1 cap has 14% left (floor 15%)"


def test_judged_guard_block_handles_naive_extreme_and_non_datetime_now():
    naive_now = NOW.replace(tzinfo=None)
    assert g.judged_guard_block(STATE_OK, STANDING, naive_now) is None
    assert "min old" in g.judged_guard_block(STATE_OK, STANDING, naive_now + timedelta(hours=1))

    for bad_now in (
        None,
        "2026-10-26T16:00:00Z",
        12345,
        datetime(9999, 12, 31, 23, 59, tzinfo=timezone(timedelta(hours=-23))),
        datetime(1, 1, 1, 0, 0, tzinfo=timezone(timedelta(hours=1))),
    ):
        assert g.judged_guard_block(STATE_OK, STANDING, bad_now) == "the Claude quota reading has no usable time"

