"""Unit tests for bin/deadline_wait.py guards."""
from __future__ import annotations

import importlib.util
import math
import os
import re
import signal
import threading
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "bin" / "deadline_wait.py"
SPEC = importlib.util.spec_from_file_location("deadline_wait", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
dw = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(dw)

NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$")


@pytest.mark.parametrize(
    "raw",
    [None, "", "   ", "abc", "nan", "NaN", "inf", "-inf", "1e500", "-1e500", "0", "0.0", "-1", "-0.5"],
)
def test_parse_beat_every_invalid_returns_default(raw):
    assert dw._parse_beat_every(raw) == dw._DEFAULT_BEAT_EVERY_S


@pytest.mark.parametrize(("raw", "expected"), [("0.2", 0.2), ("15", 15.0), ("2.5", 2.5)])
def test_parse_beat_every_valid(raw, expected):
    assert dw._parse_beat_every(raw) == expected


@pytest.mark.parametrize(
    ("prefix", "ident", "expected"),
    [
        ("", "", "w-"),
        ("-foo", "bar", "w-foo-bar"),
        (".foo", "bar", "w.foo-bar"),
        ("!foo", "bar", "w-foo-bar"),
        ("admit-wait", "1234", "admit-wait-1234"),
    ],
)
def test_safe_name_rules(prefix, ident, expected):
    got = dw.safe_name(prefix, ident)
    assert got == expected
    assert NAME_RE.match(got)


def test_safe_name_truncates_to_100():
    got_normal = dw.safe_name("admit-wait", "x" * 150)
    assert len(got_normal) == 100
    assert NAME_RE.match(got_normal)

    got_prefixed = dw.safe_name(".lead", "y" * 150)
    assert len(got_prefixed) == 100
    assert got_prefixed.startswith("w.lead-")
    assert NAME_RE.match(got_prefixed)


def test_safe_pos_int_ceil():
    assert dw._safe_pos_int_ceil(0.001, 60) == 1
    assert dw._safe_pos_int_ceil(1.2, 60) == 2
    assert dw._safe_pos_int_ceil(dw._MAX_BUDGET_S + 5.5, 60) == dw._MAX_BUDGET_S
    assert dw._safe_pos_int_ceil(10**400, 60) == dw._MAX_BUDGET_S
    for bad in (True, False, None, "10", float("nan"), float("inf"), float("-inf"), 0, 0.0, -5):
        assert dw._safe_pos_int_ceil(bad, 42) == 42


def test_budget_for_normal_and_invalid():
    assert dw.budget_for(30.0, 120.0) == 30.0 + dw.MARGIN_S
    assert dw.budget_for(120.0, 30.0) == 30.0 + dw.MARGIN_S
    assert dw.budget_for(0.0, 100.0) == dw.MARGIN_S

    assert dw.budget_for(float("nan"), 100.0) == 100.0 + dw.MARGIN_S
    assert dw.budget_for(float("inf"), 100.0) == 100.0 + dw.MARGIN_S
    assert dw.budget_for(float("-inf"), 100.0) == 100.0 + dw.MARGIN_S
    assert dw.budget_for(True, 100.0) == 100.0 + dw.MARGIN_S
    assert dw.budget_for(False, 100.0) == 100.0 + dw.MARGIN_S
    assert dw.budget_for(-10.0, 100.0) == 100.0 + dw.MARGIN_S
    assert dw.budget_for("10", 100.0) == 100.0 + dw.MARGIN_S
    assert dw.budget_for(10**400, 100.0) == 100.0 + dw.MARGIN_S

    for own, cls in (
        (float("nan"), float("nan")),
        (float("inf"), float("-inf")),
        (True, False),
        (-10.0, -5.0),
        (None, "bad"),
    ):
        res = dw.budget_for(own, cls)
        assert math.isfinite(res)
        assert res >= dw.MARGIN_S
        assert res == dw.MARGIN_S


@pytest.mark.parametrize("bad_pid", [0, -1, -999, True, False, 1.0, "123", None])
def test_pid_alive_rejects_invalid_and_non_positive_without_kill(bad_pid):
    with mock.patch.object(dw.os, "kill") as kill_mock:
        assert dw.pid_alive(bad_pid) is False
        kill_mock.assert_not_called()


def test_pid_alive_positive_pid():
    with mock.patch.object(dw.os, "kill") as kill_mock:
        assert dw.pid_alive(12345) is True
        kill_mock.assert_called_once_with(12345, 0)

    with mock.patch.object(dw.os, "kill", side_effect=ProcessLookupError):
        assert dw.pid_alive(12345) is False

    with mock.patch.object(dw.os, "kill", side_effect=PermissionError):
        assert dw.pid_alive(12345) is True


@pytest.mark.parametrize(
    ("raw_sup", "expected_sup"),
    [
        (None, 0),
        ("", 0),
        ("0", 0),
        ("000", 0),
        ("-123", 0),
        ("١٢٣", 0),
        ("²", 0),
        ("12345678901", 0),
        ("1234567890", 1234567890),
        ("42", 42),
    ],
)
def test_supervised_inner_parses_supervisor_pid_strictly(monkeypatch, tmp_path, raw_sup, expected_sup):
    mark = tmp_path / "started"
    monkeypatch.setenv("DEADLINE_NAME", "wait-test")
    monkeypatch.setenv(dw.ENV_NAME, "wait-test")
    monkeypatch.setenv(dw.ENV_MARK, str(mark))
    if raw_sup is None:
        monkeypatch.delenv(dw.ENV_SUP, raising=False)
    else:
        monkeypatch.setenv(dw.ENV_SUP, raw_sup)
    monkeypatch.setattr(dw, "_inner", {})

    rc = dw.supervised("tool", "wait-test", 60, 30, str(MODULE_PATH), [])
    assert rc is None
    assert dw._inner == {"name": "wait-test", "sup": expected_sup}
    assert mark.exists()
    assert dw.ENV_NAME not in os.environ
    assert dw.ENV_MARK not in os.environ
    assert dw.ENV_SUP not in os.environ


@pytest.mark.parametrize(
    ("budget_s", "heartbeat_s", "expected_budget", "expected_hb"),
    [
        (float("nan"), float("inf"), "60", "30"),
        (float("-inf"), -10, "60", "30"),
        (True, False, "60", "30"),
        (dw._MAX_BUDGET_S + 100, 12.1, str(dw._MAX_BUDGET_S), "13"),
    ],
)
def test_supervised_sanitizes_budget_and_heartbeat_flags(
    monkeypatch, tmp_path, budget_s, heartbeat_s, expected_budget, expected_hb
):
    fake_bin = tmp_path / "deadline"
    fake_bin.write_text("#!/bin/sh\nexit 0\n")
    fake_bin.chmod(0o755)
    monkeypatch.delenv("DEADLINE_NAME", raising=False)
    monkeypatch.setenv("DEADLINE_BIN", str(fake_bin))

    seen: dict[str, object] = {}

    class FakeChild:
        def wait(self):
            Path(seen["mark"]).touch()
            return 0

        def send_signal(self, _sg):
            pass

    def fake_popen(cmd, env, start_new_session):
        seen["cmd"] = cmd
        seen["mark"] = env[dw.ENV_MARK]
        return FakeChild()

    monkeypatch.setattr(dw.subprocess, "Popen", fake_popen)
    rc = dw.supervised("tool", "wait-test", budget_s, heartbeat_s, str(MODULE_PATH), [])
    assert rc == 0
    cmd = seen["cmd"]
    assert cmd[cmd.index("--budget") + 1] == expected_budget
    assert cmd[cmd.index("--heartbeat") + 1] == expected_hb
    assert not Path(seen["mark"]).parent.exists()


def test_supervised_in_non_main_thread_skips_signal_handlers(monkeypatch, tmp_path):
    fake_bin = tmp_path / "deadline"
    fake_bin.write_text("#!/bin/sh\nexit 0\n")
    fake_bin.chmod(0o755)
    monkeypatch.delenv("DEADLINE_NAME", raising=False)
    monkeypatch.setenv("DEADLINE_BIN", str(fake_bin))

    seen: dict[str, object] = {}
    errors: list[BaseException] = []

    class FakeChild:
        def wait(self):
            Path(seen["mark"]).touch()
            return 0

        def send_signal(self, _sg):
            pass

    def fake_popen(cmd, env, start_new_session):
        seen["mark"] = env[dw.ENV_MARK]
        return FakeChild()

    def fail_signal(*_args, **_kwargs):
        raise AssertionError("signal.signal must not be called outside main thread")

    monkeypatch.setattr(dw.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(dw.signal, "signal", fail_signal)

    def run():
        try:
            seen["rc"] = dw.supervised("tool", "wait-thread", 60, 30, str(MODULE_PATH), [])
        except BaseException as exc:  # noqa: BLE001 - capture any thread failure for assertion
            errors.append(exc)

    t = threading.Thread(target=run)
    t.start()
    t.join(timeout=10)
    assert not errors
    assert seen["rc"] == 0
    assert not Path(seen["mark"]).parent.exists()


def test_supervised_cleans_mark_dir_and_restores_signals_on_wait_exception(monkeypatch, tmp_path):
    fake_bin = tmp_path / "deadline"
    fake_bin.write_text("#!/bin/sh\nexit 0\n")
    fake_bin.chmod(0o755)
    monkeypatch.delenv("DEADLINE_NAME", raising=False)
    monkeypatch.setenv("DEADLINE_BIN", str(fake_bin))

    prev_handlers = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
    seen: dict[str, object] = {}

    class ExplodingChild:
        def wait(self):
            raise RuntimeError("wait boom")

        def send_signal(self, _sg):
            pass

    def fake_popen(cmd, env, start_new_session):
        seen["mark_dir"] = Path(env[dw.ENV_MARK]).parent
        assert seen["mark_dir"].exists()
        return ExplodingChild()

    monkeypatch.setattr(dw.subprocess, "Popen", fake_popen)
    with pytest.raises(RuntimeError, match="wait boom"):
        dw.supervised("tool", "wait-boom", 60, 30, str(MODULE_PATH), [])

    assert not seen["mark_dir"].exists()
    for s, handler in prev_handlers.items():
        assert signal.getsignal(s) == handler
