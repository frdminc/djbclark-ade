"""bin/load-watch install through bin/ade_sched.py (Linux systemd + Mac launchd templates)."""
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LW = ROOT / "bin" / "load-watch"
LABEL = "com.example.x"


def run(tmp_path, *args, path=None):
    env = dict(
        os.environ,
        LW_STATE_DIR=str(tmp_path / "state"),
        LW_REGISTRY=str(tmp_path / "ci-only.tsv"),
        ADE_SCHED_UNIT_DIR=str(tmp_path / "units"),
        ADE_SCHED_LAUNCH_AGENTS=str(tmp_path / "agents"),
        HOME=str(tmp_path / "home"),
    )
    if path is not None:
        env["PATH"] = path
    return subprocess.run(
        [sys.executable, str(LW), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )


def _stub_launchctl(tmp_path, *, enable_rc=0, enable_stderr="", bootstrap_rc=0, bootstrap_stderr="",
                    print_rc=0, print_stdout="", list_rc=0, list_stdout="PID\tStatus\tLabel\n"):
    """Install a recording `launchctl` stub in a private temp bin dir."""
    bin_dir = tmp_path / "stub-bin"
    bin_dir.mkdir(exist_ok=True)
    calls_file = tmp_path / "launchctl-calls.jsonl"
    cfg_file = tmp_path / "stub-launchctl.json"
    cfg_file.write_text(json.dumps({
        "enable": [enable_rc, "", enable_stderr],
        "bootstrap": [bootstrap_rc, "", bootstrap_stderr],
        "print": [print_rc, print_stdout, ""],
        "list": [list_rc, list_stdout, ""],
    }))
    impl = tmp_path / "stub-launchctl.py"
    impl.write_text(
        "import json, sys\n"
        f"cfg = json.loads(open({str(cfg_file)!r}).read())\n"
        f"with open({str(calls_file)!r}, 'a') as f:\n"
        "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "verb = sys.argv[1] if len(sys.argv) > 1 else ''\n"
        "rc, out, err = cfg.get(verb, [2, '', f'unexpected verb: {verb}'])\n"
        "sys.stdout.write(out)\n"
        "sys.stderr.write(err)\n"
        "raise SystemExit(rc)\n"
    )
    wrapper = bin_dir / "launchctl"
    wrapper.write_text(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(impl))} \"$@\"\n")
    wrapper.chmod(0o755)
    return bin_dir, calls_file


def _seed_guard_state(tmp_path, label, entry):
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    state = {"samples": [], "streak": 0, "cooldown": {}, "guard": {label: entry}}
    (state_dir / "state.json").write_text(json.dumps(state))
    return state


def _read_state(tmp_path):
    return json.loads((tmp_path / "state" / "state.json").read_text())


def _read_guard_events(tmp_path):
    path = tmp_path / "state" / "guard.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _read_calls(calls_file):
    if not calls_file.exists():
        return []
    return [json.loads(line) for line in calls_file.read_text().splitlines() if line.strip()]


def test_install_systemd_dry_run(tmp_path):
    r = run(tmp_path, "install", "--backend", "systemd", "--dry-run", "--ade", str(ROOT))
    assert r.returncode == 0, r.stderr
    assert "OnUnitActiveSec=20s" in r.stdout and "AccuracySec=1s" in r.stdout
    assert f"{ROOT}/bin/load-watch" in r.stdout and "__ADE__" not in r.stdout and "__HOME__" not in r.stdout
    assert not (tmp_path / "units").exists()


def test_install_launchd_dry_run_fills_paths(tmp_path):
    r = run(tmp_path, "install", "--backend", "launchd", "--dry-run", "--ade", str(ROOT))
    assert r.returncode == 0, r.stderr
    assert f"<string>{ROOT}/bin/load-watch</string>" in r.stdout
    assert f"{tmp_path}/home/.local/state/load-watch/launchd.out" in r.stdout


def test_install_cron_refused_69(tmp_path):
    r = run(tmp_path, "install", "--backend", "cron", "--dry-run", "--ade", str(ROOT))
    assert r.returncode == 69
    assert "systemd" in r.stderr and "Traceback" not in r.stderr


def test_guard_reset_without_launchctl(tmp_path):
    empty = tmp_path / "nobin"
    empty.mkdir()
    r = run(tmp_path, "guard", "reset", LABEL, path=str(empty))
    assert r.returncode == 69
    assert "the launchd job guard is macOS only" in r.stderr and "Traceback" not in r.stderr


def test_guard_reset_actual_reset_enables_and_bootstraps(tmp_path):
    uid = os.getuid()
    plist = tmp_path / "agents" / f"{LABEL}.plist"
    plist.parent.mkdir(parents=True)
    plist.write_text("<plist/>")
    _seed_guard_state(tmp_path, LABEL, {"state": "permanent", "rounds": [1.0], "plist": str(plist)})
    bin_dir, calls_file = _stub_launchctl(tmp_path)

    r = run(tmp_path, "guard", "reset", LABEL, path=str(bin_dir))

    assert r.returncode == 0, r.stderr
    assert r.stdout == f"reset {LABEL}\n"
    assert r.stderr == ""
    assert LABEL not in _read_state(tmp_path)["guard"]
    assert _read_calls(calls_file) == [
        ["enable", f"gui/{uid}/{LABEL}"],
        ["bootstrap", f"gui/{uid}", str(plist)],
    ]
    events = _read_guard_events(tmp_path)
    assert [(e["label"], e["event"], e["detail"]) for e in events] == [
        (LABEL, "reset", f"by hand; loaded from {plist}"),
    ]


@pytest.mark.parametrize("with_plist", [True, False], ids=["with-plist", "without-plist"])
def test_guard_reset_enable_failure_reports_failure_and_keeps_state(tmp_path, with_plist):
    uid = os.getuid()
    entry = {"state": "permanent", "rounds": [1.0]}
    if with_plist:
        plist = tmp_path / "agents" / f"{LABEL}.plist"
        plist.parent.mkdir(parents=True)
        plist.write_text("<plist/>")
        entry["plist"] = str(plist)
    seeded = _seed_guard_state(tmp_path, LABEL, entry)
    bin_dir, calls_file = _stub_launchctl(tmp_path, enable_rc=1, enable_stderr="Could not enable service")

    r = run(tmp_path, "guard", "reset", LABEL, path=str(bin_dir))

    assert r.returncode == 1
    assert r.stdout == ""
    assert "`launchctl enable` exited 1 (Could not enable service)" in r.stderr
    assert "its guard state is kept" in r.stderr
    assert "Traceback" not in r.stderr
    assert _read_state(tmp_path) == seeded
    calls = _read_calls(calls_file)
    enable_call = ["enable", f"gui/{uid}/{LABEL}"]
    assert enable_call in calls
    # Distinguish a requested enable that failed from an actual reset event.
    events = _read_guard_events(tmp_path)
    assert len(events) == 1
    assert events[0]["label"] == LABEL
    assert events[0]["event"] == "reset-failed"
    assert "`launchctl enable` exited 1 (Could not enable service)" in events[0]["detail"]


@pytest.mark.xfail(
    strict=True,
    reason="queue 137: cmd_guard reports exit 0, clears guard state, and logs event='reset' when no plist exists",
)
@pytest.mark.parametrize("plist_mode", ["none", "stale"])
def test_guard_reset_missing_plist_does_not_report_success(tmp_path, plist_mode):
    entry = {"state": "permanent", "rounds": [1.0]}
    if plist_mode == "stale":
        entry["plist"] = str(tmp_path / "agents" / "missing.plist")
    seeded = _seed_guard_state(tmp_path, LABEL, entry)
    bin_dir, calls_file = _stub_launchctl(tmp_path)

    r = run(tmp_path, "guard", "reset", LABEL, path=str(bin_dir))

    assert all(call[0] != "bootstrap" for call in _read_calls(calls_file))
    assert r.returncode != 0
    assert f"reset {LABEL}" not in r.stdout
    assert _read_state(tmp_path) == seeded
    assert all(e["event"] != "reset" for e in _read_guard_events(tmp_path))
