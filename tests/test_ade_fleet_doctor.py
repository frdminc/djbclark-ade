"""Fleet doctor probes use fixtures and never reach a live service."""
from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

import ade_fleet_config as cfg
import ade_fleet_doctor as doctor
import ade_fleet_state as state
import ade_selfeval as selfeval
import load_watch_fleet as sampler


NOW = 1_800_000_000


def beacon(host, age=0, providers=doctor.CORE_PROVIDERS):
    return {"host": host, "ts": datetime.fromtimestamp(NOW - age, timezone.utc).isoformat(),
            "providers_available": sorted(providers)}


@pytest.fixture
def config():
    class Config:
        nats_prefix = "ade.fleet.v1"
        beacon_stale_seconds = 90
        beacon_future_skew_seconds = 10

        def host_by_name(self, name):
            return cfg.HostConfig(name, "srv_test", "linux", "x86_64", eligible_workers=True)

    return Config()


def test_beacons_local_and_remote_catalog(monkeypatch, tmp_path, config):
    for key in ("ADE_COORD_CONFIG", "ADE_COORD_ENROLLMENT_MARKER", "ADE_FLEET_COORD_SOCK"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(doctor, "check_secrets", lambda *_: None)
    monkeypatch.setattr(doctor, "check_checkout", lambda *_: None)
    monkeypatch.setattr(doctor, "check_sampler", lambda *_: None)
    monkeypatch.setattr(state, "read_local_beacon", lambda **_: beacon("local", providers={"codex"}))
    monkeypatch.setattr(state.CoordFleetClient, "list_beacons",
                        lambda *_, **__: ({"mac": beacon("mac", 91), "local": beacon("local", -11)}, None))
    found, _, _ = doctor.scan(config, ["mac", "local"], "local", tmp_path, NOW)
    keys = {item.cause for item in found}
    assert {"fleet.no_beacon.mac", "fleet.no_beacon.local", "fleet.provider_parity.local",
            "fleet.coord_unenrolled.local", "fleet.coord_sock_absent.local"} <= keys
    assert "fleet.local_beacon_stale.local" not in keys
    assert all(not key.endswith(".mac") for key in keys - {"fleet.no_beacon.mac"})


def test_unreachable_nats_is_not_remote_no_beacon(monkeypatch, tmp_path, config):
    monkeypatch.setattr(state.CoordFleetClient, "list_beacons", lambda *_, **__: (None, "offline"))
    found, _, observed = doctor.scan(config, ["mac"], "linux", tmp_path, NOW)
    assert [item.cause for item in found] == ["fleet.nats_unobserved.mac"]
    assert not observed


def test_local_socket_checks_daemon_and_enrollment(monkeypatch, tmp_path, config):
    monkeypatch.setattr(doctor, "check_secrets", lambda *_: None)
    monkeypatch.setattr(doctor, "check_checkout", lambda *_: None)
    monkeypatch.setattr(doctor, "check_sampler", lambda *_: None)
    monkeypatch.setattr(state, "read_local_beacon", lambda **_: beacon("local", 100))
    monkeypatch.setattr(state.CoordFleetClient, "list_beacons", lambda *_, **__: ({}, None))
    for key in ("ADE_COORD_CONFIG", "ADE_COORD_ENROLLMENT_MARKER", "ADE_FLEET_COORD_SOCK"):
        monkeypatch.delenv(key, raising=False)
    directory = tmp_path / ".local/state/ade-coord"
    directory.mkdir(parents=True)
    (directory / "enrollment.json").write_text(json.dumps({"config": str(tmp_path / "cfg.json")}))
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(directory / "coord.sock"))
        monkeypatch.setattr(state.CoordFleetClient, "daemon_available", lambda _: False)
        found, _, _ = doctor.scan(config, ["local"], "local", tmp_path, NOW)
        keys = {item.cause for item in found}
        assert "fleet.coord_daemon_unresponsive.local" in keys
        assert "fleet.local_beacon_stale.local" in keys
        assert "fleet.coord_sock_absent.local" not in keys
        assert "fleet.coord_unenrolled.local" not in keys


def test_secrets_only_check_machine_exit_codes(monkeypatch):
    commands = []

    def run(argv, **kwargs):
        commands.append((argv, kwargs))
        if argv[1] == "--version":
            return subprocess.CompletedProcess(argv, 0, "sudo-secretspec 0.21.1-sudo.5")
        return subprocess.CompletedProcess(argv, 3 if "ADE_NATS_TOKEN" in argv and "--machine" not in argv else 0)

    monkeypatch.setattr(doctor, "credential_boundary", lambda _: "/pinned")
    monkeypatch.setattr(doctor, "latest_release", lambda: doctor.version("v0.21.1-sudo.17"))
    monkeypatch.setattr(doctor, "run", run)
    found = []
    doctor.check_secrets(lambda *args: found.append(args), {"secretspec_pool": "fleet"})
    assert [row[0] for row in found] == ["secretspec_old", "ade_nats_token_unavailable"]
    assert all(kwargs["discard"] and argv[1:3] == ["--pool", "fleet"] for argv, kwargs in commands[1:])
    assert sum("--machine" in argv for argv, _ in commands) == 2


@pytest.mark.parametrize("dirty,counts,fix_class", [(0, "0 8", "auto"), (2, "0 8", "operator"),
                                                    (0, "1 8", "operator")])
def test_checkout_detects_dirty_diverged_and_missing_commits(monkeypatch, tmp_path, dirty, counts, fix_class):
    revision = "a" * 40
    origin = "https://github.com/frdminc/djbclark-ade.git"

    def git(_repo, *args, **_):
        replies = {"ls-remote": (0, f"{revision}\trefs/heads/master\n"), "rev-list": (0, counts),
                   "merge-base": (int(doctor.REQUIRED_COMMITS[1420] in args), "")}
        rc, output = replies[args[0]]
        return subprocess.CompletedProcess(args, rc, output)

    monkeypatch.setattr(doctor, "checkout_snapshot", lambda _: ("master", origin, dirty, False))
    monkeypatch.setattr(doctor.ade_claims, "list_claims", lambda **_: [])
    monkeypatch.setattr(doctor, "git", git)
    found = {}
    repairs = []

    def add(key, category, detail, step, magnitude=1):
        item = doctor.Finding(key, "warning", category, detail, step, magnitude)
        found[key] = item
        return item

    doctor.check_checkout(add, repairs, tmp_path)
    assert found["checkout_behind"].fix_class == fix_class
    assert ("checkout_dirty" in found) == bool(dirty)
    assert "checkout_missing_1420" in found
    assert bool(repairs) == (fix_class == "auto")


def test_fast_forward_rechecks_dirty_tree_before_merge(monkeypatch, tmp_path):
    origin = "https://github.com/frdminc/djbclark-ade.git"
    snapshots = iter([("master", origin, 0, False), ("master", origin, 1, False)])
    monkeypatch.setattr(doctor, "checkout_snapshot", lambda _: next(snapshots))
    monkeypatch.setattr(doctor.ade_claims, "list_claims", lambda **_: [])
    operations = []

    def git(_, *argv, **kwargs):
        operations.append(argv[0])
        return subprocess.CompletedProcess(argv, 1 if argv[0] == "cat-file" else 0, "")

    monkeypatch.setattr(doctor, "git", git)
    assert not doctor.fast_forward(tmp_path, "a" * 40)
    assert operations == ["cat-file", "fetch"]


@pytest.mark.parametrize("status,expected", [("0", True), ("1", False)])
def test_launchd_last_exit_requires_recent_beacon(monkeypatch, status, expected):
    monkeypatch.setattr(doctor, "run",
                        lambda argv, **_: subprocess.CompletedProcess(argv, 0, f"last exit code = {status}"))
    assert doctor.sampler_state(True, True) == ("active", expected)
    assert doctor.sampler_state(True, False) == ("active", False)


def test_systemd_recent_success(monkeypatch):
    monkeypatch.setattr(doctor.time, "monotonic", lambda: 100.0)
    service = {"Result": "success", "ExecMainCode": "1", "ExecMainStatus": "0",
               "ExecMainExitTimestampMonotonic": "95000000"}
    monkeypatch.setattr(doctor, "systemd_properties",
                        lambda unit, *keys: {"ActiveState": "active"} if unit.endswith(".timer") else service)
    assert doctor.sampler_state(False, True) == ("active", True)
    service["ExecMainExitTimestampMonotonic"] = "1000000"
    assert doctor.sampler_state(False, True) == ("active", False)


def test_only_auto_repairs_run_and_notices_dedupe(monkeypatch, tmp_path, config):
    auto = doctor.Finding("fleet.checkout_behind.local", "warning", "auto", "behind", "fast-forward")
    operator = doctor.Finding("fleet.secretspec_old.local", "warning", "operator", "old", "upgrade")
    executed, notified = [], []
    findings = [auto, operator]

    def scan(*_):
        return list(findings), [doctor.Repair(item.cause, lambda item=item: fix(item))
                                for item in findings], {("local", "local")}

    def fix(item):
        executed.append(item)
        findings.remove(item)
        return True

    monkeypatch.setattr(doctor, "scan", scan)
    monkeypatch.setattr(doctor, "notify", lambda item: notified.append(item) or True)
    monkeypatch.setattr(doctor.time, "time", lambda: NOW)
    path = tmp_path / doctor.FLEET_STATE_FILE
    path.parent.mkdir(parents=True)
    read = argparse.Namespace(fix=False, notify=False)
    assert doctor.process(read, config, ["local"], "local", tmp_path)[0] == findings
    assert not path.exists()
    apply = argparse.Namespace(fix=True, notify=True)
    doctor.process(apply, config, ["local"], "local", tmp_path)
    doctor.process(apply, config, ["local"], "local", tmp_path)
    assert executed == [auto]
    assert notified == [operator]


def test_growing_or_recovered_cause_and_escalation():
    key = "fleet.checkout_behind.local"
    item = doctor.Finding(key, "warning", "auto", "behind", "fast-forward", 8)
    prior = {key: {"first_seen": NOW - 90000, "last_seen": NOW - 900,
                   "notified_at": NOW - 90000, "notified_magnitude": 1}}
    scope = {("local", "checkout_remote")}
    current, notices = doctor.record_causes(prior, [item], scope, NOW)
    assert notices == [item]
    evidence = selfeval.detect_fleet_drift_repeat(selfeval.Records(fleet_drift=current), NOW)
    assert len(evidence) == 1
    state_file = selfeval.empty_state()
    assert len(selfeval.apply_evidence(state_file, evidence, NOW)) == 1
    assert not selfeval.apply_evidence(state_file, evidence, NOW + 900)
    assert doctor.record_causes(current, [], scope, NOW + 900) == ({}, [])
    assert not selfeval.detect_fleet_drift_repeat(selfeval.Records(fleet_drift=current), NOW + 3600)


def test_sampler_missing_socket_throttle(monkeypatch, tmp_path):
    monkeypatch.setattr(sampler, "publish_beacon_via_coord_sock", lambda *_, **__: (False, "coord_sock_absent"))
    log, sampler_state = [], {}
    for now, expected in [(100, False), (120, True), (3719, True), (3720, True)]:
        sampler.write_and_publish_beacon(tmp_path, beacon("mac"), enrolled_expected=expected,
                                         log_fn=log.append, state=sampler_state, now_ts=now)
    assert len(log) == 2


def test_catalog_schedule_renders_for_both_backends(tmp_path):
    catalog = tomllib.loads((ROOT / "config/ade.toml").read_text())
    row = next(item for item in catalog["install"]["jobs"] if item["name"] == "ade-fleet-doctor")
    assert row["chosen"] is True  # operator approval 2026-12-18
    job = doctor.ade_sched.Job.from_plist(ROOT / row["plist"], ade=str(ROOT),
                                         subst={"__STATE__": str(tmp_path)})
    assert job.interval == 900
    assert job.argv[-4:] == ("doctor", "--all", "--fix", "--notify")
    files, _ = doctor.ade_sched.render_systemd(job, 255)
    assert "OnUnitActiveSec=900s" in files[doctor.LABEL.replace("load-watch", "ade-fleet-doctor") + ".timer"]
    assert "<integer>900</integer>" in doctor.ade_sched.render_launchd(job)


@pytest.mark.parametrize("route", ["watcher", "send-failed", "shim-missing"])
def test_notify_prefers_guarded_watcher_and_falls_back(monkeypatch, tmp_path, route):
    item = doctor.Finding("fleet.coord_unenrolled.mac", "warning", "operator", "missing", "enroll")
    monkeypatch.setattr(doctor.notifications, "watcher_target", lambda *_: ("watcher", ["--host", "test"]))
    monkeypatch.setattr(doctor.notifications, "watcher_live", lambda *_: True)
    if route == "shim-missing":
        monkeypatch.setattr(doctor.notifications, "GUARD_SHIM", tmp_path / "paseo")
    guard = str(doctor.notifications.GUARD_SHIM)
    called = []

    def run(argv, **kwargs):
        called.append(argv)
        return subprocess.CompletedProcess(argv, int(route == "send-failed" and argv[0] == guard), "")

    monkeypatch.setattr(doctor, "run", run)
    assert doctor.notify(item)
    expected_routes = {
        "watcher": [guard],
        "send-failed": [guard, "hermes-ping"],
        "shim-missing": ["hermes-ping"],
    }
    assert [argv[0] for argv in called] == expected_routes[route]
    if route != "shim-missing":
        assert called[0][1:-1] == [
            "send", "--json", "--no-wait", "--behavior", "queue", "--host", "test", "--", "watcher",
        ]
    assert all(item.issue in argv[-1] for argv in called)


def test_launchd_bootout_is_operator_only(monkeypatch, tmp_path):
    monkeypatch.setattr(doctor, "sampler_state", lambda *_: ("inactive", False))
    findings = []
    repairs = []
    doctor.check_sampler(lambda *row: findings.append(row), repairs, tmp_path, True, False)
    assert findings[0][:2] == ("load_watch_unloaded", "operator")
    assert not repairs


@pytest.fixture
def systemd_render(monkeypatch, tmp_path):
    units = {f"{doctor.LABEL}.{suffix}": tmp_path / f"{doctor.LABEL}.{suffix}"
             for suffix in ("timer", "service")}
    for path in units.values():
        path.write_text("own bytes")
    monkeypatch.setattr(doctor, "promotable", lambda *_: True)
    monkeypatch.setattr(doctor, "checkout_snapshot", lambda *_: None)
    monkeypatch.setattr(doctor.ade_sched.Job, "from_plist", lambda *_, **__: None)
    monkeypatch.setattr(doctor.ade_sched, "render",
                        lambda *_: argparse.Namespace(files=dict.fromkeys(units.values(), "own bytes")))
    return units


@pytest.mark.parametrize(("overrides", "safe"), [
    ({}, True), ({"UnitFileState": "enabled-runtime"}, True),
    ({"UnitFileState": "disabled"}, False), ({"UnitFileState": "masked"}, False),
    ({"UnitFileState": ""}, False), ({"ActiveState": "active"}, False),
    ({"ActiveEnterTimestampMonotonic": "5000000"}, False),
    ({"DropInPaths": "/foreign.conf"}, False), ({"NeedDaemonReload": "yes"}, False),
    ({"FragmentPath": "/foreign.timer"}, False),
])
def test_systemd_sampler_repair_is_guarded(monkeypatch, tmp_path, systemd_render, overrides, safe):
    def properties(unit, *keys):
        result = {"FragmentPath": str(systemd_render[unit]), "DropInPaths": "",
                  "NeedDaemonReload": "no", "ActiveState": "inactive", "UnitFileState": "enabled",
                  "ActiveEnterTimestampMonotonic": "0"}
        if unit.endswith(".timer"):
            result.update(overrides)
        return result

    monkeypatch.setattr(doctor, "systemd_properties", properties)
    start = doctor.sampler_start_argv(tmp_path, False)
    assert start == (["systemctl", "--user", "--job-mode=fail", "start", f"{doctor.LABEL}.timer"] if safe else None)
    if safe:
        installed = systemd_render[f"{doctor.LABEL}.timer"]
        installed.write_text("foreign bytes")
        assert doctor.sampler_start_argv(tmp_path, False) is None
        installed.write_text("own bytes")
        installed.chmod(0o666)
        assert doctor.sampler_start_argv(tmp_path, False) is None


def test_fast_forward_refuses_claim_under_another_spelling(monkeypatch, tmp_path):
    repo = tmp_path / "canonical"
    repo.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(repo, target_is_directory=True)
    monkeypatch.setattr(doctor, "checkout_snapshot", lambda _: (
        "master", "https://github.com/frdminc/djbclark-ade.git", 0, False,
    ))
    monkeypatch.setattr(doctor.ade_claims, "list_claims", lambda **_: [{"path": str(alias), "state": "active"}])
    monkeypatch.setattr(doctor.ade_claims, "claim_state_active", lambda _: True)
    monkeypatch.setattr(doctor, "git", lambda *_: pytest.fail("claimed checkout must never reach Git repair"))
    assert not doctor.promotable(repo, doctor.checkout_snapshot(repo))
    assert not doctor.fast_forward(repo, "a" * 40)


def test_git_probe_ignores_repo_overrides(monkeypatch, tmp_path):
    monkeypatch.setenv("GIT_DIR", "/foreign")
    monkeypatch.setenv("GIT_WORK_TREE", "/foreign-tree")
    def run(argv, *, env, **kwargs):
        assert argv[:4] == ["git", "--no-optional-locks", "-C", str(tmp_path)]
        assert "GIT_DIR" not in env and "GIT_WORK_TREE" not in env
        assert env["GIT_TERMINAL_PROMPT"] == "0"

    monkeypatch.setattr(doctor, "run", run)
    doctor.git(tmp_path, "status")
