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
    for key in ("ADE_COORD_CONFIG", "ADE_COORD_ENROLLMENT_MARKER", "ADE_FLEET_COORD_SOCK", "PASEO_HOME"):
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
    for key in ("ADE_COORD_CONFIG", "ADE_COORD_ENROLLMENT_MARKER", "ADE_FLEET_COORD_SOCK", "PASEO_HOME"):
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


def test_run_distinguishes_timeout_from_oserror(monkeypatch):
    def raise_timeout(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    monkeypatch.setattr(doctor.subprocess, "run", raise_timeout)
    assert doctor.run(["probe"]).returncode == doctor.TIMEOUT_RC == 124

    def raise_oserror(argv, **kwargs):
        raise OSError("missing")

    monkeypatch.setattr(doctor.subprocess, "run", raise_oserror)
    assert doctor.run(["probe"]).returncode == 125


@pytest.mark.parametrize("target", ["version", "machine", "presence"])
def test_secrets_transient_timeout_recovers_on_retry(monkeypatch, target):
    calls = []
    seen_target = False

    def fake_run(argv, **kwargs):
        nonlocal seen_target
        calls.append((argv, kwargs))
        is_target = (
            (target == "version" and argv[1] == "--version")
            or (target == "machine" and "ADE_NATS_URL" in argv and "--machine" in argv)
            or (target == "presence" and "ADE_NATS_URL" in argv and "--machine" not in argv)
        )
        if is_target and not seen_target:
            seen_target = True
            return subprocess.CompletedProcess(argv, doctor.TIMEOUT_RC, "")
        if argv[1] == "--version":
            return subprocess.CompletedProcess(argv, 0, "sudo-secretspec 0.21.1-sudo.17")
        return subprocess.CompletedProcess(argv, 0, "")

    monkeypatch.setattr(doctor, "credential_boundary", lambda _: "/pinned")
    monkeypatch.setattr(doctor, "latest_release", lambda: doctor.version("v0.21.1-sudo.17"))
    monkeypatch.setattr(doctor, "run", fake_run)
    found = []
    doctor.check_secrets(lambda *args: found.append(args), {"secretspec_pool": "fleet"})
    assert found == []
    assert len(calls) == 6
    retried = [
        (argv, kwargs) for argv, kwargs in calls
        if kwargs.get("timeout") == doctor.SECRETSPEC_RETRY_TIMEOUT_S
    ]
    assert len(retried) == 1
    retry_argv, retry_kwargs = retried[0]
    if target == "version":
        assert retry_argv == ["/pinned", "--version"]
        assert retry_kwargs["discard"] is False
    else:
        assert retry_kwargs["discard"] is True
        assert retry_kwargs["cwd"] == "/"
        assert retry_kwargs["env"] == {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin"}
        assert ("--machine" in retry_argv) == (target == "machine")


def test_secrets_persistent_key_timeout_reports_timeout_only(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        if argv[1] == "--version":
            return subprocess.CompletedProcess(argv, 0, "sudo-secretspec 0.21.1-sudo.17")
        if "ADE_NATS_URL" in argv and "--machine" in argv:
            return subprocess.CompletedProcess(argv, doctor.TIMEOUT_RC, "")
        return subprocess.CompletedProcess(argv, 0, "")

    monkeypatch.setattr(doctor, "credential_boundary", lambda _: "/pinned")
    monkeypatch.setattr(doctor, "latest_release", lambda: doctor.version("v0.21.1-sudo.17"))
    monkeypatch.setattr(doctor, "run", fake_run)
    found = []
    doctor.check_secrets(lambda *args: found.append(args), {"secretspec_pool": "fleet"})
    assert len(found) == 1
    kind, fix_class, detail, _step, magnitude = found[0]
    assert kind == "secretspec_check_timeout"
    assert fix_class == "operator"
    assert "ADE_NATS_URL" in detail
    assert f"exit {doctor.TIMEOUT_RC}" in detail
    assert magnitude == 1
    assert sum("ADE_NATS_URL" in argv and "--machine" in argv for argv, _ in calls) == 2
    assert not any("ADE_NATS_URL" in argv and "--machine" not in argv for argv, _ in calls)


def test_secrets_persistent_version_and_key_timeout_combined(monkeypatch):
    def fake_run(argv, **kwargs):
        if argv[1] == "--version":
            return subprocess.CompletedProcess(argv, doctor.TIMEOUT_RC, "")
        if "ADE_NATS_TOKEN" in argv and "--machine" not in argv:
            return subprocess.CompletedProcess(argv, doctor.TIMEOUT_RC, "")
        return subprocess.CompletedProcess(argv, 0, "")

    monkeypatch.setattr(doctor, "credential_boundary", lambda _: "/pinned")
    monkeypatch.setattr(doctor, "latest_release", lambda: doctor.version("v0.21.1-sudo.17"))
    monkeypatch.setattr(doctor, "run", fake_run)
    found = []
    doctor.check_secrets(lambda *args: found.append(args), {})
    assert len(found) == 1
    kind, fix_class, detail, _step, magnitude = found[0]
    assert kind == "secretspec_check_timeout"
    assert fix_class == "operator"
    assert "--version, ADE_NATS_TOKEN" in detail
    assert magnitude == 2


def test_secrets_persistent_version_timeout_kept_when_pool_invalid(monkeypatch):
    def fake_run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, doctor.TIMEOUT_RC, "")

    monkeypatch.setattr(doctor, "credential_boundary", lambda _: "/pinned")
    monkeypatch.setattr(doctor, "latest_release", lambda: doctor.version("v0.21.1-sudo.17"))
    monkeypatch.setattr(doctor, "run", fake_run)
    found = []
    doctor.check_secrets(lambda *args: found.append(args), {"secretspec_pool": "bad pool"})
    assert [row[0] for row in found] == ["secretspec_check_timeout", "secretspec_pool_invalid"]


@pytest.mark.parametrize("code", [125, 2])
def test_secrets_non_timeout_machine_failure_not_retried(monkeypatch, code):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        if argv[1] == "--version":
            return subprocess.CompletedProcess(argv, 0, "sudo-secretspec 0.21.1-sudo.17")
        if "ADE_NATS_URL" in argv and "--machine" in argv:
            return subprocess.CompletedProcess(argv, code, "")
        return subprocess.CompletedProcess(argv, 0, "")

    monkeypatch.setattr(doctor, "credential_boundary", lambda _: "/pinned")
    monkeypatch.setattr(doctor, "latest_release", lambda: doctor.version("v0.21.1-sudo.17"))
    monkeypatch.setattr(doctor, "run", fake_run)
    found = []
    doctor.check_secrets(lambda *args: found.append(args), {"secretspec_pool": "fleet"})
    assert [row[0] for row in found] == ["secretspec_machine_unverified", "ade_nats_url_unavailable"]
    assert f"exit {code}" in found[1][2]
    assert sum("ADE_NATS_URL" in argv for argv, _ in calls) == 1
    assert not any("timeout" in kwargs for _, kwargs in calls)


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


@pytest.mark.parametrize("service_stdout", [
    "ActiveState=activating\nSubState=start\nResult=success\nExecMainCode=0\nExecMainStatus=0\n"
    "ExecMainExitTimestampMonotonic=0\n",
    "ActiveState=activating\nSubState=start-pre\nResult=success\nExecMainCode=0\nExecMainStatus=0\n"
    "ExecMainExitTimestampMonotonic=0\n",
    "ActiveState=inactive\nSubState=start\nResult=success\nExecMainCode=0\nExecMainStatus=0\n"
    "ExecMainExitTimestampMonotonic=0\n",
])
def test_systemd_activating_mid_run_healthy_with_fresh_beacon(monkeypatch, service_stdout):
    monkeypatch.setattr(doctor.time, "monotonic", lambda: 100.0)

    def fake_run(argv, **kwargs):
        assert argv[:4] == ["systemctl", "--user", "show", "--all"]
        assert isinstance(kwargs.get("env"), dict)
        assert not kwargs.get("shell")
        unit = argv[4]
        if unit.endswith(".timer"):
            return subprocess.CompletedProcess(argv, 0, "LoadState=loaded\nActiveState=active\n")
        return subprocess.CompletedProcess(argv, 0, service_stdout)

    monkeypatch.setattr(doctor.subprocess, "run", fake_run)
    assert doctor.sampler_state(False, True) == ("active", True)
    assert doctor.sampler_state(False, False) == ("active", False)


@pytest.mark.parametrize("service_stdout", [
    "ActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainCode=1\nExecMainStatus=1\n"
    "ExecMainExitTimestampMonotonic=95000000\n",
    "ActiveState=inactive\nSubState=dead\nResult=timeout\nExecMainCode=1\nExecMainStatus=0\n"
    "ExecMainExitTimestampMonotonic=95000000\n",
    "ActiveState=inactive\nSubState=dead\nResult=success\nExecMainCode=1\nExecMainStatus=2\n"
    "ExecMainExitTimestampMonotonic=95000000\n",
    "ActiveState=failed\nSubState=failed\nResult=success\nExecMainCode=1\nExecMainStatus=0\n"
    "ExecMainExitTimestampMonotonic=95000000\n",
    "ActiveState=activating\nSubState=start\nResult=exit-code\nExecMainCode=1\nExecMainStatus=1\n"
    "ExecMainExitTimestampMonotonic=0\n",
])
def test_systemd_real_failure_still_alerts(monkeypatch, tmp_path, service_stdout):
    monkeypatch.setattr(doctor.time, "monotonic", lambda: 100.0)

    def fake_run(argv, **kwargs):
        unit = argv[4]
        if unit.endswith(".timer"):
            return subprocess.CompletedProcess(argv, 0, "LoadState=loaded\nActiveState=active\n")
        return subprocess.CompletedProcess(argv, 0, service_stdout)

    monkeypatch.setattr(doctor.subprocess, "run", fake_run)
    assert doctor.sampler_state(False, True) == ("active", False)
    findings, repairs = [], []
    doctor.check_sampler(lambda *row: findings.append(row), repairs, tmp_path, False, True)
    assert [row[0] for row in findings] == ["load_watch_unsuccessful"]
    assert not repairs


def test_systemd_stale_beacon_still_alerts_even_when_service_healthy(monkeypatch, tmp_path):
    monkeypatch.setattr(doctor.time, "monotonic", lambda: 100.0)

    def fake_run(argv, **kwargs):
        unit = argv[4]
        if unit.endswith(".timer"):
            return subprocess.CompletedProcess(argv, 0, "LoadState=loaded\nActiveState=active\n")
        return subprocess.CompletedProcess(
            argv, 0,
            "ActiveState=inactive\nSubState=dead\nResult=success\nExecMainCode=1\nExecMainStatus=0\n"
            "ExecMainExitTimestampMonotonic=95000000\n",
        )

    monkeypatch.setattr(doctor.subprocess, "run", fake_run)
    assert doctor.sampler_state(False, False) == ("active", False)
    findings, repairs = [], []
    doctor.check_sampler(lambda *row: findings.append(row), repairs, tmp_path, False, False)
    assert [row[0] for row in findings] == ["load_watch_unsuccessful"]


def test_systemd_user_env_repairs_only_missing_or_broken_values(monkeypatch, tmp_path):
    run_user = tmp_path / "run_user"
    uid = 4242
    user_rt = run_user / str(uid)
    user_rt.mkdir(parents=True)
    custom_rt = tmp_path / "custom_rt"
    custom_rt.mkdir()
    not_a_dir = tmp_path / "regular_file"
    not_a_dir.write_text("x")

    with (
        socket.socket(socket.AF_UNIX) as user_bus_sock,
        socket.socket(socket.AF_UNIX) as custom_bus_sock,
        socket.socket(socket.AF_UNIX) as agent_bus_sock,
    ):
        user_bus = user_rt / "bus"
        custom_bus = custom_rt / "bus"
        agent_bus = tmp_path / "agent-bus"
        user_bus_sock.bind(str(user_bus))
        custom_bus_sock.bind(str(custom_bus))
        agent_bus_sock.bind(str(agent_bus))

        # 1. Unset XDG_RUNTIME_DIR + foreign agent session bus -> repairs both to user runtime dir / bus.
        repaired = doctor.systemd_user_env(
            {"PATH": "/usr/bin", "DBUS_SESSION_BUS_ADDRESS": f"unix:path={agent_bus}"},
            uid=uid, run_user_dir=run_user,
        )
        assert repaired["XDG_RUNTIME_DIR"] == str(user_rt)
        assert repaired["DBUS_SESSION_BUS_ADDRESS"] == f"unix:path={user_bus}"

        # 2. Non-directory XDG_RUNTIME_DIR (missing path or regular file) -> repaired.
        for bad_xdg in (str(tmp_path / "missing"), str(not_a_dir), "relative/path"):
            fixed = doctor.systemd_user_env({"XDG_RUNTIME_DIR": bad_xdg}, uid=uid, run_user_dir=run_user)
            assert fixed["XDG_RUNTIME_DIR"] == str(user_rt)
            assert fixed["DBUS_SESSION_BUS_ADDRESS"] == f"unix:path={user_bus}"

        # 3. Working environment (valid dir + existing socket, with optional D-Bus params) -> never overridden.
        working = {
            "XDG_RUNTIME_DIR": str(custom_rt),
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={custom_bus},guid=abc123",
        }
        assert doctor.systemd_user_env(working, uid=uid, run_user_dir=run_user) == working

        # 4. Valid XDG_RUNTIME_DIR + missing/broken DBUS socket -> keeps XDG_RUNTIME_DIR, repairs DBUS.
        for bad_dbus in ("", f"unix:path={tmp_path / 'gone'}", f"unix:path={not_a_dir}"):
            partial = {"XDG_RUNTIME_DIR": str(custom_rt)}
            if bad_dbus:
                partial["DBUS_SESSION_BUS_ADDRESS"] = bad_dbus
            fixed = doctor.systemd_user_env(partial, uid=uid, run_user_dir=run_user)
            assert fixed["XDG_RUNTIME_DIR"] == str(custom_rt)
            assert fixed["DBUS_SESSION_BUS_ADDRESS"] == f"unix:path={user_bus}"

    # 5. When /run/user/<uid>/bus does not exist, XDG_RUNTIME_DIR still defaults but DBUS is not fabricated.
    no_bus = doctor.systemd_user_env({}, uid=9999, run_user_dir=run_user)
    assert no_bus["XDG_RUNTIME_DIR"] == str(run_user / "9999")
    assert "DBUS_SESSION_BUS_ADDRESS" not in no_bus


def test_systemd_properties_passes_repaired_env_dict_without_shell(monkeypatch, tmp_path):
    seen = []

    def fake_run(argv, **kwargs):
        seen.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, "LoadState=loaded\nActiveState=active\n")

    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    monkeypatch.setattr(doctor.os, "getuid", lambda: 12345)
    monkeypatch.setattr(doctor.subprocess, "run", fake_run)
    props = doctor.systemd_properties(f"{doctor.LABEL}.timer", "LoadState", "ActiveState")
    assert props == {"LoadState": "loaded", "ActiveState": "active"}
    assert len(seen) == 1
    argv, kwargs = seen[0]
    assert argv[:4] == ["systemctl", "--user", "show", "--all"]
    assert isinstance(kwargs["env"], dict)
    assert kwargs["env"]["XDG_RUNTIME_DIR"] == "/run/user/12345"
    assert not kwargs.get("shell")

    # start_sampler also passes the repaired env dict to systemctl --user start.
    from contextlib import nullcontext

    monkeypatch.setattr(doctor.ade_sched, "writer_lock", lambda *_: nullcontext())
    monkeypatch.setattr(doctor, "sampler_start_argv",
                        lambda *_: ["systemctl", "--user", "--job-mode=fail", "start", f"{doctor.LABEL}.timer"])
    assert doctor.start_sampler(tmp_path, False) is True
    assert len(seen) == 2
    start_argv, start_kwargs = seen[1]
    assert start_argv[:3] == ["systemctl", "--user", "--job-mode=fail"]
    assert isinstance(start_kwargs["env"], dict)
    assert start_kwargs["env"]["XDG_RUNTIME_DIR"] == "/run/user/12345"
    assert not start_kwargs.get("shell")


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


def test_unexpected_exception_is_exit_2(monkeypatch, capsys):
    def boom(**_kwargs):
        raise RuntimeError("doctor boom\nsecond line")

    monkeypatch.setattr(doctor.fleet, "load_fleet_config", boom)
    args = argparse.Namespace(overlay=None, json=False, fix=False, notify=False, all=False, host=None)
    assert doctor.command(args) == 2
    err = capsys.readouterr().err
    assert err == "ade-fleet doctor: runtime error: RuntimeError: doctor boom second line\n"
    assert "Traceback" not in err


def test_value_error_stays_the_handled_doctor_error(monkeypatch, capsys):
    def boom(**_kwargs):
        raise ValueError("bad host")

    monkeypatch.setattr(doctor.fleet, "load_fleet_config", boom)
    assert doctor.command(argparse.Namespace(overlay=None)) == 2
    assert capsys.readouterr().err == "ade-fleet doctor: bad host\n"


def test_doctor_lazy_import_failure_is_exit_2(monkeypatch, capsys):
    import builtins
    import importlib.util
    from importlib.machinery import SourceFileLoader

    loader = SourceFileLoader("ade_fleet_cli_r2", str(ROOT / "bin" / "ade-fleet"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    real = builtins.__import__

    def guarded(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "ade_fleet_doctor":
            raise ImportError("broken checkout")
        return real(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", guarded)
    assert mod.cmd_doctor(argparse.Namespace()) == 2
    err = capsys.readouterr().err
    assert "runtime error" in err and "ImportError" in err and "Traceback" not in err


def test_git_probe_ignores_repo_overrides(monkeypatch, tmp_path):
    monkeypatch.setenv("GIT_DIR", "/foreign")
    monkeypatch.setenv("GIT_WORK_TREE", "/foreign-tree")
    def run(argv, *, env, **kwargs):
        assert argv[:4] == ["git", "--no-optional-locks", "-C", str(tmp_path)]
        assert "GIT_DIR" not in env and "GIT_WORK_TREE" not in env
        assert env["GIT_TERMINAL_PROMPT"] == "0"

    monkeypatch.setattr(doctor, "run", run)
    doctor.git(tmp_path, "status")


def _write_paseo_coord_config(paseo_home: Path, plugin_path: Path, **extra):
    paseo_home.mkdir(parents=True, exist_ok=True)
    plugin_entry = {"path": str(plugin_path), **extra.pop("plugin_entry", {})}
    payload = {"plugins": {"ade-coord": plugin_entry}, **extra}
    cfg_path = paseo_home / "config.json"
    cfg_path.write_text(json.dumps(payload))
    cfg_path.chmod(0o600)
    return cfg_path


def _populate_coord_packages(root: Path, packages=doctor.COORD_REQUIRED_PACKAGES):
    for pkg in packages:
        pkg_dir = root / "lib" / "ade-coord" / "node_modules" / pkg
        pkg_dir.mkdir(parents=True, exist_ok=True)
        (pkg_dir / "package.json").write_text(json.dumps({"name": pkg}))


def test_coord_required_packages_match_package_json():
    pkg = json.loads((ROOT / "lib/ade-coord/package.json").read_text())
    assert sorted(doctor.COORD_REQUIRED_PACKAGES) == sorted(pkg["dependencies"].keys())


def test_coord_deps_missing_reported_with_runtime_install_remediation(monkeypatch, tmp_path, config):
    for key in ("ADE_COORD_CONFIG", "ADE_COORD_ENROLLMENT_MARKER", "ADE_FLEET_COORD_SOCK", "PASEO_HOME"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(doctor, "check_secrets", lambda *_: None)
    monkeypatch.setattr(doctor, "check_checkout", lambda *_: None)
    monkeypatch.setattr(doctor, "check_sampler", lambda *_: None)
    monkeypatch.setattr(state, "read_local_beacon", lambda **_: beacon("local"))
    monkeypatch.setattr(state.CoordFleetClient, "list_beacons", lambda *_, **__: (None, "offline"))

    checkout = tmp_path / "src/djbclark-ade"
    plugin = checkout / "plugins/ade-coord"
    plugin.mkdir(parents=True)
    _write_paseo_coord_config(tmp_path / ".paseo", plugin)
    enroll_dir = tmp_path / ".local/state/ade-coord"
    enroll_dir.mkdir(parents=True)
    (enroll_dir / "enrollment.json").write_text(json.dumps({"config": str(tmp_path / "cfg.json")}))

    found, _, _ = doctor.scan(config, ["local"], "local", tmp_path, NOW)
    by_cause = {item.cause: item for item in found}
    assert "fleet.coord_deps_missing.local" in by_cause
    assert "fleet.coord_sock_absent.local" not in by_cause
    finding = by_cause["fleet.coord_deps_missing.local"]
    assert finding.fix_class == "operator"
    assert finding.magnitude == len(doctor.COORD_REQUIRED_PACKAGES)
    assert "lib/ade-coord/node_modules" in finding.detail
    assert "bin/ade-coord-install" in finding.step
    assert "~/.local/share/djbclark-ade/coord/current/plugins/ade-coord" in finding.step
    assert "bin/ade-paseo-plugins reconcile" in finding.step
    assert "do not run npm install in a shared checkout" in finding.step


def test_coord_deps_partial_and_installed_release_symlink(monkeypatch, tmp_path, config):
    for key in ("ADE_COORD_CONFIG", "ADE_COORD_ENROLLMENT_MARKER", "ADE_FLEET_COORD_SOCK", "PASEO_HOME"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(doctor, "check_secrets", lambda *_: None)
    monkeypatch.setattr(doctor, "check_checkout", lambda *_: None)
    monkeypatch.setattr(doctor, "check_sampler", lambda *_: None)
    monkeypatch.setattr(state, "read_local_beacon", lambda **_: beacon("local"))
    monkeypatch.setattr(state.CoordFleetClient, "list_beacons", lambda *_, **__: ({}, None))

    release = tmp_path / ".local/share/djbclark-ade/coord/releases/aaaaaaaaaaaa-bbbbbbbbbbbb"
    (release / "plugins/ade-coord").mkdir(parents=True)
    current = tmp_path / ".local/share/djbclark-ade/coord/current"
    current.symlink_to(Path("releases") / release.name, target_is_directory=True)
    _write_paseo_coord_config(tmp_path / ".paseo", current / "plugins/ade-coord")

    # Partial install: 3 of 4 required packages present -> reports the missing one.
    _populate_coord_packages(release, doctor.COORD_REQUIRED_PACKAGES[:-1])
    found, _, _ = doctor.scan(config, ["local"], "local", tmp_path, NOW)
    by_cause = {item.cause: item for item in found}
    assert "fleet.coord_deps_missing.local" in by_cause
    assert by_cause["fleet.coord_deps_missing.local"].magnitude == 1
    assert doctor.COORD_REQUIRED_PACKAGES[-1] in by_cause["fleet.coord_deps_missing.local"].detail

    # Complete install: coord_deps_missing clears and coord_sock_absent reports missing socket.
    _populate_coord_packages(release, doctor.COORD_REQUIRED_PACKAGES)
    found, _, _ = doctor.scan(config, ["local"], "local", tmp_path, NOW)
    keys = {item.cause for item in found}
    assert "fleet.coord_deps_missing.local" not in keys
    assert "fleet.coord_runtime_from_checkout.local" not in keys
    assert "fleet.coord_sock_absent.local" in keys


def test_coord_runtime_from_checkout_reported_when_deps_present(monkeypatch, tmp_path, config):
    for key in ("ADE_COORD_CONFIG", "ADE_COORD_ENROLLMENT_MARKER", "ADE_FLEET_COORD_SOCK", "PASEO_HOME"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(doctor, "check_secrets", lambda *_: None)
    monkeypatch.setattr(doctor, "check_checkout", lambda *_: None)
    monkeypatch.setattr(doctor, "check_sampler", lambda *_: None)
    monkeypatch.setattr(state, "read_local_beacon", lambda **_: beacon("local"))
    monkeypatch.setattr(state.CoordFleetClient, "list_beacons", lambda *_, **__: ({}, None))

    checkout = tmp_path / "src/djbclark-ade"
    plugin = checkout / "plugins/ade-coord"
    plugin.mkdir(parents=True)
    _populate_coord_packages(checkout)
    _write_paseo_coord_config(tmp_path / ".paseo", plugin)

    found, _, _ = doctor.scan(config, ["local"], "local", tmp_path, NOW)
    by_cause = {item.cause: item for item in found}
    assert "fleet.coord_deps_missing.local" not in by_cause
    assert "fleet.coord_runtime_from_checkout.local" in by_cause
    finding = by_cause["fleet.coord_runtime_from_checkout.local"]
    assert finding.fix_class == "operator"
    assert "canonical checkout" in finding.detail
    assert "bin/ade-coord-install" in finding.step
    assert "~/.local/share/djbclark-ade/coord/current/plugins/ade-coord" in finding.step
    assert "bin/ade-paseo-plugins reconcile" in finding.step
    assert "lib/ade-coord/node_modules" in finding.step


def test_coord_deps_respects_paseo_home_disabled_and_untrusted_config(monkeypatch, tmp_path):
    checkout = tmp_path / "src/djbclark-ade"
    plugin = checkout / "plugins/ade-coord"
    plugin.mkdir(parents=True)

    # Explicit PASEO_HOME with ~/ expansion.
    custom = tmp_path / "alt-paseo"
    _write_paseo_coord_config(custom, plugin)
    monkeypatch.setenv("PASEO_HOME", "~/alt-paseo")
    assert doctor.configured_coord_runtime_root(tmp_path) == checkout.resolve()

    # Disabled plugin or globally disabled plugins -> ignored.
    _write_paseo_coord_config(custom, plugin, plugin_entry={"enabled": False})
    assert doctor.configured_coord_runtime_root(tmp_path) is None
    _write_paseo_coord_config(custom, plugin, pluginsEnabled=False)
    assert doctor.configured_coord_runtime_root(tmp_path) is None

    # Symlinked config.json -> ignored (fail closed).
    real_cfg = tmp_path / "real.json"
    real_cfg.write_text(json.dumps({"plugins": {"ade-coord": {"path": str(plugin)}}}))
    (custom / "config.json").unlink()
    (custom / "config.json").symlink_to(real_cfg)
    assert doctor.configured_coord_runtime_root(tmp_path) is None


def test_core_providers_excludes_retired_claude_mit(config, monkeypatch, tmp_path):
    assert "claude-mit" not in doctor.CORE_PROVIDERS
    monkeypatch.setattr(doctor, "check_secrets", lambda *_: None)
    monkeypatch.setattr(doctor, "check_checkout", lambda *_: None)
    monkeypatch.setattr(doctor, "check_sampler", lambda *_: None)
    monkeypatch.setattr(
        state,
        "read_local_beacon",
        lambda **_: beacon("local", providers={"antigravity", "claude", "codex", "pi"}),
    )
    monkeypatch.setattr(state.CoordFleetClient, "list_beacons", lambda *_, **__: ({}, None))
    found, _, _ = doctor.scan(config, ["local"], "local", tmp_path, NOW)
    assert not any(item.cause.startswith("fleet.provider_parity.") for item in found)
