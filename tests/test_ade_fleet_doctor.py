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


@pytest.mark.parametrize("bad_argv", [
    "echo hi",
    b"echo hi",
    {"cmd": "echo"},
    [],
    [""],
    ["echo", "bad\x00arg"],
    ["echo", 123],
])
def test_run_rejects_invalid_argv(bad_argv):
    res = doctor.run(bad_argv)
    assert type(res.returncode) is int and res.returncode == 125 and res.stdout == ""


@pytest.mark.parametrize("bad_timeout", [
    True,
    False,
    0,
    -1,
    float("nan"),
    float("inf"),
    float("-inf"),
    10**400,
    doctor.MAX_TIMEOUT_S + 1,
    "10",
])
def test_run_rejects_invalid_timeout(bad_timeout):
    res = doctor.run([sys.executable, "-c", "pass"], timeout=bad_timeout)
    assert res.returncode == 125 and res.stdout == ""


def test_run_rejects_extra_kwargs_and_bounds_stdout():
    assert doctor.run([sys.executable, "-c", "pass"], shell=True).returncode == 125
    assert doctor.run([sys.executable, "-c", "pass"], env={"A=B": "1"}).returncode == 125
    assert doctor.run([sys.executable, "-c", "pass"], env={"A": "1\x002"}).returncode == 125
    assert doctor.run([sys.executable, "-c", "pass"], cwd="bad\x00cwd").returncode == 125
    oversized = doctor.run(
        [sys.executable, "-c", f"import sys; sys.stdout.write('x' * {doctor.MAX_STDOUT_BYTES + 10})"]
    )
    assert oversized.returncode == 125 and oversized.stdout == ""
    non_utf8 = doctor.run(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\xff\\xfe')"]
    )
    assert non_utf8.returncode == 0 and "\ufffd" in non_utf8.stdout


def test_git_and_checkout_reject_option_injection_and_bad_refs(monkeypatch, tmp_path):
    called = []
    monkeypatch.setattr(doctor, "run", lambda argv, **_: called.append(argv) or subprocess.CompletedProcess(argv, 0, ""))
    assert doctor.git(tmp_path, "status\x00bad").returncode == 125
    assert doctor.git(Path("-dashrepo"), "status").returncode == 125
    assert not called
    for bad in ("--upload-pack=id", "-c", "bad ref", "bad\nref", "bad\x00ref", "../main", "a..b", "a.lock"):
        assert not doctor.fast_forward(tmp_path, bad)
        assert not doctor.promotable(tmp_path, (bad, "https://github.com/frdminc/djbclark-ade.git", 0, False))
    assert not doctor.promotable(tmp_path, ("master", "https://github.com/frdminc/djbclark-ade.git", False, False))
    assert not doctor.promotable(tmp_path, ("master", "https://github.com/frdminc/djbclark-ade.git", 0, 0))
    assert not called


def test_checkout_uses_end_of_options_separator_for_refs(monkeypatch, tmp_path):
    seen = []
    revision = "b" * 40

    def fake_git(_repo, *args, **_):
        seen.append(args)
        if args[0] == "ls-remote":
            return subprocess.CompletedProcess(args, 0, f"{revision}\trefs/heads/master\n")
        if args[0] == "rev-list":
            return subprocess.CompletedProcess(args, 0, "0\t1\n")
        return subprocess.CompletedProcess(args, 0, "")

    monkeypatch.setattr(doctor, "checkout_snapshot", lambda _: ("master", "https://github.com/frdminc/djbclark-ade.git", 0, False))
    monkeypatch.setattr(doctor.ade_claims, "list_claims", lambda **_: [])
    monkeypatch.setattr(doctor, "git", fake_git)
    doctor.check_checkout(lambda *a, **kw: doctor.Finding("k", "warning", "auto", "d", "s"), [], tmp_path)
    assert any(args[:3] == ("merge-base", "--is-ancestor", "--") for args in seen)
    assert any(args[:3] == ("ls-remote", "--exit-code", "--") for args in seen)
    assert any(args[0] == "rev-list" and args[-1] == "--" for args in seen)


def test_read_json_enforces_nofollow_nonblock_size_and_strict_parsing(tmp_path):
    import os

    good = tmp_path / "good.json"
    good.write_text('{"k": "v"}')
    assert doctor.read_json(good) == {"k": "v"}

    sym = tmp_path / "sym.json"
    sym.symlink_to(good)
    assert doctor.read_json(sym) == {}

    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "data.json").write_text('{"k": 1}')
    sub_sym = tmp_path / "sub_sym"
    sub_sym.symlink_to(sub)
    assert doctor.read_json(sub_sym / "data.json") == {}

    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    assert doctor.read_json(fifo) == {}

    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b'{"a":"' + b"x" * doctor.MAX_JSON_BYTES + b'"}')
    assert doctor.read_json(oversized) == {}

    exact = tmp_path / "exact.json"
    pad = doctor.MAX_JSON_BYTES - len('{"a":""}')
    exact.write_bytes(b'{"a":"' + b"x" * pad + b'"}')
    assert len(doctor.read_json(exact)["a"]) == pad

    bad_payloads = [
        '{"a": 1, "a": 2}',
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e309}',
        '{"a":' * 129 + "1" + "}" * 129,
        '{"a": ' + "9" * 4301 + "}",
        '{"a": "\\ud800"}',
        '{"\\ud800": 1}',
        '{"a":[' + "1," * 50001 + "1]}",
        "[]",
    ]
    for idx, payload in enumerate(bad_payloads):
        path = tmp_path / f"bad_{idx}.json"
        path.write_text(payload, encoding="utf-8")
        assert doctor.read_json(path) == {}, payload

    ok_depth = tmp_path / "ok_depth.json"
    ok_depth.write_text('{"a":' * 128 + "1" + "}" * 128)
    assert "a" in doctor.read_json(ok_depth)

    ok_pair = tmp_path / "ok_pair.json"
    ok_pair.write_text('{"emoji": "\\ud83d\\ude00"}')
    assert doctor.read_json(ok_pair) == {"emoji": "\U0001f600"}


def test_read_json_macos_root_symlink_guard(monkeypatch, tmp_path):
    import errno
    import os
    import stat

    priv_tmp = tmp_path / "private" / "tmp"
    priv_tmp.mkdir(parents=True)
    os.chmod(priv_tmp, 0o1777)
    (priv_tmp / "cfg.json").write_text('{"ok": true}')
    real_open, real_lstat, real_readlink, real_fstat = os.open, os.lstat, os.readlink, os.fstat

    class FakeStat:
        def __init__(self, st_mode, st_uid, st_size=0):
            self.st_mode = st_mode
            self.st_uid = st_uid
            self.st_size = st_size

    def run_case(target_link, *, priv_uid=0, target_uid=0, target_mode=stat.S_IFDIR | 0o1777, part="tmp"):
        fds = {}

        def fake_open(path, flags, mode=0o777, *, dir_fd=None):
            if path == "/":
                fds["root"] = real_open("/", flags)
                return fds["root"]
            if path == part and dir_fd == fds.get("root"):
                raise OSError(errno.ELOOP, "symlink")
            if path == "private" and dir_fd == fds.get("root"):
                fds["priv"] = real_open(tmp_path / "private", flags)
                return fds["priv"]
            if path == part and dir_fd == fds.get("priv"):
                fds["target"] = real_open(priv_tmp, flags)
                return fds["target"]
            return real_open(path, flags, mode, dir_fd=dir_fd)

        def fake_lstat(path, *, dir_fd=None):
            if path == part and dir_fd == fds.get("root"):
                return FakeStat(stat.S_IFLNK | 0o777, 0)
            return real_lstat(path, dir_fd=dir_fd)

        def fake_readlink(path, *, dir_fd=None):
            if path == part and dir_fd == fds.get("root"):
                return target_link
            return real_readlink(path, dir_fd=dir_fd)

        def fake_fstat(fd):
            if fd == fds.get("priv"):
                return FakeStat(stat.S_IFDIR | 0o755, priv_uid)
            if fd == fds.get("target"):
                return FakeStat(target_mode, target_uid)
            return real_fstat(fd)

        monkeypatch.setattr(doctor.sys, "platform", "darwin")
        monkeypatch.setattr(doctor.os, "open", fake_open)
        monkeypatch.setattr(doctor.os, "lstat", fake_lstat)
        monkeypatch.setattr(doctor.os, "readlink", fake_readlink)
        monkeypatch.setattr(doctor.os, "fstat", fake_fstat)
        return doctor.read_json(Path(f"/{part}/cfg.json"))

    assert run_case("private/tmp") == {"ok": True}
    assert run_case("/private/tmp") == {"ok": True}
    assert run_case("/evil/tmp") == {}
    assert run_case("private/tmp", priv_uid=1000) == {}
    assert run_case("private/tmp", target_uid=1000) == {}
    assert run_case("private/tmp", target_mode=stat.S_IFDIR | 0o777) == {}


def test_latest_release_and_version_hardening(monkeypatch):
    assert doctor.version("v0.21.1-sudo.17") == (0, 21, 1, 17)
    assert doctor.version("v" + "1" * 20 + ".0.0-sudo.1") == (int("1" * 20), 0, 0, 1)
    assert doctor.version("v" + "1" * 21 + ".0.0-sudo.1") is None
    assert doctor.version("v\u0660.1.2-sudo.3") is None
    assert doctor.version(123) is None

    cred_url = "https://" + "usr" + ":" + "pw" + "@example.com/releases/latest"
    for bad_url in ("http://example.com/latest", "file:///etc/passwd", cred_url, "https://example.com/latest#frag"):
        monkeypatch.setattr(doctor, "RELEASE", bad_url)
        monkeypatch.setattr(doctor, "build_opener", lambda *_: pytest.fail("must reject invalid URL before opening"))
        assert doctor.latest_release() is None

    assert doctor._NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://example.org/x") is None

    valid_url = "https://api.github.com/repos/frdminc/sudo-secretspec/releases/latest"
    monkeypatch.setattr(doctor, "RELEASE", valid_url)

    class FakeResp:
        def __init__(self, body, *, status=200, url=valid_url):
            self._body = body
            self.status = status
            self._url = url

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def geturl(self):
            return self._url

        def read(self, n=-1):
            return self._body[:n] if n >= 0 else self._body

    class FakeOpener:
        def __init__(self, resp):
            self._resp = resp

        def open(self, req, timeout=8):
            return self._resp

    monkeypatch.setattr(doctor, "build_opener", lambda handler: FakeOpener(FakeResp(b'{"tag_name": "v0.22.0-sudo.2"}')))
    assert doctor.latest_release() == (0, 22, 0, 2)
    monkeypatch.setattr(doctor, "build_opener", lambda handler: FakeOpener(FakeResp(b'{"tag_name": 123}')))
    assert doctor.latest_release() is None
    monkeypatch.setattr(doctor, "build_opener", lambda handler: FakeOpener(FakeResp(b'{"tag_name": "v0.22.0-sudo.2", "x": NaN}')))
    assert doctor.latest_release() is None
    monkeypatch.setattr(doctor, "build_opener", lambda handler: FakeOpener(FakeResp(b"x" * (doctor.MAX_RELEASE_BYTES + 1))))
    assert doctor.latest_release() is None
    monkeypatch.setattr(doctor, "build_opener", lambda handler: FakeOpener(FakeResp(b'{"tag_name": "v0.22.0-sudo.2"}', url="http://example.com/")))
    assert doctor.latest_release() is None


def test_home_paseo_home_and_coord_env_fail_closed(monkeypatch, tmp_path):
    monkeypatch.delenv("PASEO_HOME", raising=False)
    assert doctor.paseo_home_dir(tmp_path) == tmp_path / ".paseo"
    for bad in ("", "   ", "relative/dir", "~other/paseo", "~/../escape", "/bad\npath"):
        monkeypatch.setenv("PASEO_HOME", bad)
        assert doctor.paseo_home_dir(tmp_path) is None
    monkeypatch.setattr(doctor.os, "environ", {"PASEO_HOME": "/bad\x00path"})
    assert doctor.paseo_home_dir(tmp_path) is None

    for bad_home in ("", "   ", "relative", "~/sub"):
        monkeypatch.setattr(doctor.os, "environ", {"HOME": bad_home})
        with pytest.raises(ValueError, match="HOME"):
            doctor._resolve_home()
    monkeypatch.setattr(doctor.os, "environ", {"HOME": "/bad\x00home"})
    with pytest.raises(ValueError, match="HOME"):
        doctor._resolve_home()

    monkeypatch.setattr(doctor.os, "environ", {"ADE_COORD_ENROLLMENT_MARKER": ""})
    assert doctor.coord_config(tmp_path) == (False, {})

    enroll_dir = tmp_path / ".local/state/ade-coord"
    enroll_dir.mkdir(parents=True)
    cfg_file = tmp_path / "cfg.json"
    cfg_file.write_text('{"secretspec_pool": "fleet"}')
    (enroll_dir / "enrollment.json").write_text(json.dumps({"config": str(cfg_file)}))
    monkeypatch.setattr(doctor.os, "environ", {"ADE_COORD_CONFIG": ""})
    assert doctor.coord_config(tmp_path) == (True, {})


def test_secrets_rejects_option_like_pool(monkeypatch):
    monkeypatch.setattr(doctor, "credential_boundary", lambda _: "/usr/bin/sudo-secretspec")
    monkeypatch.setattr(doctor, "latest_release", lambda: (0, 21, 1, 17))
    monkeypatch.setattr(doctor, "run", lambda argv, **_: subprocess.CompletedProcess(argv, 0, "0.21.1-sudo.17"))
    found = []
    doctor.check_secrets(lambda *args: found.append(args), {"secretspec_pool": "--machine"})
    assert [row[0] for row in found] == ["secretspec_pool_invalid"]


def test_sampler_start_argv_rejects_symlink_and_fifo_units(monkeypatch, tmp_path, systemd_render):
    import os

    def properties(unit, *keys):
        return {"FragmentPath": str(systemd_render[unit]), "DropInPaths": "",
                "NeedDaemonReload": "no", "ActiveState": "inactive", "UnitFileState": "enabled",
                "ActiveEnterTimestampMonotonic": "0"}

    monkeypatch.setattr(doctor, "systemd_properties", properties)
    timer = systemd_render[f"{doctor.LABEL}.timer"]
    real = tmp_path / "real.timer"
    real.write_text("own bytes")
    timer.unlink()
    timer.symlink_to(real)
    assert doctor.sampler_start_argv(tmp_path, False) is None
    timer.unlink()
    os.mkfifo(timer)
    assert doctor.sampler_start_argv(tmp_path, False) is None


def test_systemd_properties_rejects_invalid_unit_and_keys(monkeypatch):
    monkeypatch.setattr(doctor, "run", lambda *_, **__: pytest.fail("invalid systemd args must not run"))
    assert doctor.systemd_properties("-evil.timer", "ActiveState") == {}
    assert doctor.systemd_properties("bad unit.timer", "ActiveState") == {}
    assert doctor.systemd_properties("ok.timer", "--all") == {}
    assert doctor.systemd_properties("ok.timer", "Bad Key") == {}


def test_private_dir_and_atomic_write_permissions_and_cleanup(monkeypatch, tmp_path):
    import os
    import stat

    state_dir = tmp_path / "state" / "sub"
    events = []
    real_mkdir, real_fchmod, real_fsync = os.mkdir, os.fchmod, os.fsync

    def track_mkdir(path, mode=0o777, *, dir_fd=None):
        events.append(("mkdir", path, mode))
        return real_mkdir(path, mode, dir_fd=dir_fd)

    def track_fchmod(fd, mode):
        events.append(("fchmod", mode))
        return real_fchmod(fd, mode)

    def track_fsync(fd):
        events.append(("fsync",))
        return real_fsync(fd)

    monkeypatch.setattr(doctor.os, "mkdir", track_mkdir)
    monkeypatch.setattr(doctor.os, "fchmod", track_fchmod)
    monkeypatch.setattr(doctor.os, "fsync", track_fsync)
    doctor._ensure_private_dir(state_dir)
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
    assert any(ev[0] == "mkdir" and ev[2] == 0o700 for ev in events)
    assert ("fsync",) in events

    events.clear()
    out_file = state_dir / "causes.json"
    doctor.atomic_write(out_file, {"version": 1, "causes": {}})
    assert stat.S_IMODE(out_file.stat().st_mode) == 0o600
    fchmod_idx = next(i for i, ev in enumerate(events) if ev == ("fchmod", 0o600))
    fsync_idx = next(i for i, ev in enumerate(events) if ev == ("fsync",))
    assert fchmod_idx < fsync_idx

    with pytest.raises(ValueError):
        doctor.atomic_write(out_file, {"version": 1, "bad": float("nan")})
    leftovers = [p for p in state_dir.iterdir() if p.name.startswith("causes.json.")]
    assert not leftovers


def test_sanitizer_redacts_urls_auth_pem_and_ansi_linearly():
    import time

    def build_url(scheme, user, pw, tail):
        return f"{scheme}://{user}:{pw}@{tail}"

    u_comma = build_url("https", "usr", "p,w;x", "example.com/a") + "," + build_url("https", "u2", "pw2", "example.org/b")
    s_comma = doctor._sanitize_text(u_comma)
    assert "p,w;x" not in s_comma and "pw2" not in s_comma
    assert "https://[REDACTED]@example.com/a,https://[REDACTED]@example.org/b" == s_comma

    assert "[REDACTED]@example.com/p" in doctor._sanitize_text("https://" + "usr" + ":/" + "@example.com/p")
    assert "[REDACTED]@example.com/p" in doctor._sanitize_text("https://" + "usr" + ":" + "p/w" + "@example.com/p")
    assert "[REDACTED]@alice" in doctor._sanitize_text("https://1.2.3:8080/@alice")
    assert "[REDACTED]@alice" in doctor._sanitize_text("https://example.com:080/@alice")
    assert "[REDACTED]@alice" in doctor._sanitize_text("https://example.com:0/@alice")
    assert "[REDACTED]@example.com" in doctor._sanitize_text("https://alice:12345/@example.com")
    assert doctor._sanitize_text("https://example.com:443/@alice") == "https://example.com:443/@alice"
    assert doctor._sanitize_text("https://[::1]:8080/@alice") == "https://[::1]:8080/@alice"
    assert doctor._sanitize_text("go_" + build_url("https", "u", "p", "example.com/x")) == "go_https://[REDACTED]@example.com/x"

    nested = "https://outer.example/cb?next=https%3A%2F%2Fu%3Apw%40inner.example%2Fpath%3Ftoken%3Ds3cr3t"
    cleaned_nested = doctor._sanitize_text(nested)
    assert "pw" not in cleaned_nested and "s3cr3t" not in cleaned_nested

    double_enc = "https://outer.example/cb?next=https%253A%252F%252Fu%253Apw%2540inner.example%252F%253Fcode%253Dxyz"
    cleaned_double = doctor._sanitize_text(double_enc)
    assert "pw" not in cleaned_double and "xyz" not in cleaned_double

    assert "mysecret" not in doctor._sanitize_text("callback#id_token=mysecret")
    assert "id_token=[REDACTED]" in doctor._sanitize_text("callback#id_token=mysecret")
    assert "mysecret" not in doctor._sanitize_text("go_url=https%3A%2F%2Fu%3Amysecret%40inner.example%2F")

    assert doctor._sanitize_text("Authorization: Bearer tok123") == "Authorization: [REDACTED]"
    assert doctor._sanitize_text("Authorization: Basic dXNlcjpwYXNz") == "Authorization: [REDACTED]"
    assert doctor._sanitize_text("Authorization: CustomScheme tok123") == "Authorization: [REDACTED]"
    assert doctor._sanitize_text("Authorization: xyz") == "Authorization: [REDACTED]"
    assert doctor._sanitize_text("Proxy-Authorization: abc") == "Proxy-Authorization: [REDACTED]"

    pem = "-----" + "BEGIN PRIVATE KEY" + "-----\nMIIB\nDATA\n-----" + "END PRIVATE KEY" + "-----"
    assert doctor._sanitize_text("k=" + pem + " ok") == "k=[REDACTED] ok"

    assert doctor._strip_ansi_and_controls("\x1b/def", keep_newlines=False) == "/def"
    assert doctor._strip_ansi_and_controls("\x1b(Babc", keep_newlines=False) == "abc"
    assert doctor._strip_ansi_and_controls("a\x1b]0;title\nline2\x07b", keep_newlines=False) == "ab"
    assert doctor._strip_ansi_and_controls("a\x9d0;title\nline2\x9cb", keep_newlines=False) == "ab"
    assert doctor._strip_ansi_and_controls("a\x1bP1$q\nline2\x1b\\b", keep_newlines=False) == "ab"
    assert doctor._strip_ansi_and_controls("a\x901$q\nline2\x9cb", keep_newlines=False) == "ab"
    assert doctor._strip_ansi_and_controls("a\x1bX\nx\x1b\\\x1b^\ny\x1b\\\x1b_\nz\x1b\\b", keep_newlines=False) == "ab"
    assert doctor._strip_ansi_and_controls("a\x98x\x9c\x9ey\x9c\x9fz\x9cb", keep_newlines=False) == "ab"

    for payload in (
        "-----BEGIN " * 5950,
        "https://u:p@a.example/x," * 2100,
        "a://b" * 10000,
        "\x1b]0;" * 12500,
        "a=%25" * 10000,
    ):
        t0 = time.perf_counter()
        doctor._sanitize_text(payload)
        assert time.perf_counter() - t0 < 0.1


def test_finite_timestamps_keyboard_interrupt_and_json_output(monkeypatch, capsys, config):
    assert doctor.fresh({"host": "h", "ts": "2026-01-01T00:00:00+00:00"}, "h", config, 10**400) is False
    assert doctor.fresh({"host": "h", "ts": "2026-01-01T00:00:00+00:00"}, "h", config, float("nan")) is False
    assert doctor.record_causes({"nodot": {}}, [], set(), NOW) == ({"nodot": {}}, [])

    item = doctor.Finding("fleet.x.local", "warning", "operator", "Authorization: xyz, #id_token=sec", "step")
    assert doctor.record_causes({"fleet.x.local": {"last_seen": 10**400}}, [item], {("local", "local")}, NOW)[1] == [item]

    with monkeypatch.context() as ctx:
        ctx.setattr(doctor, "_command", lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
        assert doctor.command(argparse.Namespace()) == 130

    class FakeCfg:
        hosts = ()
        def detect_local_host(self):
            return "local"
        def host_by_name(self, name):
            return None

    monkeypatch.setattr(doctor.fleet, "load_fleet_config", lambda **_: FakeCfg())
    monkeypatch.setattr(doctor, "process", lambda *_: ([item], {}, []))
    args = argparse.Namespace(overlay=None, json=True, fix=False, notify=False, all=False, host=None)
    assert doctor.command(args) == 1
    out = json.loads(capsys.readouterr().out)
    assert "sec" not in out["findings"][0]["detail"]
    assert "xyz" not in out["findings"][0]["detail"]
    assert out["findings"][0]["detail"] == "Authorization: [REDACTED], #id_token=[REDACTED]"


def test_sanitizer_wave2_url_and_auth_header_regressions():
    import time

    scheme = "https" + "://"
    u = "usr" + "1"
    p = "p" + "w1"
    sec1 = "S" + "EC1"
    sec2 = "S" + "EC2"
    hdr_a = "Author" + "ization"
    hdr_p = "Proxy-" + hdr_a
    br = "Bea" + "rer"
    bs = "Ba" + "sic"
    dg = "Dig" + "est"
    aws4 = "AWS4-" + "HMAC-" + "SHA256"
    id_tok = "id_" + "token"
    acc_tok = "access_" + "token"

    url_cases = [
        (scheme + u + ":" + p + "@s/w@evil.test/p", scheme + "[REDACTED]@evil.test/p"),
        (scheme + u + ":" + p + "@s.com/w@evil.test/p", scheme + "[REDACTED]@evil.test/p"),
        (scheme + u + ":" + p + "@s.com/@evil.test/p", scheme + "[REDACTED]@evil.test/p"),
        (scheme + "alice/" + sec1 + "@evil.test/p", scheme + "[REDACTED]@evil.test/p"),
        (scheme + "usr://" + "@example.test/p", scheme + "[REDACTED]@example.test/p"),
        (scheme + "usr://" + sec1 + "@example.test/p", scheme + "[REDACTED]@example.test/p"),
        (scheme + "a.example.test/x/usr://" + "@evil.test/p", scheme + "[REDACTED]@evil.test/p"),
        (scheme + "a.example.test/r/" + scheme + u + ":" + p + "@evil.test/p",
         scheme + "a.example.test/r/" + scheme + "[REDACTED]@evil.test/p"),
        (scheme + "alice:12345/@example.test", scheme + "[REDACTED]@example.test"),
        (scheme + "999:8080/@alice", scheme + "[REDACTED]@alice"),
        (scheme + "u:" + sec1 + "@example.test/@alice/repo", scheme + "[REDACTED]@example.test/@alice/repo"),
        (scheme + "example.test/app;jsession" + "id=" + sec1, scheme + "example.test/app;jsessionid=[REDACTED]"),
    ]
    for raw, expected in url_cases:
        cleaned = doctor._sanitize_text(raw)
        assert cleaned == expected, (raw, cleaned)
        for leak in (u, p, sec1, "s/w", "s.com/w", "usr://"):
            assert leak not in cleaned, (leak, cleaned)

    for preserved in (
        "http://[::1]:8080/@alice/repo",
        "http://intranet:8080/@alice/repo",
        "@alice/repo",
        "https://example.test/doc#section-2",
        "https://example.test/list?page=2&sort=asc",
        "Unauthorized: bad",
    ):
        assert doctor._sanitize_text(preserved) == preserved

    b64_pad = "YWJjZA" + "=="
    auth_cases = [
        (hdr_a + ": " + br + ' "' + sec1 + '"', hdr_a + ": [REDACTED]"),
        (hdr_a + ": " + br + " '" + sec1 + "'", hdr_a + ": [REDACTED]"),
        (hdr_a + ': "' + br + " " + sec1 + '"', hdr_a + ": [REDACTED]"),
        (hdr_a + ": " + dg + ' username="alice", response="' + sec1 + '"', hdr_a + ": [REDACTED]"),
        (hdr_a + ": " + dg + ' username="alice", response="' + sec1 + '", #' + id_tok + "=" + sec2,
         hdr_a + ": [REDACTED], #" + id_tok + "=[REDACTED]"),
        (hdr_a + ": " + aws4 + " Credential=" + "cred123/20261220/us-east-1/s3/aws4_request"
         + ", SignedHeaders=host;x-amz-date, Signature=" + sec1, hdr_a + ": [REDACTED]"),
        (hdr_a + ": " + bs + " " + b64_pad + ", #" + id_tok + "=" + sec2,
         hdr_a + ": [REDACTED], #" + id_tok + "=[REDACTED]"),
        (hdr_a + ': CustomScheme "' + sec1 + '"', hdr_a + ": [REDACTED]"),
        (hdr_a + ": " + br + ' "' + sec1 + '", ?' + acc_tok + "=" + sec2,
         hdr_a + ": [REDACTED], ?" + acc_tok + "=[REDACTED]"),
        (hdr_a + ": " + "tk" + '="' + sec1 + '"', hdr_a + ": [REDACTED]"),
        (hdr_p + ": " + br + ' "' + sec1 + '"', hdr_p + ": [REDACTED]"),
        (hdr_p + ": " + dg + ' username="alice", response="' + sec1 + '"', hdr_p + ": [REDACTED]"),
    ]
    for raw, expected in auth_cases:
        cleaned = doctor._sanitize_text(raw)
        assert cleaned == expected, (raw, cleaned)
        assert sec1 not in cleaned and sec2 not in cleaned and b64_pad not in cleaned

    for payload in (
        hdr_a + ": " + dg + " " + ('a="b", ' * 1200),
        hdr_a + ": " + ('"' + "a" * 8000),
        scheme + "/" * 30000 + "@" + "a" * 10000,
        scheme + "/@" * 15000,
        (hdr_a + ": ") * 600,
    ):
        t0 = time.perf_counter()
        doctor._sanitize_text(payload)
        assert time.perf_counter() - t0 < 0.1


def test_wave2_fsync_errno_json_error_and_atomic_write_inode(monkeypatch, tmp_path):
    import errno
    import os
    import stat

    real_fsync = os.fsync
    for tolerated in (errno.EINVAL, errno.EROFS, errno.ENOTSUP, errno.EOPNOTSUPP):
        target_dir = tmp_path / f"dir_{tolerated}"

        def fail_fsync(_fd, code=tolerated):
            raise OSError(code, "unsupported")

        monkeypatch.setattr(doctor.os, "fsync", fail_fsync)
        fd = doctor._open_dir_nofollow(target_dir, create=True, mode=0o700)
        os.close(fd)
        assert target_dir.is_dir()

    def fail_eio(_fd):
        raise OSError(errno.EIO, "io error")

    monkeypatch.setattr(doctor.os, "fsync", fail_eio)
    with pytest.raises(OSError) as exc_info:
        doctor._open_dir_nofollow(tmp_path / "dir_eio", create=True, mode=0o700)
    assert exc_info.value.errno == errno.EIO
    monkeypatch.setattr(doctor.os, "fsync", real_fsync)

    class NullMatch:
        def match(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(doctor, "_ASCII_DIGITS_RE", NullMatch())
    with pytest.raises(ValueError, match="number token"):
        doctor._scan_json_limits("1", max_depth=8, max_nodes=8, max_digits=8)

    out_dir = tmp_path / "atomic"
    out_dir.mkdir()
    out_file = out_dir / "state.json"
    real_lstat = os.lstat

    class WrongInoStat:
        st_mode = stat.S_IFREG | 0o600
        st_dev = 0
        st_ino = -1

    unlinked = []
    real_unlink = os.unlink

    def track_unlink(path, *, dir_fd=None):
        unlinked.append(path)
        return real_unlink(path, dir_fd=dir_fd)

    def spoof_lstat(path, *, dir_fd=None):
        if dir_fd is not None and str(path).startswith("state.json."):
            return WrongInoStat()
        return real_lstat(path, dir_fd=dir_fd)

    monkeypatch.setattr(doctor.os, "lstat", spoof_lstat)
    monkeypatch.setattr(doctor.os, "unlink", track_unlink)
    with pytest.raises(OSError) as atomic_exc:
        doctor.atomic_write(out_file, {"version": 1})
    assert atomic_exc.value.errno == errno.EXDEV
    assert not unlinked
    assert not out_file.exists()
