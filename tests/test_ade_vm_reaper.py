"""Exercise the CLI against documented backend shapes without starting a VM."""

import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "bin" / "ade-vm-reaper"
sys.path.insert(0, str(ROOT / "bin"))
import ade_vm_reaper as reaper  # noqa: E402


@pytest.fixture
def host(tmp_path):
    tools = tmp_path / "bin"
    tools.mkdir()
    log = tmp_path / "calls"
    state = tmp_path / "state"
    env = {**os.environ, "ADE_VM_REAPER_TOOL_DIR": str(tools), "XDG_STATE_HOME": str(state),
           "VM_FIXTURE_LOG": str(log)}
    root = state / "djbclark-ade"

    def fake(tool, replies):
        path = tools / tool
        path.write_text(f"""#!{sys.executable}
import json, os, sys
argv = sys.argv[1:]
with open(os.environ["VM_FIXTURE_LOG"], "a") as log:
    print(json.dumps([{tool!r}, *argv]), file=log)
replies = {replies!r}
rc, out = replies.get(tuple(argv), (99, "unexpected call"))
print(out)
sys.exit(rc)
""")
        path.chmod(0o700)

    def cli(*args):
        return subprocess.run([sys.executable, "-I", CLI, *args], env=env,
                              capture_output=True, text=True, check=False)

    def calls():
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def age(backend, name, field="released_at"):
        path = root / "vm-leases" / "leases.json"
        records = json.loads(path.read_text())
        records[f"{backend}/{name}"]["job"][field] = time.time() - 901
        path.write_text(json.dumps(records))

    return fake, cli, calls, state, root, age


def lease(cli, action, backend, name, owner="job"):
    return cli("lease", action, "--backend", backend, "--name", name, "--owner", owner)


def test_absent_backends_do_not_create_state(host):
    _, cli, calls, state, _, _ = host
    result = cli("scan", "--json")
    assert result.returncode == 0
    assert json.loads(result.stdout) == {"vms": [], "errors": []}
    assert cli("reap", "--apply").returncode == 0
    assert not calls()
    assert not state.exists()


def test_tool_dir_missing_backend_does_not_consult_path(monkeypatch, tmp_path):
    looked_up = []

    def path_lookup(tool):
        looked_up.append(tool)
        return "/system/bin/limactl" if tool == "limactl" else None

    monkeypatch.delenv("ADE_VM_REAPER_TOOL_DIR", raising=False)
    monkeypatch.setattr(reaper.shutil, "which", path_lookup)
    assert reaper.tool_path("limactl") == "/system/bin/limactl"
    looked_up.clear()

    monkeypatch.setenv("ADE_VM_REAPER_TOOL_DIR", str(tmp_path))
    assert reaper.inventory() == {}
    assert reaper.inspect(tmp_path, 900, apply=True) == ([], [], 0)
    with pytest.raises(reaper.ProbeError, match="executable unavailable"):
        reaper.command("limactl", "stop", "box")
    assert looked_up == []


def test_lease_lifecycle_and_dry_run(host):
    fake, cli, calls, _, root, age = host
    fake("tart", {("list", "--format", "json"): (0, json.dumps([
        {"Source": "local", "Name": "dev", "Disk": 50, "Size": 10,
         "Accessed": "2026-12-19T13:00:00Z", "Running": True, "State": "running"},
    ])), ("stop", "dev"): (0, "")})
    assert lease(cli, "acquire", "tart", "dev").returncode == 0
    assert lease(cli, "acquire", "tart", "dev").returncode == 2
    assert lease(cli, "touch", "tart", "dev").returncode == 0
    assert lease(cli, "acquire", "tart", "dev", "peer").returncode == 0
    assert lease(cli, "release", "tart", "dev").returncode == 0
    path = root / "vm-leases" / "leases.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    age("tart", "dev")
    assert cli("reap", "--apply").returncode == 0
    assert lease(cli, "release", "tart", "dev", "peer").returncode == 0
    assert cli("reap").returncode == 0
    records = json.loads(path.read_text())
    records["tart/dev"]["peer"]["released_at"] = time.time() - 901
    path.write_text(json.dumps(records))
    snapshot = {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    assert cli("reap").returncode == 1
    assert cli("scan", "--json").returncode == 1
    assert snapshot == {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    assert all(call[1] == "list" for call in calls())
    assert cli("reap", "--apply").returncode == 1
    assert calls()[-1] == ["tart", "stop", "dev"]
    audit = json.loads((root / "vm-reaper" / "actions.jsonl").read_text())
    assert (audit["backend"], audit["name"], audit["result"]) == ("tart", "dev", "stopped")


@pytest.mark.parametrize("now,expected", [(1599, "in-use"), (1600, "in-use"),
                                           (2199, "idle-grace"), (2200, "idle-overdue")])
def test_exact_grace_boundary(now, expected):
    vm = reaper.VM("lima", "box", ("limactl", "stop", "box"))
    lease_data = {"job": {"touched_at": 1000}}
    if now >= 2199:
        lease_data["job"]["released_at"] = 1600
    assert reaper.classify(vm, lease_data, None, now, 600)[0] == expected


def test_one_failed_backend_does_not_prevent_lima_stop(host):
    fake, cli, calls, _, _, age = host
    fake("tart", {("list", "--format", "json"): (1, "")})
    fake("limactl", {("list", "--json"): (0, '{"name":"box","status":"Running","sshLocalPort":50022}\n'
                       '{"name":"stopped","status":"Stopped","sshLocalPort":0}'),
                    ("stop", "box"): (0, "")})
    lease(cli, "acquire", "lima", "box")
    lease(cli, "release", "lima", "box")
    age("lima", "box")
    result = cli("reap", "--apply")
    assert result.returncode == 3
    assert "tart" in result.stderr
    assert ["limactl", "stop", "box"] in calls()
    assert all("delete" not in call and "rm" not in call for call in calls())


def test_apple_system_waits_for_no_active_container(host):
    fake, cli, calls, _, _, age = host
    fake("container", {
        ("system", "status"): (0, "apiserver is running"),
        ("list", "--all", "--format", "json"): (
            0, '[{"configuration":{"id":"build"},"status":{"state":"running"}}]'
        ),
        ("stop", "build"): (0, ""),
    })
    lease(cli, "acquire", "container", "build")
    lease(cli, "release", "container", "build")
    age("container", "build")
    assert cli("reap", "--apply").returncode == 1
    assert ["container", "stop", "build"] in calls()
    assert ["container", "system", "stop"] not in calls()


@pytest.mark.parametrize("sudo", [(), ("sudo", "-n")])
def test_podman_unleased_needs_continuous_idle_and_checks_both_stores(host, sudo):
    fake, cli, calls, _, root, _ = host
    machine = ("machine", "ssh", "default")
    ps = ("podman", "ps", "-a", "--external", "--format", "json")
    replies = {
        ("machine", "list", "--format", "json"): (0,
            '[{"Name":"default","Running":true,"LastUp":"2026-01-03T08:30:00Z","VMType":"applehv"}]'),
        machine + ps: (0, '[{"Id":"past","State":"exited"}]'),
        machine + ("sudo", "-n") + ps: (0, "[]"),
        ("machine", "stop", "default"): (0, ""),
    }
    fake("podman", replies)
    assert cli("reap", "--apply").returncode == 0
    idle = root / "vm-leases" / "idle.json"

    def mark_old():
        observations = json.loads(idle.read_text())
        observations["podman/default"]["since"] = time.time() - 901
        idle.write_text(json.dumps(observations))

    mark_old()
    result = cli("scan", "--json")
    row = json.loads(result.stdout)["vms"][0]
    assert row["verdict"] == "unleased-overdue"
    assert row["started"] is None
    assert row["last_up"] == "2026-01-03T08:30:00Z"
    build = '[{"Id":"build","Command":["buildah"],"State":"storage"}]'
    fake("podman", {**replies, machine + sudo + ps: (0, build)})
    assert cli("reap", "--apply").returncode == 0
    assert ["podman", "machine", "stop", "default"] not in calls()
    fake("podman", replies)
    assert cli("reap", "--apply").returncode == 0
    mark_old()
    assert cli("reap", "--apply").returncode == 1
    assert calls()[-1] == ["podman", "machine", "stop", "default"]


def test_kiri_asleep_does_not_wake_and_active_cluster_obeys_peer_check(host):
    fake, cli, calls, _, _, age = host
    fake("kiri", {("engine", "status", "--json"): (0, '{"state":"asleep","containers_running":0}')})
    assert cli("reap", "--apply").returncode == 0
    assert calls() == [["kiri", "engine", "status", "--json"]]
    fake("kiri", {
        ("engine", "status", "--json"): (0, '{"state":"running","containers_running":2}'),
        ("machine", "list", "--json"): (0, '[{"name":"dev","image":"ubuntu","state":"running","status":"Up 2 hours"}]'),
        ("k8s", "status", "--json"): (0, '{"state":"running","context":"kiri","port":6443}'),
        ("machine", "stop", "dev"): (0, ""),
        ("k8s", "stop"): (0, ""),
    })
    for backend, name in [("kiri-machine", "dev"), ("kiri-k8s", "kiri")]:
        lease(cli, "acquire", backend, name)
        lease(cli, "release", backend, name)
        age(backend, name)
    fake("paseo", {("ls", "-g", "--json"): (0, '[{"id":"peer","status":"idle"}]')})
    result = cli("reap", "--apply")
    assert result.returncode == 1
    assert "peer check required" in result.stdout
    assert ["kiri", "machine", "stop", "dev"] in calls()
    assert ["kiri", "k8s", "stop"] not in calls()
    # The fake machine continues to appear running; its lease was consumed.
    fake("paseo", {("ls", "-g", "--json"): (0, "[]")})
    assert cli("reap", "--apply").returncode == 1
    assert calls()[-1] == ["kiri", "k8s", "stop"]


def test_unknown_opaque_workload_never_stops(host):
    fake, cli, calls, _, _, age = host
    fake("limactl", {("list", "--json"): (0, '{"name":"interactive","status":"Running"}')})
    lease(cli, "acquire", "lima", "interactive")
    age("lima", "interactive", "touched_at")
    assert cli("reap", "--apply").returncode == 0
    assert all(call[1] == "list" for call in calls())
    assert cli("reap", "--grace", "599").returncode == 2


@pytest.mark.parametrize("state,stops", [("stopped", True), ("running", False)])
def test_apple_system_waits_for_active_vms(host, state, stops):
    fake, cli, calls, _, root, _ = host
    status = ("system", "status")
    listing = ("list", "--all", "--format", "json")
    stop = ("system", "stop")
    replies = {status: (0, "apiserver is running"), listing: (0, "[]"), stop: (0, "")}
    fake("container", replies)
    assert cli("reap", "--apply").returncode == 0
    idle = root / "vm-leases" / "idle.json"
    records = json.loads(idle.read_text())
    records["container-system/apiserver"]["since"] = time.time() - 901
    idle.write_text(json.dumps(records))
    containers = json.dumps([{"configuration": {"id": "held"}, "status": {"state": state}}])
    fake("container", {**replies, listing: (0, containers)})
    assert cli("reap", "--apply").returncode == int(stops)
    assert (["container", *stop] in calls()) == stops


def test_later_lima_boot_is_held_with_stale_release(host):
    fake, cli, calls, _, root, _ = host
    listing = ("list", "--json")
    fake("limactl", {listing: (0, "")})
    lease(cli, "acquire", "lima", "box")
    lease(cli, "release", "lima", "box")
    path = root / "vm-leases" / "leases.json"
    data = json.loads(path.read_text())
    data["lima/box"]["job"].update(touched_at=time.time() - 200000, released_at=time.time() - 172800)
    path.write_text(json.dumps(data))
    fake("limactl", {listing: (0, '{"name":"box","status":"Running","sshLocalPort":50022}')})
    result = cli("scan", "--json")
    assert result.returncode == 0
    row = json.loads(result.stdout)["vms"][0]
    assert (row["verdict"], row["hold"]) == ("in-use", "stale release; verify")
    assert cli("reap", "--apply").returncode == 0
    assert all(call[1] == "list" for call in calls())


@pytest.mark.parametrize("invalid", ["str", {"job": []}, {"job": {"touched_at": True}},
                                   {"job": {"touched_at": 1, "released_at": "yesterday"}}])
def test_malformed_leases_fail_as_config_error(host, invalid):
    fake, cli, calls, _, root, _ = host
    fake("limactl", {("list", "--json"): (0, '{"name":"box","status":"Running"}')})
    path = root / "vm-leases" / "leases.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"lima/box": invalid}))
    for args in [("scan", "--json"), ("reap", "--apply")]:
        result = cli(*args)
        assert result.returncode == 2
        assert "invalid VM state in leases.json" in result.stderr
        assert "Traceback" not in result.stderr
    assert all(call[1] == "list" for call in calls())


def test_lock_contention_has_clear_bounded_error(tmp_path, monkeypatch):
    monkeypatch.setattr(reaper, "LOCK_TIMEOUT", 0)
    with (tmp_path / ".lock").open("w") as other:
        fcntl.flock(other, fcntl.LOCK_EX)
        with pytest.raises(ValueError, match="VM lease lock busy"):
            with reaper.lock(tmp_path):
                pytest.fail("contended lock was acquired")


def test_failed_reprobe_audits_without_stop_attempt(tmp_path, monkeypatch):
    vm = reaper.VM("lima", "box", ("limactl", "stop", "box"))
    releases = tmp_path / "vm-leases"
    releases.mkdir()
    (releases / "leases.json").write_text(json.dumps({
        vm.key: {"job": {"touched_at": time.time() - 1000, "released_at": time.time() - 950}},
    }))

    def fail_probe():
        raise reaper.ProbeError("backend unavailable")

    monkeypatch.setattr(reaper.shutil, "which", lambda tool: tool)
    monkeypatch.setattr(reaper, "inventory", lambda: {"limactl": ([vm], None)})
    monkeypatch.setitem(reaper.PROBES, "limactl", fail_probe)
    monkeypatch.setattr(reaper, "command", lambda *args, **kwargs: pytest.fail("attempted stop"))
    _, errors, rc = reaper.inspect(tmp_path, 900, apply=True)
    assert rc == 3 and errors
    audit = json.loads((tmp_path / "vm-reaper" / "actions.jsonl").read_text())
    assert audit["result"] == "probe-failed"


@pytest.mark.parametrize("age,verdict", [(899, "idle-grace"), (900, "idle-overdue"),
                                          (1799, "idle-overdue"), (1800, "idle-overdue"),
                                          (1801, "in-use")])
def test_opaque_release_allows_three_more_sweeps(age, verdict):
    vm = reaper.VM("lima", "box")
    holders = {"job": {"touched_at": 990, "released_at": 1000}}
    assert reaper.classify(vm, holders, None, 1000 + age, 900)[0] == verdict


def test_unexpected_exception_is_exit_2(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["ade-vm-reaper", "scan"])

    def boom(*_args, **_kwargs):
        raise RuntimeError("reaper boom\nsecond line")

    monkeypatch.setattr(reaper, "inspect", boom)
    assert reaper.main() == 2
    err = capsys.readouterr().err
    assert err == "ade-vm-reaper: runtime error: RuntimeError: reaper boom second line\n"
    assert "Traceback" not in err


def test_reap_audits_abandoned_leases_only_after_confirmed_absence(host):
    fake, cli, _, _, root, _ = host
    fake("limactl", {("list", "--json"): (0, '{"name":"live","status":"Running"}')})
    fake("tart", {("list", "--format", "json"): (1, "")})
    now = time.time()
    old = {"touched_at": now - 90000}
    recent = {"touched_at": now - 600}
    path = root / "vm-leases" / "leases.json"
    path.parent.mkdir(parents=True)
    records = {
        "lima/abandoned": {"a": old, "b": {**old, "released_at": now - 800}},
        "lima/pending": {"a": old, "b": recent},
        "lima/live": {"a": old},
        "lima/released": {"a": {**old, "released_at": now - 1}},
        "tart/failed-probe": {"a": old},
        "podman/backend-absent": {"a": old},
    }
    path.write_text(json.dumps(records))
    assert cli("reap").returncode == 3
    assert json.loads(path.read_text()) == records
    audit = root / "vm-reaper" / "actions.jsonl"
    assert not audit.exists()
    assert cli("reap", "--apply").returncode == 3
    assert set(json.loads(path.read_text())) == {
        "lima/pending", "lima/live", "tart/failed-probe", "podman/backend-absent",
    }
    assert {(row["backend"], row["name"], row["action"], row["result"])
            for row in map(json.loads, audit.read_text().splitlines())} == {
        ("lima", "abandoned", "lease-drop", "abandoned"),
        ("lima", "released", "lease-drop", "released"),
    }
