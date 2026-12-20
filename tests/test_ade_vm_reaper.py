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


@pytest.mark.parametrize("bad_home", [
    None, "", "   ", " /opt/h", "/opt/h ", "relative/home",
    "/opt/h\x00x", "/opt/h\nx", "/opt/h\u202ex", "/opt/h\ud800x",
    "/opt/h\u2028x", "/opt/h\u2029x",
])
def test_safe_home_rejects_unsafe_values_without_pwd_fallback(monkeypatch, bad_home):
    env = {} if bad_home is None else {"HOME": bad_home}
    monkeypatch.setattr(reaper.os, "environ", env)
    with pytest.raises(ValueError):
        reaper._safe_home()
    with pytest.raises(ValueError):
        reaper.state_root()


@pytest.mark.parametrize("bad_path", [
    "", "   ", " /opt/s", "/opt/s ", "rel/state",
    "~other", "~other/state", "~//state", "~/\\state",
    "/opt/s\x00x", "/opt/s\tx", "/opt/s\u202ex", "/opt/s\udc00x",
    "/opt/s\u2028x", "/opt/s\u2029x",
])
def test_expand_user_path_and_state_root_reject_unsafe_xdg(monkeypatch, bad_path):
    monkeypatch.setattr(reaper.os, "environ", {"HOME": "/opt/valid-home"})
    with pytest.raises(ValueError):
        reaper._expand_user_path(bad_path)
    if bad_path != "":
        monkeypatch.setattr(reaper.os, "environ", {"HOME": "/opt/valid-home", "XDG_STATE_HOME": bad_path})
        with pytest.raises(ValueError):
            reaper.state_root()


def test_expand_user_path_accepts_home_tilde_and_absolute(monkeypatch):
    monkeypatch.setenv("HOME", "/opt/valid-home")
    monkeypatch.setenv("XDG_STATE_HOME", "~/custom-state")
    assert reaper._expand_user_path("~") == Path("/opt/valid-home")
    assert reaper._expand_user_path("~/custom-state") == Path("/opt/valid-home/custom-state")
    assert reaper.state_root() == Path("/opt/valid-home/custom-state/djbclark-ade")
    monkeypatch.setenv("XDG_STATE_HOME", "")
    assert reaper.state_root() == Path("/opt/valid-home/.local/state/djbclark-ade")


def test_lock_hardening_symlinks_fifo_mode_and_unlock(tmp_path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    link_dir = tmp_path / "link-dir"
    link_dir.symlink_to(real)
    with pytest.raises(ValueError, match="symlink"):
        with reaper.lock(link_dir / "nested"):
            pytest.fail("lock followed symlink ancestor")
    assert not (real / "nested").exists()

    lock_dir = tmp_path / "locks"
    lock_dir.mkdir()
    lock_file = lock_dir / ".lock"
    lock_file.symlink_to(real / "target")
    with pytest.raises(ValueError, match="symlink"):
        with reaper.lock(lock_dir):
            pytest.fail("lock followed symlink lock file")
    lock_file.unlink()

    os.mkfifo(lock_file)
    with pytest.raises(ValueError, match="regular file"):
        with reaper.lock(lock_dir):
            pytest.fail("lock accepted FIFO")
    lock_file.unlink()

    lock_file.write_text("")
    lock_file.chmod(0o644)
    closed_fds = []
    flocks = []
    orig_close = reaper.os.close
    orig_flock = reaper.fcntl.flock

    def track_close(fd):
        closed_fds.append(fd)
        return orig_close(fd)

    def track_flock(fd, op):
        flocks.append(op)
        return orig_flock(fd, op)

    monkeypatch.setattr(reaper.os, "close", track_close)
    monkeypatch.setattr(reaper.fcntl, "flock", track_flock)
    with pytest.raises(RuntimeError, match="boom"):
        with reaper.lock(lock_dir):
            assert stat.S_IMODE(lock_file.stat().st_mode) == 0o600
            raise RuntimeError("boom")
    assert reaper.fcntl.LOCK_UN in flocks
    assert len(closed_fds) == 2


@pytest.mark.parametrize("payload", [
    "NaN",
    "Infinity",
    "-Infinity",
    "1e999",
    '{"a": 1, "a": 2}',
    "[" * 65 + "0" + "]" * 65,
    '"\\ud800"',
    '{"\\udc00": 1}',
    '{"k": "\\ud800"}',
])
def test_loads_strict_json_rejects_hostile_payloads(payload):
    with pytest.raises(ValueError):
        reaper._loads_strict_json(payload)


def test_loads_strict_json_rejects_bool_max_bytes_and_recursion_error(monkeypatch):
    with pytest.raises(ValueError, match="max_bytes"):
        reaper._loads_strict_json("{}", max_bytes=True)
    assert reaper._loads_strict_json('{"emoji": "\\ud83d\\ude00"}') == {"emoji": "\U0001f600"}

    def raise_recursion(*_args, **_kwargs):
        raise RecursionError("too deep")

    monkeypatch.setattr(reaper.json, "loads", raise_recursion)
    with pytest.raises(ValueError, match="too deep"):
        reaper._loads_strict_json("{}")


def test_read_state_hardening_symlinks_fifo_oversize_and_huge_int(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link_dir = tmp_path / "link-dir"
    link_dir.symlink_to(real)
    with pytest.raises(ValueError, match="symlink"):
        reaper.read_state(link_dir / "leases.json")

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    dangling = state_dir / "leases.json"
    dangling.symlink_to(real / "missing.json")
    with pytest.raises(ValueError, match="symlink"):
        reaper.read_state(dangling)
    dangling.unlink()

    fifo = state_dir / "leases.json"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="invalid VM state"):
        reaper.read_state(fifo)
    fifo.unlink()

    big = state_dir / "leases.json"
    big.write_bytes(b" " * (reaper._STATE_MAX_BYTES + 1))
    with pytest.raises(ValueError, match="too large"):
        reaper.read_state(big)

    huge = state_dir / "leases.json"
    huge.write_text('{"lima/box": {"job": {"touched_at": ' + str(10 ** 400) + "}}}")
    with pytest.raises(ValueError, match="invalid VM state"):
        reaper.read_state(huge)


def test_write_state_atomic_refuses_symlink_and_cleans_up_on_base_exception(tmp_path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    link_dir = tmp_path / "link-dir"
    link_dir.symlink_to(real)
    with pytest.raises(ValueError, match="symlink"):
        reaper.write_state(link_dir / "sub" / "leases.json", {})
    assert not (real / "sub").exists()

    target = tmp_path / "nan" / "leases.json"
    with pytest.raises(ValueError):
        reaper.write_state(target, {"x": float("nan")})
    assert not target.parent.exists()

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    leases = state_dir / "leases.json"

    def interrupt_replace(*_args, **_kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr(reaper.os, "replace", interrupt_replace)
    with pytest.raises(KeyboardInterrupt):
        reaper.write_state(leases, {"lima/box": {"job": {"touched_at": 1000}}})
    assert list(state_dir.iterdir()) == []


def test_audit_hardening_sanitizes_and_refuses_symlink_or_fifo(tmp_path):
    reaper_dir = tmp_path / "vm-reaper"
    reaper_dir.mkdir()
    log = reaper_dir / "actions.jsonl"
    log.write_text("")
    log.chmod(0o644)
    reaper.audit(
        tmp_path,
        "lima\x1b[31m\x1b]8;;https://evil.example/?x=1\x07",
        "box\u202e\ud800\u2028\u2029",
        "stop\nnow",
        "err https://user:pass@host.example/path?token=secret#frag",
    )
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    entry = json.loads(log.read_text().strip())
    assert entry["backend"] == "lima"
    assert entry["name"] == "box"
    assert entry["action"] == "stopnow"
    assert entry["result"] == "err https://host.example/path"

    log.unlink()
    log.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(ValueError, match="symlink"):
        reaper.audit(tmp_path, "lima", "box", "stop", "failed")
    log.unlink()

    os.mkfifo(log)
    with pytest.raises(ValueError, match="regular file"):
        reaper.audit(tmp_path, "lima", "box", "stop", "failed")


def test_command_and_probe_hardening(tmp_path, monkeypatch):
    with pytest.raises(reaper.ProbeError, match="arguments"):
        reaper.command("limactl", "bad\x00arg")
    with pytest.raises(reaper.ProbeError, match="arguments"):
        reaper.command()
    for bad_timeout in (True, False, 0, -1, float("nan"), float("inf"), 86401.0, 10 ** 400):
        with pytest.raises(reaper.ProbeError, match="timeout"):
            reaper.command("limactl", "list", timeout=bad_timeout)

    tool = tmp_path / "limactl"
    tool.write_text(f"#!{sys.executable}\nprint('[]')\n")
    tool.chmod(0o700)
    monkeypatch.setenv("ADE_VM_REAPER_TOOL_DIR", str(tmp_path))

    seen = {}

    def fake_run(argv, **kwargs):
        seen.update(kwargs)
        return type("Proc", (), {"returncode": True, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(reaper.subprocess, "run", fake_run)
    with pytest.raises(reaper.ProbeError, match="invalid exit status"):
        reaper.command("limactl", "list")
    assert seen["stdin"] is reaper.subprocess.DEVNULL
    assert seen["encoding"] == "utf-8"
    assert seen["errors"] == "replace"

    def raise_subproc(*_args, **_kwargs):
        raise reaper.subprocess.SubprocessError("secret https://u:p@h/x?t=1#f")

    monkeypatch.setattr(reaper.subprocess, "run", raise_subproc)
    with pytest.raises(reaper.ProbeError, match=r"^limactl list: SubprocessError$"):
        reaper.command("limactl", "list\x1b[31m")
    assert reaper.kiri_peers_clear() is False

    monkeypatch.setattr(reaper, "command", lambda *args, **kwargs: (_ for _ in ()).throw(RecursionError("boom")))
    assert reaper.kiri_peers_clear() is False

    # kiri must not treat containers_running=False as integer 0.
    calls = []

    def fake_kiri_cmd(*argv, **_kwargs):
        calls.append(argv)
        replies = {
            ("kiri", "engine", "status", "--json"): '{"state":"running","containers_running":false}',
            ("kiri", "machine", "list", "--json"): "[]",
            ("kiri", "k8s", "status", "--json"): '{"state":"stopped"}',
        }
        return type("Proc", (), {"returncode": 0, "stdout": replies[argv], "stderr": ""})()

    monkeypatch.setattr(reaper, "command", fake_kiri_cmd)
    vms = reaper.kiri()
    assert vms[0].busy is True
    assert ("kiri", "machine", "list", "--json") in calls
    assert ("kiri", "k8s", "status", "--json") in calls

    def fail_probe():
        raise reaper.ProbeError("bad \x1b[31mhttps://u:p@h/x?t=1#f")

    monkeypatch.setitem(reaper.PROBES, "limactl", fail_probe)
    _, err = reaper.probe("limactl")
    assert err == "limactl: bad https://h/x"

    import types
    monkeypatch.setitem(sys.modules, "ade_try_omarchy", types.SimpleNamespace(
        detect_vm_processes=lambda **_kwargs: (_ for _ in ()).throw(OSError("secret"))
    ))
    assert reaper.omarchy() == ([], "try-omarchy: OSError")


def test_numeric_identifier_change_lease_and_main_guards(monkeypatch):
    for bad in (True, False, float("nan"), float("inf"), float("-inf"), 10 ** 400, "1"):
        assert reaper.numeric_timestamp(bad) is False
        with pytest.raises(ValueError):
            reaper.grace_seconds(bad)
        with pytest.raises(ValueError):
            reaper.classify(reaper.VM("lima", "box"), {}, None, 1000, bad)
    with pytest.raises(ValueError):
        reaper.classify(reaper.VM("lima", "box"), {}, None, 10 ** 400, 900)
    with pytest.raises(ValueError):
        reaper.classify(reaper.VM("lima", "box"), {}, None, 1000, 86400 * 365 + 1)

    for bad_id in ("", "   ", " a", "a ", "-flag", "a/b", "a\\b", ".", "..", "a\x1b[31m", "a\u202e", "a\ud800", "a\u2028"):
        with pytest.raises(ValueError):
            reaper.identifier(bad_id)

    args = type("Args", (), {"backend": "lima", "action": "acquire", "name": "box", "owner": "job", "reason": "ok"})()
    with pytest.raises(ValueError, match="timestamp"):
        reaper.change_lease({}, args, 10 ** 400)
    args.action = "bogus"
    with pytest.raises(ValueError, match="action"):
        reaper.change_lease({}, args, 1000)
    args.action = "acquire"
    args.reason = "bad\x1b[31m"
    with pytest.raises(ValueError, match="reason"):
        reaper.change_lease({}, args, 1000)

    monkeypatch.setattr(reaper.sys, "argv", ["ade-vm-reaper", "scan", "--json"])
    monkeypatch.delenv("HOME", raising=False)
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    assert reaper.main() == 2

    monkeypatch.setenv("HOME", "/opt/valid-home")
    monkeypatch.setattr(reaper, "inspect", lambda *_args, **_kwargs: ([{"x": float("nan")}], [], 0))
    assert reaper.main() == 2

    for exc in (OverflowError("ovf"), RecursionError("rec")):
        monkeypatch.setattr(reaper, "inspect", lambda *_args, _e=exc, **_kwargs: (_ for _ in ()).throw(_e))
        assert reaper.main() == 2

    monkeypatch.setattr(reaper, "inspect", lambda *_args, **_kwargs: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert reaper.main() == 130
