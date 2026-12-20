"""Replay sampled Tart/Virtualization workloads without starting VMs or notifying live agents."""
import json
import struct
import subprocess
import sys
from types import SimpleNamespace

import pytest

from test_load_watch import load_module

AGENT = "af3817ab-f93d-47a5-b65b-a9cc076e73c1"
OTHER = "4fdc4d58-8208-42d5-937c-5f75a77424af"
RUN = "20261202T015723Z-87529"
HELPERS = ("61003", "36001", "51241", "46161", "57243", "54364", "66908", "91719")


def procargs(path, argv, env):
    fields = [path, "", *argv, *env, "", ""]
    return struct.pack("=i", len(argv)) + "\0".join(fields).encode()


def test_procargs_boundaries_and_vm_name(monkeypatch):
    lw = load_module()
    args = ["/opt/homebrew/bin/tart", "run", "--disk", "secret-path", "--no-graphics",
            "test\x1b[31m\r\n\u202e\u2066vm" + "a" * 150, f"--dir=PASEO_AGENT_ID={OTHER}"]
    raw = procargs(args[0], args, [f"PASEO_AGENT_ID={AGENT}", f"BGRUN_RUN_ID={RUN}", "TOKEN=other-secret"])
    monkeypatch.setattr(lw, "procargs_data", lambda pid: raw)
    arguments, env = lw.vm_process_metadata("33")
    assert env == {b"PASEO_AGENT_ID": AGENT, b"BGRUN_RUN_ID": RUN}
    name = lw.tart_vm_name(arguments)
    assert name.startswith("test31mvm") and len(name) == 80
    assert lw.tart_vm_name(["--unknown-option", "possible-secret"]) == ""
    assert lw.tart_vm_name(["--disk", "secret-path"]) == ""


@pytest.mark.skipif(sys.platform != "darwin", reason="Darwin kernel process arguments")
def test_darwin_procargs_reads_own_child():
    lw = load_module()
    env = {"PASEO_AGENT_ID": AGENT, "BGRUN_RUN_ID": RUN, "TOKEN": "other-secret"}
    # Darwin withholds environment strings for protected system binaries such as /bin/sleep.
    with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], env=env) as child:
        try:
            args, identifiers = lw.vm_process_metadata(str(child.pid))
            assert args == []
            assert identifiers == {b"PASEO_AGENT_ID": AGENT, b"BGRUN_RUN_ID": RUN}
        finally:
            child.terminate()


@pytest.mark.parametrize("case,notice", [
    ("unique", None),
    ("multiple", "loose"),
    ("no_tart", "loose"),
    ("unreadable_tart", "loose"),
    ("changed_owner", "loose"),
    ("non_vm", "nocpu"),
])
def test_sample_window_vm_incident(monkeypatch, tmp_path, case, notice):
    lw = load_module()
    state = {"samples": [], "cooldown": {}}
    tick = 0
    notices, alerts, deliveries = [], [], []
    helper_slots = {1 + i * 2: (pid,) for i, pid in enumerate(HELPERS[:6])}
    helper_slots[15] = HELPERS[6:]

    def table():
        rows = {"87529": (1, lw.MY_UID, 0, "bgrun"),
                "87530": (1, lw.MY_UID, 0, "bgrun")}
        if case not in {"non_vm", "no_tart"}:
            parent = 87530 if case == "changed_owner" and tick < 8 else 87529
            rows["91717"] = (parent, lw.MY_UID, 0.01, "tart run --no-graphics reboot-vm")
            if case in {"multiple", "unreadable_tart"}:
                rows["91718"] = (87530, lw.MY_UID, 0.01, "tart run second-vm")
        # Eight helper lifetimes at 0.20 cores apiece over 16 samples. The last two overlap.
        for pid in helper_slots.get(tick, ()):
            command = "ordinary-worker" if case == "non_vm" else f"/System/XPCServices/{lw.VM_XPC} secret-option"
            rows[pid] = (1, lw.MY_UID, 3.2, command)
            lw.PSTATE[pid] = ("R", 2 * 1024 * 1024)
        return rows

    def kernel_data(pid):
        if pid == "91717":
            return procargs("/bin/tart", ["tart", "run", "--no-graphics", "reboot\u202e-vm"], [])
        if pid == "91718" and case != "unreadable_tart":
            return procargs("/bin/tart", ["tart", "run", "second-vm"], [])
        if pid in {"87529", "87530"}:
            agent = AGENT if pid == "87529" else OTHER
            return procargs("/bin/bash", ["bash"], [f"PASEO_AGENT_ID={agent}", f"BGRUN_RUN_ID={RUN}"])
        return b""

    agents = [{"id": agent, "cwd": str(tmp_path / agent), "provider": "codex", "name": name}
              for agent, name in [(AGENT, "Tart owner"), (OTHER, "Other session")]]
    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    monkeypatch.setattr(lw, "SUSTAIN_S", 300)
    monkeypatch.setattr(lw, "MIN_CORES", 1.5)
    monkeypatch.setattr(lw, "CHURN_SUSTAIN_S", 60)
    monkeypatch.setattr(lw.os, "getloadavg", lambda: (51.6, 50, 30))
    monkeypatch.setattr(lw.os, "cpu_count", lambda: 10)
    monkeypatch.setattr(lw, "now", lambda: 10_000 + 20 * tick)
    monkeypatch.setattr(lw, "load_state", lambda: state)
    monkeypatch.setattr(lw, "save_state", lambda _state: None)
    monkeypatch.setattr(lw, "ps_table", table)
    monkeypatch.setattr(lw, "procargs_data", kernel_data)
    monkeypatch.setattr(lw, "churn_counter", lambda: 20 * tick * 89_368)
    monkeypatch.setattr(lw, "paseo_agents", lambda: (agents, None))
    monkeypatch.setattr(lw, "proc_cwds", lambda pids: {"91717": agents[0]["cwd"]} if "91717" in pids else {})
    monkeypatch.setattr(lw, "git_top", lambda _path: "")
    monkeypatch.setattr(lw, "log", lambda _msg: None)
    monkeypatch.setattr(lw, "not_cpu", lambda *_args: "load summary")
    monkeypatch.setattr(lw, "operator_notice", lambda _s, _t, key, msg: notices.append((key, msg)))
    monkeypatch.setattr(lw, "hermes_ping", lambda msg: alerts.append(msg))
    monkeypatch.setattr(lw, "tell_watcher", lambda *_args, **_kw: None)
    monkeypatch.setattr(lw, "notify", lambda inc, g, *_args: (deliveries.append(g["session"]["id"]) or "sent", inc))
    for hook in ("sample_calm", "guard", "gui_hog_thaw_due", "gui_hog_tick", "chrome_alert", "mds_probe"):
        monkeypatch.setattr(lw, hook, lambda *_args: None)

    for sample_index in range(16):
        tick = sample_index
        assert lw.cmd_sample(SimpleNamespace(dry_run=False, verbose=False)) == 0

    use, span = lw.window(state)
    assert all(use[pid][0] / span == pytest.approx(0.20) for pid in HELPERS)
    assert [key for key, _ in notices] == ([notice] if notice else [])
    incidents = tmp_path / "incidents.jsonl"
    if case == "unique":
        assert deliveries == [AGENT]
        incident = json.loads(incidents.read_text())
        assert incident["agent_id"] == AGENT and incident["cores"] == 1.6
        assert incident["mem_churn_pages_s"] == 89_368
        vm = incident["virtualization"]
        assert vm["helper_pids"] == 8 and vm["pid"] == 91717
        assert vm["peak_rss_kib"] == 4 * 1024 * 1024
        assert vm["tart"][0]["name"] == "reboot-vm"
        assert vm["tart"][0]["bgrun_run_id"] == RUN
        brief = (tmp_path / "briefs" / (incident["id"] + ".md")).read_text()
        assert "Host-wide compressor churn at this sample was 89,368 pages/s" in brief
        assert "secret-option" not in incidents.read_text() + brief
        assert any("Sampled alongside host-wide churn" in alert and "reboot-vm" in alert for alert in alerts)
        assert lw.cmd_sample(SimpleNamespace(dry_run=False, verbose=False)) == 0
        assert notices == []  # The incident cooldown must not reclassify the busy VM as nocpu.
    else:
        assert deliveries == [] and not incidents.exists()
        if notice == "loose":
            assert f"{lw.VM_XPC}: 1.60 cores across 8 sampled helper PIDs" in notices[0][1]
            assert ("no live Tart run" if case == "no_tart" else "owner unresolved") in notices[0][1]


def test_churn_only_episode_retains_ephemeral_vm_samples(monkeypatch, tmp_path):
    """During churn-only episodes (load below LOAD_PER_CORE), vm_samples persists across samples
    so ephemeral VirtualMachine XPC helpers that exit before churn_alert fires are still aggregated."""
    lw = load_module()
    state = {"samples": [], "cooldown": {}}
    tick = 0
    alerts, watched = [], []
    # 4 ticks (0, 20s, 40s, 60s): tick 0 primes churn_counter, tick 1 starts churn_since (t=10020),
    # ticks 2..4 sustain churn for 60s; helpers 61003 & 36001 exit before tick 4 fires churn_alert.
    helper_slots = {1: ("61003",), 2: ("36001",), 3: ("51241",), 4: ()}

    def table():
        rows = {
            "87529": (1, lw.MY_UID, 0.0, "bgrun"),
            "91717": (87529, lw.MY_UID, 0.01, "tart run --no-graphics churn-vm"),
        }
        for pid in helper_slots.get(tick, ()):
            rows[pid] = (1, lw.MY_UID, 2.0, f"/System/XPCServices/{lw.VM_XPC}")
            lw.PSTATE[pid] = ("R", (2 if pid != "36001" else 3) * 1024 * 1024)
        return rows

    def kernel_data(pid):
        if pid == "91717":
            return procargs("/bin/tart", ["tart", "run", "--no-graphics", "churn-vm"], [])
        if pid == "87529":
            return procargs("/bin/bash", ["bash"], [f"PASEO_AGENT_ID={AGENT}", f"BGRUN_RUN_ID={RUN}"])
        return b""

    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    monkeypatch.setattr(lw, "SUSTAIN_S", 300)
    monkeypatch.setattr(lw, "CHURN_SUSTAIN_S", 60)
    monkeypatch.setattr(lw.os, "getloadavg", lambda: (1.0, 1.0, 1.0))  # not hot!
    monkeypatch.setattr(lw.os, "cpu_count", lambda: 10)
    monkeypatch.setattr(lw, "now", lambda: 10_000 + 20 * tick)
    monkeypatch.setattr(lw, "load_state", lambda: state)
    monkeypatch.setattr(lw, "save_state", lambda _state: None)
    monkeypatch.setattr(lw, "ps_table", table)
    monkeypatch.setattr(lw, "procargs_data", kernel_data)
    monkeypatch.setattr(lw, "churn_counter", lambda: 20 * tick * 89_368)
    monkeypatch.setattr(lw, "log", lambda _msg: None)
    monkeypatch.setattr(lw, "hermes_ping", lambda msg: alerts.append(msg) or True)
    monkeypatch.setattr(lw, "tell_watcher", lambda msg, _dry: watched.append(msg) or "sent")
    for hook in ("sample_calm", "guard", "gui_hog_thaw_due", "gui_hog_tick", "chrome_alert", "mds_probe"):
        monkeypatch.setattr(lw, hook, lambda *_args: None)

    for sample_index in range(5):
        tick = sample_index
        assert lw.cmd_sample(SimpleNamespace(dry_run=False, verbose=False)) == 0

    assert state["samples"] == []
    assert len(state["vm_samples"]) == 4
    assert len(alerts) == 1
    assert "3 sampled helper PIDs" in alerts[0]
    assert "3072 MiB peak sampled RSS" in alerts[0]
    assert f"Paseo {AGENT}" in alerts[0]
    assert "churn-vm" in alerts[0]

    # Once churn drops back below CHURN_ALERT_PAGES_S, vm_samples resets cleanly.
    tick = 5
    monkeypatch.setattr(lw, "churn_counter", lambda: 20 * 4 * 89_368)
    assert lw.cmd_sample(SimpleNamespace(dry_run=False, verbose=False)) == 0
    assert state["vm_samples"] == []


def test_vm_attribution_exception_does_not_abort_sample_or_drop_helper_cpu(monkeypatch, tmp_path):
    """When vm_sample raises, cmd_sample falls back to vm=None, logs the error, and keeps raw
    helper CPU in window() (skip_vm=False) so a >=MIN_CORES helper stays visible as loose load."""
    lw = load_module()
    state = {"samples": [], "cooldown": {}}
    logged, notices = [], []
    tick = 0

    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    monkeypatch.setattr(lw, "SUSTAIN_S", 20)
    monkeypatch.setattr(lw, "MIN_CORES", 1.5)
    monkeypatch.setattr(lw.os, "getloadavg", lambda: (50.0, 40.0, 30.0))
    monkeypatch.setattr(lw.os, "cpu_count", lambda: 10)
    monkeypatch.setattr(lw, "now", lambda: 10_000 + 20 * tick)
    monkeypatch.setattr(lw, "load_state", lambda: state)
    monkeypatch.setattr(lw, "save_state", lambda _state: None)
    monkeypatch.setattr(lw, "ps_table", lambda: {"61003": (1, lw.MY_UID, 2.0, lw.VM_XPC)})
    monkeypatch.setattr(lw, "vm_sample", lambda _table: (_ for _ in ()).throw(RuntimeError("boom")))
    monkeypatch.setattr(lw, "paseo_agents", lambda: ([], None))
    monkeypatch.setattr(lw, "proc_cwds", lambda _pids: {})
    monkeypatch.setattr(lw, "churn_counter", lambda: None)
    monkeypatch.setattr(lw, "log", lambda msg: logged.append(msg))
    monkeypatch.setattr(lw, "not_cpu", lambda *_args: "load summary")
    monkeypatch.setattr(lw, "operator_notice", lambda _s, _t, key, msg: notices.append((key, msg)))
    for hook in ("sample_calm", "guard", "gui_hog_thaw_due", "gui_hog_tick", "churn_alert", "chrome_alert", "mds_probe"):
        monkeypatch.setattr(lw, hook, lambda *_args: None)

    for sample_index in range(2):
        tick = sample_index
        assert lw.cmd_sample(SimpleNamespace(dry_run=False, verbose=False)) == 0
    assert state["streak"] == 2
    assert any("vm attribution error" in msg for msg in logged)
    assert [key for key, _ in notices] == ["loose"]
    assert "pid 61003 2.0 cores" in notices[0][1]


def test_churn_to_hot_transition_preserves_churn_vm_window(monkeypatch, tmp_path):
    """If load becomes hot on the tick churn_alert fires after earlier helpers exited,
    churn_alert still receives the retained vm_samples summary instead of vm=None."""
    lw = load_module()
    state = {"samples": [], "cooldown": {}}
    tick = 0
    alerts = []
    helper_slots = {1: ("61003",), 2: ("36001",), 3: (), 4: ()}

    def table():
        rows = {
            "87529": (1, lw.MY_UID, 0.0, "bgrun"),
            "91717": (87529, lw.MY_UID, 0.01, "tart run --no-graphics transition-vm"),
        }
        for pid in helper_slots.get(tick, ()):
            rows[pid] = (1, lw.MY_UID, 2.0, f"/System/XPCServices/{lw.VM_XPC}")
            lw.PSTATE[pid] = ("R", 2 * 1024 * 1024)
        return rows

    def kernel_data(pid):
        if pid == "91717":
            return procargs("/bin/tart", ["tart", "run", "--no-graphics", "transition-vm"], [])
        if pid == "87529":
            return procargs("/bin/bash", ["bash"], [f"PASEO_AGENT_ID={AGENT}", f"BGRUN_RUN_ID={RUN}"])
        return b""

    monkeypatch.setattr(lw, "STATE_DIR", tmp_path)
    monkeypatch.setattr(lw, "SUSTAIN_S", 300)
    monkeypatch.setattr(lw, "CHURN_SUSTAIN_S", 60)
    monkeypatch.setattr(lw.os, "getloadavg", lambda: (50.0, 40.0, 30.0) if tick == 4 else (1.0, 1.0, 1.0))
    monkeypatch.setattr(lw.os, "cpu_count", lambda: 10)
    monkeypatch.setattr(lw, "now", lambda: 10_000 + 20 * tick)
    monkeypatch.setattr(lw, "load_state", lambda: state)
    monkeypatch.setattr(lw, "save_state", lambda _state: None)
    monkeypatch.setattr(lw, "ps_table", table)
    monkeypatch.setattr(lw, "procargs_data", kernel_data)
    monkeypatch.setattr(lw, "churn_counter", lambda: 20 * tick * 89_368)
    monkeypatch.setattr(lw, "log", lambda _msg: None)
    monkeypatch.setattr(lw, "hermes_ping", lambda msg: alerts.append(msg) or True)
    monkeypatch.setattr(lw, "tell_watcher", lambda _msg, _dry: "sent")
    for hook in ("sample_calm", "guard", "gui_hog_thaw_due", "gui_hog_tick", "chrome_alert", "mds_probe"):
        monkeypatch.setattr(lw, hook, lambda *_args: None)

    for sample_index in range(5):
        tick = sample_index
        assert lw.cmd_sample(SimpleNamespace(dry_run=False, verbose=False)) == 0

    assert len(alerts) == 1
    assert "2 sampled helper PIDs" in alerts[0]
    assert "transition-vm" in alerts[0]
    assert f"Paseo {AGENT}" in alerts[0]


@pytest.mark.parametrize("malformed", [False, True])
def test_status_reports_vm_leases_and_survives_malformed_state(monkeypatch, tmp_path, capsys, malformed):
    import ade_vm_reaper as reaper

    lw = load_module()
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setattr(lw, "load_state", lambda: {"samples": []})
    monkeypatch.setattr(lw, "power_probe", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(lw, "calm_load", lambda: {})
    monkeypatch.setattr(reaper.time, "time", lambda: 2000)
    monkeypatch.setattr(reaper, "inventory", lambda: {
        "limactl": ([
            reaper.VM("lima", "overdue"),
            reaper.VM("lima", "unknown"),
            reaper.VM("lima", "stale"),
            reaper.VM("lima", "released"),
            reaper.VM("lima", "active"),
        ], None),
        "kiri": ([reaper.VM("kiri-engine", "engine", busy=True),
                  reaper.VM("kiri-engine", "idle-engine", busy=False)], None),
        "podman": ([reaper.VM("podman", "build", busy=True)], None),
        "container": ([reaper.VM("container-system", "apiserver", busy=True),
                       reaper.VM("container", "opaque")], None),
    })
    path = reaper.state_root() / "vm-leases" / "leases.json"
    path.parent.mkdir(parents=True)
    state = {
        "lima/overdue": {"job": {"touched_at": 990, "released_at": 1000}},
        "lima/stale": {"job": {"touched_at": 1000}},
        "lima/released": {"job": {"touched_at": 1, "released_at": 100}},
        "lima/active": {"job": {"touched_at": 1900}},
    }
    path.write_text(json.dumps({"lima/overdue": []} if malformed else state))
    path.with_name("idle.json").write_text(json.dumps({
        "kiri-engine/idle-engine": {"since": 1000, "seen": 1999, "activity": 0, "lifecycle": None},
    }))

    assert lw.cmd_status(SimpleNamespace(json=False)) == 0
    out = capsys.readouterr().out
    assert "load1" in out
    if malformed:
        assert "VM lima" not in out
    else:
        assert "VM lima overdue: idle-overdue 1000s" in out
        assert "VM lima unknown: unleased (workload unknown)" in out
        assert "VM lima stale: stale open lease" in out
        assert "VM lima released: stale release; verify\n" in out
        assert "VM container opaque: unleased (workload unknown)" in out
        for quiet in ("lima active", "kiri-engine", "podman build", "container-system apiserver"):
            assert f"VM {quiet}" not in out

    assert lw.cmd_status(SimpleNamespace(json=True)) == 0
    data = json.loads(capsys.readouterr().out)
    if malformed:
        assert "vm_idle_offenders" not in data
    else:
        assert {row["name"]: row["status"] for row in data["vm_idle_offenders"]} == {
            "overdue": "idle-overdue", "unknown": "unleased (workload unknown)", "stale": "stale open lease",
            "released": "stale release; verify", "opaque": "unleased (workload unknown)",
        }


@pytest.mark.parametrize("show_vm_sample", [False, True])
def test_probe_exception_marks_status_without_disclosing_message(monkeypatch, capsys, show_vm_sample):
    import ade_vm_reaper as reaper

    lw = load_module()
    samples = [{"d": {}}] if show_vm_sample else []
    monkeypatch.setattr(lw, "load_state", lambda: {"samples": samples})
    monkeypatch.setattr(lw, "power_probe", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(lw, "calm_load", lambda: {})
    monkeypatch.setattr(lw, "vm_window", lambda *_args: {"sample": True})
    monkeypatch.setattr(lw, "vm_description", lambda _vm: "VM sample")

    def broken_probe(*_args):
        raise RuntimeError("sensitive /private/path")

    monkeypatch.setattr(reaper, "inspect", broken_probe)

    assert lw.cmd_status(SimpleNamespace(json=True)) == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["vm_probe_error"] is True
    assert data["vm_probe_error_class"] == "RuntimeError"
    assert "vm_idle_offenders" not in data
    assert "/private/path" not in captured.out
    assert captured.err == ""

    assert lw.cmd_status(SimpleNamespace(json=False)) == 0
    captured = capsys.readouterr()
    notes = [line for line in captured.out.splitlines() if "VM probe unavailable" in line]
    assert notes == (["  VM probe unavailable (RuntimeError)"] if show_vm_sample else [])
    assert "/private/path" not in captured.out
    assert captured.err == ""
