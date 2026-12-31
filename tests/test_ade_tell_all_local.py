"""Offline coverage of the tell-all-local CLI and its Paseo boundaries."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import stat
import sys
import tomllib
from types import SimpleNamespace
import uuid

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import ade_tell_all_local as tell  # noqa: E402

_REAL_GUARD = tell.ade_send_guard.guard


def ident(number):
    return str(uuid.UUID(int=number))


CALLER, LEAD, SECOND, OLD, WORKER, OTHER, LATE, REMOTE = map(ident, range(1, 9))
WORKSPACE = "wks_0123456789abcdef"


def row(agent, status="running", **fields):
    return {"id": agent, "status": status, "archivedAt": None, "title": f"tab-{int(uuid.UUID(agent))}",
            "workspaceId": WORKSPACE, "pendingPermissions": [], **fields}


class Daemon:
    def __init__(self, *agents):
        self.agents = {a["id"]: a for a in agents}
        self.permissions = []
        self.timeline = {}
        self.activity_reads = []

    def status(self):
        return {"serverId": "local-daemon"}

    def list_agents(self, *, include_background, include_archived):
        assert include_background and not include_archived
        return [dict(a) for a in self.agents.values()]

    def list_workspaces(self, *, include_background):
        assert include_background
        return [{"workspaceId": WORKSPACE, "serverId": "local-daemon", "name": "Window"},
                {"workspaceId": WORKSPACE, "serverId": "remote-daemon", "name": "Remote window"}]

    def list_pending_permissions(self):
        return self.permissions

    def inspect_agent(self, agent, *, cli_shape=True):
        result = self.agents[agent]
        return tell.snapshot_to_inspect_dict(result) if cli_shape else dict(result)

    def iter_agent_timeline_pages(self, agent, *, limit):
        assert limit == 35
        yield self.timeline.get(agent, []), None, False

    def get_agent_activity(self, agent, *, limit):
        assert limit == 5
        self.activity_reads.append(agent)
        return {"content": "\x1b[31mInvestigating\x1b[0m\x07\u202e\n" + "x" * 6000}


class Clock:
    now = 0
    on_tick = staticmethod(lambda now: None)

    def __call__(self):
        return self.now

    def sleep(self, delay):
        self.now += delay
        self.on_tick(self.now)


@pytest.fixture(autouse=True)
def isolate(monkeypatch, tmp_path):
    monkeypatch.delenv("ADE_COORD_CONFIG", raising=False)
    monkeypatch.setenv("ADE_COORD_ENROLLMENT_MARKER", str(tmp_path / "no-enrollment"))
    monkeypatch.setenv("ADE_SELF_SESSION_STATE", str(tmp_path))
    monkeypatch.setenv("PASEO_HOME", str(tmp_path))
    def no_live_client(**_kwargs):
        pytest.fail("unexpected Paseo connection in fake test")

    monkeypatch.setattr(tell, "PaseoClient", no_live_client)
    monkeypatch.setattr(tell, "process_table", lambda: {})
    monkeypatch.setattr(tell, "process_agent", lambda pid: "")
    monkeypatch.setattr(tell, "process_cwds", lambda pids: {})
    monkeypatch.setattr(tell.ade_lead_of, "resolve_repo_lead", lambda *a, **kw: {"verified": False})
    monkeypatch.setattr(tell.ade_send_guard, "guard", lambda target, **kw:
                        tell.ade_send_guard.Decision(tell.ade_send_guard.PASS, target))


def monitor(client, clock=None, command=("quiet",)):
    clock = clock or Clock()
    args = tell.parse_args([*command, "--interval", "3", "--poll-seconds", "1", "--json"])
    return tell.Monitor(args, client, CALLER, clock=clock, sleep=clock.sleep)


def perform(session, tmp_path):
    with tell.state_directory(tmp_path) as fd:
        return session.run(tmp_path, fd)


def nats_config(tmp_path, monkeypatch, assignments):
    marker = tmp_path / "generation.json"
    marker.write_text(json.dumps({"generation": "test", "reconciled": True}))
    cfg = tmp_path / "coord.json"
    identity = {"host": "this-host", "server": "local-daemon"}
    data = {"state_dir": str(tmp_path), "generation_manifest": str(marker), "generation": "test",
            "identity": identity, "roles": {}, "aliases": {}, "assignments": {}, "claims": {}}
    cfg.write_text(json.dumps(data))
    registry = tmp_path / "enrolled_registry.json"
    registry.write_text(json.dumps({
        **data, "version": 1,
        "roles": {"role": {"owner": {**identity, "agent": SECOND}, "state": "active", "ownership_epoch": 1}},
        "assignments": {worker: {"recipient_role": "role", "message_id": "round", "ownership_epoch": 1}
                        for worker in assignments},
    }))
    monkeypatch.setenv("ADE_COORD_CONFIG", str(cfg))
    return registry


def handoff(tmp_path, before, after, status):
    record = {"kind": "handoff", "predecessor": before, "successor": after, "status": status,
              "home": str(tmp_path), "ack": {"agent_id": after},
              "acknowledged_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    (tmp_path / f"handoff-{before}.json").write_text(json.dumps(record))


def test_precedence_and_consolidated_designations(monkeypatch, tmp_path):
    superseded = ident(9)
    handoff(tmp_path, OLD, superseded, "archived")
    handoff(tmp_path, superseded, LEAD, "acknowledged")
    nats_config(tmp_path, monkeypatch, [WORKER, LATE])
    monkeypatch.setattr(tell.ade_lead_of, "resolve_repo_lead", lambda repo, **kw:
                        {"lead": SECOND, "verified": repo == "repo"})
    client = Daemon(
        row(CALLER), row(LEAD, "idle"), row(superseded, "idle"), row(SECOND, "idle"),
        row(WORKER, labels={"ade.lead": OLD, "ade.repo": "repo", "paseo.parent-agent-id": SECOND}),
        row(OTHER, labels={"paseo.parent-agent-id": OLD}),
        row(LATE, labels={"ade.repo": "repo"}),
        row(ident(10), labels={"ade.repo": "repo"}),
        row(ident(11), labels={"ade.repo": "unverified"}),
        row(REMOTE, serverId="remote-daemon"),
    )
    session = monitor(client)
    session.refresh()
    assert session.groups == {LEAD: {WORKER, OTHER}, SECOND: {LATE, ident(10)}, ident(11): {ident(11)}}
    assert [session.routes[a]["via"] for a in (WORKER, LATE, ident(10), ident(11))] == [
        "label/parent", "coordination", "verified repo", "direct",
    ]
    message = session.prompt(session.groups[LEAD], "round")
    assert f"{WORKER[:7]} ({WORKER}), {WORKSPACE}, Window, tab-5" in message
    assert f"{OTHER[:7]} ({OTHER}), {WORKSPACE}, Window, tab-6" in message
    assert f"ack {CALLER} round" in message


def test_cycles_self_parent_and_caller_exclusion():
    client = Daemon(
        row(CALLER), row(WORKER, labels={"ade.lead": OTHER}),
        row(OTHER, labels={"ade.lead": WORKER}),
        row(LATE, labels={"ade.lead": LATE}),
        row(SECOND, labels={"paseo.parent-agent-id": CALLER}),
        row(REMOTE, serverId="elsewhere"), row(ident(12), archivedAt="now"),
    )
    session = monitor(client)
    session.refresh()
    assert session.groups == {WORKER: {WORKER}, OTHER: {OTHER}, LATE: {LATE}}
    assert session.caller_owned == {SECOND}
    assert session.routes[WORKER]["via"] == "direct (ownership cycle)"
    assert session.acknowledged() == set()
    assert session.pending() == {WORKER, OTHER, LATE}


def test_standalone_lead_with_acknowledged_handoff_routes_to_successor(tmp_path):
    handoff(tmp_path, OLD, LEAD, "acknowledged")
    session = monitor(Daemon(row(OLD), row(LEAD, "idle")))
    session.refresh()
    assert session.groups == {LEAD: {OLD}}
    assert session.routes[OLD]["via"] == "succession"


def test_registry_unreadable_fallback_and_remote_owner(monkeypatch, tmp_path):
    path = nats_config(tmp_path, monkeypatch, [WORKER])
    data = json.loads(path.read_text())
    data["roles"]["role"]["owner"]["server"] = "elsewhere"
    path.write_text(json.dumps(data))
    assert tell.assignment_owners(tell.coordination()) == {}
    path.write_text("invalid")
    assert tell.assignment_owners(tell.coordination()) == {}

    def unresolved(*args, **kwargs):
        raise tell.ade_coord.CoordinationError("registry unavailable")

    monkeypatch.setattr(tell.ade_lead_of, "resolve_repo_lead", unresolved)
    session = monitor(Daemon(row(WORKER, labels={"ade.lead": OLD, "ade.repo": "repo"})))
    session.refresh()
    assert session.groups == {WORKER: {WORKER}}


def test_quiet_notifies_idle_leads_at_start_and_covers_new_workers(monkeypatch, tmp_path, capsys):
    nats_config(tmp_path, monkeypatch, [OTHER])
    client = Daemon(row(CALLER), row(LEAD, "idle"), row(SECOND, "idle"),
                    row(WORKER, labels={"ade.lead": LEAD}), row(OTHER, "idle"))
    clock = Clock()
    sends = []

    def send(_client, target, prompt, _env):
        sends.append((clock.now, target, prompt))
        ack = prompt.splitlines()[-1]
        client.timeline.setdefault(target, []).append({"item": {"type": "assistant_message", "text": ack}})
        return "queued"

    def tick(now):
        if now == 1:
            client.agents[LATE] = row(LATE, labels={"ade.lead": LEAD})
        if now == 4:
            client.agents[WORKER]["status"] = client.agents[LATE]["status"] = "idle"

    clock.on_tick = tick
    monkeypatch.setattr(tell, "queue_message", send)
    assert perform(monitor(client, clock), tmp_path) == 0
    assert [(when, target) for when, target, _ in sends] == [(0, LEAD), (0, SECOND), (1, LEAD)]
    assert LATE in sends[-1][2] and WORKER not in sends[-1][2]
    progress, complete = map(json.loads, capsys.readouterr().out.splitlines())
    assert progress["report"] == 1 and progress["running"]
    assert complete["elapsed_seconds"] == 4 and complete["running"] == []


def test_idle_permission_and_guard_checks_then_ack(monkeypatch, tmp_path, capsys):
    client = Daemon(row(CALLER), row(WORKER, "starting"))
    clock = Clock()
    guard_calls = []
    send_calls = []

    def tick(now):
        if now == 1:
            client.agents[WORKER]["status"] = "idle"
            client.permissions = [{"agentId": WORKER, "request": {"id": "permission"}}]
        if now == 2:
            client.permissions = []
            client.agents[WORKER]["pendingPermissions"] = [{"id": "raced-card"}]
        if now == 3:
            client.agents[WORKER]["pendingPermissions"] = []
        if now == 6:
            ack = send_calls[0][2].splitlines()[-1]
            client.timeline[WORKER] = [{"type": "assistant_message", "text": ack}]

    def guard(target, **kwargs):
        guard_calls.append((clock.now, target))
        action = tell.ade_send_guard.REDIRECT if clock.now == 3 else tell.ade_send_guard.PASS
        return tell.ade_send_guard.Decision(action, target)

    def send(_client, target, prompt, env):
        send_calls.append((clock.now, target, prompt))
        assert env["PASEO_AGENT_ID"] == CALLER
        return "queued"

    clock.on_tick = tick
    monkeypatch.setattr(tell.ade_send_guard, "guard", guard)
    monkeypatch.setattr(tell, "queue_message", send)
    assert perform(monitor(client, clock, ("run", "--message", "A notice")), tmp_path) == 0
    assert guard_calls == [(2, WORKER), (3, WORKER), (4, WORKER)]
    assert [(when, target) for when, target, _ in send_calls] == [(4, WORKER)]
    first, last = map(json.loads, capsys.readouterr().out.splitlines())
    assert first["pending"] == [WORKER]
    assert last["deliveries"][0]["status"] == "acknowledged"


def test_cli_uses_pinned_host_and_default_safe_queue(monkeypatch):
    def command(argv, **kwargs):
        assert argv == ["paseo", "--host", "127.0.0.1:7263", "send", "--no-wait", "--json",
                        "--behavior", "queue", LEAD, "--prompt", "message"]
        assert kwargs["env"] == {}
        return SimpleNamespace(returncode=5, stdout=json.dumps({"status": "queued", "agentId": LEAD}), stderr="")

    monkeypatch.setattr(tell.subprocess, "run", command)
    target = SimpleNamespace(kind="tcp", host_header="127.0.0.1:7263")
    assert tell.queue_message(SimpleNamespace(target=target), LEAD, "message", {}) == "queued"


def test_older_daemon_queue_rejection_never_falls_back_to_interrupt(monkeypatch):
    calls = []

    def command(argv, **kwargs):
        calls.append(argv)
        return SimpleNamespace(returncode=1, stdout="", stderr='activeTurnBehavior "queue" needs an agent sender')

    monkeypatch.setattr(tell.subprocess, "run", command)
    target = SimpleNamespace(kind="tcp", host_header="127.0.0.1:7263")
    assert "requires a local agent sender" in tell.queue_message(
        SimpleNamespace(target=target), LEAD, "message", {},
    )
    assert len(calls) == 1 and calls[0][calls[0].index("--behavior") + 1] == "queue"


def test_queue_receipt_alone_times_out_without_duplicate_send(monkeypatch, tmp_path, capsys):
    client = Daemon(row(CALLER), row(WORKER, labels={"ade.lead": LEAD}), row(LEAD, "idle"))
    sends = []

    def send(_client, target, prompt, _env):
        sends.append(target)
        # A copy of the request in the user timeline is not a peer acknowledgement.
        client.timeline[target] = [{"type": "user_message", "text": prompt}]
        return "queued"

    monkeypatch.setattr(tell, "queue_message", send)
    assert perform(monitor(client), tmp_path) == 2
    final = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert sends == [LEAD]
    assert final["pending"] == [WORKER]
    assert final["deliveries"][0]["status"] == "queued"


def test_timeout_collects_bounded_diagnostics_and_all_reports(monkeypatch, tmp_path, capsys):
    client = Daemon(row(CALLER), row(LEAD), row(WORKER, labels={"ade.lead": LEAD}, cwd="/work"),
                    row(OTHER, "idle", labels={"ade.lead": LEAD}))
    client.permissions = [{"agentId": LEAD, "request": {"name": "\x1b[31mQuestion\x1b[0m"}}]
    monkeypatch.setattr(tell, "process_table", lambda: {
        1: tell.Process(1, 0, "claude"), 2: tell.Process(2, 1, "bgrun"),
        3: tell.Process(3, 2, "gh-pr-wait"), 4: tell.Process(4, 0, "codex"),
    })
    monkeypatch.setattr(tell, "process_agent", lambda pid: WORKER if pid == 1 else "")
    monkeypatch.setattr(tell, "process_cwds", lambda pids: {pid: "/process-cwd" for pid in pids})
    monkeypatch.setattr(tell, "queue_message", lambda *a: pytest.fail("unexpected send"))
    assert perform(monitor(client), tmp_path) == 2
    reports = list(map(json.loads, capsys.readouterr().out.splitlines()))
    assert [report["report"] for report in reports] == [1, 2, 3]
    assert [report["elapsed_seconds"] for report in reports] == [3, 6, 9]
    final = reports[-1]
    assert json.loads((tmp_path / tell.LATEST).read_text()) == final
    diag = {item["agent"]["id"]: item for item in final["diagnostics"]}
    assert diag[WORKER]["lead"]["id"] == LEAD
    assert diag[LEAD]["pending_permissions"][0]["request"]["name"] == "Question"
    assert len(diag[WORKER]["activity"]["content"]) == 4000
    assert "\x1b" not in diag[WORKER]["activity"]["content"]
    assert "\u202e" not in diag[WORKER]["activity"]["content"]
    assert [p["command"] for p in diag[WORKER]["ps"]["processes"]] == ["bgrun", "gh-pr-wait", "claude"]
    assert diag[WORKER]["ps"]["processes"][0]["cwd"] == "/process-cwd"
    assert diag[WORKER]["ps"]["cwd"] == "/work"
    assert set(client.activity_reads) == {LEAD, WORKER}
    assert final["local_tui_processes_without_paseo_id"] == [{"pid": 4, "provider": "codex"}]


def test_ps_visibility_does_not_report_paseo_tagged_or_nested_providers(monkeypatch):
    monkeypatch.undo()
    rows = (
        " 10 1 /bin/zsh zsh\n"
        " 11 10 /opt/bin/node node /opt/codex.mjs\n"
        " 12 11 /opt/bin/claude claude\n"
        " 13 10 /opt/bin/hermes hermes\n"
    )
    monkeypatch.setattr(tell, "ps_rows", lambda *args: rows)
    assert tell.standalone_tuis(
        tell.process_table(), lambda pid: LEAD if pid == 13 else "",
    ) == [{"pid": 11, "provider": "codex"}]


def test_process_table_excludes_pid1_hermes_gateway_service_only(monkeypatch):
    monkeypatch.undo()
    rows = (
        " 907 1 hermes /nix/store/abc-hermes-env/bin/python3.14 /nix/store/abc-hermes-env/bin/hermes gateway\n"
        " 908 1 /opt/bin/hermes /opt/bin/hermes gateway run\n"
        " 909 1 /opt/bin/hermes /opt/bin/hermes -p explain hermes gateway\n"
        " 910 42 /opt/bin/hermes /opt/bin/hermes gateway\n"
        " 911 1 /opt/bin/hermes /opt/bin/hermes\n"
    )
    monkeypatch.setattr(tell, "ps_rows", lambda *args: rows)
    procs = tell.process_table()
    assert procs[907].name == "hermes-gateway"
    assert procs[908].name == "hermes-gateway"
    assert procs[909].name == "hermes"
    assert procs[910].name == "hermes"
    assert procs[911].name == "hermes"
    assert tell.standalone_tuis(procs, lambda pid: "") == [
        {"pid": 909, "provider": "hermes"},
        {"pid": 910, "provider": "hermes"},
        {"pid": 911, "provider": "hermes"},
    ]


def test_parse_kern_procargs2_agent_id_reads_envp_not_argv_or_apple():
    import struct

    def make_procargs2(exec_path, argv, envp, apple=()):
        parts = [struct.pack("=i", len(argv)), exec_path.encode(), b"\x00\x00\x00"]
        for arg in argv:
            parts.extend([arg.encode(), b"\x00"])
        for env in envp:
            parts.extend([env.encode(), b"\x00"])
        parts.append(b"\x00")
        for item in apple:
            parts.extend([item.encode(), b"\x00"])
        return b"".join(parts)

    env_buf = make_procargs2(
        "/opt/bin/pi",
        ["pi", "--model", "foo"],
        ["SECRET=do-not-leak", f"PASEO_AGENT_ID={WORKER}", "HOME=/tmp"],
    )
    assert tell._parse_kern_procargs2_agent_id(env_buf) == WORKER

    argv_only = make_procargs2(
        "/opt/bin/claude",
        ["claude", "-p", f"PASEO_AGENT_ID={WORKER}"],
        ["HOME=/tmp"],
    )
    assert tell._parse_kern_procargs2_agent_id(argv_only) == ""

    apple_only = make_procargs2(
        "/opt/bin/pi",
        ["pi"],
        ["HOME=/tmp"],
        apple=[f"PASEO_AGENT_ID={WORKER}"],
    )
    assert tell._parse_kern_procargs2_agent_id(apple_only) == ""

    bad_uuid = make_procargs2("/opt/bin/pi", ["pi"], ["PASEO_AGENT_ID=not-a-uuid"])
    assert tell._parse_kern_procargs2_agent_id(bad_uuid) == ""
    assert tell._parse_kern_procargs2_agent_id(b"") == ""
    assert tell._parse_kern_procargs2_agent_id(struct.pack("=i", -1) + b"/bin/pi\x00") == ""


def test_process_agent_uses_ps_then_macos_fallback(monkeypatch):
    monkeypatch.undo()
    monkeypatch.setattr(tell, "ps_rows", lambda *args: f"/opt/bin/pi PASEO_AGENT_ID={LEAD}")
    monkeypatch.setattr(tell, "macos_process_agent_id", lambda pid: pytest.fail("fallback not needed"))
    assert tell.process_agent(123) == LEAD

    monkeypatch.setattr(tell, "ps_rows", lambda *args: "/opt/bin/pi --headless")
    monkeypatch.setattr(tell, "macos_process_agent_id", lambda pid: WORKER if pid == 123 else "")
    assert tell.process_agent(123) == WORKER
    assert tell.process_agent(456) == ""


def test_macos_process_agent_id_skips_non_darwin_and_invalid_pids(monkeypatch):
    monkeypatch.undo()
    monkeypatch.setattr(tell.sys, "platform", "linux")
    assert tell.macos_process_agent_id(os.getpid()) == ""

    monkeypatch.setattr(tell.sys, "platform", "darwin")
    assert tell.macos_process_agent_id(0) == ""
    assert tell.macos_process_agent_id(-5) == ""
    assert tell.macos_process_agent_id("not-a-pid") == ""


def test_empty_early_exit_and_state_mode_and_status(monkeypatch, tmp_path, capsys):
    assert perform(monitor(Daemon(row(CALLER))), tmp_path) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["elapsed_seconds"] == 0
    assert report["kind"] == "complete"
    assert stat.S_IMODE((tmp_path / tell.LATEST).stat().st_mode) == 0o600
    assert sorted(p.name for p in tmp_path.iterdir()) == [tell.LATEST]
    monkeypatch.setenv(tell.STATE_ENV, str(tmp_path))
    assert tell.main(["status", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == report


def test_symlink_refusal(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    source = outside / "other.json"
    source.write_text("original")
    latest = tmp_path / tell.LATEST
    latest.symlink_to(source)
    with tell.state_directory(tmp_path) as fd, pytest.raises(OSError):
        tell.write_report(tmp_path, fd, {"kind": "complete"})
    assert source.read_text() == "original"
    assert tell.main(["status", "--state-dir", str(tmp_path), "--json"]) == 1
    link = tmp_path / "link"
    link.symlink_to(outside, target_is_directory=True)
    with pytest.raises(OSError), tell.state_directory(link, create=True):
        pytest.fail("followed symlink directory")


@pytest.mark.parametrize("command", [
    ["plan", "--quiet", "--dry-run", "--json"],
    ["run", "--message", "text", "--dry-run", "--json"],
    ["quiet", "maintenance", "--dry-run", "--json"],
])
def test_plan_and_dry_run_have_no_mutating_calls(command, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv(tell.STATE_ENV, str(tmp_path / "absent"))
    monkeypatch.setattr(tell, "PaseoClient", lambda **kw: Daemon(row(CALLER), row(WORKER)))
    monkeypatch.setattr(tell, "resolve_paseo_agent_id", lambda: CALLER)
    monkeypatch.setattr(tell.ade_send_guard, "guard", lambda *a, **kw: pytest.fail("send guard called"))
    monkeypatch.setattr(tell, "queue_message", lambda *a: pytest.fail("send called"))
    assert tell.main(command) == 0
    assert json.loads(capsys.readouterr().out)["plan"][0]["target"]["id"] == WORKER
    assert not os.path.exists(tmp_path / "absent")


def test_notified_lead_waking_to_running_is_not_re_notified(monkeypatch, tmp_path):
    client = Daemon(row(CALLER), row(LEAD, "idle"), row(WORKER, labels={"ade.lead": LEAD}))
    clock = Clock()
    sends = []

    def send(_client, target, prompt, _env):
        sends.append((clock.now, target))
        return "queued"

    def tick(now):
        if now == 1:
            # Lead wakes up to process the queued delivery, then goes back idle at tick 2.
            client.agents[LEAD]["status"] = "running"
        elif now == 2:
            client.agents[LEAD]["status"] = "idle"
            client.agents[WORKER]["status"] = "idle"
            ack = f"ack {CALLER} " + "round"
            del ack
        if now == 4:
            pass

    def send_capture(_client, target, prompt, _env):
        sends.append((clock.now, target, prompt.splitlines()[-1]))
        return "queued"

    def tick2(now):
        if now == 1:
            client.agents[LEAD]["status"] = "running"
        elif now == 2:
            client.agents[LEAD]["status"] = "idle"
            client.agents[WORKER]["status"] = "idle"
        elif now == 4 and sends:
            client.timeline[LEAD] = [{"item": {"type": "assistant_message", "text": sends[0][2]}}]

    del sends[:]
    clock.on_tick = tick2
    monkeypatch.setattr(tell, "queue_message", send_capture)
    assert perform(monitor(client, clock), tmp_path) == 0
    assert [(w, t) for w, t, _ in sends] == [(0, LEAD)]


@pytest.mark.parametrize("status", ["starting", "initializing"])
def test_quiet_waits_for_transitional_starting_or_initializing_agents(monkeypatch, tmp_path, status):
    client = Daemon(row(CALLER), row(WORKER, status))
    clock = Clock()
    sends = []

    def send(_client, target, prompt, _env):
        sends.append((clock.now, target))
        ack = prompt.splitlines()[-1]
        client.timeline[target] = [{"item": {"type": "assistant_message", "text": ack}}]
        return "queued"

    def tick(now):
        if now == 2:
            client.agents[WORKER]["status"] = "idle"

    clock.on_tick = tick
    monkeypatch.setattr(tell, "queue_message", send)
    assert perform(monitor(client, clock), tmp_path) == 0
    assert sends == [(2, WORKER)]


def test_broadcast_discovers_initially_idle_agents(monkeypatch, tmp_path, capsys):
    client = Daemon(row(CALLER), row(LEAD, "idle"), row(WORKER, "idle", labels={"ade.lead": LEAD}))
    sends = []

    def send(_client, target, prompt, _env):
        sends.append((target, prompt))
        ack = prompt.splitlines()[-1]
        client.timeline[target] = [{"item": {"type": "assistant_message", "text": ack}}]
        return "queued"

    monkeypatch.setattr(tell, "queue_message", send)
    assert perform(monitor(client, command=("run", "--message", "Heads up")), tmp_path) == 0
    assert [t for t, _ in sends] == [LEAD]
    assert "Heads up" in sends[0][1]
    assert LEAD in sends[0][1] and WORKER in sends[0][1]


def test_operator_send_receipt_waits_for_explicit_ack(monkeypatch, tmp_path, capsys):
    client = Daemon(row(WORKER))
    clock = Clock()
    sends = []

    def send(_client, target, prompt, env):
        assert "PASEO_AGENT_ID" not in env
        sends.append((clock.now, target, prompt.splitlines()[-1]))
        return "sent"

    def tick(now):
        if now == 1:
            client.agents[WORKER]["status"] = "idle"
        elif now == 4 and sends:
            client.timeline[WORKER] = [{"item": {"type": "assistant_message", "text": sends[0][2]}}]

    clock.on_tick = tick
    monkeypatch.setattr(tell, "queue_message", send)
    args = tell.parse_args(["quiet", "--interval", "3", "--poll-seconds", "1", "--json"])
    session = tell.Monitor(args, client, "", clock=clock, sleep=clock.sleep)
    assert perform(session, tmp_path) == 0
    assert sends == [(0, WORKER, sends[0][2])]
    assert "ack operator " in sends[0][2]
    progress, complete = map(json.loads, capsys.readouterr().out.splitlines())
    assert progress["pending"] == [WORKER]
    assert complete["deliveries"][0]["status"] == "acknowledged"


class TransferDaemon(Daemon):
    def __init__(self, server, windows, agents):
        super().__init__(*agents)
        self.server = server
        self.windows = windows
        self.pins = []
        self.patches = []

    def status(self):
        return {"serverId": self.server}

    def list_agents(self, *, include_background, include_archived):
        assert include_background
        return [a for a in self.agents.values() if include_archived or not a.get("archivedAt")]

    def list_workspaces(self, *, include_background):
        assert include_background
        return self.windows

    def set_workspace_pinned(self, workspace):
        self.pins.append(workspace)

    def update_agent_labels(self, ident, labels):
        self.patches.append((ident, labels))
        self.agents[ident]["labels"].update(labels)


def window(number, cwd, title, **extra):
    return {"workspaceId": f"wks_{number:016x}", "cwd": str(cwd),
            "title": title, "isolation": "local"} | extra


def transfer_agent(number, workspace, *, provider="codex", status="idle", session=True, **extra):
    ident_ = ident(number)
    return {"id": ident_, "workspaceId": workspace["workspaceId"], "title": f"tab-{number}",
            "provider": provider, "status": status, "archivedAt": None, "pendingPermissions": [],
            "labels": {}, "persistence": {"sessionId": ident(number + 100)} if session else {}} | extra


def records(store, server, *agents):
    (store / "server-id").write_text(server)
    for a in agents:
        directory = store / "agents" / a["workspaceId"]
        directory.mkdir(parents=True, exist_ok=True)
        (directory / (a["id"] + ".json")).write_text(json.dumps(a))


def plan_args(root, *selection):
    report = root / "parity.json"
    report.write_text(json.dumps({"schema": 1, "server_id": "destination",
                                  "observed_at": int(tell.time.time()),
                                  "providers": ["claude", "codex", "pi"], "ok": True, "missing": []}))
    return tell.parse_args(["transfer-plan", *selection, "--dest-server", "destination",
                            "--dest-root", str(root / "destination"), "--output", str(root / "plan.json"),
                            "--dest-parity-report", str(report)])


def test_transfer_plan_reporting_closure_and_order(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    paths = [tmp_path / name for name in ("repo", "workers", "repo-worker-wt", "other", "claimed", "watch", "stray")]
    for path in paths:
        path.mkdir()
    lead, workers, wt, other, claim, watch, stray = [
        window(i, path, name) for i, (path, name) in enumerate(zip(
            paths, ("LEAD repo", "Renamed", "worker worktree", "OTHER repo", "Claimed", "WATCH all", "LEAD stray"), strict=True
        ), 1)
    ]
    home_window = window(9, home, "Home")
    a = transfer_agent(2, lead, labels={"ade.box": "LEAD", "ade.repo": "repo"})
    b = transfer_agent(3, workers, labels={"ade.lead": OLD})
    c = transfer_agent(5, wt, labels={"paseo.parent-agent-id": SECOND})
    d = transfer_agent(6, other, parentAgentId=WORKER, labels={"ade.box": "OTHER", "ade.repo": "repo"})
    nats_worker = transfer_agent(7, other)
    descendant = transfer_agent(8, claim, parentAgentId=LATE)
    excluded = [transfer_agent(9, watch, labels={"ade.lead": LEAD, "ade.box": "WATCH"}),
                transfer_agent(10, home_window, labels={"ade.lead": LEAD}),
                transfer_agent(11, stray)]
    handoff(tmp_path, OLD, LEAD, "archived")
    reg_path = nats_config(tmp_path, monkeypatch, [LATE])
    registry = json.loads(reg_path.read_text())
    registry["claims"] = {"claim-1": {"role_id": "role", "resources": [str(paths[4] / "resource")]}}
    reg_path.write_text(json.dumps(registry))
    monkeypatch.setattr(tell.ws_names, "all_registered_windows", lambda: {
        workers["workspaceId"]: {"box": "WORKER", "repo": "repo", "lead": OLD}
    })
    monkeypatch.setattr(tell.Transcripts, "size", lambda *args: 20)
    agents = [a, b, c, d, nats_worker, descendant, *excluded]
    records(tmp_path, "source", *agents)
    client = TransferDaemon("source", [other, wt, workers, lead, watch, home_window, stray, claim], agents)
    args = plan_args(tmp_path, "--lead", LEAD)
    result = tell.transfer_plan(args, client)
    assert [w["source_workspace_id"] for w in result["workspaces"]] == [
        w["workspaceId"] for w in (lead, workers, wt, claim, other)
    ]
    updated = {row["old_agent_id"]: row["old_lead_id"] for w in result["workspaces"] for row in w["agents"]}
    assert updated[SECOND] == LEAD
    assert updated[WORKER] == SECOND
    assert updated[LATE] == SECOND
    assert updated[REMOTE] == LATE
    assert result["coordination_roles"] == [{
        "role_id": "role", "old_agent_id": SECOND, "source_claim_ids": ["claim-1"]
    }]
    assert result["eligible_for_native_set"]
    assert result["destination_parity"]["ok"]
    args.dest_parity_report = None
    result = tell.transfer_plan(args, client)
    assert not result["eligible_for_native_set"]
    assert result["destination_parity"]["blocker"] == "missing_or_mismatched_destination_parity_report"
    assert stat.S_IMODE(args.output.stat().st_mode) == 0o600
    assert tell.bounded_json(args.output, tell.MAX_MANIFEST) == result


def test_preflight_archived_blockers_and_native_session_caps(monkeypatch, tmp_path):
    work = tmp_path / "src"
    work.mkdir()
    target = window(1, work, "LEAD repo")
    active = transfer_agent(2, target, status="initializing")
    agy = transfer_agent(3, target, provider="antigravity", archivedAt="archived")
    pi = transfer_agent(4, target, provider="pi")
    absent = transfer_agent(5, target, session=False)
    monkeypatch.setattr(tell.Transcripts, "size", lambda *args: tell.MAX_TRANSFER_BYTES + 1)
    records(tmp_path, "source", active, agy, pi, absent)
    args = plan_args(tmp_path, "--all")
    # The daemon inventory omits the archived Antigravity record in this fixture.
    actual = tell.transfer_plan(args, TransferDaemon("source", [target], [active, pi, absent]))
    w = actual["workspaces"][0]
    assert w["classification"] == tell.HANDOFF
    assert set(w["blockers"]) == {
        "active_agents_require_quiesce", "snap.skipped: unsupported_provider (antigravity)",
        "snap.skipped: unsupported_provider (pi)", "snap.skipped: missing_or_invalid_persistence_session_id",
        "transcripts_over_128_mib", "snapshot_over_128_mib",
    }
    assert len(w["agents"]) == 4
    assert w["agents"][1]["archived"]


def test_workspace_files_git_and_copy(monkeypatch, tmp_path):
    work = tmp_path / "src"
    work.mkdir()
    tell.transfer_git(work, "init", "-q")
    (work / ".gitignore").write_text(".env\n")
    tell.transfer_git(work, "add", ".gitignore")
    tell.transfer_git(work, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                      "commit", "-qm", "fixture")
    (work / ".env").touch()
    target = window(1, work, "LEAD repo", isolation="worktree")
    w = tell.preflight_workspace(target, [], {}, tell.Transcripts())
    assert w["classification"] == tell.READY
    assert w["has_ignored"] and w["copy_required"]
    assert w["head"]
    (work / ".gitmodules").touch()
    w = tell.preflight_workspace(target, [], {}, tell.Transcripts())
    assert "git_submodules" in w["blockers"]
    directory = work / "subdir"
    directory.mkdir()
    assert "git_subdirectory" in tell.preflight_workspace(
        window(2, directory, "Nested"), [], {}, tell.Transcripts())["blockers"]
    with pytest.raises(ValueError, match="protected_workspace_root"):
        tell.workspace_files(Path.home())
    symlink = tmp_path / "link"
    symlink.symlink_to(work)
    with pytest.raises(ValueError, match="symlink_workspace_root"):
        tell.workspace_files(symlink)

    run_git = tell.transfer_git

    def conflicted(cwd, *args, **kwargs):
        if args == ("ls-files", "-u"):
            return SimpleNamespace(stdout=b"unmerged")
        return run_git(cwd, *args, **kwargs)

    monkeypatch.setattr(tell, "transfer_git", conflicted)
    assert "unmerged_index" in tell.preflight_workspace(target, [], {}, tell.Transcripts())["blockers"]
    monkeypatch.setattr(tell, "transfer_git", run_git)
    (work / ".gitmodules").unlink()
    monkeypatch.setattr(tell, "MAX_TRANSFER_BYTES", 1)
    assert "git_bundle_over_128_mib" in tell.preflight_workspace(
        target, [], {}, tell.Transcripts())["blockers"]


def test_file_count_and_regular_json_boundaries(monkeypatch, tmp_path):
    workspace = tmp_path / "many"
    workspace.mkdir()
    monkeypatch.setattr(tell, "MAX_TRANSFER_FILES", 2)
    for name in ("a", "b", "c"):
        (workspace / name).touch()
    result = tell.preflight_workspace(window(1, workspace, "Many"), [], {}, tell.Transcripts())
    assert result["blockers"] == ["file_count_over_20000"]
    path = tmp_path / "manifest"
    original = tmp_path / "original"
    original.write_text("{}")
    path.symlink_to(original)
    with pytest.raises((OSError, ValueError)):
        tell.bounded_json(path, 10)
    with pytest.raises((OSError, ValueError)):
        tell.write_manifest(path, {"new": True})
    assert original.read_text() == "{}"
    with pytest.raises(ValueError):
        tell.bounded_json(original, 1)


def test_scoped_quiet_filters_agents_and_waits_for_cwd_writer(monkeypatch, tmp_path):
    target_dir = tmp_path / "target"
    source_dir = tmp_path / "unrelated"
    target_dir.mkdir()
    source_dir.mkdir()
    lead_window = window(1, target_dir, "LEAD repo")
    unrelated = window(2, source_dir, "LEAD elsewhere")
    lead = transfer_agent(2, lead_window)
    worker = transfer_agent(5, lead_window, status="running", labels={"ade.lead": LEAD})
    stranger = transfer_agent(8, unrelated, status="running")
    clock = Clock()
    client = TransferDaemon("source", [lead_window, unrelated], [lead, worker, stranger])
    session = monitor(client, clock, ("quiet", "--lead", LEAD))
    sent = []

    def send(*args):
        sent.append(args)
        return "queued"

    monkeypatch.setattr(tell, "queue_message", send)
    checks = []

    def writers(windows):
        assert windows == [lead_window]
        checks.append(clock.now)
        return {"complete": clock.now >= 4, "active": [{"pid": 101}] if clock.now < 4 else []}

    monkeypatch.setattr(tell, "writer_status", writers)

    def tick(now):
        if now == 1:
            worker["status"] = "idle"
            client.timeline[LEAD] = [{"type": "assistant_message",
                                      "text": session.ack_text(session.deliveries[0].message_id)}]

    clock.on_tick = tick
    assert perform(session, tmp_path) == 0
    assert checks[-1] == 4
    assert [entry[1] for entry in sent] == [LEAD]
    assert REMOTE not in sent[0][2]
    assert json.loads((tmp_path / tell.LATEST).read_text())["complete"]


def test_writer_cwd_detection_partial_and_outside(monkeypatch, tmp_path):
    target = tmp_path / "target"
    outside = tmp_path / "target-other"
    child = target / "child"
    child.mkdir(parents=True)
    outside.mkdir()
    processes = {
        20: tell.Process(20, 1, "bgrun"), 21: tell.Process(21, 20, "python"),
        22: tell.Process(22, 1, "ninja"), 23: tell.Process(23, 1, "shell"),
    }

    def lsof(argv, **kwargs):
        assert "20,21,22" in argv
        return SimpleNamespace(
            stdout=f"p20\0\nn{outside}\0\np21\0\nn{child}\0\n".encode(),
            stderr=b"permission denied", returncode=1,
        )

    monkeypatch.setattr(tell.subprocess, "run", lsof)
    monkeypatch.setattr(tell.os, "kill", lambda pid, signal: None)
    result = tell.writer_status([window(1, target, "LEAD repo")], processes)
    assert result["active"] == [{"pid": 21, "process": "python", "cwd": str(child.resolve())}]
    assert result["unknown_pids"] == [22]
    assert not result["complete"]
    assert "lsof" in result["error"]


def test_transfer_plan_manifest_documents_native_provider_limits(monkeypatch, tmp_path):
    """Runner parity #1839 follow-up: the manifest names which providers have native
    snapshot coverage, so controllers route grok/cursor seats around it knowingly."""
    source_paths = [tmp_path / "source-lead"]
    source_paths[0].mkdir()
    src = [window(1, source_paths[0], "LEAD repo")]
    lead = transfer_agent(2, src[0], labels={"ade.box": "LEAD", "ade.repo": "repo"})
    monkeypatch.setattr(tell.Transcripts, "size", lambda *args: 0)
    nats_config(tmp_path, monkeypatch, [LEAD])
    records(tmp_path, "source", lead)
    manifest = tell.transfer_plan(plan_args(tmp_path, "--lead", LEAD),
                                  TransferDaemon("source", src, [lead]))
    limits = manifest["native_transfer_limits"]
    assert limits["native_providers"] == ["claude", "codex"]
    assert "cross_host_handoff_required" in limits["note"]


def test_transfer_rebind_dry_run_and_apply(monkeypatch, tmp_path):
    source_paths = [tmp_path / name for name in ("source-lead", "source-worker", "source-other")]
    for path in source_paths:
        path.mkdir()
    src = [window(n, path, f"{box} repo") for n, path, box in zip(
        (1, 2, 3), source_paths, ("LEAD", "WORKERS", "OTHER"), strict=True)]
    lead = transfer_agent(2, src[0], labels={"ade.box": "LEAD", "ade.repo": "repo"})
    worker = transfer_agent(5, src[1], labels={"ade.lead": LEAD, "secret-label": "preserve-me"})
    archived = transfer_agent(6, src[2], labels={"ade.box": "OTHER", "ade.lead": LEAD}, archivedAt="archived")
    agents = [lead, worker, archived]
    monkeypatch.setattr(tell.Transcripts, "size", lambda *args: 0)
    nats_config(tmp_path, monkeypatch, [WORKER])
    registry = tmp_path / "enrolled_registry.json"
    data = json.loads(registry.read_text())
    data["roles"]["role"]["owner"]["agent"] = LEAD
    registry.write_text(json.dumps(data))
    records(tmp_path, "source", *agents)
    manifest = tell.transfer_plan(plan_args(tmp_path, "--lead", LEAD),
                                  TransferDaemon("source", src, agents))
    assert "preserve-me" not in json.dumps(manifest)

    destination = tmp_path / "destination-store"
    destination.mkdir()
    monkeypatch.setenv("PASEO_HOME", str(destination))
    dst, imported = [], []
    for i, (source, info) in enumerate(zip(agents, manifest["workspaces"], strict=True), 10):
        cwd = Path(info["destination_cwd"])
        cwd.mkdir(parents=True)
        w = window(i, cwd, src[i - 10]["title"])
        dst.append(w)
        imported.append(source | {"id": ident(i + 20), "workspaceId": w["workspaceId"],
                                  "labels": dict(source["labels"])})
    records(destination, "destination", *imported)
    incoming = [
        {"id": w["workspaceId"], "workspaceDirectory": w["cwd"], "workspaceKind": "local_checkout",
         "name": w["title"], "pinnedAt": None} for w in dst
    ]
    client = TransferDaemon("destination", incoming, imported)
    sent = []
    monkeypatch.setattr(tell, "queue_message", lambda *args: sent.append(args) or "queued")
    args = tell.parse_args(["transfer-rebind", "--source-manifest", str(tmp_path / "plan.json"),
                            "--dest-server", "destination"])
    dry = tell.transfer_rebind(args, client, "")
    assert not dry["blockers"]
    assert dry["lead_ids"] == {LEAD: imported[0]["id"]}
    assert dry["coordination_actions"][0]["command"] == ["ade-coord", "handoff", "transfer"]
    assert dry["coordination_actions"][0]["next_owner"]["agent"] == imported[0]["id"]
    assert not (client.patches or client.pins or sent)
    args.apply = True
    monkeypatch.setattr(tell.ade_host_parity, "check_destination", lambda *args, **kwargs: {
        "ok": False, "missing": ["path:gsed"],
    })
    refused = tell.transfer_rebind(args, client, "")
    assert refused["blockers"] == [{"reason": "destination_parity_failed", "missing": ["path:gsed"]}]
    assert not (client.patches or client.pins or sent)
    monkeypatch.setattr(tell.ade_host_parity, "check_destination", lambda *args, **kwargs: {"ok": True, "missing": []})
    actual = tell.transfer_rebind(args, client, "")
    assert not actual["blockers"]
    assert client.pins == [dst[0]["workspaceId"], dst[2]["workspaceId"]]
    assert imported[1]["labels"] == {
        "ade.lead": imported[0]["id"], "ade.transferred_from": f"source:{WORKER}",
        "secret-label": "preserve-me",
    }
    assert imported[2]["labels"]["ade.lead"] == imported[0]["id"]
    assert len(sent) == 1 and sent[0][1] == imported[0]["id"]
    assert all(w["workspaceId"] in sent[0][2] for w in dst)
    assert "preserve-me" not in sent[0][2]
    records(destination, "destination", *imported)
    assert not tell.transfer_rebind(args, client, "")["blockers"]
    assert len(sent) == 1
    with pytest.raises(ValueError, match="destination host"):
        tell.transfer_rebind(args, TransferDaemon("source", dst, imported), "")


def test_native_transcripts_include_saved_claude_subagents_and_archived_codex(monkeypatch, tmp_path):
    cwd = tmp_path / "checkout"
    cwd.mkdir()
    claude = tmp_path / "claude"
    codex = tmp_path / "codex"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude))
    monkeypatch.setenv("CODEX_HOME", str(codex))
    workspace = window(1, cwd, "LEAD repo")
    ca = transfer_agent(2, workspace, provider="claude")
    co = transfer_agent(3, workspace)
    claude_session = tell.persisted_session(ca)
    project = claude / "projects" / tell.claude_project(str(cwd))
    subagents = project / claude_session / "subagents"
    subagents.mkdir(parents=True)
    (project / f"{claude_session}.jsonl").write_bytes(b"ab")
    (subagents / "subagent.jsonl").write_bytes(b"abc")
    rollout = codex / "archived_sessions" / f"rollout-{tell.persisted_session(co)}.jsonl"
    rollout.parent.mkdir(parents=True)
    rollout.write_bytes(b"abcd")
    result = tell.preflight_workspace(workspace, [ca, co], {}, tell.Transcripts())
    assert result["classification"] == tell.READY
    assert result["transcript_bytes"] == 9
    monkeypatch.setattr(tell, "MAX_TRANSFER_BYTES", 8)
    result = tell.preflight_workspace(workspace, [ca, co], {}, tell.Transcripts())
    assert result["classification"] == tell.HANDOFF
    assert "transcripts_over_128_mib" in result["blockers"]


def test_transfer_plan_ignores_display_names_for_selection_and_box(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(tell.ws_names, "all_registered_windows", lambda: {})
    monkeypatch.setattr(tell.Transcripts, "size", lambda *args: 0)
    real_dir = tmp_path / "real"
    other_dir = tmp_path / "other"
    watch_dir = tmp_path / "watch"
    for directory in (real_dir, other_dir, watch_dir):
        directory.mkdir()
    w_real = window(1, real_dir, "OTHER wrong-repo")
    w_other = window(2, other_dir, "LEAD real-repo")
    w_watch = window(3, watch_dir, "Custom Watcher")
    agents = [
        transfer_agent(2, w_real, labels={"ade.box": "LEAD", "ade.repo": "real-repo"}),
        transfer_agent(3, w_other, labels={"ade.box": "WORKER", "ade.repo": "other-repo"}),
        transfer_agent(4, w_watch, labels={"ade.role": "watch-all", "ade.repo": "real-repo"}),
    ]
    records(tmp_path, "source", *agents)
    client = TransferDaemon("source", [w_real, w_other, w_watch], agents)
    manifest = tell.transfer_plan(plan_args(tmp_path, "--repo", "real-repo"), client)
    assert [w["source_workspace_id"] for w in manifest["workspaces"]] == [w_real["workspaceId"]]
    assert manifest["workspaces"][0]["box"] == "LEAD"
    assert manifest["workspaces"][0]["repo"] == "real-repo"
    with pytest.raises(ValueError, match="no eligible workspace matched the transfer selection"):
        tell.transfer_plan(plan_args(tmp_path, "--repo", "wrong-repo"), client)


def test_scoped_quiet_excludes_active_caller_in_scope(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(tell.ws_names, "all_registered_windows", lambda: {})
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    lead_window = window(1, target_dir, "LEAD repo")
    caller_lead = transfer_agent(1, lead_window, status="running", labels={"ade.box": "LEAD", "ade.repo": "repo"})
    worker = transfer_agent(5, lead_window, status="running", labels={"ade.lead": CALLER})
    clock = Clock()
    client = TransferDaemon("source", [lead_window], [caller_lead, worker])
    session = monitor(client, clock, ("quiet", "--lead", CALLER))
    monkeypatch.setattr(tell, "writer_status", lambda windows: {"complete": True, "active": []})

    def tick(now):
        if now == 1:
            worker["status"] = "idle"

    clock.on_tick = tick
    assert perform(session, tmp_path) == 0
    report = json.loads((tmp_path / tell.LATEST).read_text())
    assert report["complete"] is True
    assert report["running"] == []


def test_unscoped_quiet_notifies_idle_owner_for_absent_assigned_worker(monkeypatch, tmp_path):
    nats_config(tmp_path, monkeypatch, [WORKER])
    client = Daemon(row(CALLER), row(SECOND, "idle"))
    session = monitor(client, command=("quiet",))
    sent = []
    monkeypatch.setattr(tell, "queue_message", lambda *args: sent.append(args) or "queued")
    session.refresh()
    session.deliver()
    assert SECOND in session.required
    assert [entry[1] for entry in sent] == [SECOND]


def test_scoped_quiet_reads_persisted_archived_intermediate_for_writer_windows(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(tell.ws_names, "all_registered_windows", lambda: {})
    lead_dir = tmp_path / "lead"
    arch_dir = tmp_path / "archived"
    child_dir = tmp_path / "child"
    for directory in (lead_dir, arch_dir, child_dir):
        directory.mkdir()
    w_lead = window(1, lead_dir, "LEAD repo")
    w_arch = window(2, arch_dir, "WORKERS repo")
    w_child = window(3, child_dir, "child-wt")
    lead = transfer_agent(2, w_lead, labels={"ade.box": "LEAD", "ade.repo": "repo"})
    archived_mid = transfer_agent(3, w_arch, archivedAt="archived", labels={"ade.lead": LEAD})
    child = transfer_agent(5, w_child, status="idle", labels={"paseo.parent-agent-id": SECOND})
    records(tmp_path, "source", lead, archived_mid, child)
    client = TransferDaemon("source", [w_lead, w_arch, w_child], [lead, child])
    session = monitor(client, command=("quiet", "--lead", LEAD))
    session.refresh()
    assert w_child["workspaceId"] in {w["workspaceId"] for w in session.writer_windows}
    assert SECOND not in session.running
    assert SECOND not in session.required


def test_transfer_plan_excludes_unselected_roles_and_rebind_blocks_unmapped_role(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(tell.ws_names, "all_registered_windows", lambda: {})
    monkeypatch.setattr(tell.Transcripts, "size", lambda *args: 0)
    lead_dir = tmp_path / "lead"
    archived_dir = tmp_path / "archived-role-ws"
    lead_dir.mkdir()
    archived_dir.mkdir()
    w_lead = window(1, lead_dir, "LEAD repo")
    w_missing = window(2, archived_dir, "Archived Role WS")
    lead = transfer_agent(2, w_lead, labels={"ade.box": "LEAD", "ade.repo": "repo"})
    role_owner = transfer_agent(3, w_missing, labels={"ade.lead": LEAD})
    reg_path = nats_config(tmp_path, monkeypatch, [WORKER])
    cfg_path = tmp_path / "coord.json"
    cfg_data = json.loads(cfg_path.read_text())
    cfg_data["identity"]["server"] = "source"
    cfg_path.write_text(json.dumps(cfg_data))
    reg_data = json.loads(reg_path.read_text())
    reg_data["identity"]["server"] = "source"
    reg_data["roles"]["role"]["owner"]["server"] = "source"
    reg_path.write_text(json.dumps(reg_data))
    records(tmp_path, "source", lead, role_owner)
    client = TransferDaemon("source", [w_lead], [lead])
    manifest = tell.transfer_plan(plan_args(tmp_path, "--lead", LEAD), client)
    assert manifest["coordination_roles"] == []
    assert [r["role_id"] for r in manifest["excluded_coordination_roles"]] == ["role"]
    assert not manifest["eligible_for_native_set"]
    manifest["coordination_roles"] = manifest["excluded_coordination_roles"]
    dest_store = tmp_path / "dest-store"
    dest_store.mkdir()
    monkeypatch.setenv("PASEO_HOME", str(dest_store))
    cwd = Path(manifest["workspaces"][0]["destination_cwd"])
    cwd.mkdir(parents=True)
    dst_w = window(10, cwd, "LEAD repo")
    dst_lead = lead | {"id": ident(30), "workspaceId": dst_w["workspaceId"]}
    records(dest_store, "destination", dst_lead)
    incoming = [{"id": dst_w["workspaceId"], "workspaceDirectory": dst_w["cwd"],
                 "workspaceKind": "local_checkout", "name": dst_w["title"], "pinnedAt": None}]
    rebind = tell.plan_rebind(SimpleNamespace(apply=False, dest_server="destination"),
                              TransferDaemon("destination", incoming, [dst_lead]), manifest)
    assert "coordination role owner has no matched destination agent" in [
        b.get("reason") for b in rebind["blockers"]
    ]


def test_transfer_rebind_remaps_parent_label_and_reconciles_pending_orientation(monkeypatch, tmp_path):
    monkeypatch.setattr(tell.ade_host_parity, "check_destination", lambda *args, **kwargs: {"ok": True, "missing": []})
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(tell.ws_names, "all_registered_windows", lambda: {})
    monkeypatch.setattr(tell.Transcripts, "size", lambda *args: 0)
    src_lead_dir = tmp_path / "src-lead"
    src_child_dir = tmp_path / "src-child"
    src_lead_dir.mkdir()
    src_child_dir.mkdir()
    src = [window(1, src_lead_dir, "LEAD repo"), window(2, src_child_dir, "WORKERS repo")]
    lead = transfer_agent(2, src[0], labels={"ade.box": "LEAD", "ade.repo": "repo"})
    child = transfer_agent(5, src[1], labels={"paseo.parent-agent-id": LEAD})
    records(tmp_path, "source", lead, child)
    manifest = tell.transfer_plan(plan_args(tmp_path, "--lead", LEAD), TransferDaemon("source", src, [lead, child]))

    destination = tmp_path / "dest-store"
    destination.mkdir()
    monkeypatch.setenv("PASEO_HOME", str(destination))
    dst, imported = [], []
    for i, (source, info) in enumerate(zip((lead, child), manifest["workspaces"], strict=True), 10):
        cwd = Path(info["destination_cwd"])
        cwd.mkdir(parents=True)
        w = window(i, cwd, src[i - 10]["title"])
        dst.append(w)
        imported.append(source | {"id": ident(i + 20), "workspaceId": w["workspaceId"],
                                  "labels": dict(source["labels"])})
    records(destination, "destination", *imported)
    incoming = [
        {"id": w["workspaceId"], "workspaceDirectory": w["cwd"], "workspaceKind": "local_checkout",
         "name": w["title"], "pinnedAt": None} for w in dst
    ]
    client = TransferDaemon("destination", incoming, imported)
    sent = []
    monkeypatch.setattr(tell, "queue_message", lambda *args: sent.append(args) or "queued")
    args = tell.parse_args(["transfer-rebind", "--source-manifest", str(tmp_path / "plan.json"),
                            "--dest-server", "destination", "--apply"])
    first = tell.transfer_rebind(args, client, "")
    assert not first["blockers"]
    assert imported[1]["labels"]["ade.lead"] == imported[0]["id"]
    assert imported[1]["labels"]["paseo.parent-agent-id"] == imported[0]["id"]
    assert len(sent) == 1
    records(destination, "destination", *imported)
    assert not tell.transfer_rebind(args, client, "")["blockers"]

    imported[1]["labels"]["paseo.parent-agent-id"] = ident(999)
    records(destination, "destination", *imported)
    conflict = tell.transfer_rebind(args, client, "")
    assert "destination label conflicts with recorded provenance" in [b.get("reason") for b in conflict["blockers"]]
    imported[1]["labels"]["paseo.parent-agent-id"] = imported[0]["id"]
    records(destination, "destination", *imported)

    receipt = destination / "ade-transfer-orientations" / f"{imported[0]['id']}.json"
    receipt.write_text('{"status":"pending"}\n')
    blocked = tell.transfer_rebind(args, client, "")
    assert blocked["applied"]["orientation"] == [{"agent_id": imported[0]["id"], "status": "previous orientation outcome unknown"}]
    assert "--reconcile-unsent-orientation" in blocked["blockers"][0]["recovery"]

    reconcile_args = tell.parse_args([
        "transfer-rebind", "--source-manifest", str(tmp_path / "plan.json"),
        "--dest-server", "destination", "--apply", "--reconcile-unsent-orientation", imported[0]["id"],
    ])
    recovered = tell.transfer_rebind(reconcile_args, client, "")
    assert not recovered["blockers"]
    assert recovered["applied"]["orientation"] == [{"agent_id": imported[0]["id"], "status": "queued"}]
    assert len(sent) == 2
    assert not tell.transfer_rebind(reconcile_args, client, "")["blockers"]
    assert len(sent) == 2


def test_transfer_plan_pi_only_subset_uses_pi_only_parity(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(tell.ws_names, "all_registered_windows", lambda: {})
    monkeypatch.setattr(tell.Transcripts, "size", lambda *args: 0)
    mixed_dir = tmp_path / "mixed"
    other_dir = tmp_path / "other"
    mixed_dir.mkdir()
    other_dir.mkdir()
    w_mixed = window(1, mixed_dir, "LEAD repo")
    w_other = window(2, other_dir, "LEAD elsewhere")

    pi_id = "dc54e4b0-1111-4111-8111-000000000001"
    retired_claude_id = "cc111111-1111-4111-8111-000000000002"
    closed_codex_id = "cd222222-1111-4111-8111-000000000003"
    live_claude_id = "cf333333-1111-4111-8111-000000000004"
    other_claude_id = "ee444444-1111-4111-8111-000000000005"

    pi_seat = transfer_agent(2, w_mixed, provider="pi", status="idle",
                             labels={"ade.box": "LEAD", "ade.repo": "repo"}) | {"id": pi_id}
    retired_claude = transfer_agent(3, w_mixed, provider="claude", status="idle",
                                    labels={"ade.retired": "1"}) | {"id": retired_claude_id}
    closed_codex = transfer_agent(4, w_mixed, provider="codex", status="closed") | {"id": closed_codex_id}
    live_claude = transfer_agent(5, w_mixed, provider="claude", status="idle") | {"id": live_claude_id}
    other_claude = transfer_agent(6, w_other, provider="claude", status="idle",
                                  labels={"ade.box": "LEAD", "ade.repo": "elsewhere"}) | {"id": other_claude_id}

    all_agents = [pi_seat, retired_claude, closed_codex, live_claude, other_claude]
    records(tmp_path, "source", *all_agents)
    client = TransferDaemon("source", [w_mixed, w_other], all_agents)

    pi_parity = tmp_path / "pi-parity.json"
    pi_parity.write_text(json.dumps({
        "schema": 1, "server_id": "destination",
        "observed_at": int(tell.time.time()),
        "providers": ["pi"], "ok": True, "missing": [],
    }))

    def make_args(*selection):
        return tell.parse_args([
            "transfer-plan", *selection,
            "--dest-server", "destination",
            "--dest-root", str(tmp_path / "destination"),
            "--output", str(tmp_path / "plan.json"),
            "--dest-parity-report", str(pi_parity),
        ])

    # Baseline without subsetting demands claude + codex + pi and fails parity.
    broad = tell.transfer_plan(make_args("--lead", pi_id), client)
    assert broad["destination_parity"]["providers"] == ["claude", "codex", "pi"]
    assert not broad["destination_parity"]["ok"]
    assert broad["destination_parity"]["blocker"] == "destination_parity_report_missing_providers"
    assert broad["excluded"] == []

    # Unique prefix combined with --lead plans with pi-only parity and lists excluded rows.
    subset = tell.transfer_plan(make_args("--lead", pi_id, "--agents", "dc54e4b0"), client)
    assert subset["destination_parity"] == {"providers": ["pi"], "ok": True, "blocker": None}
    assert [w["source_workspace_id"] for w in subset["workspaces"]] == [w_mixed["workspaceId"]]
    assert [a["old_agent_id"] for a in subset["workspaces"][0]["agents"]] == [pi_id]
    assert subset["excluded"] == [
        {"agent_id": retired_claude_id, "reason": "not_in_agents"},
        {"agent_id": closed_codex_id, "reason": "not_in_agents"},
        {"agent_id": live_claude_id, "reason": "not_in_agents"},
    ]

    # Standalone --agents selects only the matching workspace and omits unrelated workspaces.
    standalone = tell.transfer_plan(make_args("--agents", pi_id), client)
    assert standalone["destination_parity"] == {"providers": ["pi"], "ok": True, "blocker": None}
    assert [w["source_workspace_id"] for w in standalone["workspaces"]] == [w_mixed["workspaceId"]]
    assert [a["old_agent_id"] for a in standalone["workspaces"][0]["agents"]] == [pi_id]
    assert {e["agent_id"] for e in standalone["excluded"]} == {
        retired_claude_id, closed_codex_id, live_claude_id,
    }


def test_transfer_plan_live_only_excludes_retired_archived_and_closed(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(tell.ws_names, "all_registered_windows", lambda: {})
    monkeypatch.setattr(tell.Transcripts, "size", lambda *args: 0)
    lead_dir = tmp_path / "lead"
    worker_dir = tmp_path / "worker"
    lead_dir.mkdir()
    worker_dir.mkdir()
    w_lead = window(1, lead_dir, "LEAD repo")
    w_worker = window(2, worker_dir, "WORKERS repo")

    live_codex = transfer_agent(2, w_lead, provider="codex", status="idle",
                                labels={"ade.box": "LEAD", "ade.repo": "repo"})
    retired_claude = transfer_agent(3, w_lead, provider="claude", status="idle",
                                    labels={"ade.retired": "1"})
    archived_pi = transfer_agent(4, w_lead, provider="pi", status="idle",
                                 archivedAt="2026-12-01T00:00:00Z")
    closed_claude = transfer_agent(5, w_lead, provider="claude", status="closed")
    retired_worker = transfer_agent(6, w_worker, provider="claude", status="closed",
                                    archivedAt="2026-12-01T00:00:00Z",
                                    labels={"ade.lead": LEAD, "ade.retired": "1"})

    all_agents = [live_codex, retired_claude, archived_pi, closed_claude, retired_worker]
    records(tmp_path, "source", *all_agents)
    client = TransferDaemon("source", [w_lead, w_worker], all_agents)

    codex_parity = tmp_path / "codex-parity.json"
    codex_parity.write_text(json.dumps({
        "schema": 1, "server_id": "destination",
        "observed_at": int(tell.time.time()),
        "providers": ["codex"], "ok": True, "missing": [],
    }))
    args = tell.parse_args([
        "transfer-plan", "--lead", LEAD, "--live-only",
        "--dest-server", "destination",
        "--dest-root", str(tmp_path / "destination"),
        "--output", str(tmp_path / "plan.json"),
        "--dest-parity-report", str(codex_parity),
    ])
    manifest = tell.transfer_plan(args, client)
    assert manifest["destination_parity"] == {"providers": ["codex"], "ok": True, "blocker": None}
    assert manifest["eligible_for_native_set"] is True
    assert [w["source_workspace_id"] for w in manifest["workspaces"]] == [w_lead["workspaceId"]]
    assert [a["old_agent_id"] for a in manifest["workspaces"][0]["agents"]] == [LEAD]
    assert manifest["excluded"] == [
        {"agent_id": retired_claude["id"], "reason": "retired"},
        {"agent_id": archived_pi["id"], "reason": "archived"},
        {"agent_id": closed_claude["id"], "reason": "closed"},
        {"agent_id": retired_worker["id"], "reason": "archived, closed, retired"},
    ]

    # Combining comma-separated --agents with --live-only keeps only live selected rows.
    combo_args = tell.parse_args([
        "transfer-plan", "--lead", LEAD,
        "--agents", f"{LEAD},{retired_claude['id']}", "--live-only",
        "--dest-server", "destination",
        "--dest-root", str(tmp_path / "destination"),
        "--dest-parity-report", str(codex_parity),
    ])
    combo = tell.transfer_plan(combo_args, client)
    assert combo["destination_parity"] == {"providers": ["codex"], "ok": True, "blocker": None}
    assert [a["old_agent_id"] for a in combo["workspaces"][0]["agents"]] == [LEAD]
    excluded_by_id = {row["agent_id"]: row["reason"] for row in combo["excluded"]}
    assert excluded_by_id[retired_claude["id"]] == "retired"
    assert excluded_by_id[closed_claude["id"]] == "closed, not_in_agents"


def test_transfer_plan_agents_unknown_and_ambiguous_fail_closed(monkeypatch, tmp_path, capsys):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(tell.ws_names, "all_registered_windows", lambda: {})
    monkeypatch.setattr(tell.Transcripts, "size", lambda *args: 0)
    work_a = tmp_path / "work-a"
    work_b = tmp_path / "work-b"
    work_a.mkdir()
    work_b.mkdir()
    wa = window(1, work_a, "LEAD repo-a")
    wb = window(2, work_b, "LEAD repo-b")

    id_a1 = "aa111111-0000-4000-8000-000000000001"
    id_a2 = "aa111111-0000-4000-8000-000000000002"
    id_b1 = "bb222222-0000-4000-8000-000000000003"
    a1 = transfer_agent(2, wa, provider="pi", labels={"ade.box": "LEAD", "ade.repo": "repo-a"}) | {"id": id_a1}
    a2 = transfer_agent(3, wa, provider="claude", labels={"ade.retired": "1"}) | {"id": id_a2}
    b1 = transfer_agent(4, wb, provider="codex", labels={"ade.box": "LEAD", "ade.repo": "repo-b"}) | {"id": id_b1}

    records(tmp_path, "source", a1, a2, b1)
    client = TransferDaemon("source", [wa, wb], [a1, a2, b1])
    out_path = tmp_path / "must-not-exist.json"

    def make_args(*selection):
        return tell.parse_args([
            "transfer-plan", *selection,
            "--dest-server", "destination",
            "--dest-root", str(tmp_path / "destination"),
            "--output", str(out_path),
        ])

    # Unknown ID fails closed with zero mutations.
    with pytest.raises(ValueError, match="unknown agent selector"):
        tell.transfer_plan(make_args("--lead", id_a1, "--agents", "deadbeef"), client)
    assert not out_path.exists()

    # Existing agent outside the --lead roster also fails closed.
    with pytest.raises(ValueError, match="unknown agent selector"):
        tell.transfer_plan(make_args("--lead", id_a1, "--agents", id_b1), client)
    assert not out_path.exists()

    # Ambiguous prefix matching more than one agent fails closed.
    with pytest.raises(ValueError, match="ambiguous agent selector"):
        tell.transfer_plan(make_args("--lead", id_a1, "--agents", "aa111111"), client)
    assert not out_path.exists()

    # Empty token in --agents fails closed.
    with pytest.raises(ValueError, match="empty agent ID"):
        tell.transfer_plan(make_args("--lead", id_a1, "--agents", f"{id_a1},"), client)
    assert not out_path.exists()

    # --live-only excluding every requested agent fails closed.
    with pytest.raises(ValueError, match="no eligible agents matched"):
        tell.transfer_plan(make_args("--lead", id_a1, "--agents", id_a2, "--live-only"), client)
    assert not out_path.exists()

    # --live-only alone without a selector is rejected by argparse.
    with pytest.raises(SystemExit) as exc_info:
        tell.parse_args(["transfer-plan", "--live-only", "--dest-server", "destination", "--dest-root", str(tmp_path)])
    assert exc_info.value.code == 2

    # End-to-end CLI returns non-zero exit with clear stderr and zero mutations.
    monkeypatch.setattr(tell, "PaseoClient", lambda **_kw: client)
    rc = tell.main([
        "transfer-plan", "--lead", id_a1, "--agents", "deadbeef",
        "--dest-server", "destination", "--dest-root", str(tmp_path / "destination"),
        "--output", str(out_path), "--json",
    ])
    assert rc == 1
    assert not out_path.exists()
    assert "unknown agent selector" in capsys.readouterr().err


def test_transfer_plan_subset_preserves_workspace_quiesce_blocker(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(tell.ws_names, "all_registered_windows", lambda: {})
    monkeypatch.setattr(tell.Transcripts, "size", lambda *args: 0)
    work = tmp_path / "mixed"
    work.mkdir()
    ws = window(1, work, "LEAD repo")

    lead_seat = transfer_agent(2, ws, provider="codex", status="idle",
                               labels={"ade.box": "LEAD", "ade.repo": "repo"})
    running_sibling = transfer_agent(3, ws, provider="claude", status="running",
                                     labels={"ade.lead": LEAD, "ade.retired": "1"})
    records(tmp_path, "source", lead_seat, running_sibling)
    client = TransferDaemon("source", [ws], [lead_seat, running_sibling])

    codex_parity = tmp_path / "codex-parity.json"
    codex_parity.write_text(json.dumps({
        "schema": 1, "server_id": "destination",
        "observed_at": int(tell.time.time()),
        "providers": ["codex"], "ok": True, "missing": [],
    }))

    def make_args(*selection):
        return tell.parse_args([
            "transfer-plan", *selection,
            "--dest-server", "destination",
            "--dest-root", str(tmp_path / "destination"),
            "--dest-parity-report", str(codex_parity),
        ])

    # --agents narrows parity and agents list, but an excluded running sibling still blocks workspace copy.
    by_agents = tell.transfer_plan(make_args("--lead", LEAD, "--agents", LEAD), client)
    assert by_agents["destination_parity"] == {"providers": ["codex"], "ok": True, "blocker": None}
    assert by_agents["excluded"] == [{"agent_id": SECOND, "reason": "not_in_agents"}]
    assert "active_agents_require_quiesce" in by_agents["workspaces"][0]["blockers"]
    assert by_agents["workspaces"][0]["classification"] == tell.HANDOFF
    assert by_agents["eligible_for_native_set"] is False

    # --live-only excluding a still-running ade.retired=1 sibling also preserves the quiesce blocker.
    by_live = tell.transfer_plan(make_args("--lead", LEAD, "--live-only"), client)
    assert by_live["destination_parity"] == {"providers": ["codex"], "ok": True, "blocker": None}
    assert by_live["excluded"] == [{"agent_id": SECOND, "reason": "retired"}]
    assert "active_agents_require_quiesce" in by_live["workspaces"][0]["blockers"]
    assert by_live["workspaces"][0]["classification"] == tell.HANDOFF
    assert by_live["eligible_for_native_set"] is False


def test_transfer_plan_subset_keeps_excluded_coordination_roles_blocking(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(tell.ws_names, "all_registered_windows", lambda: {})
    monkeypatch.setattr(tell.Transcripts, "size", lambda *args: 0)
    lead_dir = tmp_path / "lead"
    other_dir = tmp_path / "other"
    lead_dir.mkdir()
    other_dir.mkdir()
    w_lead = window(1, lead_dir, "LEAD repo")
    w_other = window(2, other_dir, "LEAD other")

    lead_seat = transfer_agent(2, w_lead, provider="codex", status="idle",
                               labels={"ade.box": "LEAD", "ade.repo": "repo"})
    archived_role_owner = transfer_agent(3, w_lead, provider="claude", status="closed",
                                         archivedAt="2026-12-01T00:00:00Z",
                                         labels={"ade.lead": LEAD})
    unrelated_owner = transfer_agent(6, w_other, provider="codex", status="idle",
                                     labels={"ade.box": "LEAD", "ade.repo": "other"})

    reg_path = nats_config(tmp_path, monkeypatch, [WORKER])
    cfg_path = tmp_path / "coord.json"
    cfg_data = json.loads(cfg_path.read_text())
    cfg_data["identity"]["server"] = "source"
    cfg_path.write_text(json.dumps(cfg_data))
    reg_data = json.loads(reg_path.read_text())
    reg_data["identity"]["server"] = "source"
    reg_data["roles"]["role"]["owner"]["server"] = "source"
    reg_data["roles"]["role"]["owner"]["agent"] = SECOND
    reg_data["roles"]["unrelated-role"] = {
        "state": "active",
        "owner": {"host": "host", "server": "source", "agent": OTHER},
    }
    reg_path.write_text(json.dumps(reg_data))

    all_agents = [lead_seat, archived_role_owner, unrelated_owner]
    records(tmp_path, "source", *all_agents)
    client = TransferDaemon("source", [w_lead, w_other], all_agents)

    codex_parity = tmp_path / "codex-parity.json"
    codex_parity.write_text(json.dumps({
        "schema": 1, "server_id": "destination",
        "observed_at": int(tell.time.time()),
        "providers": ["codex"], "ok": True, "missing": [],
    }))

    def make_args(*selection):
        return tell.parse_args([
            "transfer-plan", *selection,
            "--dest-server", "destination",
            "--dest-root", str(tmp_path / "destination"),
            "--dest-parity-report", str(codex_parity),
        ])

    for selection in (("--lead", LEAD, "--agents", LEAD), ("--lead", LEAD, "--live-only"), ("--agents", LEAD)):
        manifest = tell.transfer_plan(make_args(*selection), client)
        assert manifest["coordination_roles"] == []
        assert [r["role_id"] for r in manifest["excluded_coordination_roles"]] == ["role"]
        assert manifest["eligible_for_native_set"] is False


def test_transfer_plan_agents_short_prefix_and_host_wide_ambiguity_fail_closed(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(tell.ws_names, "all_registered_windows", lambda: {})
    monkeypatch.setattr(tell.Transcripts, "size", lambda *args: 0)
    work_a = tmp_path / "work-a"
    work_b = tmp_path / "work-b"
    watch_dir = tmp_path / "watch"
    for directory in (work_a, work_b, watch_dir):
        directory.mkdir()
    wa = window(1, work_a, "LEAD repo-a")
    wb = window(2, work_b, "LEAD repo-b")
    w_watch = window(3, watch_dir, "WATCH all")

    id_lead = "aa111111-0000-4000-8000-000000000001"
    id_in_roster = "ab000000-0000-4000-8000-000000000002"
    id_outside = "ab000000-0000-4000-8000-000000000003"
    id_watch = "ac000000-0000-4000-8000-000000000004"
    id_in_roster_watch_clash = "ac000000-0000-4000-8000-000000000005"

    lead_a = transfer_agent(2, wa, provider="codex", labels={"ade.box": "LEAD", "ade.repo": "repo-a"}) | {"id": id_lead}
    in_roster = transfer_agent(3, wa, provider="codex", labels={"ade.lead": id_lead}) | {"id": id_in_roster}
    in_roster_2 = transfer_agent(4, wa, provider="codex", labels={"ade.lead": id_lead}) | {"id": id_in_roster_watch_clash}
    outside = transfer_agent(5, wb, provider="codex", labels={"ade.box": "LEAD", "ade.repo": "repo-b"}) | {"id": id_outside}
    watch_agent = transfer_agent(6, w_watch, provider="codex", labels={"ade.box": "WATCH"}) | {"id": id_watch}

    all_agents = [lead_a, in_roster, in_roster_2, outside, watch_agent]
    records(tmp_path, "source", *all_agents)
    # Also plant an id-less disk record in wa to confirm it is reported in excluded rather than dropped silently.
    (tmp_path / "agents" / wa["workspaceId"] / "corrupt.json").write_text(json.dumps({
        "id": "", "workspaceId": wa["workspaceId"], "provider": "claude",
    }))
    client = TransferDaemon("source", [wa, wb, w_watch], all_agents)
    out_path = tmp_path / "must-not-exist.json"

    def make_args(*selection):
        return tell.parse_args([
            "transfer-plan", *selection,
            "--dest-server", "destination",
            "--dest-root", str(tmp_path / "destination"),
            "--output", str(out_path),
        ])

    # Short prefixes (< 8 hex chars) fail closed.
    for short in ("ab", "ab00000", "not-a-hex"):
        with pytest.raises(ValueError, match="at least 8 hex characters"):
            tell.transfer_plan(make_args("--lead", id_lead, "--agents", short), client)
        assert not out_path.exists()

    # 8-hex prefix unique inside --lead roster but ambiguous against an outside workspace fails closed.
    with pytest.raises(ValueError, match="ambiguous agent selector"):
        tell.transfer_plan(make_args("--lead", id_lead, "--agents", "ab000000"), client)
    assert not out_path.exists()

    # 8-hex prefix unique inside --lead roster but ambiguous against a WATCH workspace also fails closed.
    with pytest.raises(ValueError, match="ambiguous agent selector"):
        tell.transfer_plan(make_args("--lead", id_lead, "--agents", "ac000000"), client)
    assert not out_path.exists()

    # Full UUID disambiguates cleanly and lists the corrupt id-less record in excluded.
    plan = tell.transfer_plan(make_args("--lead", id_lead, "--agents", id_in_roster), client)
    assert [a["old_agent_id"] for a in plan["workspaces"][0]["agents"]] == [id_in_roster]
    assert {"agent_id": None, "reason": "invalid_agent_id"} in plan["excluded"]


def test_idle_mode_filters_helpers_and_includes_real_workers_by_default(monkeypatch, tmp_path):
    # Even when a verified repo lead exists, idle mode targets each idle non-worker directly.
    monkeypatch.setattr(tell.ade_lead_of, "infer_repo_from_agent", lambda _row: "repo")
    monkeypatch.setattr(tell.ade_lead_of, "resolve_repo_lead", lambda *_a, **_kw: {"verified": True, "lead": LEAD})
    box_worker = ident(10)
    lead_worker = ident(11)
    parent_label_worker = ident(12)
    parent_field_worker = ident(13)
    herald_worker = ident(14)
    closed_agent = ident(15)
    perm_agent = ident(16)
    running_agent = ident(17)
    # Human-renamed title starting with "worker" but no worker metadata MUST NOT be skipped.
    renamed_non_worker = ident(18)
    # Explicitly marked LEAD sub-leads and interactive child tabs MUST NOT be skipped as workers,
    # while hard exclusions (WORKER box, retired) still apply even if ade.interactive=1 is set.
    sub_lead = ident(19)
    interactive_child = ident(22)
    interactive_worker = ident(23)
    interactive_retired = ident(24)
    bg_worker = ident(30)
    internal_flag_worker = ident(31)
    internal_label_worker = ident(32)
    baton_worker = ident(33)
    slice_worker = ident(34)
    boxes_worker = ident(35)
    placement_worker = ident(36)
    retired_agent = ident(37)
    non_uuid_lead_worker = ident(38)
    coord_worker = ident(39)

    monkeypatch.setattr(tell.ade_coord, "config", lambda: {
        "identity": {"host": "h1", "server": "s1"},
        "roles": {"r1": {"state": "active", "ownership_epoch": 1, "owner": {"host": "h1", "server": "s1", "agent": LEAD}}},
        "assignments": {coord_worker: {"recipient_role": "r1", "ownership_epoch": 1}},
    })

    client = Daemon(
        row(CALLER, "running"),
        row(LEAD, "idle"),
        row(SECOND, "idle"),
        row(renamed_non_worker, "idle", title="worker docs notes"),
        row(sub_lead, "idle", labels={"ade.box": "LEAD", "ade.lead": LEAD, "slice": "sub-lead"}),
        row(interactive_child, "idle", labels={"ade.interactive": "1", "paseo.parent-agent-id": LEAD}),
        row(interactive_worker, "idle", labels={"ade.interactive": "1", "ade.box": "WORKER"}),
        row(interactive_retired, "idle", labels={"ade.interactive": "1", "ade.retired": "1"}),
        row(box_worker, "idle", labels={"ade.box": "WORKER"}),
        row(boxes_worker, "idle", labels={"ade.box": "WORKERS"}),
        row(placement_worker, "idle", labels={"ade.placement": "worker"}),
        row(lead_worker, "idle", labels={"ade.lead": LEAD}),
        row(non_uuid_lead_worker, "idle", labels={"ade.lead": "main"}),
        row(parent_label_worker, "idle", labels={"paseo.parent-agent-id": LEAD}),
        row(parent_field_worker, "idle", parentAgentId=LEAD),
        row(herald_worker, "idle", labels={"herald.role": "summarizer"}),
        row(bg_worker, "idle", background=True),
        row(internal_flag_worker, "idle", internal=True),
        row(internal_label_worker, "idle", labels={"ade.internal": "1"}),
        row(baton_worker, "idle", labels={"baton-writer": "1"}),
        row(slice_worker, "idle", labels={"slice": "s1"}),
        row(retired_agent, "idle", labels={"ade.retired": "1"}),
        row(coord_worker, "idle"),
        row(closed_agent, "closed"),
        row(perm_agent, "idle", pendingPermissions=[{"id": "p1"}]),
        row(running_agent, "running"),
    )

    session = monitor(client, command=("idle", "--non-worker", "--message", "Run /loose", "--delay", "0"))
    session.refresh()
    plan_report = session.report("plan", 0, 0)
    assert plan_report["mode"] == "idle"
    targets = {entry["target"]["id"] for entry in plan_report["plan"]}
    assert targets == {LEAD, SECOND, renamed_non_worker, sub_lead, interactive_child}
    assert all(entry["covered"][0]["via"] == "direct" for entry in plan_report["plan"])
    skipped_by_id = {entry["agent"]["id"]: entry["reason"] for entry in plan_report["skipped"]}
    assert skipped_by_id[interactive_worker] == "worker (label ade.box=WORKER)"
    assert skipped_by_id[interactive_retired] == "retired (label ade.retired)"
    assert skipped_by_id[box_worker] == "worker (label ade.box=WORKER)"
    assert skipped_by_id[boxes_worker] == "worker (label ade.box=WORKERS)"
    assert skipped_by_id[placement_worker] == "worker (label ade.placement=worker)"
    assert skipped_by_id[lead_worker] == "worker (ade.lead)"
    assert skipped_by_id[non_uuid_lead_worker] == "worker (ade.lead)"
    assert skipped_by_id[parent_label_worker] == "worker (paseo.parent-agent-id)"
    assert skipped_by_id[parent_field_worker] == "worker (parentAgentId)"
    assert skipped_by_id[herald_worker] == "helper (label herald.role=summarizer)"
    assert skipped_by_id[bg_worker] == "worker (background=true)"
    assert skipped_by_id[internal_flag_worker] == "internal (internal=true)"
    assert skipped_by_id[internal_label_worker] == "internal (label ade.internal)"
    assert skipped_by_id[baton_worker] == "helper (label baton-writer)"
    assert skipped_by_id[slice_worker] == "worker (label slice)"
    assert skipped_by_id[retired_agent] == "retired (label ade.retired)"
    assert skipped_by_id[coord_worker] == "worker (coordination assignment)"
    assert skipped_by_id[closed_agent] == "status=closed"
    assert skipped_by_id[perm_agent] == "pending_permissions"
    assert skipped_by_id[running_agent] == "status=running"

    # The default and explicit --include-workers select the same real workers.
    for flags in ((), ("--include-workers",)):
        include = monitor(client, command=("idle", *flags, "--message", "Run /loose", "--delay", "0"))
        include.refresh()
        report = include.report("plan", 0, 0)
        assert {entry["target"]["id"] for entry in report["plan"]} == {
            LEAD, SECOND, renamed_non_worker, sub_lead, interactive_child, interactive_worker,
            box_worker, boxes_worker, placement_worker, lead_worker, non_uuid_lead_worker,
            parent_label_worker, parent_field_worker, bg_worker, slice_worker, coord_worker,
        }
        assert all(entry["covered"][0]["via"] == "direct" for entry in report["plan"])


def test_idle_mode_staggers_toctou_and_acks_after_archive(monkeypatch, tmp_path, capsys):
    third = ident(20)
    busy_at_start = ident(21)
    client = Daemon(
        row(CALLER, "running"),
        row(LEAD, "idle"),
        row(SECOND, "idle"),
        row(third, "idle"),
        row(busy_at_start, "running"),
    )
    sleep_calls = []
    sent = []

    class StaggerClock(Clock):
        def sleep(self, delay):
            sleep_calls.append(delay)
            super().sleep(delay)
            # Simulate SECOND becoming busy during the stagger sleep before its fresh inspect.
            if delay == 1.5 and len(sent) == 1:
                client.agents[SECOND]["status"] = "running"

    def fake_send(_client, target, prompt, _env):
        sent.append((target, prompt))
        ack_line = prompt.splitlines()[-1]
        client.timeline[target] = [{"type": "assistant_message", "text": f"Done\n{ack_line}"}]
        # Simulate LEAD completing /loose finish_archive and disappearing from live agents before next poll.
        if target == LEAD:
            client.agents[LEAD]["status"] = "closed"
            client.agents[LEAD]["archivedAt"] = "2026-12-07T13:45:00Z"
        # Simulate busy_at_start finishing later; idle mode must NOT pull it in mid-run.
        client.agents[busy_at_start]["status"] = "idle"
        return "queued"

    monkeypatch.setattr(tell, "queue_message", fake_send)
    clock = StaggerClock()
    args = tell.parse_args(["idle", "Per operator request: run /loose", "--interval", "30",
                            "--poll-seconds", "1", "--delay", "1.5", "--json"])
    session = tell.Monitor(args, client, CALLER, clock=clock, sleep=clock.sleep)
    assert perform(session, tmp_path) == 0

    sent_targets = [target for target, _prompt in sent]
    assert sent_targets == [LEAD, third]
    assert 1.5 in sleep_calls
    for _target, prompt in sent:
        assert "in your final response (do not send a separate paseo send callback)" in prompt
        assert "Covered local agents" not in prompt

    report = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert report["kind"] == "complete"
    assert report["mode"] == "idle"
    assert set(report["acknowledged"]) == {LEAD, third}
    assert report["pending"] == []
    skipped_by_id = {entry["agent"]["id"]: entry for entry in report["skipped"]}
    assert SECOND in skipped_by_id
    assert skipped_by_id[SECOND]["agent"]["status"] == "running"
    assert busy_at_start in skipped_by_id


def test_idle_mode_guards_fresh_toctou_and_fail_closed(monkeypatch, tmp_path, capsys):
    a_refuse = ident(40)
    a_redirect = ident(41)
    a_resumed = ident(42)
    a_unguarded = ident(43)
    a_perm = ident(44)
    a_archived = ident(45)
    a_retired = ident(46)
    a_err = ident(47)
    client = Daemon(
        row(CALLER, "running"),
        row(LEAD, "idle"),
        row(a_refuse, "idle"),
        row(a_redirect, "idle"),
        row(a_resumed, "idle"),
        row(a_unguarded, "idle"),
        row(a_perm, "idle"),
        row(a_archived, "idle"),
        row(a_retired, "idle"),
        row(a_err, "idle"),
    )

    decisions = {
        a_refuse: tell.ade_send_guard.Decision(tell.ade_send_guard.REFUSE, a_refuse, "archived"),
        a_redirect: tell.ade_send_guard.Decision(tell.ade_send_guard.REDIRECT, LEAD, "replaced"),
        a_resumed: tell.ade_send_guard.Decision(tell.ade_send_guard.PASS, a_resumed, "owner", resumed="owner"),
        a_unguarded: tell.ade_send_guard.Decision(
            tell.ade_send_guard.PASS, a_unguarded, "paseo could not inspect the target: not guarded",
        ),
    }
    monkeypatch.setattr(
        tell.ade_send_guard, "guard",
        lambda target, **kw: decisions.get(target, tell.ade_send_guard.Decision(tell.ade_send_guard.PASS, target)),
    )

    orig_inspect = client.inspect_agent

    def flaky_inspect(agent, *, cli_shape=True):
        if not cli_shape:
            if agent == a_perm:
                client.agents[a_perm]["pendingPermissions"] = [{"id": "late-perm"}]
            elif agent == a_archived:
                client.agents[a_archived]["archivedAt"] = "2026-12-07T13:50:00Z"
            elif agent == a_retired:
                client.agents[a_retired]["labels"] = {"ade.retired": "1"}
            elif agent == a_err:
                raise tell.DaemonError("inspect failed")
        return orig_inspect(agent, cli_shape=cli_shape)

    monkeypatch.setattr(client, "inspect_agent", flaky_inspect)

    sent = []

    def fake_send(_client, target, prompt, _env):
        sent.append(target)
        ack_line = prompt.splitlines()[-1]
        client.timeline[target] = [{"type": "assistant_message", "text": ack_line}]
        return "queued"

    monkeypatch.setattr(tell, "queue_message", fake_send)
    session = monitor(client, command=("idle", "--message", "Run /loose", "--delay", "0"))
    assert perform(session, tmp_path) == 0
    assert sent == [LEAD]
    report = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    skipped_by_id = {entry["agent"]["id"]: entry["reason"] for entry in report["skipped"]}
    assert set(skipped_by_id) == {a_refuse, a_redirect, a_resumed, a_unguarded, a_perm, a_archived, a_retired, a_err}
    assert "not guarded" in skipped_by_id[a_unguarded]
    assert skipped_by_id[a_retired] == "retired (label ade.retired)"


def test_idle_dry_run_main_no_writes_and_timeout_skips_unrelated_running(monkeypatch, tmp_path, capsys):
    unrelated_running = ident(50)
    client = Daemon(
        row(CALLER, "running"),
        row(LEAD, "idle"),
        row(unrelated_running, "running"),
    )
    monkeypatch.setattr(tell, "PaseoClient", lambda **_kw: client)
    monkeypatch.setattr(tell, "resolve_paseo_agent_id", lambda: CALLER)
    monkeypatch.setattr(tell, "queue_message", lambda *_a: (_ for _ in ()).throw(AssertionError("dry-run sent")))
    state_dir = tmp_path / "no-create"
    assert tell.main(["idle", "--local-only", "--dry-run", "--state-dir", str(state_dir), "--message", "Run /loose", "--json"]) == 0
    assert not state_dir.exists()
    plan_out = json.loads(capsys.readouterr().out)
    assert plan_out["kind"] == "plan"
    assert [entry["target"]["id"] for entry in plan_out["plan"]] == [LEAD]

    # Timeout diagnostics in idle mode must only diagnose pending targets, never unrelated running agents.
    monkeypatch.setattr(tell, "queue_message", lambda *_a: "queued")
    session = monitor(client, command=("idle", "--message", "Run /loose", "--delay", "0"))
    assert perform(session, tmp_path) == 2
    final = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    diag_ids = {d["agent"]["id"] for d in final["diagnostics"]}
    assert diag_ids == {LEAD}
    assert unrelated_running not in client.activity_reads


def test_idle_lead_post_archive_ack_and_run_non_worker_reconciles(monkeypatch, tmp_path, capsys):
    # idle --lead must not crash on poll 2 when the lead archives itself after /loose.
    client = Daemon(row(CALLER, "running"), row(LEAD, "idle"))
    monkeypatch.setattr(tell, "agent_records", lambda *_a: {})
    monkeypatch.setattr(tell, "verified_paseo_home", lambda *_a: tmp_path)
    sent = []

    def fake_send(_client, target, prompt, _env):
        sent.append(target)
        ack_line = prompt.splitlines()[-1]
        client.timeline[target] = [{"type": "assistant_message", "text": ack_line}]
        client.agents[target]["status"] = "closed"
        client.agents[target]["archivedAt"] = "2026-12-07T13:55:00Z"
        return "queued"

    monkeypatch.setattr(tell, "queue_message", fake_send)
    session = monitor(client, command=("idle", "--lead", LEAD, "--message", "Run /loose", "--delay", "0"))
    assert perform(session, tmp_path) == 0
    assert sent == [LEAD]

    # run --non-worker reconciles dynamic worker labels for unattempted agents.
    dynamic_worker = ident(55)
    client2 = Daemon(row(CALLER, "running"), row(dynamic_worker, "running"))
    session2 = monitor(client2, command=("run", "--non-worker", "--message", "Hi"))
    session2.refresh()
    assert dynamic_worker in session2.required
    client2.agents[dynamic_worker]["labels"] = {"ade.box": "WORKER"}
    session2.refresh()
    assert dynamic_worker not in session2.required
    assert dynamic_worker in session2.skipped


def test_idle_cli_arg_validation():
    parsed = tell.parse_args(["idle", "Run /loose"])
    assert parsed.command == "idle"
    assert parsed.direct is True
    assert parsed.idle_only is True
    assert parsed.non_worker is False
    assert parsed.delay == 10.0
    assert parsed.message == "Run /loose"

    run_parsed = tell.parse_args(["run", "--message", "hi"])
    assert run_parsed.direct is False
    assert run_parsed.idle_only is False
    assert run_parsed.non_worker is False
    assert run_parsed.delay == 0.0

    for bad in (
        ["idle"],
        ["idle", "   "],
        ["idle", "pos", "--message", "flag"],
        ["idle", "Run /loose", "--delay", "-1"],
        ["idle", "--codex-plan-mode", "Anything"],
        ["idle", "Run /loose", "--include-workers", "--non-worker"],
        ["plan", "--quiet", "--idle-only"],
        ["plan", "--quiet", "--direct"],
        ["plan", "--quiet", "--non-worker"],
        ["plan", "--quiet", "--codex-plan-mode"],
        ["plan", "--idle-only", "--message", "hi"],
        ["run", "--idle-only", "--message", "hi"],
    ):
        with pytest.raises(SystemExit):
            tell.parse_args(bad)


def test_codex_plan_flag_only_routes_an_owned_slash_invocation(monkeypatch, tmp_path, capsys):
    codex_profile, codex_worker, claude_agent = map(ident, (60, 61, 62))
    assert tell.is_codex_provider("codex-mcp-chrome-devtools/gpt-6.2-sol")
    assert not tell.is_codex_provider("claude/claude-sonnet-5-5")
    client = Daemon(
        row(CALLER), row(LEAD, "idle", provider="codex"), row(codex_profile, "idle", provider="openai/gpt-6"),
        row(claude_agent, "idle", provider="claude"), row(codex_worker, "idle", provider="codex", background=True),
    )
    prompts = {}
    def fake_send(_client, target, prompt, _env):
        prompts[target] = prompt
        client.timeline[target] = [{"type": "assistant_message", "text": prompt.splitlines()[-1]}]
        return "queued"

    monkeypatch.setattr(tell, "queue_message", fake_send)
    session = monitor(client, command=("idle", "--no-quota-switch", "--codex-plan-mode", "/loose\nFollow the skill.", "--delay", "0"))
    assert perform(session, tmp_path) == 0
    assert prompts[LEAD].startswith("/loose\n")
    assert prompts[codex_profile].startswith("/loose\n")
    assert prompts[codex_worker].startswith("Run /loose.\n")
    assert prompts[claude_agent].startswith("Run /loose.\n")
    report = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    by_target = {d["target"]: d for d in report["deliveries"]}
    assert by_target[LEAD]["plan_mode"] == "plugin-requested"
    assert by_target[codex_worker]["plan_mode"] == "preserved-worker-mode"
    assert "plan_mode" not in by_target[claude_agent]


def test_explicit_plan_reset_checks_idle_and_permission_before_touching_one_tab(capsys):
    client = Daemon(row(LEAD, "idle", provider="codex", options={"plan_mode": True}))
    calls = []

    def feature(agent, name, value):
        calls.append((agent, name, value))
        client.agents[agent]["options"][name] = value

    client.set_agent_feature = feature
    args = tell.parse_args(["reset-plan-mode", LEAD, "--json"])
    client.agents[LEAD]["status"] = "closed"
    with pytest.raises(ValueError, match="fresh idle"):
        tell.reset_plan_mode(client, args, CALLER)
    client.agents[LEAD]["status"] = "idle"
    client.permissions = [{"agentId": LEAD}]
    with pytest.raises(ValueError, match="permission check"):
        tell.reset_plan_mode(client, args, CALLER)
    assert not calls
    client.permissions = []
    assert tell.reset_plan_mode(client, args, CALLER) == 0
    assert calls == [(LEAD, "plan_mode", False)]
    assert json.loads(capsys.readouterr().out)["plan_mode"] is False


def test_fleet_idle_sweep_keeps_host_boundaries_and_staggers_each_box(monkeypatch):
    remote_endpoint = "wss://remote.example.test:7263"
    closed, became_closed, helper = map(ident, (70, 71, 72))
    local = Daemon(row(CALLER), row(LEAD, "idle"), row(SECOND, "idle"))
    remote = [row(REMOTE, "idle"), row(WORKER, "idle", background=True),
              row(closed, "closed"), row(became_closed, "idle"),
              row(helper, "idle", labels={"herald.role": "summarizer"})]
    remote_ack = {}

    def host(label, server_id, endpoint, status="online"):
        return {"label": label, "serverId": server_id, "targetDescription": endpoint,
                "enabled": True, "status": status}

    def hosts(_env):
        return [host("remote", "remote-daemon", remote_endpoint),
                host("remote-alias", "remote-daemon", remote_endpoint),
                host("renamed", "dann-daemon", "wss://dann.example.test:7263"),
                host("offline", "offline-daemon", "wss://offline.example.test:7263", "offline")]

    class Routed:
        def fetch_agents(self, **_kwargs):
            return remote

        def fetch_workspaces(self, **_kwargs):
            return [{"workspaceId": WORKSPACE, "name": "Remote Window"}]

        def list_pending_permissions(self, *, include_archived=True):
            return []

        def fetch_agent(self, ident):
            match = next(agent for agent in remote if agent["id"] == ident)
            return match | ({"status": "closed"} if ident == became_closed else {})

        def iter_agent_timeline_pages(self, ident, **_kwargs):
            yield remote_ack.get(ident, []), None, None

    monkeypatch.setattr(tell, "connected_idle_hosts", hosts)
    @tell.contextmanager
    def connect(_client):
        yield Routed()

    monkeypatch.setattr(tell.RemoteIdleClient, "connect", connect)
    monkeypatch.setattr(tell, "local_host_name", lambda: "bigmac")
    sent = []
    def fake_send(client, target, prompt, _env):
        box = "local-daemon" if client is local else client.server
        sent.append((box, target))
        timeline = local.timeline if client is local else remote_ack
        timeline[target] = [{"type": "assistant_message", "text": prompt.splitlines()[-1]}]
        return "queued"

    monkeypatch.setattr(tell, "queue_message", fake_send)
    sweep = tell.FleetIdleSweep(monitor(local, command=("idle", "--no-quota-switch", "/loose")))
    sleeps = {server: [] for server in sweep.monitors}
    for server, (_, m) in sweep.monitors.items():
        m.sleep = sleeps[server].append
    sweep.refresh()
    assert not sent
    planned = sweep.report("plan", 0, 0)
    assert [(box["host"], box["server_id"]) for box in planned["hosts"]] == [
        ("bigmac", "local-daemon"), ("remote", "remote-daemon")]
    assert planned["excluded_hosts"][0]["server_id"] == "dann-daemon"
    sweep.deliver()
    sweep.deliver()
    assert set(sent) == {("local-daemon", LEAD), ("local-daemon", SECOND),
                         ("remote-daemon", REMOTE), ("remote-daemon", WORKER)}
    assert len(sent) == 4
    assert sleeps["local-daemon"] == [10]
    # The stale idle row may be the second candidate and costs a stagger before rechecking.
    assert sleeps["remote-daemon"] and all(delay == 10 for delay in sleeps["remote-daemon"])
    assert not sweep.pending()
    final = sweep.report("complete", 0, 0)
    assert set(final["acknowledged"]) == {LEAD, SECOND, REMOTE, WORKER}
    skipped = {row["agent"]["id"] for row in final["skipped"]}
    assert {closed, became_closed, helper} <= skipped


def test_fleet_unavailable_box_is_visible_without_preventing_local_preview(monkeypatch):
    local = Daemon(row(LEAD, "idle"))
    def cli(*args, env, allow_status_handshake=False):
        if args == ("host", "ls"):
            return [{"label": "remote", "serverId": "remote-daemon", "enabled": True,
                     "status": "online", "targetDescription": "wss://remote.example.test:7263"}]
        raise tell.DaemonError("unreachable")
    monkeypatch.setattr(tell, "paseo_json", cli)
    def unavailable(_client):
        raise tell.DaemonError("unreachable")

    monkeypatch.setattr(tell.RemoteIdleClient, "verify_server", unavailable)
    monkeypatch.setattr(tell, "local_host_name", lambda: "bigmac")
    sweep = tell.FleetIdleSweep(monitor(local, command=("idle", "--no-quota-switch", "/loose")))
    sweep.refresh()
    d = sweep.report("plan", 0, 0)
    assert d["plan"][0]["target"]["id"] == LEAD
    assert d["unavailable_hosts"] == [{"host": "remote", "server_id": "remote-daemon",
                                       "reason": "refresh failed"}]
    assert sweep.pending()


def test_remote_queue_ambiguous_failure_is_not_retried_and_never_falls_back(monkeypatch):
    attempts = []

    def websocket():
        attempts.append("connect")
        raise TimeoutError

    monkeypatch.setattr(tell, "PaseoClient", lambda **kw: SimpleNamespace(websocket=websocket))
    monkeypatch.setattr(tell.subprocess, "run", lambda *a, **kw: pytest.fail("CLI fallback"))
    env = {"PASEO_AGENT_ID": CALLER}
    client = tell.RemoteIdleClient("remote-daemon", "wss://remote.example.test:7263", env)
    assert tell.queue_message(client, REMOTE, "sweep prompt", env) == "send outcome unknown (unconfirmed response)"
    assert attempts == ["connect"]


def test_remote_endpoint_reassignment_fails_closed_before_inventory_and_before_send(monkeypatch):
    endpoint = "wss://remote.example.test:7263"
    observed = "wrong-daemon"
    reads = []
    class Routed:
        @property
        def server_info(self):
            return {"serverId": observed}

        def fetch_agents(self, **_kwargs):
            reads.append("inventory")
            return [row(REMOTE, "idle")]

        def fetch_workspaces(self, **_kwargs):
            return []

        def list_pending_permissions(self, *, include_archived=True):
            return []

    class Local:
        @tell.contextmanager
        def routed(self, server):
            assert server == "remote-daemon"
            reads.append("verify")
            yield Routed()

    @tell.contextmanager
    def websocket():
        yield Local()

    monkeypatch.setattr(tell, "PaseoClient", lambda **kw: SimpleNamespace(websocket=websocket))
    monkeypatch.setattr(tell, "queue_message", lambda *_args: pytest.fail("sent to mismatched box"))
    args = tell.parse_args(["idle", "/loose"])
    remote = tell.RemoteIdleClient("remote-daemon", endpoint, {})
    m = tell.Monitor(args, remote, CALLER, server="remote-daemon")
    with pytest.raises(tell.DaemonError, match="registered server ID"):
        m.refresh()
    assert reads == ["verify"]

    observed = "remote-daemon"
    m.refresh()
    assert m.groups[REMOTE] == {REMOTE}
    observed = "wrong-daemon"
    with pytest.raises(tell.DaemonError, match="registered server ID"):
        m.deliver()
    assert not m.deliveries


def test_status_timeout_only_accepts_connected_daemon_handshake(monkeypatch):
    handshake = {"connectedDaemon": "reachable", "serverId": "remote-daemon"}
    error = {"error": {"code": "DAEMON_REQUEST_TIMEOUT", "details": handshake}}
    def fake_run(*_args, **_kwargs):
        return SimpleNamespace(stdout=json.dumps(error), stderr="", returncode=1)

    monkeypatch.setattr(tell.subprocess, "run", fake_run)
    assert tell.paseo_json("daemon", "status", env={}, allow_status_handshake=True) == handshake
    with pytest.raises(tell.DaemonError):
        tell.paseo_json("daemon", "status", env={})
    handshake["connectedDaemon"] = "unreachable"
    with pytest.raises(tell.DaemonError):
        tell.paseo_json("daemon", "status", env={}, allow_status_handshake=True)


def test_herald_summarizer_excluded_in_snapshot_and_quiet(monkeypatch, tmp_path, capsys):
    herald_labeled = ident(80)
    herald_parent_label = ident(81)
    herald_parent_field = ident(82)
    bare_herald_title = ident(83)
    padded_herald_title = ident(84)
    empty_role_herald = ident(85)
    announcer_herald = ident(86)

    client = Daemon(
        row(CALLER, "running"),
        row(LEAD, "idle"),
        row(herald_labeled, "running", title="anything",
            labels={"herald.role": "summarizer", "paseo.parent-agent-id": LEAD}),
        row(herald_parent_label, "running", title="Herald summary",
            labels={"paseo.parent-agent-id": LEAD}),
        row(herald_parent_field, "running", title="Herald summary", parentAgentId=LEAD),
        row(bare_herald_title, "running", title="Herald summary"),
        row(padded_herald_title, "running", title=" Herald summary ",
            labels={"paseo.parent-agent-id": LEAD}),
        row(empty_role_herald, "running", title="Herald summary",
            labels={"herald.role": "", "paseo.parent-agent-id": LEAD}),
        row(announcer_herald, "running", title="Herald summary",
            labels={"herald.role": "announcer", "paseo.parent-agent-id": LEAD}),
    )

    snap = tell.Snapshot.read(client, "local-daemon", CALLER)
    assert herald_labeled not in snap.agents
    assert herald_parent_label not in snap.agents
    assert herald_parent_field not in snap.agents
    assert bare_herald_title in snap.agents
    assert padded_herald_title in snap.agents
    assert empty_role_herald in snap.agents
    assert announcer_herald in snap.agents

    # In quiet mode, transient Herald summarizers under an idle lead must neither
    # trigger duplicate quiet messages to the lead nor block completion.
    quiet_client = Daemon(
        row(CALLER, "running"),
        row(LEAD, "idle"),
        row(herald_labeled, "running", labels={"herald.role": "summarizer", "paseo.parent-agent-id": LEAD}),
        row(herald_parent_label, "running", title="Herald summary", labels={"paseo.parent-agent-id": LEAD}),
        row(herald_parent_field, "running", title="Herald summary", parentAgentId=LEAD),
    )
    monkeypatch.setattr(tell, "queue_message", lambda *_a: pytest.fail("unexpected quiet send for Herald helpers"))
    assert perform(monitor(quiet_client), tmp_path) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["kind"] == "complete"
    assert report["running"] == []
    assert report["pending"] == []


def test_vanished_ephemeral_non_assigned_helper_cleared_from_pending(monkeypatch, tmp_path, capsys):
    ephemeral = ident(87)
    closing = ident(88)
    client = Daemon(
        row(CALLER, "running"),
        row(ephemeral, "starting", title="Herald summary"),
        row(closing, "starting", title="transient helper"),
    )
    clock = Clock()

    def tick(now):
        if now == 1:
            client.agents.pop(ephemeral, None)
            client.agents[closing]["status"] = "closed"

    clock.on_tick = tick
    monkeypatch.setattr(tell, "queue_message", lambda *_a: pytest.fail("unexpected send to vanished helper"))
    assert perform(monitor(client, clock), tmp_path) == 0
    report = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert report["kind"] == "complete"
    assert report["pending"] == []
    assert report["running"] == []
    skipped_ids = {entry["agent"]["id"] for entry in report.get("skipped", [])}
    assert {ephemeral, closing} <= skipped_ids


def test_quiet_enqueues_running_target_with_no_pending_permissions(monkeypatch, tmp_path, capsys):
    client = Daemon(
        row(CALLER, "running"),
        row(LEAD, "running"),
        row(WORKER, "running", labels={"ade.lead": LEAD}),
    )
    clock = Clock()
    sends = []

    def send(_client, target, prompt, _env):
        sends.append((clock.now, target, prompt.splitlines()[-1]))
        return "queued"

    def tick(now):
        if now == 2 and sends:
            client.timeline[LEAD] = [{"type": "assistant_message", "text": sends[0][2]}]
            client.agents[LEAD]["status"] = "idle"
            client.agents[WORKER]["status"] = "idle"

    clock.on_tick = tick
    monkeypatch.setattr(tell, "queue_message", send)
    assert perform(monitor(client, clock), tmp_path) == 0
    assert [(when, target) for when, target, _ in sends] == [(0, LEAD)]

    # Pending permissions on a running target must still block queueing until cleared.
    perm_client = Daemon(row(CALLER, "running"), row(LEAD, "running"))
    perm_client.permissions = [{"agentId": LEAD, "request": {"id": "p1"}}]
    perm_clock = Clock()
    perm_sends = []

    def perm_send(_client, target, prompt, _env):
        perm_sends.append((perm_clock.now, target, prompt.splitlines()[-1]))
        return "queued"

    def perm_tick(now):
        if now == 1:
            perm_client.permissions = []
        elif now == 2 and perm_sends:
            perm_client.timeline[LEAD] = [{"type": "assistant_message", "text": perm_sends[0][2]}]
            perm_client.agents[LEAD]["status"] = "idle"

    perm_clock.on_tick = perm_tick
    monkeypatch.setattr(tell, "queue_message", perm_send)
    assert perform(monitor(perm_client, perm_clock), tmp_path) == 0
    assert [(when, target) for when, target, _ in perm_sends] == [(1, LEAD)]


def test_resume_seeds_acknowledged_and_inflight_deliveries_from_latest_json(monkeypatch, tmp_path, capsys):
    # 1. Cycle 1 notifies LEAD (which ACKs), while WORKER stays running -> exit 2.
    client = Daemon(
        row(CALLER, "running"),
        row(LEAD, "idle"),
        row(WORKER, "running", labels={"ade.lead": LEAD}),
    )
    sends = []

    def send(_client, target, prompt, _env):
        sends.append((target, prompt))
        ack = prompt.splitlines()[-1]
        client.timeline[target] = [{"type": "assistant_message", "text": ack}]
        return "queued"

    monkeypatch.setattr(tell, "queue_message", send)
    assert perform(monitor(client, Clock(), ("quiet", "--max-reports", "1")), tmp_path) == 2
    assert [t for t, _ in sends] == [LEAD]
    capsys.readouterr()

    # 2. Follow-up Cycle 2 with --resume must NOT re-message LEAD while waiting for WORKER.
    clock2 = Clock()
    def tick2(now):
        if now == 1:
            client.agents[WORKER]["status"] = "idle"

    clock2.on_tick = tick2
    assert perform(monitor(client, clock2, ("quiet", "--max-reports", "1", "--resume")), tmp_path) == 0
    assert [t for t, _ in sends] == [LEAD]
    report2 = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert report2["kind"] == "complete"
    assert set(report2["acknowledged"]) == {LEAD, WORKER}

    # 3. Follow-up --resume checks in-flight queued delivery ACK without duplicate send,
    #    even if resumed by a standalone operator shell (different caller).
    client3 = Daemon(
        row(CALLER, "running"),
        row(LEAD, "idle"),
        row(WORKER, "running", labels={"ade.lead": LEAD}),
    )
    queued_sends = []

    def send_no_ack(_client, target, prompt, _env):
        queued_sends.append((target, prompt.splitlines()[-1]))
        return "queued"

    monkeypatch.setattr(tell, "queue_message", send_no_ack)
    state_inflight = tmp_path / "inflight"
    state_inflight.mkdir()
    assert perform(monitor(client3, Clock(), ("quiet", "--max-reports", "1")), state_inflight) == 2
    assert len(queued_sends) == 1
    capsys.readouterr()

    # Now LEAD posts the ACK from Cycle 1 and WORKER goes idle during Cycle 2.
    client3.agents[CALLER]["status"] = "idle"
    clock3 = Clock()
    def tick3(now):
        if now == 1:
            client3.timeline[LEAD] = [{"type": "assistant_message", "text": queued_sends[0][1]}]
            client3.agents[WORKER]["status"] = "idle"

    clock3.on_tick = tick3
    op_args = tell.parse_args(["quiet", "--max-reports", "1", "--resume", "--interval", "3", "--poll-seconds", "1", "--json"])
    op_session = tell.Monitor(op_args, client3, "", clock=clock3, sleep=clock3.sleep)
    assert perform(op_session, state_inflight) == 0
    assert len(queued_sends) == 1

    # 4. New worker under an already-ACKed lead still notifies LEAD for ONLY the new worker.
    client4 = Daemon(
        row(CALLER, "running"),
        row(LEAD, "idle"),
        row(WORKER, "idle", labels={"ade.lead": LEAD}),
        row(LATE, "running", labels={"ade.lead": LEAD}),
    )
    sends4 = []

    def send4(_client, target, prompt, _env):
        sends4.append((target, prompt))
        client4.timeline[target] = [{"type": "assistant_message", "text": prompt.splitlines()[-1]}]
        client4.agents[LATE]["status"] = "idle"
        return "queued"

    monkeypatch.setattr(tell, "queue_message", send4)
    assert perform(monitor(client4, Clock(), ("quiet", "--max-reports", "1", "--resume")), tmp_path) == 0
    assert len(sends4) == 1 and sends4[0][0] == LEAD
    assert LATE in sends4[0][1] and WORKER not in sends4[0][1]

    # 5. Mismatched mode, server_id, or failed send status in latest.json is NOT seeded.
    bad_state = tmp_path / "mismatch"
    bad_state.mkdir()
    (bad_state / tell.LATEST).write_text(json.dumps({
        "kind": "progress", "mode": "broadcast", "server_id": "local-daemon", "caller": CALLER,
        "deliveries": [{"target": LEAD, "covered": [LEAD, WORKER], "message_id": "m1", "status": "acknowledged"}],
    }))
    client5 = Daemon(row(CALLER, "running"), row(LEAD, "idle"), row(WORKER, "running", labels={"ade.lead": LEAD}))
    sends5 = []

    def send5(_client, target, prompt, _env):
        sends5.append(target)
        client5.timeline[target] = [{"type": "assistant_message", "text": prompt.splitlines()[-1]}]
        client5.agents[WORKER]["status"] = "idle"
        return "queued"

    monkeypatch.setattr(tell, "queue_message", send5)
    assert perform(monitor(client5, Clock(), ("quiet", "--max-reports", "1", "--resume")), bad_state) == 0
    assert sends5 == [LEAD]

    # Failed delivery status ("send could not start") is retried on --resume.
    (bad_state / tell.LATEST).write_text(json.dumps({
        "kind": "progress", "mode": "quiet", "server_id": "local-daemon", "caller": CALLER,
        "deliveries": [{"target": LEAD, "covered": [LEAD, WORKER], "message_id": "m2", "status": "send could not start"}],
    }))
    client5.agents[WORKER]["status"] = "running"
    client5.timeline.clear()
    sends5.clear()
    assert perform(monitor(client5, Clock(), ("quiet", "--max-reports", "1", "--resume")), bad_state) == 0
    assert sends5 == [LEAD]


def test_herald_prelabel_in_idle_mode_and_resume_boundaries(monkeypatch, tmp_path, capsys):
    prelabel_herald = ident(89)
    client = Daemon(
        row(CALLER, "running"),
        row(LEAD, "idle"),
        row(prelabel_herald, "idle", title="Herald summary", parentAgentId=LEAD),
    )
    session = monitor(client, command=("idle", "--message", "Run /loose", "--delay", "0"))
    session.refresh()
    plan = session.report("plan", 0, 0)
    assert [entry["target"]["id"] for entry in plan["plan"]] == [LEAD]
    skipped = {entry["agent"]["id"]: entry["reason"] for entry in plan["skipped"]}
    assert skipped[prelabel_herald] == "helper (Herald summary)"

    # Broadcast --resume checks message_sha256: same message skips duplicate send, different message sends fresh.
    b_state = tmp_path / "broadcast"
    b_state.mkdir()
    b_client = Daemon(row(CALLER, "running"), row(LEAD, "idle"))
    b_sends = []

    def b_send(_client, target, prompt, _env):
        b_sends.append(target)
        b_client.timeline[target] = [{"type": "assistant_message", "text": prompt.splitlines()[-1]}]
        return "queued"

    monkeypatch.setattr(tell, "queue_message", b_send)
    assert perform(monitor(b_client, Clock(), ("run", "--message", "Notice A")), b_state) == 0
    assert b_sends == [LEAD]
    assert perform(monitor(b_client, Clock(), ("run", "--message", "Notice A", "--resume")), b_state) == 0
    assert b_sends == [LEAD]
    assert perform(monitor(b_client, Clock(), ("run", "--message", "Notice B", "--resume")), b_state) == 0
    assert b_sends == [LEAD, LEAD]

    # Missing latest.json with --resume starts cleanly without error.
    empty_state = tmp_path / "empty"
    empty_state.mkdir()
    b_sends.clear()
    assert perform(monitor(b_client, Clock(), ("run", "--message", "Notice C", "--resume")), empty_state) == 0
    assert b_sends == [LEAD]

    # Symlink latest.json with --resume is still refused (fail-closed).
    outside = tmp_path / "outside.json"
    outside.write_text("{}")
    sym_state = tmp_path / "sym"
    sym_state.mkdir()
    (sym_state / tell.LATEST).symlink_to(outside)
    monkeypatch.setattr(tell, "PaseoClient", lambda **_kw: b_client)
    monkeypatch.setattr(tell, "resolve_paseo_agent_id", lambda: CALLER)
    assert tell.main(["quiet", "--resume", "--state-dir", str(sym_state), "--json"]) == 1
    assert tell.main(["quiet", "--resume", "--dry-run", "--state-dir", str(sym_state), "--json"]) == 1

    # --dry-run --resume reads latest.json without writing or creating missing state_dir.
    capsys.readouterr()
    assert tell.main(["run", "--message", "Notice B", "--resume", "--dry-run",
                      "--state-dir", str(b_state), "--json"]) == 0
    dry_report = json.loads(capsys.readouterr().out)
    assert dry_report["kind"] == "plan"
    assert dry_report["acknowledged"] == [LEAD]
    assert dry_report["pending"] == []

    absent = tmp_path / "never-created"
    assert tell.main(["quiet", "--resume", "--dry-run", "--state-dir", str(absent), "--json"]) == 0
    assert not absent.exists()


def test_quiet_resume_waits_for_unacknowledged_delivery_after_agents_idle(monkeypatch, tmp_path, capsys):
    # Cycle 1 queues quiet to LEAD covering {LEAD, WORKER}, times out unacknowledged (exit 2).
    client = Daemon(
        row(CALLER, "running"),
        row(LEAD, "idle"),
        row(WORKER, "running", labels={"ade.lead": LEAD}),
    )
    sends = []

    def send(_client, target, prompt, _env):
        sends.append((target, prompt.splitlines()[-1]))
        return "queued"

    monkeypatch.setattr(tell, "queue_message", send)
    assert perform(monitor(client, Clock(), ("quiet", "--max-reports", "1")), tmp_path) == 2
    assert len(sends) == 1
    capsys.readouterr()

    # WORKER finishes and goes idle before Cycle 2, but LEAD still has not acknowledged quiet.
    # Without coordination assignments, quiet --resume must still wait for the ACK (exit 2),
    # not exit 0 prematurely, and must not send a duplicate message.
    client.agents[WORKER]["status"] = "idle"
    assert perform(monitor(client, Clock(), ("quiet", "--max-reports", "1", "--resume")), tmp_path) == 2
    assert len(sends) == 1
    progress = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert progress["kind"] == "progress"
    assert progress["running"] == []
    assert set(progress["pending"]) == {LEAD, WORKER}

    # Once LEAD acknowledges the seeded delivery during a follow-up resume, quiet completes (exit 0).
    clock3 = Clock()
    def tick3(now):
        if now == 1:
            client.timeline[LEAD] = [{"type": "assistant_message", "text": sends[0][1]}]

    clock3.on_tick = tick3
    assert perform(monitor(client, clock3, ("quiet", "--max-reports", "1", "--resume")), tmp_path) == 0
    assert len(sends) == 1
    complete = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert complete["kind"] == "complete"
    assert complete["pending"] == []
    assert set(complete["acknowledged"]) == {LEAD, WORKER}

    # If the unacknowledged delivery target itself vanished before --resume, vanished cleanup still clears pending.
    vanished_state = tmp_path / "vanished"
    vanished_state.mkdir()
    vanished_target = ident(90)
    (vanished_state / tell.LATEST).write_text(json.dumps({
        "kind": "progress", "mode": "quiet", "server_id": "local-daemon", "caller": CALLER,
        "deliveries": [{"target": vanished_target, "covered": [vanished_target], "message_id": "m-gone", "status": "queued"}],
    }))
    vanished_client = Daemon(row(CALLER, "running"))
    assert perform(monitor(vanished_client, Clock(), ("quiet", "--max-reports", "1", "--resume")), vanished_state) == 0
    vanished_report = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert vanished_report["kind"] == "complete"
    assert vanished_report["pending"] == []


def test_quiet_gate_waits_for_non_summarizer_helpers_and_excludes_only_herald_summarizer(
    monkeypatch, tmp_path, capsys,
):
    herald_summarizer = ident(91)
    herald_prelabel = ident(92)
    helper_cases = [
        ("handoff-writer", row(ident(93), "running", title="[Handoff writer]",
                               labels={"baton-writer": "1", "paseo.parent-agent-id": LEAD})),
        ("internal-flag", row(ident(94), "running", internal=True)),
        ("internal-label", row(ident(95), "running", labels={"ade.internal": "1"})),
        ("retired", row(ident(96), "running", labels={"ade.retired": "1"})),
        ("herald-announcer", row(ident(97), "running", title="Herald announcer",
                                 labels={"herald.role": "announcer", "paseo.parent-agent-id": LEAD})),
    ]
    monkeypatch.setattr(tell, "queue_message", lambda *_a: pytest.fail("unexpected quiet send to helper"))

    for name, helper_row in helper_cases:
        helper_id = helper_row["id"]
        state_dir = tmp_path / name
        state_dir.mkdir()
        client = Daemon(
            row(CALLER, "running"),
            row(LEAD, "idle"),
            row(herald_summarizer, "running", labels={"herald.role": "summarizer", "paseo.parent-agent-id": LEAD}),
            row(herald_prelabel, "running", title="Herald summary", labels={"paseo.parent-agent-id": LEAD}),
            dict(helper_row),
        )
        # While the non-summarizer helper is running, quiet must NOT declare complete (exit 2),
        # must report it in running, and must exclude only Herald summarizers from running.
        assert perform(monitor(client, Clock(), ("quiet", "--max-reports", "1")), state_dir) == 2
        progress = json.loads(capsys.readouterr().out.splitlines()[-1])
        assert progress["kind"] == "progress"
        assert [entry["id"] for entry in progress["running"]] == [helper_id]
        assert progress["pending"] == []

        # Once the non-summarizer helper finishes, quiet completes (exit 0) even while
        # Herald summarizers remain running.
        client.agents[helper_id]["status"] = "idle"
        assert perform(monitor(client, Clock(), ("quiet", "--max-reports", "1")), state_dir) == 0
        complete = json.loads(capsys.readouterr().out.splitlines()[-1])
        assert complete["kind"] == "complete"
        assert complete["running"] == []
        assert complete["pending"] == []


def test_resume_enforces_freshness_bound_and_max_age(monkeypatch, tmp_path, capsys):
    base_time = 1_800_000_000.0
    now = [base_time]
    monkeypatch.setattr(tell.time, "time", lambda: now[0])

    client = Daemon(
        row(CALLER, "running"),
        row(LEAD, "idle"),
        row(WORKER, "running", labels={"ade.lead": LEAD}),
    )
    sends = []

    def send(_client, target, prompt, _env):
        sends.append(target)
        client.timeline[target] = [{"type": "assistant_message", "text": prompt.splitlines()[-1]}]
        return "queued"

    monkeypatch.setattr(tell, "queue_message", send)
    monkeypatch.setattr(tell, "PaseoClient", lambda **_kw: client)
    monkeypatch.setattr(tell, "resolve_paseo_agent_id", lambda: CALLER)

    # Cycle 1 writes latest.json with written_at = base_time.
    state_dir = tmp_path / "freshness"
    state_dir.mkdir()
    assert perform(monitor(client, Clock(), ("quiet", "--max-reports", "1")), state_dir) == 2
    assert sends == [LEAD]
    saved = json.loads((state_dir / tell.LATEST).read_text())
    assert saved["written_at"] == int(base_time)
    capsys.readouterr()

    # Stale beyond default bound (max(3 * 180, 1800) = 1800s): rejected by --resume and --dry-run --resume.
    now[0] = base_time + 1801.0
    assert tell.main(["quiet", "--max-reports", "1", "--resume", "--state-dir", str(state_dir), "--json"]) == 1
    err = capsys.readouterr().err
    assert "too old to --resume" in err
    assert "--resume-max-age" in err
    assert sends == [LEAD]

    assert tell.main(["quiet", "--resume", "--dry-run", "--state-dir", str(state_dir), "--json"]) == 1
    assert "too old to --resume" in capsys.readouterr().err

    # Larger --interval scales the default bound: 3 * 1000 = 3000s accepts age 2400s, rejects 3001s.
    now[0] = base_time + 2400.0
    assert tell.main(["quiet", "--resume", "--dry-run", "--interval", "1000",
                      "--state-dir", str(state_dir), "--json"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert set(plan["acknowledged"]) == {LEAD, WORKER}

    now[0] = base_time + 3001.0
    assert tell.main(["quiet", "--resume", "--dry-run", "--interval", "1000",
                      "--state-dir", str(state_dir), "--json"]) == 1
    assert "too old to --resume" in capsys.readouterr().err

    # Explicit --resume-max-age overrides the default bound in both directions.
    now[0] = base_time + 3600.0
    assert tell.main(["quiet", "--resume", "--dry-run", "--resume-max-age", "7200",
                      "--state-dir", str(state_dir), "--json"]) == 0
    capsys.readouterr()

    now[0] = base_time + 61.0
    assert tell.main(["quiet", "--resume", "--dry-run", "--resume-max-age", "60",
                      "--state-dir", str(state_dir), "--json"]) == 1
    assert "too old to --resume" in capsys.readouterr().err

    # Fresh within default bound (age 1799s): accepted and completes without duplicate send.
    now[0] = base_time + 1799.0
    client.agents[WORKER]["status"] = "idle"
    assert perform(monitor(client, Clock(), ("quiet", "--max-reports", "1", "--resume")), state_dir) == 0
    assert sends == [LEAD]
    complete = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert complete["kind"] == "complete"
    assert set(complete["acknowledged"]) == {LEAD, WORKER}

    # Legacy latest.json without written_at falls back to file mtime.
    legacy_dir = tmp_path / "legacy"
    legacy_dir.mkdir()
    legacy_file = legacy_dir / tell.LATEST
    legacy_file.write_text(json.dumps({
        "kind": "progress", "mode": "quiet", "server_id": "local-daemon", "caller": CALLER,
        "deliveries": [{"target": LEAD, "covered": [LEAD], "message_id": "m-old", "status": "acknowledged"}],
    }))
    old_mtime = base_time - 3600.0
    tell.os.utime(legacy_file, (old_mtime, old_mtime))
    now[0] = base_time
    assert tell.main(["quiet", "--resume", "--dry-run", "--state-dir", str(legacy_dir), "--json"]) == 1
    assert "too old to --resume" in capsys.readouterr().err

    # Timestamp far in the future (beyond clock skew limit) is also rejected.
    future_dir = tmp_path / "future"
    future_dir.mkdir()
    (future_dir / tell.LATEST).write_text(json.dumps({
        "kind": "progress", "mode": "quiet", "server_id": "local-daemon", "caller": CALLER,
        "written_at": int(base_time + 300),
        "deliveries": [{"target": LEAD, "covered": [LEAD], "message_id": "m-fut", "status": "acknowledged"}],
    }))
    assert tell.main(["quiet", "--resume", "--dry-run", "--state-dir", str(future_dir), "--json"]) == 1
    assert "in the future" in capsys.readouterr().err






ANTHROPIC = "anthropic/claude-haiku-5-5"
ZAI = "zai/glm-5.3-flash"
OPENAI = "openai/gpt-6-luna"
SPEND_RESET = (datetime.now(timezone.utc) + timedelta(days=1)).replace(second=0, microsecond=0)
SPEND_CAP = ('HTTP 400 {"error":{"type":"invalid_request_error","message":'
             '"You have reached your specified API usage limits. '
             f'You will regain access on {SPEND_RESET:%Y-%m-%d at %H:%M} UTC."}}}}')


@pytest.fixture
def quota_sweep(monkeypatch, tmp_path):
    r = tell.router
    monkeypatch.setenv("ADE_PI_DEFAULTS_BLOCKS", str(tmp_path / "blocks.json"))
    monkeypatch.setenv("LW_STATE_DIR", str(tmp_path / "load-watch"))
    monkeypatch.setattr(tell, "local_host_name", lambda: "test-host")
    monkeypatch.setattr(r, "operator_disabled", r.pi_blocked_services)
    monkeypatch.setattr(r, "discover", lambda quota: [r.BY_NAME[name] for name in
                                                    ("anthropic", "zai", "go", "clinepass")])
    monkeypatch.setattr(r, "provider_models", lambda provider: None)
    monkeypatch.setattr(r, "service_ready", lambda svc: True)
    monkeypatch.setattr(r, "kind_rows", lambda *_: [])
    monkeypatch.setattr(r, "repo_of", lambda cwd: None)
    quota = {"pi": {"remaining": 0, "age_s": 1},
             "anthropic": {"remaining": 74.73, "age_s": 1},
             "zai": {"remaining": 80, "age_s": 1},
             "codex": {"remaining": 0, "age_s": 1}}
    monkeypatch.setattr(r, "load_snapshot", lambda *, bypass_memo: (quota, 1))
    client = Daemon(row(LEAD, "idle", provider="pi", model=OPENAI))
    client.list_models = lambda provider: [{"id": name} for name in (ANTHROPIC, ZAI, OPENAI)]
    session = monitor(client, command=("idle", "--delay", "0", "$loose"))
    events = []

    def model_command(action, target, *args):
        agent = client.agents[target]
        events.append((action, target, *args))
        if action == "set":
            agent["model"] = args[0]
            return SimpleNamespace(returncode=0)
        return SimpleNamespace(returncode=0, stdout=json.dumps({
            "id": target, "provider": agent["provider"], "model": agent["model"], "archived": False,
        }))

    def send(_client, target, prompt, _env):
        assert "/loose" in prompt.lower() or "$loose" in prompt.lower()
        events.append(("send", target))
        return "queued"

    monkeypatch.setattr(session, "model_command", model_command)
    monkeypatch.setattr(tell, "queue_message", send)
    return session, client, quota, events


def test_quota_switch_plan_and_verified_send(quota_sweep):
    session, client, _, events = quota_sweep
    session.refresh()
    check = session.report("plan", 0, 0)["quota_checks"][0]
    assert check["planned_model"] in {ANTHROPIC, ZAI}
    assert not events
    session.deliver()
    assert [event[0] for event in events] == ["set", "get", "send"]
    assert session.quota_switches[0]["readback_ok"]
    assert client.agents[LEAD]["model"] == check["planned_model"]


def test_healthy_reading_cannot_override_anthropic_latch(quota_sweep):
    session, client, _, events = quota_sweep
    tell.pi_defaults.update_block("anthropic", "billing")
    session.refresh()
    session.deliver()
    assert client.agents[LEAD]["model"] == ZAI
    assert [event[0] for event in events] == ["set", "get", "send"]


def test_standing_watcher_reconciles_before_loose_send(quota_sweep):
    session, client, _, events = quota_sweep
    watcher_id = ident(42)
    watch_ws = "wks_watch_all"
    client.agents[watcher_id] = row(
        watcher_id, "idle", provider="pi", model=OPENAI,
        labels={"ade.role": "load-watcher"}, workspaceId=watch_ws,
    )

    def list_workspaces(*, include_background):
        assert include_background
        return [
            {"workspaceId": WORKSPACE, "serverId": "local-daemon", "name": "LEAD repo"},
            {"workspaceId": watch_ws, "serverId": "local-daemon", "name": tell.ws_names.WATCH_NAME},
        ]

    client.list_workspaces = list_workspaces
    session.refresh()
    assert client.agents[watcher_id]["model"] in {ANTHROPIC, ZAI}
    assert any(event[0] == "set" and event[1] == watcher_id for event in events)
    assert not any(event[0] == "send" for event in events)
    assert session.quota_checks[watcher_id]["outcome"] == "standing-watcher reconciled"


def test_standing_watcher_error_state_reconciles_with_quiescent_switch(quota_sweep):
    session, client, _, events = quota_sweep
    watcher_id = ident(43)
    watch_ws = "wks_watch_error"
    client.agents[watcher_id] = row(
        watcher_id, "error", provider="pi", model=OPENAI,
        labels={"ade.box": "WATCH"}, workspaceId=watch_ws,
    )
    client.list_workspaces = lambda *, include_background: (
        [{"workspaceId": watch_ws, "serverId": "local-daemon", "name": tell.ws_names.WATCH_NAME}]
        if include_background else []
    )
    session.refresh()
    assert client.agents[watcher_id]["model"] in {ANTHROPIC, ZAI}
    set_events = [event for event in events if event[0] == "set" and event[1] == watcher_id]
    assert set_events and "--require-quiescent" in set_events[0]


def test_standing_watcher_closed_tab_reconciles_without_loose_send(quota_sweep):
    session, client, _, events = quota_sweep
    watcher_id = ident(44)
    watch_ws = "wks_watch_closed"
    client.agents[watcher_id] = row(
        watcher_id, "closed", provider="pi", model=OPENAI,
        labels={"ade.role": "load-watcher"}, workspaceId=watch_ws,
    )
    client.list_workspaces = lambda *, include_background: (
        [{"workspaceId": watch_ws, "serverId": "local-daemon", "name": tell.ws_names.WATCH_NAME}]
        if include_background else []
    )
    session.refresh()
    assert client.agents[watcher_id]["model"] in {ANTHROPIC, ZAI}
    assert any(event[0] == "set" and event[1] == watcher_id for event in events)
    assert not any(event[0] == "send" for event in events)


def test_standing_watcher_registered_id_reconciles_without_labels(quota_sweep, tmp_path):
    session, client, _, events = quota_sweep
    watcher_id = ident(45)
    watch_ws = "wks_watch_registered"
    client.agents[watcher_id] = row(
        watcher_id, "idle", provider="pi", model=OPENAI,
        labels={"ade.interactive": "1"}, workspaceId=watch_ws,
    )
    state = tmp_path / "load-watch"
    state.mkdir()
    (state / "watcher.json").write_text(json.dumps({
        "channel": "paseo", "target": watcher_id,
    }), encoding="utf-8")
    client.list_workspaces = lambda *, include_background: (
        [{"workspaceId": watch_ws, "serverId": "local-daemon", "name": "Renamed watch window"}]
        if include_background else []
    )
    session.refresh()
    assert client.agents[watcher_id]["model"] in {ANTHROPIC, ZAI}
    assert any(event[0] == "set" and event[1] == watcher_id for event in events)
    assert not any(event[0] == "send" for event in events)


def test_window_named_watch_all_is_not_standing_watcher_proof(quota_sweep):
    session, client, _, events = quota_sweep
    other_id = ident(46)
    watch_ws = "wks_named_watch"
    client.agents[other_id] = row(
        other_id, "idle", provider="pi", model=OPENAI,
        labels={"ade.interactive": "1"}, workspaceId=watch_ws,
    )
    client.list_workspaces = lambda *, include_background: (
        [{"workspaceId": watch_ws, "serverId": "local-daemon", "name": tell.ws_names.WATCH_NAME}]
        if include_background else []
    )
    session.refresh()
    assert client.agents[other_id]["model"] == OPENAI
    assert not any(event[0] == "set" and event[1] == other_id for event in events)


def test_native_and_closed_depleted_and_stale_fail_closed(quota_sweep):
    session, client, quota, events = quota_sweep
    client.agents[LEAD].update(provider="codex", model="gpt-6-luna")
    client.agents[SECOND] = row(SECOND, "closed", provider="pi", model=OPENAI)
    client.agents[OLD] = row(OLD, "idle", provider="pi", model=ZAI)
    quota["zai"]["age_s"] = tell.router.STALE_SOFT + 1
    session.refresh()
    session.deliver()
    assert events == [("send", OLD)]
    assert session.quota_checks[LEAD]["outcome"].startswith("native-provider")
    assert session.closed_depleted[SECOND]["reason"] == "exhausted"
    assert session.quota_checks[OLD]["reason"] == "quota-unknown"
    assert session.quota_checks[OLD]["outcome"] == "quota not checked"


def test_techno_euphora_stays_open_weights(quota_sweep):
    _, _, quota, _ = quota_sweep
    quota["go"] = {"pi_account_readings": {"t-e": {"remaining": 0, "age_s": 1},
                                           "dclark": {"remaining": 85, "age_s": 1}}}
    model = "opencode-go-t-e/hy4-flash"
    catalog = [ANTHROPIC, ZAI, "opencode-go-dclark/hy4-flash"]
    assert tell.choose_sweep_model(model, catalog, quota, set(), "techno-euphora",
                                   "techno-euphora-lead") == catalog[-1]
    assert tell.choose_sweep_model(model, catalog[:2], quota, set(), "techno-euphora",
                                   "techno-euphora-lead") is None


def test_cap_after_switch_latches_and_tries_one_fallback(quota_sweep):
    session, client, _, events = quota_sweep
    catalog = [ANTHROPIC]
    client.list_models = lambda provider: [{"id": name} for name in catalog]
    session.refresh()
    session.deliver()
    assert client.agents[LEAD]["model"] == ANTHROPIC
    catalog.append(ZAI)
    fail_quota_turn(session, client, SPEND_CAP)
    session.refresh()
    session.deliver()
    assert client.agents[LEAD]["model"] == ZAI
    blocks = json.loads(tell.router.pi_block_state_path().read_text())["blocked"]
    assert blocks["anthropic"]["until"] == SPEND_RESET.isoformat()
    fail_quota_turn(session, client, ACCOUNT_CAP)
    session.refresh()
    session.deliver()
    session.deliver()
    assert [event[0] for event in events] == ["set", "get", "send", "set", "get", "send"]
    assert session.quota_checks[LEAD]["outcome"] == "fallback also capped and latched"


def test_remote_latch_unverified_and_readback_mismatch_hold_send(quota_sweep, monkeypatch):
    session, client, _, events = quota_sweep
    session.remote = True
    client.local_latch_records = lambda: None
    assert session.quota_prepare(LEAD, client.agents[LEAD]) == (False, None)
    assert session.quota_checks[LEAD]["reason"] == "host-quota-latch-unverified"
    session.remote = False

    original = session.model_command

    def stale_readback(action, target, *args):
        if action == "get":
            return SimpleNamespace(returncode=0, stdout=json.dumps({
                "id": target, "provider": "pi", "model": OPENAI, "archived": False,
            }))
        return original(action, target, *args)

    monkeypatch.setattr(session, "model_command", stale_readback)
    session.refresh()
    session.deliver()
    assert [event[0] for event in events] == ["set"]
    assert session.quota_switches[0]["readback_ok"] is False


def test_exhausted_account_does_not_poison_neighbor():
    pools = {"opencode-go": {"remaining": 85, "pi_account_readings": {
        "dclark": {"remaining": 85, "age_s": 1},
    }}}
    tell.router._apply_unavailable_quota(
        pools, [{"provider": "opencode-go", "account": "t-e", "headroom_percent": 0}], age=1)
    assert tell.quota_reason("pi", "opencode-go-t-e/hy4-flash", pools, set()) == "exhausted"
    assert tell.quota_reason("pi", "opencode-go-dclark/hy4-flash", pools, set()) == "healthy"


ACCOUNT_CAP = '402 {"error":{"type":"billing_error","message":"Out of credits"}}'


def fail_quota_turn(session, client, error):
    delivery = session.deliveries[-1]
    after = session.switched_deliveries[delivery.message_id].sent_after
    updated = datetime.fromtimestamp(after, timezone.utc) + timedelta(seconds=1)
    client.agents[delivery.target].update(status="error", lastError=error, updatedAt=updated.isoformat())


def test_idle_spend_cap_is_latched_and_original_pool_is_excluded(quota_sweep):
    session, client, _, events = quota_sweep
    client.agents[LEAD].update(model=ANTHROPIC, lastError=SPEND_CAP,
                               updatedAt=datetime.now(timezone.utc).isoformat())
    session.refresh()
    assert session.report("plan", 0, 0)["quota_checks"][0]["planned_model"] == ZAI
    assert not tell.router.pi_blocked_services()
    session.deliver()
    assert client.agents[LEAD]["model"] == ZAI
    assert "anthropic" in json.loads(tell.router.pi_block_state_path().read_text())["blocked"]
    fail_quota_turn(session, client, ACCOUNT_CAP)
    session.refresh()
    session.deliver()
    assert client.agents[LEAD]["model"] == ZAI
    assert [event[0] for event in events] == ["set", "get", "send"]


def test_identical_errors_on_sibling_accounts_latch_new_turns(quota_sweep, monkeypatch):
    session, client, quota, events = quota_sweep
    monkeypatch.setattr(tell, "local_host_name", lambda: "dann")
    monkeypatch.setattr(tell.router, "repo_of", lambda cwd: "techno-euphora")
    models = [f"opencode-go-{account}/hy4-flash" for account in ("t-e", "dclark", "djbclark")]
    quota["go"] = {"pi_account_readings": {account: {"remaining": left, "age_s": 1}
                                           for account, left in (("t-e", 80), ("dclark", 85), ("djbclark", 75))}}
    client.agents[LEAD].update(model=models[0], cwd="/repo", lastError=ACCOUNT_CAP,
                               updatedAt=datetime.now(timezone.utc).isoformat())
    client.list_models = lambda provider: [{"id": name} for name in models]
    session.refresh()
    session.deliver()
    assert client.agents[LEAD]["model"] == models[1]
    fail_quota_turn(session, client, ACCOUNT_CAP)
    session.refresh()
    session.deliver()
    assert client.agents[LEAD]["model"] == models[2]
    # The old error survives the switch. Until the timestamp advances there is no new cap.
    session.refresh()
    session.deliver()
    assert "opencode-go-djbclark" not in tell.router.pi_blocked_services()
    fail_quota_turn(session, client, ACCOUNT_CAP)
    session.refresh()
    session.deliver()
    assert "opencode-go-djbclark" in tell.router.pi_blocked_services()
    assert [event[0] for event in events] == ["set", "get", "send", "set", "get", "send"]


def test_below_floor_native_and_unknown_get_loose_with_one_quota_read(quota_sweep, monkeypatch):
    session, client, quota, events = quota_sweep
    client.agents[LEAD].update(provider="codex", model="gpt-6-luna")
    quota["codex"]["remaining"] = 11
    client.agents[SECOND] = row(SECOND, "idle", provider="pi", model="clinepass/unknown")
    reads = []

    def load(*, bypass_memo):
        reads.append(bypass_memo)
        return quota, 1

    monkeypatch.setattr(tell.router, "load_snapshot", load)
    session.refresh()
    session.report("plan", 0, 0)
    session.deliver()
    assert reads == [True]
    assert events == [("send", LEAD), ("send", SECOND)]
    assert session.quota_checks[LEAD]["reason"] == "below-floor"
    assert session.quota_checks[SECOND]["outcome"] == "quota not checked"


@pytest.fixture
def shipped_sweep_account_labels(monkeypatch):
    config = Path(__file__).resolve().parents[1] / "config" / "ade.toml"
    shipped = tomllib.loads(config.read_text())["routing"]["sweep_account_labels"]
    monkeypatch.setitem(tell.router.POLICY["routing"], "sweep_account_labels", shipped)


def test_aiuse_capture_checks_exact_pools(monkeypatch, tmp_path, shipped_sweep_account_labels):
    fixtures = Path(__file__).with_name("fixtures")
    r = tell.router
    captured = fixtures / "loose-all-aiuse-available.json"
    monkeypatch.setenv("ROUTE_AGENT_AIUSE_JSON", str(captured))
    monkeypatch.setenv("AIUSE_SNAPSHOT", str(fixtures / "loose-all-aiuse-snapshot.json"))
    monkeypatch.setattr(r, "_configured_claude_accounts", lambda: {})
    monkeypatch.setattr(r, "active_claude_account", lambda: None)
    monkeypatch.setattr(r, "paseo_usage", lambda *_: ([], "fixture"))
    reset_passed = r._reset_passed
    capture_time = datetime.fromisoformat(json.loads(captured.read_text())["generated_at"])
    monkeypatch.setattr(r, "_reset_passed", lambda value, **kw: reset_passed(value, now=capture_time))
    quota, _ = r.load_snapshot(bypass_memo=True)
    assert tell.quota_reason("pi", OPENAI, quota, set()) == "exhausted"
    assert tell.quota_reason("pi", "opencode-go-t-e/hy4-flash", quota, set()) == "exhausted"
    assert tell.quota_reason("pi", "opencode-go-dclark/hy4-flash", quota, set()) == "healthy"
    assert tell.quota_reason("pi", "clinepass/cline-pass/mimo-v2.6-flash", quota, set()) == "quota-unknown"

    payload = json.loads(captured.read_text())
    primary = next(row for row in payload["unavailable"] if row["provider"] == "clinepass")
    primary.update(reason="exhausted", headroom_percent=0.0)
    fixture = tmp_path / "depleted-primary.json"
    fixture.write_text(json.dumps(payload))
    monkeypatch.setenv("ROUTE_AGENT_AIUSE_JSON", str(fixture))
    quota, _ = r.load_snapshot(bypass_memo=True)
    assert tell.quota_reason("pi", "clinepass/cline-pass/mimo-v2.6-flash", quota, set()) == "exhausted"


def test_switch_rechecks_elapsed_age_after_selecting_model(quota_sweep, monkeypatch):
    session, client, quota, events = quota_sweep
    for pool in ("anthropic", "zai"):
        quota[pool]["age_s"] = tell.router.STALE_SOFT - 1
    original = session._final_eligibility_check

    def late_check(*args, **kwargs):
        session.clock.now += 2
        return original(*args, **kwargs)

    monkeypatch.setattr(session, "_final_eligibility_check", late_check)
    assert session.quota_prepare(LEAD, client.agents[LEAD]) == (False, None)
    assert session.quota_checks[LEAD]["outcome"] == "eligibility changed before switch"
    assert not events


def test_switch_rechecks_elapsed_age_of_original_pool(quota_sweep, monkeypatch):
    session, client, quota, events = quota_sweep
    quota["pi"]["age_s"] = tell.router.STALE_SOFT - 1
    original = session._final_eligibility_check

    def late_check(*args, **kwargs):
        session.clock.now += 2
        return original(*args, **kwargs)

    monkeypatch.setattr(session, "_final_eligibility_check", late_check)
    assert session.quota_prepare(LEAD, client.agents[LEAD]) == (True, None)
    assert session.quota_checks[LEAD]["outcome"] == "quota not checked"
    assert not events


def test_unqualified_go_keeps_plain_loose_despite_positive_native_reading(quota_sweep):
    session, client, quota, events = quota_sweep
    quota["opencode-go"] = {"remaining": 95, "age_s": 1}
    client.agents[LEAD].update(model="opencode-go/hy4-flash")
    session.refresh()
    session.deliver()
    assert events == [("send", LEAD)]
    assert session.quota_checks[LEAD]["outcome"] == "quota not checked"


def test_clinepass_primary_label_applies_to_sweep_only(shipped_sweep_account_labels):
    r = tell.router
    pools = r._providers_from_available([{
        "provider": "clinepass", "account": "djbclark", "headroom_percent": 80,
        "age_seconds": 1, "usable_now": True,
    }], 1)
    assert tell.quota_reason("pi", "clinepass/cline-pass/mimo-v2.6-flash", pools, set()) == "healthy"
    info = r._bound_pi_account(r.BY_NAME["clinepass"], "bulk", pools["clinepass"],
                               min_headroom=15, repo="techno-euphora")
    assert "pi_account_block" in info

@pytest.mark.parametrize("second_timeout", [False, True])
def test_registered_verify_retries_only_one_timeout(monkeypatch, second_timeout):
    calls, delays = [], []
    client = tell.RemoteIdleClient("remote-daemon", "wss://remote.example.test", {})

    @tell.contextmanager
    def connect():
        calls.append("verify")
        if len(calls) == 1 or second_timeout:
            raise tell.DaemonError("daemon WebSocket timed out")
        yield

    monkeypatch.setattr(client, "connect", connect)
    monkeypatch.setattr(tell.time, "sleep", delays.append)
    if second_timeout:
        with pytest.raises(tell.DaemonError, match="timed out after two attempts"):
            client.verify_server()
    else:
        client.verify_server()
    assert calls == ["verify", "verify"]
    assert delays == [0.25]


def test_password_managed_model_helper_uses_child_environment(monkeypatch):
    client = tell.RemoteIdleClient("remote-daemon", "wss://bigmac.greyhound-sidemirror.ts.net:7263",
                                   {"PASEO_PASSWORD": "fake-local-only"})
    mode = tell.Monitor(tell.parse_args(["idle", "$loose"]), client, CALLER, server=client.server)
    fake_password = "fake-bigmac-daemon-credential"
    calls = []

    def secret(name, *, reason):
        assert name == "PASEO_BIGMAC_DAEMON_PASSWORD"
        assert reason
        return fake_password.encode()

    def verify(*argv, env, allow_status_handshake):
        assert argv == ("--host", client.endpoint, "daemon", "status")
        assert allow_status_handshake
        assert env["PASEO_PASSWORD"] == fake_password
        return {"serverId": client.server, "connectedDaemon": "reachable"}

    def run(argv, *, env, **_kwargs):
        assert fake_password not in " ".join(argv)
        assert env["PASEO_PASSWORD"] == fake_password
        calls.append(argv[1:])
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(tell, "ss_get_secret_bytes", secret)
    monkeypatch.setattr(tell, "paseo_json", verify)
    monkeypatch.setattr(tell.subprocess, "run", run)
    mode.model_command("set", LEAD, ZAI, "--require-idle")
    mode.model_command("get", LEAD, "--json")
    assert calls == [["set", LEAD, ZAI, "--require-idle", "--host", client.endpoint],
                     ["get", LEAD, "--json", "--host", client.endpoint]]
    assert client.env["PASEO_PASSWORD"] == "fake-local-only"


@pytest.mark.parametrize("fleet_up,target_up,stale,expected", [
    (True, False, False, "exhausted"),
    (False, True, False, "exhausted"),
    (False, False, False, "host-quota-latch-unverified"),
    (True, False, True, "quota-unknown"),
])
def test_remote_quota_switch_uses_fleet_latch_or_authenticated_fallback(
        quota_sweep, monkeypatch, fleet_up, target_up, stale, expected):
    session, client, quota, events = quota_sweep
    session.remote = True
    client.verify_server = lambda: None
    client.agents[LEAD]["model"] = "opencode-go-dclark/hy4-flash"
    quota["go"] = {"pi_account_readings": {
        "dclark": {"remaining": 0, "age_s": 1},
        "t-e": {"remaining": 90, "age_s": 1},
    }}
    blocked = {"anthropic": {"reason": "billing", "at": "2026-12-20T00:00:00+00:00"}}

    def fleet():
        if not fleet_up:
            raise tell.ade_coord.CoordinationError("BROKER_UNAVAILABLE")
        return 1, blocked

    monkeypatch.setattr(tell.pi_defaults, "fleet_latch_records", fleet)
    client.local_latch_records = lambda: blocked if target_up else None
    if stale:
        quota["go"]["pi_account_readings"]["dclark"]["age_s"] = tell.router.STALE_SOFT + 1
    session.refresh()
    session.deliver()
    assert session.quota_checks[LEAD]["reason"] == expected
    if expected == "exhausted":
        assert events == [("set", LEAD, ZAI, "--require-idle"), ("get", LEAD, "--json"), ("send", LEAD)]
        assert session.quota_switches[0]["readback_ok"]
    else:
        assert events == []


def test_remote_local_latch_fallback_is_bound_to_server_identity(monkeypatch):
    client = tell.RemoteIdleClient("remote-daemon", "wss://remote.example.test", {},
                                   fleet_host=SimpleNamespace(ssh_alias="remote-alias"))
    observed = "remote-daemon"
    blocked = {"anthropic": {"reason": "billing", "at": "2026-12-20T00:00:00+00:00"}}

    def run(argv, **kwargs):
        assert argv[:2] == ["ssh", "-o"]
        assert ["--", "remote-alias"] == argv[-3:-1]
        assert "--list-local-blocks" in argv[-1]
        assert kwargs["timeout"] == 6
        return SimpleNamespace(returncode=0, stdout=observed + "\n" + json.dumps(
            {"schema_version": 1, "blocked": blocked}))

    monkeypatch.setattr(tell.subprocess, "run", run)
    assert client.local_latch_records() == blocked
    observed = "other-daemon"
    assert client.local_latch_records() is None


def test_remote_native_agents_receive_loose_when_both_latch_sources_are_down(quota_sweep, monkeypatch):
    session, client, quota, events = quota_sweep
    session.remote = True
    client.verify_server = lambda: None
    client.local_latch_records = lambda: None
    client.agents[SECOND] = row(SECOND, "idle", provider="codex", model="gpt-6-luna")
    client.agents[WORKER] = row(WORKER, "idle", provider="claude", model="claude-haiku-5-5")
    quota["codex"]["remaining"] = 80
    quota["claude"] = {"remaining": 80, "age_s": tell.router.STALE_SOFT + 1}

    def unavailable():
        raise tell.ade_coord.CoordinationError("BROKER_UNAVAILABLE")

    monkeypatch.setattr(tell.pi_defaults, "fleet_latch_records", unavailable)
    session.refresh()
    session.deliver()
    assert {event for event in events} == {("send", SECOND), ("send", WORKER)}
    assert session.quota_checks[LEAD]["reason"] == "host-quota-latch-unverified"
    assert session.quota_checks[SECOND]["reason"] == "healthy"
    assert session.quota_checks[WORKER]["outcome"] == "quota not checked"
    assert not session.quota_switches


def test_empty_fable_account_is_exhausted_without_a_sublimit():
    assert tell.quota_reason("claude", "claude-fable-5", {"claude": {"remaining": 0, "age_s": 1}},
                             set()) == "exhausted"


def test_idle_and_error_sweep_cannot_replay_a_cleared_cap(quota_sweep):
    session, client, _, events = quota_sweep
    past = (datetime.now(timezone.utc) - timedelta(seconds=2)).isoformat()
    client.agents[LEAD].update(model=ANTHROPIC, lastError=SPEND_CAP, updatedAt=past)
    client.agents[SECOND] = row(SECOND, "error", provider="pi", model=ANTHROPIC,
                                lastError=SPEND_CAP, updatedAt=past)
    tell.pi_defaults.update_block("anthropic", "billing")
    tell.pi_defaults.update_block("anthropic", None)

    session.refresh()
    session.publish_visible_caps()
    session.deliver()
    assert events == [("send", LEAD)]
    assert "anthropic" not in tell.router.pi_blocked_services()

def test_remote_latch_sources_are_read_once_per_pass(quota_sweep, monkeypatch):
    session, client, _, events = quota_sweep
    session.remote = True
    client.verify_server = lambda: None
    reads = []

    def fleet():
        reads.append("fleet")
        return 2, {"anthropic": {"reason": "invalid"}, "another-host-pool": {}}

    def target():
        reads.append("target")
        return {}

    monkeypatch.setattr(tell.pi_defaults, "fleet_latch_records", fleet)
    client.local_latch_records = target
    session.refresh()
    session.publish_visible_caps()
    session.deliver()
    assert reads == ["target", "fleet"]
    assert events == [("set", LEAD, ZAI, "--require-idle"), ("get", LEAD, "--json"), ("send", LEAD)]
    report = session.report("progress", 0, 0)
    assert report["skipped_latch_rows"] == 1
    assert report["unknown_latch_rows"] == 1
    session.refresh()
    assert session.host_latches() == {"anthropic"}
    assert reads == ["target", "fleet", "fleet", "target"]


def test_native_only_pass_skips_latch_io_even_with_a_closed_session(quota_sweep, monkeypatch):
    session, client, quota, events = quota_sweep
    session.remote = True
    client.verify_server = lambda: None
    client.agents[LEAD] = row(LEAD, "idle", provider="codex", model="gpt-6-luna")
    client.agents[SECOND] = row(SECOND, "closed", provider="claude", model="claude-haiku-5-5")
    quota["codex"]["remaining"] = 80

    def unexpected():
        pytest.fail("native-only pass read Pi latches")

    monkeypatch.setattr(tell.pi_defaults, "fleet_latch_records", unexpected)
    client.local_latch_records = unexpected
    session.refresh()
    session.publish_visible_caps()
    session.deliver()
    assert events == [("send", LEAD)]


def test_parallel_local_latch_blocks_an_unswitched_pi_send(quota_sweep, monkeypatch):
    session, client, _, events = quota_sweep
    client.agents[LEAD]["model"] = ZAI
    session.refresh()
    original_prepare = session.quota_prepare
    original_check = session._final_eligibility_check
    after_prepare = False

    def prepare(*args, **kwargs):
        nonlocal after_prepare
        result = original_prepare(*args, **kwargs)
        after_prepare = True
        return result

    def latch_during_final_check(*args, **kwargs):
        nonlocal after_prepare
        if after_prepare:
            tell.pi_defaults.update_block("zai", "billing")
            after_prepare = False
        return original_check(*args, **kwargs)

    monkeypatch.setattr(session, "quota_prepare", prepare)
    monkeypatch.setattr(session, "_final_eligibility_check", latch_during_final_check)
    session.deliver()
    assert session.quota_checks[LEAD]["reason"] == "healthy"
    assert events == []
    assert session.skipped[LEAD]["reason"] == "model or latch eligibility changed before send"


def test_transfer_plan_manifest_documents_native_provider_limits(monkeypatch, tmp_path):
    """Runner parity #1839 follow-up: the manifest names which providers have native
    snapshot coverage, so controllers route grok/cursor seats around it knowingly."""
    source_paths = [tmp_path / "source-lead"]
    source_paths[0].mkdir()
    src = [window(1, source_paths[0], "LEAD repo")]
    lead = transfer_agent(2, src[0], labels={"ade.box": "LEAD", "ade.repo": "repo"})
    monkeypatch.setattr(tell.Transcripts, "size", lambda *args: 0)
    nats_config(tmp_path, monkeypatch, [LEAD])
    records(tmp_path, "source", lead)
    manifest = tell.transfer_plan(plan_args(tmp_path, "--lead", LEAD),
                                  TransferDaemon("source", src, [lead]))
    limits = manifest["native_transfer_limits"]
    assert limits["native_providers"] == ["claude", "codex"]
    assert "cross_host_handoff_required" in limits["note"]


def test_remote_queue_uses_the_registered_route_not_the_cli(monkeypatch):
    calls = []

    class Remote:
        server_info = {"serverId": "remote-daemon"}

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def send_agent_message(self, target, prompt, **kwargs):
            calls.append((target, prompt, kwargs))
            return {"deliveryStatus": "queued"}

    class Root(Remote):
        server_info = {"serverId": "local-daemon"}

        def routed(self, server):
            assert server == "remote-daemon"
            return Remote()

    monkeypatch.setattr(tell, "PaseoClient", lambda **kw: SimpleNamespace(websocket=Root))
    monkeypatch.setattr(tell.subprocess, "run", lambda *a, **kw: pytest.fail("`paseo send` has no --server option"))
    client = tell.RemoteIdleClient("remote-daemon", "wss://remote.example.test", {})
    assert tell.queue_message(client, WORKER, "message", {"PASEO_AGENT_ID": CALLER}) == "queued"
    target, prompt, kwargs = calls[0]
    assert (target, prompt, kwargs["sender"], kwargs["sender_server"]) == (WORKER, "message", CALLER, "local-daemon")
    assert "requires a local agent sender" in tell.queue_message(client, WORKER, "message", {})
    assert len(calls) == 1


def idle_session(monkeypatch, client, *flags):
    sends = []

    def send(_client, target, prompt, _env):
        sends.append(target)
        return "queued"

    monkeypatch.setattr(tell, "queue_message", send)
    session = monitor(client, command=("idle", "--delay", "0", "--no-quota-switch", *flags, "note"))
    session.refresh()
    session.deliver()
    return session, sends


@pytest.mark.parametrize(("flags", "workspace", "sent"), [
    ((), WORKSPACE, []),
    (("--include-collected",), WORKSPACE, [LEAD]),
    (("--include-collected",), "wks_archived000000000", []),
])
def test_idle_collected_agents_are_sent_only_with_the_flag_and_a_live_workspace(monkeypatch, flags, workspace, sent):
    client = Daemon(row(CALLER), row(LEAD, "closed", workspaceId=workspace))
    assert idle_session(monkeypatch, client, *flags)[1] == sent


def test_idle_max_running_holds_the_rest_until_a_slot_frees(monkeypatch):
    client = Daemon(row(CALLER), row(LEAD, "idle"), row(SECOND, "idle"))
    session, sends = idle_session(monkeypatch, client, "--max-running", "1")
    assert sends == [LEAD]
    client.agents[LEAD]["status"] = "running"
    session.clock.now += tell.SEND_SETTLE_SECONDS + 1
    session.refresh()
    session.deliver()
    assert sends == [LEAD]
    assert SECOND in session.pending()
    client.agents[LEAD]["status"] = "idle"
    session.refresh()
    session.deliver()
    assert sends == [LEAD, SECOND]


def test_idle_max_running_rejects_negative_value():
    with pytest.raises(SystemExit) as exc:
        tell.parse_args(["idle", "--max-running", "-1", "note"])
    assert exc.value.code == 2


def test_idle_max_running_refreshes_settled_target_in_single_pass(monkeypatch):
    targets = [f"00000000-0000-4000-8000-{i:012d}" for i in range(100, 108)]
    client = Daemon(row(CALLER), *(row(t, "idle") for t in targets))
    sends = []
    inspect_calls = []
    orig_inspect = client.inspect_agent

    def send(_client, target, _prompt, _env):
        sends.append(target)
        return "queued"

    def tracked_inspect(agent, *, cli_shape=True):
        inspect_calls.append((session.clock(), agent))
        return orig_inspect(agent, cli_shape=cli_shape)

    monkeypatch.setattr(tell, "queue_message", send)
    monkeypatch.setattr(client, "inspect_agent", tracked_inspect)
    session = monitor(client, command=("idle", "--delay", "10", "--max-running", "7", "--no-quota-switch", "note"))
    session.clock.on_tick = lambda now: (
        client.agents[targets[0]].__setitem__("status", "running") if now >= 10 else None
    )
    session.refresh()
    session.deliver()
    assert sends == targets[:7]
    assert targets[7] in session.pending()
    assert (60, targets[0]) in inspect_calls

    # Fail closed on DaemonError, missing/unrecognized status, identity/server mismatch.
    t0 = targets[0]
    m0 = session.deliveries[0].message_id
    for d in session.deliveries[1:]:
        d.status = "acknowledged"
    session.admitted_at[m0] = -tell.SEND_SETTLE_SECONDS
    session._fresh_status.clear()
    session.snapshot_at = -tell.SEND_SETTLE_SECONDS
    for bad in (
        tell.DaemonError("offline"),
        {},
        {"id": t0, "status": "unavailable"},
        {"id": t0, "status": "mystery"},
        {"id": t0, "status": None},
        {"id": t0, "status": ""},
        {"id": targets[1], "status": "idle"},
        {"id": t0, "serverId": "other-daemon", "status": "idle"},
    ):
        def _bad_inspect(_agent, *, cli_shape=True, _bad=bad):
            if isinstance(_bad, Exception):
                raise _bad
            return _bad

        monkeypatch.setattr(client, "inspect_agent", _bad_inspect)
        assert session.in_flight(refresh_settled=True) == 1

    # Inventory omission stays reserved when refresh_settled=False, triggers targeted inspect when True,
    # and only releases when inspect returns a verified PROVEN_INACTIVE status.
    session.snapshot.agents.pop(t0, None)
    session.snapshot_at = 100.0
    session._fresh_status.clear()
    assert session.in_flight(refresh_settled=False) == 1
    monkeypatch.setattr(client, "inspect_agent", lambda _agent, *, cli_shape=True: {"id": t0, "status": "unavailable"})
    assert session.in_flight(refresh_settled=True) == 1
    monkeypatch.setattr(client, "inspect_agent", lambda _agent, *, cli_shape=True: {"id": t0, "status": "idle"})
    assert session.in_flight(refresh_settled=True) == 0


def test_snapshot_read_timestamps_before_workspaces_and_permissions(monkeypatch):
    client = Daemon(row(CALLER), row(LEAD, "idle"))
    session = monitor(client, command=("idle", "--delay", "0", "--max-running", "1", "--no-quota-switch", "note"))
    orig_workspaces = client.list_workspaces

    def slow_workspaces(*, include_background):
        # Clock crosses settle_done AFTER list_agents ran, so snapshot_at must stay pre-list_agents.
        session.clock.now = 100.0
        return orig_workspaces(include_background=include_background)

    monkeypatch.setattr(client, "list_workspaces", slow_workspaces)
    session.clock.now = 50.0
    session.deliveries.append(tell.Delivery(LEAD, {LEAD}, "m-settle", "queued"))
    session.admitted_at["m-settle"] = 0.0
    session.refresh()
    assert session.snapshot_at == 50.0
    assert session.in_flight(refresh_settled=False) == 1
    client.agents[LEAD]["status"] = "running"
    assert session.in_flight(refresh_settled=True) == 1


def test_quota_fallback_respects_max_running_and_reserves_settling_slot(monkeypatch):
    third = "00000000-0000-4000-8000-000000000099"
    client = Daemon(
        row(CALLER),
        row(LEAD, "error", provider="pi", model="openrouter/m1", updatedAt="2026-12-26T12:00:00+00:00"),
        row(SECOND, "idle", provider="claude"),
        row(third, "idle", provider="claude"),
    )
    sends = []

    def send(_client, target, _prompt, _env):
        sends.append(target)
        return "queued"

    monkeypatch.setattr(tell, "queue_message", send)
    monkeypatch.setattr(tell.pi_defaults, "latch_from_snapshot",
                        lambda *a, **kw: {"outcome": "latched", "service": "openrouter", "fleet_published": True})
    session = monitor(client, command=("idle", "--delay", "0", "--max-running", "1", "/loose"))
    def fake_quota_prepare(target, info, **kw):
        session.quota_checks[target] = {}
        client.agents[target]["model"] = "cline/m2"
        return True, "cline/m2"

    monkeypatch.setattr(session, "quota_prepare", fake_quota_prepare)
    monkeypatch.setattr(session, "replacement_unlatched", lambda model: True)
    monkeypatch.setattr(session, "host_latches", lambda: set())
    session.refresh()
    # Pretend LEAD already had a queued switched delivery and SECOND holds the 1 running slot.
    prior_id = "prior-switched-msg"
    session.deliveries.append(tell.Delivery(LEAD, {LEAD}, prior_id, "queued", sent_at=1000.0))
    session.switched_deliveries[prior_id] = tell.QuotaDelivery("openrouter/m1", 0.0, frozenset())
    session.deliveries.append(tell.Delivery(SECOND, {SECOND}, "active-msg", "queued"))
    session.admitted_at["active-msg"] = session.clock()
    client.agents[LEAD]["model"] = "openrouter/m1"
    session.deliver()
    # Fallback was queued into deferred_fallbacks but blocked by SECOND's active slot.
    assert sends == []
    assert LEAD in session.deferred_fallbacks
    assert session.deferred_fallbacks[LEAD].failed_model == "openrouter/m1"
    # Once SECOND finishes and settles, fallback switches, sends, and occupies the slot, holding third.
    session.deliveries[-1].status = "acknowledged"
    session.refresh()
    session.deliver()
    assert sends == [LEAD]
    assert LEAD not in session.deferred_fallbacks
    assert third in session.pending()
    assert session.in_flight() == 1


def test_resume_preserves_and_conservatively_seeds_settling_slot(tmp_path, monkeypatch):
    import os
    now = 1_798_300_000.0
    monkeypatch.setattr(tell.time, "time", lambda: now)
    dir_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # Local resume with explicit recent sent_at keeps settling slot.
        tell.write_report(tmp_path, dir_fd, {
            "mode": "idle", "server_id": "local-daemon", "caller": CALLER, "written_at": now - 5,
            "message_sha256": tell.message_digest("note"),
            "deliveries": [
                {"target": LEAD, "covered": [LEAD], "message_id": "m-explicit", "status": "queued", "sent_at": now - 20},
                {"target": SECOND, "covered": [SECOND], "message_id": "m-legacy", "status": "queued"},
            ],
        })
        client = Daemon(row(CALLER), row(LEAD, "idle"), row(SECOND, "idle"))
        session = monitor(client, command=("idle", "--delay", "0", "--max-running", "2", "--no-quota-switch", "note"))
        session.seed_from_latest(dir_fd)
        session.refresh()
        assert session.in_flight() == 2
        # After 45s (total 65s since m-explicit), m-explicit settled idle releases, m-legacy stays reserved.
        session.clock.now += 45
        session.refresh()
        assert session.in_flight() == 1

        # Fleet resume preserves sent_at and conservative legacy reservation per server.
        tell.write_report(tmp_path, dir_fd, {
            "mode": "idle", "scope": "fleet", "caller": CALLER, "written_at": now - 5,
            "message_sha256": tell.message_digest("note"),
            "deliveries": [
                {"server_id": "local-daemon", "target": LEAD, "covered": [LEAD], "message_id": "f-1",
                 "status": "queued", "sent_at": now - 10},
                {"server_id": "local-daemon", "target": SECOND, "covered": [SECOND], "message_id": "f-legacy",
                 "status": "queued"},
            ],
        })
        fleet_res = tell.load_resume_deliveries(
            dir_fd, mode="idle", message_sha256=tell.message_digest("note"), fleet=True, now=now,
        )
        assert [d.message_id for d in fleet_res["local-daemon"]] == ["f-1", "f-legacy"]
        assert fleet_res["local-daemon"][0].sent_at == now - 10
        assert fleet_res["local-daemon"][1].sent_at == now
    finally:
        os.close(dir_fd)


def test_resume_restores_ambiguous_remote_send_and_does_not_double_send(tmp_path, monkeypatch):
    import os
    now = 1_798_300_000.0
    monkeypatch.setattr(tell.time, "time", lambda: now)
    dir_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        tell.write_report(tmp_path, dir_fd, {
            "mode": "idle", "scope": "fleet", "caller": CALLER, "written_at": now - 5,
            "message_sha256": tell.message_digest("note"),
            "deliveries": [
                {"server_id": "remote-daemon", "target": REMOTE, "covered": [REMOTE],
                 "message_id": "ambig-1", "status": "send outcome unknown (unconfirmed response)",
                 "sent_at": now - 15},
            ],
        })
        sends = []
        monkeypatch.setattr(tell, "queue_message", lambda *a: sends.append(a) or "queued")
        client = Daemon(row(CALLER), row(REMOTE, "idle", serverId="remote-daemon"))
        monkeypatch.setattr(client, "verify_server", lambda: None, raising=False)
        session = tell.Monitor(
            tell.parse_args(["idle", "--delay", "0", "--no-quota-switch", "--resume", "note"]),
            client, CALLER, clock=Clock(), sleep=Clock().sleep, server="remote-daemon",
        )
        resumed = tell.load_resume_deliveries(
            dir_fd, mode="idle", message_sha256=tell.message_digest("note"), fleet=True, now=now,
        )
        session.seed_deliveries(resumed["remote-daemon"], now=now)
        session.refresh()
        session.deliver()
        assert sends == []
        assert REMOTE in session.pending()
        assert session.deliveries[0].message_id == "ambig-1"
        # Transition to acknowledged when the original ACK appears.
        client.timeline[REMOTE] = [{
            "type": "assistant_message",
            "text": f"done\nack {CALLER} ambig-1",
        }]
        session.deliver()
        assert session.deliveries[0].status == "acknowledged"
        assert REMOTE not in session.pending()
    finally:
        os.close(dir_fd)


@pytest.mark.parametrize("ws_update", [
    {"archivedAt": "2026-12-26T12:00:00Z"},
    {"archivingAt": "2026-12-26T12:00:00Z"},
    {"archived": True},
    None,
])
def test_include_collected_rechecks_workspace_before_quota_and_send(monkeypatch, ws_update):
    client = Daemon(row(CALLER), row(LEAD, "closed", workspaceId=WORKSPACE))
    sends = []
    quota_calls = []
    monkeypatch.setattr(tell, "queue_message", lambda *a: sends.append(a) or "queued")
    session = monitor(client, command=("idle", "--delay", "0", "--include-collected", "/loose"))
    monkeypatch.setattr(session, "quota_prepare", lambda *a, **kw: quota_calls.append(a) or (True, None))
    session.refresh()
    # Workspace archives or disappears after refresh() and before deliver().
    if ws_update is None:
        monkeypatch.setattr(client, "list_workspaces", lambda *, include_background: [])
    else:
        monkeypatch.setattr(
            client, "list_workspaces",
            lambda *, include_background: [{"workspaceId": WORKSPACE, "serverId": "local-daemon", **ws_update}],
        )
    session.deliver()
    assert quota_calls == []
    assert sends == []
    assert LEAD in session.skipped


@pytest.mark.parametrize(("status", "found", "raw_row", "cli_exc", "expected"), [
    ("idle", True, {"id": REMOTE, "serverId": "remote-daemon", "status": "idle", "archivedAt": None, "labels": {}},
     "legacy", "pass"),
    ("closed", True, {"id": REMOTE, "serverId": "remote-daemon", "status": "closed", "archivedAt": None, "labels": {}},
     "legacy", "pass"),
    ("idle", False, None, "legacy", "refuse"),
    ("idle", True, {"id": REMOTE, "serverId": "remote-daemon", "status": "idle",
                    "archivedAt": "2026-12-26T00:00:00Z", "labels": {}}, "legacy", "refuse"),
    ("idle", True, {"id": REMOTE, "serverId": "remote-daemon", "status": "idle", "labels": {}}, "legacy", "refuse"),
    ("idle", True, {"id": REMOTE, "serverId": "remote-daemon", "status": "idle",
                    "archivedAt": None, "archived": True, "labels": {}}, "legacy", "refuse"),
    ("idle", True, {"id": REMOTE, "serverId": "remote-daemon", "status": "idle", "archivedAt": None},
     "legacy", "refuse"),
    ("idle", True, {"id": "00000000-0000-4000-8000-000000009999", "serverId": "remote-daemon",
                    "status": "idle", "archivedAt": None, "labels": {}}, "legacy", "refuse"),
    ("idle", True, {"id": REMOTE, "serverId": "other-daemon", "status": "idle", "archivedAt": None, "labels": {}},
     "legacy", "refuse"),
    ("idle", True, {"id": REMOTE, "serverId": "remote-daemon", "status": "idle", "archivedAt": None, "labels": {}},
     "oserror", "refuse"),
])
def test_registered_server_guard_routed_record_fails_closed(monkeypatch, status, found, raw_row, cli_exc, expected):
    guard = tell.ade_send_guard
    import ade_paseo_fleet

    fleet_calls = []

    class Fleet:
        def __init__(self, client):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def get(self, ident, server):
            fleet_calls.append((ident, server))
            assert server == "remote-daemon"
            if not found:
                raise LookupError(ident)
            return raw_row

    def fail_cli(*_args):
        raise guard._LegacyPaseo if cli_exc == "legacy" else OSError("auth failed")

    monkeypatch.setattr(guard, "_registered_inspect", fail_cli)
    monkeypatch.setattr(guard.paseo_client, "PaseoClient", lambda **kw: None)
    monkeypatch.setattr(ade_paseo_fleet, "Fleet", Fleet)
    monkeypatch.setattr(guard, "_resolve_host_and_server", lambda *a, **kw: ("remote", "remote-daemon"))
    decision = guard._guard_remote(
        REMOTE, remote_host=None, remote_server="remote-daemon", paseo="paseo", env={}, allow=False,
        sender=CALLER, log_path=None, source="tell-all-local", fleet_leads=[])
    assert (decision.action, decision.target) == (guard.PASS if expected == "pass" else guard.REFUSE, REMOTE)
    if cli_exc == "oserror":
        assert fleet_calls == []


@pytest.mark.parametrize("mutation", ["model", "updatedAt", "workspace_archived", "workspace_moved"])
def test_deferred_fallback_drops_when_model_error_or_workspace_changes(monkeypatch, mutation):
    updated = "2026-12-26T12:00:00+00:00"
    client = Daemon(
        row(CALLER),
        row(LEAD, "error", provider="pi", model="openrouter/m1", updatedAt=updated, workspaceId=WORKSPACE),
    )
    prepare_calls = []
    sends = []
    monkeypatch.setattr(tell, "queue_message", lambda *a: sends.append(a) or "queued")
    session = monitor(client, command=("idle", "--delay", "0", "--include-collected", "/loose"))
    monkeypatch.setattr(session, "quota_prepare", lambda *a, **kw: prepare_calls.append((a, kw)) or (True, "cline/m2"))
    session.refresh()
    fb_updated = tell.agent_updated_epoch(client.agents[LEAD])
    require_ws = mutation.startswith("workspace_")
    session.deferred_fallbacks[LEAD] = tell.DeferredFallback(
        LEAD, {LEAD}, "openrouter", frozenset(), True,
        failed_model="openrouter/m1", failed_updated_at=fb_updated,
        require_live_workspace=require_ws, workspace_id=WORKSPACE,
    )
    if mutation == "model":
        client.agents[LEAD]["model"] = "anthropic/m9"
    elif mutation == "updatedAt":
        client.agents[LEAD]["updatedAt"] = "2026-12-26T12:05:00+00:00"
    elif mutation == "workspace_archived":
        monkeypatch.setattr(
            client, "list_workspaces",
            lambda *, include_background: [{"workspaceId": WORKSPACE, "serverId": "local-daemon",
                                            "archivedAt": "2026-12-26T12:01:00Z"}],
        )
    elif mutation == "workspace_moved":
        client.agents[LEAD]["workspaceId"] = "wks_other"
        monkeypatch.setattr(
            client, "list_workspaces",
            lambda *, include_background: [
                {"workspaceId": WORKSPACE, "serverId": "local-daemon", "name": "Old"},
                {"workspaceId": "wks_other", "serverId": "local-daemon", "name": "New"},
            ],
        )
    session.deliver()
    assert prepare_calls == []
    assert sends == []
    assert LEAD not in session.deferred_fallbacks


def test_deferred_fallback_survives_transient_errors_and_reuses_switched_model(monkeypatch):
    updated = "2026-12-26T12:00:00+00:00"
    client = Daemon(
        row(CALLER),
        row(LEAD, "error", provider="pi", model="openrouter/m1", updatedAt=updated, workspaceId=WORKSPACE),
    )
    sends = []
    prepare_calls = []
    monkeypatch.setattr(tell, "queue_message", lambda *a: sends.append(a[1]) or "queued")
    session = monitor(client, command=("idle", "--delay", "0", "--include-collected", "/loose"))
    session.refresh()
    fb_updated = tell.agent_updated_epoch(client.agents[LEAD])
    session.deferred_fallbacks[LEAD] = tell.DeferredFallback(
        LEAD, {LEAD}, "openrouter", frozenset(), True,
        failed_model="openrouter/m1", failed_updated_at=fb_updated,
        require_live_workspace=True, workspace_id=WORKSPACE,
    )
    orig_ws = client.list_workspaces
    # Poll 1: transient DaemonError on workspace readback keeps deferred fallback.
    monkeypatch.setattr(client, "list_workspaces", lambda *, include_background: (_ for _ in ()).throw(tell.DaemonError("temp")))
    session.deliver()
    assert LEAD in session.deferred_fallbacks
    assert sends == []
    # Poll 2: workspace recovers, quota_prepare switches model, then post-switch latch read fails transiently.
    monkeypatch.setattr(client, "list_workspaces", orig_ws)

    def switch_once(target, info, **kw):
        prepare_calls.append(target)
        session.quota_checks[target] = {"id": target, "reason": "exhausted"}
        client.agents[target]["model"] = "cline/m2"
        return True, "cline/m2"

    monkeypatch.setattr(session, "quota_prepare", switch_once)
    monkeypatch.setattr(session, "host_latches", lambda: None)
    session.deliver()
    assert prepare_calls == [LEAD]
    assert sends == []
    assert session.deferred_fallbacks[LEAD].switched_model == "cline/m2"
    # Poll 3: latches recover -> sends directly without re-calling quota_prepare.
    monkeypatch.setattr(session, "host_latches", lambda: set())
    session.deliver()
    assert prepare_calls == [LEAD]
    assert sends == [LEAD]
    assert LEAD not in session.deferred_fallbacks


def test_quota_prepare_aborts_if_workspace_changes_mid_prepare(quota_sweep, monkeypatch):
    session, client, _, events = quota_sweep
    client.agents[LEAD]["workspaceId"] = WORKSPACE
    orig_models = client.list_models

    def move_during_models(provider):
        monkeypatch.setattr(
            client, "list_workspaces",
            lambda *, include_background: [{"workspaceId": "wks_moved", "serverId": "local-daemon", "name": "Moved"}],
        )
        return orig_models(provider)

    monkeypatch.setattr(client, "list_models", move_during_models)
    assert session.quota_prepare(
        LEAD, dict(client.agents[LEAD]),
        require_live_workspace=True, expected_workspace=WORKSPACE,
    ) == (False, None)
    assert session.quota_checks[LEAD]["outcome"] == "eligibility changed before switch"
    assert events == []


def test_include_collected_moved_workspace_and_daemon_error(monkeypatch):
    client = Daemon(row(CALLER), row(LEAD, "closed", workspaceId=WORKSPACE))
    sends = []
    quota_calls = []
    monkeypatch.setattr(tell, "queue_message", lambda *a: sends.append(a) or "queued")
    session = monitor(client, command=("idle", "--delay", "0", "--include-collected", "/loose"))
    monkeypatch.setattr(session, "quota_prepare", lambda *a, **kw: quota_calls.append(a) or (True, None))
    session.refresh()
    # Moved to another live workspace even without --lead scope.
    client.agents[LEAD]["workspaceId"] = "wks_other"
    monkeypatch.setattr(
        client, "list_workspaces",
        lambda *, include_background: [
            {"workspaceId": WORKSPACE, "serverId": "local-daemon", "name": "Old"},
            {"workspaceId": "wks_other", "serverId": "local-daemon", "name": "Other"},
        ],
    )
    session.deliver()
    assert quota_calls == []
    assert sends == []
    assert LEAD in session.skipped

    # DaemonError on workspace readback fails closed.
    client2 = Daemon(row(CALLER), row(LEAD, "closed", workspaceId=WORKSPACE))
    session2 = monitor(client2, command=("idle", "--delay", "0", "--include-collected", "/loose"))
    monkeypatch.setattr(session2, "quota_prepare", lambda *a, **kw: quota_calls.append(a) or (True, None))
    session2.refresh()
    monkeypatch.setattr(client2, "list_workspaces", lambda *, include_background: (_ for _ in ()).throw(tell.DaemonError("down")))
    session2.deliver()
    assert quota_calls == []
    assert sends == []
    assert LEAD in session2.skipped


def test_deferred_fallback_survives_resume_local_and_fleet(tmp_path, monkeypatch):
    now = 1_798_300_000.0
    monkeypatch.setattr(tell.time, "time", lambda: now)
    updated = "2026-12-26T12:00:00+00:00"
    client = Daemon(
        row(CALLER),
        row(LEAD, "error", provider="pi", model="openrouter/m1", updatedAt=updated, workspaceId=WORKSPACE),
    )
    fb_updated = tell.agent_updated_epoch(client.agents[LEAD])
    sends = []
    monkeypatch.setattr(tell, "queue_message", lambda *a: sends.append(a[1]) or "queued")
    dir_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # Local resume.
        first = monitor(client, command=("idle", "--delay", "0", "--max-running", "1", "/loose"))
        first.deferred_fallbacks[LEAD] = tell.DeferredFallback(
            LEAD, {LEAD}, "openrouter", frozenset(), True,
            failed_model="openrouter/m1", failed_updated_at=fb_updated,
            require_live_workspace=True, workspace_id=WORKSPACE,
        )
        first.refresh()
        tell.write_report(tmp_path, dir_fd, first.report("progress", 1, 0))
        resumed = monitor(client, command=("idle", "--delay", "0", "--max-running", "1", "--resume", "/loose"))
        resumed.seed_from_latest(dir_fd)
        assert LEAD in resumed.deferred_fallbacks
        assert resumed.deferred_fallbacks[LEAD].failed_model == "openrouter/m1"
        assert resumed.deferred_fallbacks[LEAD].workspace_id == WORKSPACE
        monkeypatch.setattr(resumed, "quota_prepare", lambda t, info, **kw: (
            resumed.quota_checks.__setitem__(t, {}) or client.agents[t].__setitem__("model", "cline/m2") or (True, "cline/m2")
        ))
        monkeypatch.setattr(resumed, "host_latches", lambda: set())
        resumed.refresh()
        resumed.deliver()
        assert sends == [LEAD]

        # Fleet resume.
        client.agents[LEAD]["model"] = "openrouter/m1"
        tell.write_report(tmp_path, dir_fd, {
            "mode": "idle", "scope": "fleet", "caller": CALLER, "written_at": int(now - 5),
            "message_sha256": tell.message_digest("/loose"),
            "deliveries": [],
            "deferred_fallbacks": [{
                "server_id": "local-daemon", "host": "mac",
                "target": LEAD, "covered": [LEAD], "failed_service": "openrouter",
                "excluded": [], "fleet_latch_published": True,
                "failed_model": "openrouter/m1", "failed_updated_at": fb_updated,
                "require_live_workspace": True, "workspace_id": WORKSPACE,
            }],
        })
        monkeypatch.setattr(tell, "connected_idle_hosts", lambda _env: [])
        monkeypatch.setattr(tell, "local_host_name", lambda: "mac")
        fleet = tell.FleetIdleSweep(monitor(client, command=("idle", "--delay", "0", "--resume", "/loose")))
        fleet.seed_from_latest(dir_fd)
        _, local_mon = fleet.monitors["local-daemon"]
        assert LEAD in local_mon.deferred_fallbacks
        assert local_mon.deferred_fallbacks[LEAD].require_live_workspace is True
    finally:
        os.close(dir_fd)


@pytest.mark.parametrize("fleet", [False, True])
@pytest.mark.parametrize("raw_written_at", [
    "true", "false", "1" + "0" * 400, "-" + "1" + "0" * 400,
    "1798300120", "-10", "NaN", "Infinity", "-Infinity",
])
def test_resume_rejects_malformed_and_oversized_written_at(tmp_path, fleet, raw_written_at):
    now = 1_798_300_000.0
    scope = '"scope": "fleet",' if fleet else '"server_id": "local-daemon",'
    raw = (
        f'{{"mode": "idle", {scope} "caller": "{CALLER}", "written_at": {raw_written_at}, '
        f'"message_sha256": "{tell.message_digest("note")}", "deliveries": []}}'
    )
    (tmp_path / tell.LATEST).write_text(raw, encoding="utf-8")
    dir_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(ValueError):
            tell.load_resume_state(
                dir_fd, mode="idle", server="local-daemon",
                message_sha256=tell.message_digest("note"), fleet=fleet, now=now,
            )
    finally:
        os.close(dir_fd)


@pytest.mark.parametrize("fleet", [False, True])
@pytest.mark.parametrize("raw_sent_at", [
    "true", "false", "1" + "0" * 400, "-" + "1" + "0" * 400,
    "1798300120", "0", "-5", "NaN", "Infinity", "-Infinity",
])
def test_resume_conservatively_handles_malformed_and_oversized_sent_at(tmp_path, fleet, raw_sent_at):
    now = 1_798_300_000.0
    scope = '"scope": "fleet",' if fleet else '"server_id": "local-daemon",'
    box = '"server_id": "local-daemon",' if fleet else ""
    raw = (
        f'{{"mode": "idle", {scope} "caller": "{CALLER}", "written_at": {int(now - 5)}, '
        f'"message_sha256": "{tell.message_digest("note")}", '
        f'"deliveries": [{{{box} "target": "{LEAD}", "covered": ["{LEAD}"], '
        f'"message_id": "m-bad", "status": "queued", "sent_at": {raw_sent_at}}}]}}'
    )
    (tmp_path / tell.LATEST).write_text(raw, encoding="utf-8")
    dir_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        dels, _ = (
            (lambda res: (res[0]["local-daemon"], res[1]))(
                tell.load_resume_state(dir_fd, mode="idle", message_sha256=tell.message_digest("note"), fleet=True, now=now)
            )
            if fleet else
            tell.load_resume_state(dir_fd, mode="idle", server="local-daemon",
                                   message_sha256=tell.message_digest("note"), fleet=False, now=now)
        )
        assert len(dels) == 1
        assert dels[0].sent_at == now
    finally:
        os.close(dir_fd)


def test_fleet_restart_with_malformed_sent_at_reserves_settling_slots(tmp_path, monkeypatch):
    now = 1_798_300_000.0
    monkeypatch.setattr(tell.time, "time", lambda: now)
    monkeypatch.setattr(tell, "local_host_name", lambda: "mac")
    monkeypatch.setattr(tell, "connected_idle_hosts", lambda _env: [
        {"label": "vps-hub", "serverId": "remote-daemon", "enabled": True,
         "status": "online", "targetDescription": "wss://remote.example.test:7263"},
    ])
    local = Daemon(row(CALLER), row(LEAD, "idle"))
    remote_rows = [row(REMOTE, "idle", serverId="remote-daemon")]

    class Routed:
        def fetch_agents(self, **_kw):
            return [dict(a) for a in remote_rows]

        def fetch_workspaces(self, **_kw):
            return [{"workspaceId": WORKSPACE, "serverId": "remote-daemon", "name": "Remote"}]

        def list_pending_permissions(self, *, include_archived=True):
            return []

        def fetch_agent(self, ident):
            return dict(next(a for a in remote_rows if a["id"] == ident))

        def iter_agent_timeline_pages(self, _ident, **_kw):
            yield [], None, None

    @tell.contextmanager
    def connect(_client):
        yield Routed()

    monkeypatch.setattr(tell.RemoteIdleClient, "connect", connect)
    monkeypatch.setattr(tell.RemoteIdleClient, "verify_server", lambda _c: None)
    raw = (
        f'{{"mode": "idle", "scope": "fleet", "caller": "{CALLER}", "written_at": {int(now - 5)}, '
        f'"message_sha256": "{tell.message_digest("note")}", '
        f'"deliveries": ['
        f'{{"server_id": "local-daemon", "host": "mac", "target": "{LEAD}", "covered": ["{LEAD}"], '
        f'"message_id": "l-bad", "status": "queued", "sent_at": {"1" + "0" * 400}}},'
        f'{{"server_id": "remote-daemon", "host": "vps-hub", "target": "{REMOTE}", "covered": ["{REMOTE}"], '
        f'"message_id": "r-bad", "status": "queued", "sent_at": NaN}}'
        f']}}'
    )
    (tmp_path / tell.LATEST).write_text(raw, encoding="utf-8")
    dir_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        sweep = tell.FleetIdleSweep(monitor(local, command=("idle", "--delay", "0", "--max-running", "1", "--resume", "--no-quota-switch", "note")))
        sweep.seed_from_latest(dir_fd)
        sweep.refresh()
        assert sweep.monitors["local-daemon"][1].in_flight() == 1
        assert sweep.monitors["remote-daemon"][1].in_flight() == 1
    finally:
        os.close(dir_fd)


def test_fleet_offline_restart_preserves_ambiguous_receipt_and_reconciles_ack(tmp_path, monkeypatch):
    now = 1_798_300_000.0
    monkeypatch.setattr(tell.time, "time", lambda: now)
    monkeypatch.setattr(tell, "local_host_name", lambda: "mac")
    local = Daemon(row(CALLER), row(LEAD, "idle"))
    remote_rows = [row(REMOTE, "idle", serverId="remote-daemon")]
    remote_timelines = {}
    sends = []

    class Routed:
        def fetch_agents(self, **_kw):
            return [dict(a) for a in remote_rows]

        def fetch_workspaces(self, **_kw):
            return [{"workspaceId": WORKSPACE, "serverId": "remote-daemon", "name": "Remote"}]

        def list_pending_permissions(self, *, include_archived=True):
            return []

        def fetch_agent(self, ident):
            return dict(next(a for a in remote_rows if a["id"] == ident))

        def iter_agent_timeline_pages(self, ident, **_kw):
            yield remote_timelines.get(ident, []), None, None

    @tell.contextmanager
    def connect(_client):
        yield Routed()

    def fake_send(client, target, prompt, _env):
        sends.append((target, prompt.splitlines()[-1]))
        if client is local:
            local.timeline[target] = [{"type": "assistant_message", "text": prompt.splitlines()[-1]}]
            return "queued"
        return "send outcome unknown (unconfirmed response)"

    monkeypatch.setattr(tell.RemoteIdleClient, "connect", connect)
    monkeypatch.setattr(tell.RemoteIdleClient, "verify_server", lambda _c: None)
    monkeypatch.setattr(tell, "queue_message", fake_send)

    online_hosts = [{
        "label": "vps-hub", "serverId": "remote-daemon", "enabled": True,
        "status": "online", "targetDescription": "wss://remote.example.test:7263",
    }]
    dir_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # Pass 1: remote send outcome unknown; persist latest.json.
        monkeypatch.setattr(tell, "connected_idle_hosts", lambda _env: online_hosts)
        sweep1 = tell.FleetIdleSweep(monitor(local, command=("idle", "--delay", "0", "--no-quota-switch", "note")))
        sweep1.refresh()
        sweep1.deliver()
        sweep1.deliver()
        remote_delivery = [d for d in sweep1.monitors["remote-daemon"][1].deliveries if d.target == REMOTE][0]
        orig_msg_id = remote_delivery.message_id
        assert remote_delivery.status.startswith("send outcome unknown")
        tell.write_report(tmp_path, dir_fd, sweep1.report("progress", 1, 0))
        sends.clear()

        # Pass 2: remote-daemon goes OFFLINE; --resume writes report without dropping unresolved receipt.
        monkeypatch.setattr(tell, "connected_idle_hosts", lambda _env: [{
            "label": "vps-hub", "serverId": "remote-daemon", "enabled": True,
            "status": "offline", "targetDescription": "wss://remote.example.test:7263",
        }])
        sweep2 = tell.FleetIdleSweep(monitor(local, command=("idle", "--delay", "0", "--resume", "--no-quota-switch", "note")))
        sweep2.seed_from_latest(dir_fd)
        sweep2.refresh()
        sweep2.deliver()
        assert sends == []
        assert sweep2.pending() is True
        rep2 = sweep2.report("progress", 2, 0)
        assert any(h["server_id"] == "remote-daemon" for h in rep2["unavailable_hosts"])
        assert REMOTE in rep2["pending"]
        assert any(d["message_id"] == orig_msg_id and d["server_id"] == "remote-daemon" for d in rep2["deliveries"])
        tell.write_report(tmp_path, dir_fd, rep2)

        # Pass 3: remote-daemon returns ONLINE; still no double-send, then original ACK reconciles cleanly.
        monkeypatch.setattr(tell, "connected_idle_hosts", lambda _env: online_hosts)
        sweep3 = tell.FleetIdleSweep(monitor(local, command=("idle", "--delay", "0", "--resume", "--no-quota-switch", "note")))
        sweep3.seed_from_latest(dir_fd)
        sweep3.refresh()
        sweep3.deliver()
        assert sends == []
        assert sweep3.pending() is True
        remote_timelines[REMOTE] = [{"type": "assistant_message", "text": f"done\nack {CALLER} {orig_msg_id}"}]
        sweep3.deliver()
        assert sends == []
        assert sweep3.pending() is False
    finally:
        os.close(dir_fd)


def test_uncertain_coverage_held_across_ownership_change(monkeypatch):
    client = Daemon(row(CALLER), row(LEAD, "idle"), row(SECOND, "idle"), row(WORKER, "idle"))
    sends = []
    monkeypatch.setattr(tell, "queue_message", lambda _c, t, p, _e: sends.append(t) or "queued")
    session = monitor(client, command=("idle", "--delay", "0", "--no-quota-switch", "note"))
    session.refresh()
    session.deliveries.append(
        tell.Delivery(LEAD, {LEAD, WORKER}, "ambig-owner", "send outcome unknown (timeout)")
    )
    # Ownership of WORKER moves to SECOND before ambiguous delivery is reconciled.
    session.groups = {SECOND: {SECOND, WORKER}}
    session.required = {LEAD, SECOND, WORKER}
    session.deliver()
    assert sends == [SECOND]
    assert WORKER not in [d.covered for d in session.deliveries if d.target == SECOND][0]
    assert WORKER in session.pending()
    # Confirm WORKER was NOT included in SECOND's prompt via blocked/uncertain check; now ACK LEAD's delivery.
    client.timeline[LEAD] = [{"type": "assistant_message", "text": f"ack {CALLER} ambig-owner"}]
    session.deliver()
    assert session.deliveries[0].status == "acknowledged"
    assert WORKER not in session.pending()


@pytest.mark.parametrize("fail_mode", ["rc1", "oserror", "bad_json"])
@pytest.mark.parametrize("resume_after", [False, True])
def test_deferred_fallback_unresolved_set_readback_persists_and_recovers(
    quota_sweep, tmp_path, monkeypatch, fail_mode, resume_after,
):
    now = 1_798_300_000.0
    monkeypatch.setattr(tell.time, "time", lambda: now)
    session, client, _, events = quota_sweep
    updated = "2026-12-26T12:00:00+00:00"
    cwd = "/tmp/work-repo"
    labels = {"ade.repo": "repo"}
    client.agents[LEAD].update(
        status="error", provider="pi", model=OPENAI, updatedAt=updated,
        workspaceId=WORKSPACE, cwd=cwd, labels=dict(labels),
    )
    client.list_models = lambda provider: [{"id": name} for name in (ZAI, OPENAI)]
    fb_updated = tell.agent_updated_epoch(client.agents[LEAD])
    orig_model_cmd = session.model_command

    def set_ok_get_fail(action, target, *args):
        if action == "set":
            events.append(("set", target, *args))
            client.agents[target]["model"] = args[0]
            return SimpleNamespace(returncode=0)
        events.append(("get", target))
        if fail_mode == "oserror":
            raise OSError("daemon readback reset")
        if fail_mode == "bad_json":
            return SimpleNamespace(returncode=0, stdout="{not-json")
        return SimpleNamespace(returncode=1, stdout="")

    monkeypatch.setattr(session, "model_command", set_ok_get_fail)
    session.refresh()
    session.deferred_fallbacks[LEAD] = tell.DeferredFallback(
        LEAD, {LEAD}, "codex", frozenset(), True,
        failed_model=OPENAI, failed_updated_at=fb_updated,
        require_live_workspace=True, workspace_id=WORKSPACE,
        expected_cwd=cwd, expected_labels=dict(labels),
    )
    session.deliver()
    assert client.agents[LEAD]["model"] == ZAI
    assert [e[0] for e in events] == ["set", "get"]
    assert LEAD in session.deferred_fallbacks
    assert session.deferred_fallbacks[LEAD].pending_switch_model == ZAI
    assert session.quota_checks[LEAD]["outcome"] == "switch outcome unresolved; readback unavailable"

    if resume_after:
        dir_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            tell.write_report(tmp_path, dir_fd, session.report("progress", 1, 0))
            resumed = monitor(client, command=("idle", "--delay", "0", "--resume", "$loose"))
            monkeypatch.setattr(resumed, "model_command", orig_model_cmd)
            resumed.seed_from_latest(dir_fd)
            assert resumed.deferred_fallbacks[LEAD].pending_switch_model == ZAI
            assert resumed.deferred_fallbacks[LEAD].expected_cwd == cwd
            assert resumed.deferred_fallbacks[LEAD].expected_labels == labels
            resumed.refresh()
            resumed.deliver()
            assert LEAD not in resumed.deferred_fallbacks
            assert [e[0] for e in events] == ["set", "get", "send"]
        finally:
            os.close(dir_fd)
    else:
        monkeypatch.setattr(session, "model_command", orig_model_cmd)
        session.refresh()
        session.deliver()
        assert LEAD not in session.deferred_fallbacks
        assert [e[0] for e in events] == ["set", "get", "send"]


@pytest.mark.parametrize("tamper", ["unrelated_model", "cwd", "labels"])
def test_deferred_fallback_pending_switch_refuses_unrelated_model_or_workload(quota_sweep, tamper):
    session, client, _, events = quota_sweep
    updated = "2026-12-26T12:00:00+00:00"
    cwd = "/tmp/work-repo"
    labels = {"ade.repo": "repo"}
    client.agents[LEAD].update(
        status="error", provider="pi", model=ZAI, updatedAt=updated,
        workspaceId=WORKSPACE, cwd=cwd, labels=dict(labels),
    )
    session.refresh()
    session.deferred_fallbacks[LEAD] = tell.DeferredFallback(
        LEAD, {LEAD}, "codex", frozenset(), True,
        failed_model=OPENAI, failed_updated_at=tell.agent_updated_epoch(client.agents[LEAD]),
        require_live_workspace=True, workspace_id=WORKSPACE,
        pending_switch_model=ZAI, expected_cwd=cwd, expected_labels=dict(labels),
    )
    if tamper == "unrelated_model":
        client.agents[LEAD]["model"] = ANTHROPIC
    elif tamper == "cwd":
        client.agents[LEAD]["cwd"] = "/tmp/other-repo"
    else:
        client.agents[LEAD]["labels"] = {"ade.repo": "other"}
    session.deliver()
    assert events == []
    assert LEAD not in session.deferred_fallbacks


def test_quota_prepare_aborts_if_updated_at_changes_mid_prepare(quota_sweep, monkeypatch):
    session, client, _, events = quota_sweep
    client.agents[LEAD].update(status="error", updatedAt="2026-12-26T12:00:00+00:00")
    orig_updated = tell.agent_updated_epoch(client.agents[LEAD])
    orig_models = client.list_models

    def new_error_during_models(provider):
        client.agents[LEAD]["updatedAt"] = "2026-12-26T12:02:00+00:00"
        return orig_models(provider)

    monkeypatch.setattr(client, "list_models", new_error_during_models)
    assert session.quota_prepare(
        LEAD, dict(client.agents[LEAD]), allow_error_state=True, expected_updated_at=orig_updated,
    ) == (False, None)
    assert session.quota_checks[LEAD]["outcome"] == "eligibility changed before switch"
    assert events == []


@pytest.mark.parametrize("already_switched", [False, True])
@pytest.mark.parametrize("exc_cls", [tell.DaemonError, OSError])
def test_deferred_fallback_real_guard_remote_transient_refusal_retries(
    quota_sweep, monkeypatch, already_switched, exc_cls,
):
    import ade_paseo_fleet

    session, client, _, events = quota_sweep
    guard = tell.ade_send_guard
    session.remote = True
    session.server = "remote-daemon"
    monkeypatch.setattr(client, "verify_server", lambda: None, raising=False)
    monkeypatch.setattr(client, "local_latch_records", lambda: {}, raising=False)
    updated = "2026-12-26T12:00:00+00:00"
    start_model = ZAI if already_switched else OPENAI
    client.agents[LEAD].update(
        status="error", provider="pi", model=start_model, updatedAt=updated,
        workspaceId=WORKSPACE, serverId="remote-daemon", labels={},
    )
    client.list_models = lambda provider: [{"id": name} for name in (ZAI, OPENAI)]
    state = {"fail": True}

    class Fleet:
        def __init__(self, _c):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def get(self, ident, server):
            if state["fail"]:
                raise exc_cls("remote socket reset")
            return {"id": ident, "serverId": server, "status": "error", "archivedAt": None, "labels": {}}

    monkeypatch.setattr(guard, "_registered_inspect", lambda *_a: (_ for _ in ()).throw(guard._LegacyPaseo()))
    monkeypatch.setattr(guard.paseo_client, "PaseoClient", lambda **kw: None)
    monkeypatch.setattr(ade_paseo_fleet, "Fleet", Fleet)
    monkeypatch.setattr(guard, "_resolve_host_and_server", lambda *a, **kw: ("vps-hub", "remote-daemon"))
    monkeypatch.setattr(
        guard, "guard",
        lambda target, env=None, source="", remote_server=None, **_kw: guard._guard_remote(
            target, remote_host=None, remote_server=remote_server, paseo="paseo", env=env or {},
            allow=False, sender=CALLER, log_path=None, source=source, fleet_leads=[],
        ),
    )
    session.refresh()
    session.deferred_fallbacks[LEAD] = tell.DeferredFallback(
        LEAD, {LEAD}, "codex", frozenset(), True,
        failed_model=OPENAI, failed_updated_at=tell.agent_updated_epoch(client.agents[LEAD]),
        switched_model=ZAI if already_switched else None,
    )
    session.deliver()
    assert LEAD in session.deferred_fallbacks
    assert events == []
    state["fail"] = False
    session.deliver()
    assert LEAD not in session.deferred_fallbacks
    assert events[-1] == ("send", LEAD)


@pytest.mark.parametrize("bad_case", ["archived", "bad_id", "bad_server", "not_found"])
def test_deferred_fallback_real_guard_remote_definitive_refusal_drops(quota_sweep, monkeypatch, bad_case):
    import ade_paseo_fleet

    session, client, _, events = quota_sweep
    guard = tell.ade_send_guard
    session.remote = True
    session.server = "remote-daemon"
    monkeypatch.setattr(client, "verify_server", lambda: None, raising=False)
    client.agents[LEAD].update(
        status="error", provider="pi", model=OPENAI, updatedAt="2026-12-26T12:00:00+00:00",
        workspaceId=WORKSPACE, serverId="remote-daemon", labels={},
    )

    class Fleet:
        def __init__(self, _c):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def get(self, ident, server):
            if bad_case == "not_found":
                raise LookupError(ident)
            if bad_case == "archived":
                return {"id": ident, "serverId": server, "status": "error",
                        "archivedAt": "2026-12-26T12:00:00Z", "labels": {}}
            if bad_case == "bad_id":
                return {"id": OTHER, "serverId": server, "status": "error", "archivedAt": None, "labels": {}}
            return {"id": ident, "serverId": "other-daemon", "status": "error", "archivedAt": None, "labels": {}}

    monkeypatch.setattr(guard, "_registered_inspect", lambda *_a: (_ for _ in ()).throw(guard._LegacyPaseo()))
    monkeypatch.setattr(guard.paseo_client, "PaseoClient", lambda **kw: None)
    monkeypatch.setattr(ade_paseo_fleet, "Fleet", Fleet)
    monkeypatch.setattr(guard, "_resolve_host_and_server", lambda *a, **kw: ("vps-hub", "remote-daemon"))
    monkeypatch.setattr(
        guard, "guard",
        lambda target, env=None, source="", remote_server=None, **_kw: guard._guard_remote(
            target, remote_host=None, remote_server=remote_server, paseo="paseo", env=env or {},
            allow=False, sender=CALLER, log_path=None, source=source, fleet_leads=[],
        ),
    )
    session.refresh()
    session.deferred_fallbacks[LEAD] = tell.DeferredFallback(
        LEAD, {LEAD}, "codex", frozenset(), True,
        failed_model=OPENAI, failed_updated_at=tell.agent_updated_epoch(client.agents[LEAD]),
    )
    session.deliver()
    assert LEAD not in session.deferred_fallbacks
    assert events == []


def test_per_delivery_ack_sender_survives_offline_and_local_rewrites(tmp_path, monkeypatch):
    caller_a, caller_b, caller_c = ident(101), ident(102), ident(103)
    now = 1_798_300_000.0
    monkeypatch.setattr(tell.time, "time", lambda: now)
    monkeypatch.setattr(tell, "local_host_name", lambda: "mac")
    local = Daemon(row(caller_a), row(LEAD, "idle"))
    remote_rows = [row(REMOTE, "idle", serverId="remote-daemon")]
    remote_timelines = {}
    sends = []

    class Routed:
        def fetch_agents(self, **_kw):
            return [dict(a) for a in remote_rows]

        def fetch_workspaces(self, **_kw):
            return [{"workspaceId": WORKSPACE, "serverId": "remote-daemon", "name": "Remote"}]

        def list_pending_permissions(self, *, include_archived=True):
            return []

        def fetch_agent(self, agent):
            return dict(next(a for a in remote_rows if a["id"] == agent))

        def iter_agent_timeline_pages(self, agent, **_kw):
            yield remote_timelines.get(agent, []), None, None

    @tell.contextmanager
    def connect(_client):
        yield Routed()

    def fake_send(client, target, prompt, _env):
        sends.append((target, prompt.splitlines()[-1]))
        if client is local:
            local.timeline[target] = [{"type": "assistant_message", "text": prompt.splitlines()[-1]}]
            return "queued"
        return "send outcome unknown (unconfirmed response)"

    monkeypatch.setattr(tell.RemoteIdleClient, "connect", connect)
    monkeypatch.setattr(tell.RemoteIdleClient, "verify_server", lambda _c: None)
    monkeypatch.setattr(tell, "queue_message", fake_send)

    online_hosts = [{
        "label": "vps-hub", "serverId": "remote-daemon", "enabled": True,
        "status": "online", "targetDescription": "wss://remote.example.test:7263",
    }]
    offline_hosts = [{
        "label": "vps-hub", "serverId": "remote-daemon", "enabled": True,
        "status": "offline", "targetDescription": "wss://remote.example.test:7263",
    }]

    def make_local(caller, *extra):
        args = tell.parse_args(["idle", "--delay", "0", "--no-quota-switch", *extra, "note"])
        return tell.Monitor(args, local, caller, clock=Clock(), sleep=Clock().sleep)

    dir_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # Fleet Session 1 (caller_a) sends ambiguous remote delivery.
        monkeypatch.setattr(tell, "connected_idle_hosts", lambda _env: online_hosts)
        sweep1 = tell.FleetIdleSweep(make_local(caller_a))
        sweep1.refresh()
        sweep1.deliver()
        sweep1.deliver()
        orig_msg = [d for d in sweep1.monitors["remote-daemon"][1].deliveries if d.target == REMOTE][0].message_id
        rep1 = sweep1.report("progress", 1, 0)
        assert any(d["message_id"] == orig_msg and d["ack_sender"] == caller_a for d in rep1["deliveries"])
        tell.write_report(tmp_path, dir_fd, rep1)
        sends.clear()

        # Fleet Session 2 (caller_b) resumes while remote-daemon is offline and rewrites latest.json.
        monkeypatch.setattr(tell, "connected_idle_hosts", lambda _env: offline_hosts)
        sweep2 = tell.FleetIdleSweep(make_local(caller_b, "--resume"))
        sweep2.seed_from_latest(dir_fd)
        sweep2.refresh()
        sweep2.deliver()
        rep2 = sweep2.report("progress", 2, 0)
        assert rep2["caller"] == caller_b
        assert any(d["message_id"] == orig_msg and d["ack_sender"] == caller_a for d in rep2["deliveries"])
        tell.write_report(tmp_path, dir_fd, rep2)
        assert sends == []

        # Fleet Session 3 (caller_c) resumes when online; only caller_a's ACK reconciles.
        monkeypatch.setattr(tell, "connected_idle_hosts", lambda _env: online_hosts)
        sweep3 = tell.FleetIdleSweep(make_local(caller_c, "--resume"))
        sweep3.seed_from_latest(dir_fd)
        sweep3.refresh()
        remote_timelines[REMOTE] = [
            {"type": "assistant_message", "text": f"ack {caller_b} {orig_msg}"},
            {"type": "assistant_message", "text": f"ack {caller_c} {orig_msg}"},
        ]
        sweep3.deliver()
        assert sends == []
        assert sweep3.pending() is True
        remote_timelines[REMOTE].append({"type": "assistant_message", "text": f"ack {caller_a} {orig_msg}"})
        sweep3.deliver()
        assert sends == []
        assert sweep3.pending() is False

        # Local rewrite with distinct callers (caller_a -> caller_b -> caller_c).
        tell.write_report(tmp_path, dir_fd, {
            "mode": "idle", "server_id": "local-daemon", "caller": caller_a, "written_at": int(now - 5),
            "message_sha256": tell.message_digest("note"),
            "deliveries": [
                {"target": LEAD, "covered": [LEAD], "message_id": "loc-1",
                 "status": "send outcome unknown (timeout)", "ack_sender": caller_a},
            ],
        })
        loc_b = make_local(caller_b, "--resume")
        loc_b.seed_from_latest(dir_fd)
        loc_b.refresh()
        tell.write_report(tmp_path, dir_fd, loc_b.report("progress", 1, 0))
        loc_c = make_local(caller_c, "--resume")
        loc_c.seed_from_latest(dir_fd)
        loc_c.refresh()
        local.timeline[LEAD] = [
            {"type": "assistant_message", "text": f"ack {caller_b} loc-1"},
            {"type": "assistant_message", "text": f"ack {caller_c} loc-1"},
        ]
        loc_c.deliver()
        assert LEAD in loc_c.pending()
        local.timeline[LEAD].append({"type": "assistant_message", "text": f"ack {caller_a} loc-1"})
        loc_c.deliver()
        assert LEAD not in loc_c.pending()

        # Legacy entry inherits report caller; malformed ack_sender is rejected.
        tell.write_report(tmp_path, dir_fd, {
            "mode": "idle", "server_id": "local-daemon", "caller": caller_a, "written_at": int(now - 5),
            "message_sha256": tell.message_digest("note"),
            "deliveries": [
                {"target": LEAD, "covered": [LEAD], "message_id": "legacy", "status": "queued"},
                {"target": SECOND, "covered": [SECOND], "message_id": "bad1", "status": "queued", "ack_sender": 123},
                {"target": WORKER, "covered": [WORKER], "message_id": "bad2", "status": "queued", "ack_sender": "nope"},
                {"target": OTHER, "covered": [OTHER], "message_id": "bad3", "status": "queued", "ack_sender": None},
            ],
        })
        loaded = tell.load_resume_deliveries(
            dir_fd, mode="idle", server="local-daemon", message_sha256=tell.message_digest("note"), now=now,
        )
        assert [(d.message_id, d.ack_sender) for d in loaded] == [("legacy", caller_a)]
    finally:
        os.close(dir_fd)


def test_malformed_unhashable_inventory_status_does_not_crash_fleet_sweep(monkeypatch):
    bad_list = ident(201)
    bad_dict = ident(202)
    monkeypatch.setattr(tell, "local_host_name", lambda: "mac")
    monkeypatch.setattr(tell, "connected_idle_hosts", lambda _env: [
        {"label": "vps-hub", "serverId": "remote-daemon", "enabled": True,
         "status": "online", "targetDescription": "wss://remote.example.test:7263"},
    ])
    local = Daemon(row(CALLER), row(LEAD, "idle"), row(bad_list, []), row(bad_dict, {}))
    remote_rows = [row(REMOTE, "idle", serverId="remote-daemon"), row(ident(203), [], serverId="remote-daemon")]
    sent = []

    class Routed:
        def fetch_agents(self, **_kw):
            return [dict(a) for a in remote_rows]

        def fetch_workspaces(self, **_kw):
            return [{"workspaceId": WORKSPACE, "serverId": "remote-daemon", "name": "Remote"},
                    {"workspaceId": "wks_bad", "serverId": "remote-daemon", "status": []}]

        def list_pending_permissions(self, *, include_archived=True):
            return []

        def fetch_agent(self, agent):
            return dict(next(a for a in remote_rows if a["id"] == agent))

        def iter_agent_timeline_pages(self, _agent, **_kw):
            yield [], None, None

    @tell.contextmanager
    def connect(_client):
        yield Routed()

    monkeypatch.setattr(tell.RemoteIdleClient, "connect", connect)
    monkeypatch.setattr(tell.RemoteIdleClient, "verify_server", lambda _c: None)
    monkeypatch.setattr(tell, "queue_message", lambda _c, t, _p, _e: sent.append(t) or "queued")
    sweep = tell.FleetIdleSweep(monitor(local, command=("idle", "--delay", "0", "--max-running", "1", "--no-quota-switch", "note")))
    sweep.refresh()
    sweep.deliver()
    rep = sweep.report("progress", 1, 0)
    assert set(sent) == {LEAD, REMOTE}
    skipped = {s["agent"]["id"]: s["agent"]["status"] for s in rep["skipped"]}
    assert skipped[bad_list] == "unknown"
    assert skipped[bad_dict] == "unknown"
    assert skipped[ident(203)] == "unknown"
    # Admitted target later appearing with unhashable status stays reserved until inspect proves inactive.
    local_mon = sweep.monitors["local-daemon"][1]
    local.agents[LEAD]["status"] = []
    local_mon.clock.now += tell.SEND_SETTLE_SECONDS + 1
    local_mon.refresh()
    assert local_mon.in_flight(refresh_settled=False) == 1
    local.agents[LEAD]["status"] = "idle"
    assert local_mon.in_flight(refresh_settled=True) == 0


@pytest.mark.parametrize("fleet", [False, True])
@pytest.mark.parametrize("raw_status", ["[]", "{}", "123", "true"])
def test_resume_skips_non_string_and_unhashable_delivery_status(tmp_path, fleet, raw_status):
    now = 1_798_300_000.0
    scope = '"scope": "fleet",' if fleet else '"server_id": "local-daemon",'
    box = '"server_id": "local-daemon",' if fleet else ""
    raw = (
        f'{{"mode": "idle", {scope} "caller": "{CALLER}", "written_at": {int(now - 5)}, '
        f'"message_sha256": "{tell.message_digest("note")}", '
        f'"deliveries": [{{{box} "target": "{LEAD}", "covered": ["{LEAD}"], '
        f'"message_id": "m-bad-status", "status": {raw_status}}}]}}'
    )
    (tmp_path / tell.LATEST).write_text(raw, encoding="utf-8")
    dir_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        dels, _ = tell.load_resume_state(
            dir_fd, mode="idle", server="local-daemon",
            message_sha256=tell.message_digest("note"), fleet=fleet, now=now,
        )[:2]
        assert dels == ({} if fleet else [])
    finally:
        os.close(dir_fd)


@pytest.mark.parametrize("fleet", [False, True])
@pytest.mark.parametrize("raw_updated_at", [
    "true", "false", "1" + "0" * 400, "-" + "1" + "0" * 400,
    "1798300120", "-1", "NaN", "Infinity", "-Infinity",
])
def test_resume_skips_malformed_and_oversized_failed_updated_at(tmp_path, fleet, raw_updated_at):
    now = 1_798_300_000.0
    scope = '"scope": "fleet",' if fleet else '"server_id": "local-daemon",'
    box = '"server_id": "local-daemon",' if fleet else ""
    raw = (
        f'{{"mode": "idle", {scope} "caller": "{CALLER}", "written_at": {int(now - 5)}, '
        f'"message_sha256": "{tell.message_digest("/loose")}", "deliveries": [], '
        f'"deferred_fallbacks": [{{{box} "target": "{LEAD}", "covered": ["{LEAD}"], '
        f'"failed_service": "openrouter", "excluded": [], "fleet_latch_published": true, '
        f'"failed_model": "openrouter/m1", "failed_updated_at": {raw_updated_at}, '
        f'"require_live_workspace": false}}]}}'
    )
    (tmp_path / tell.LATEST).write_text(raw, encoding="utf-8")
    dir_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        _, fbs = tell.load_resume_state(
            dir_fd, mode="idle", server="local-daemon",
            message_sha256=tell.message_digest("/loose"), fleet=fleet, now=now,
        )[:2]
        assert fbs == ({} if fleet else [])
    finally:
        os.close(dir_fd)


@pytest.mark.parametrize(("set_rc", "set_stderr"), [
    (8, "post-mutation readback unavailable: socket reset"),
    (1, "error: socket closed after write"),
])
def test_quota_prepare_unresolved_set_exit_followed_by_valid_get_recovers(
    quota_sweep, monkeypatch, set_rc, set_stderr,
):
    session, client, _, events = quota_sweep
    updated = "2026-12-26T12:00:00+00:00"
    cwd = "/tmp/work-repo"
    labels = {"ade.repo": "repo"}
    client.agents[LEAD].update(
        status="error", provider="pi", model=OPENAI, updatedAt=updated,
        workspaceId=WORKSPACE, cwd=cwd, labels=dict(labels),
    )
    client.list_models = lambda provider: [{"id": name} for name in (ZAI, OPENAI)]
    orig_model_cmd = session.model_command

    def unresolved_set(action, target, *args):
        if action == "set":
            events.append(("set", target, *args))
            client.agents[target]["model"] = args[0]
            return SimpleNamespace(returncode=set_rc, stdout="", stderr=set_stderr)
        return orig_model_cmd(action, target, *args)

    monkeypatch.setattr(session, "model_command", unresolved_set)
    session.refresh()
    session.deferred_fallbacks[LEAD] = tell.DeferredFallback(
        LEAD, {LEAD}, "codex", frozenset(), True,
        failed_model=OPENAI, failed_updated_at=tell.agent_updated_epoch(client.agents[LEAD]),
        require_live_workspace=True, workspace_id=WORKSPACE,
        expected_cwd=cwd, expected_labels=dict(labels),
    )
    session.deliver()
    assert LEAD in session.deferred_fallbacks
    assert session.deferred_fallbacks[LEAD].pending_switch_model == ZAI
    assert session.quota_checks[LEAD]["transient"] is True
    assert session.quota_checks[LEAD]["pending_replacement"] == ZAI
    assert [e[0] for e in events] == ["set", "get"]
    # Next poll verifies model/workload/workspace/latch and sends without re-calling set.
    monkeypatch.setattr(session, "model_command", orig_model_cmd)
    session.refresh()
    session.deliver()
    assert LEAD not in session.deferred_fallbacks
    assert [e[0] for e in events] == ["set", "get", "send"]


@pytest.mark.parametrize("bad_view", [
    {},
    {"id": LEAD},
    {"id": LEAD, "provider": "pi", "model": ZAI},
])
def test_quota_prepare_incomplete_get_object_is_unverifiable_and_recovers(quota_sweep, monkeypatch, bad_view):
    session, client, _, events = quota_sweep
    updated = "2026-12-26T12:00:00+00:00"
    cwd = "/tmp/work-repo"
    labels = {"ade.repo": "repo"}
    client.agents[LEAD].update(
        status="error", provider="pi", model=OPENAI, updatedAt=updated,
        workspaceId=WORKSPACE, cwd=cwd, labels=dict(labels),
    )
    client.list_models = lambda provider: [{"id": name} for name in (ZAI, OPENAI)]
    orig_model_cmd = session.model_command

    def incomplete_get(action, target, *args):
        if action == "get":
            events.append(("get", target))
            return SimpleNamespace(returncode=0, stdout=json.dumps(bad_view), stderr="")
        return orig_model_cmd(action, target, *args)

    monkeypatch.setattr(session, "model_command", incomplete_get)
    session.refresh()
    session.deferred_fallbacks[LEAD] = tell.DeferredFallback(
        LEAD, {LEAD}, "codex", frozenset(), True,
        failed_model=OPENAI, failed_updated_at=tell.agent_updated_epoch(client.agents[LEAD]),
        require_live_workspace=True, workspace_id=WORKSPACE,
        expected_cwd=cwd, expected_labels=dict(labels),
    )
    session.deliver()
    assert LEAD in session.deferred_fallbacks
    assert session.deferred_fallbacks[LEAD].pending_switch_model == ZAI
    assert session.quota_checks[LEAD]["outcome"] == "switch outcome unresolved; readback unavailable"
    assert [e[0] for e in events] == ["set", "get"]
    monkeypatch.setattr(session, "model_command", orig_model_cmd)
    session.refresh()
    session.deliver()
    assert LEAD not in session.deferred_fallbacks
    assert [e[0] for e in events] == ["set", "get", "send"]


@pytest.mark.parametrize(("rc", "stderr"), [
    (1, "model switch refused: agent is no longer quiescent or has a pending card"),
    (1, "refusing codex/gpt-5: agent runs on provider pi, setModel is per provider"),
    (3, "no agent"),
])
def test_quota_prepare_genuine_policy_refusal_pops_fallback(quota_sweep, monkeypatch, rc, stderr):
    session, client, _, events = quota_sweep
    client.agents[LEAD].update(
        status="error", provider="pi", model=OPENAI, updatedAt="2026-12-26T12:00:00+00:00",
        workspaceId=WORKSPACE,
    )
    client.list_models = lambda provider: [{"id": name} for name in (ZAI, OPENAI)]

    def refuse_set(action, target, *args):
        events.append((action, target))
        return SimpleNamespace(returncode=rc, stdout="", stderr=stderr)

    monkeypatch.setattr(session, "model_command", refuse_set)
    session.refresh()
    session.deferred_fallbacks[LEAD] = tell.DeferredFallback(
        LEAD, {LEAD}, "codex", frozenset(), True,
        failed_model=OPENAI, failed_updated_at=tell.agent_updated_epoch(client.agents[LEAD]),
    )
    session.deliver()
    assert LEAD not in session.deferred_fallbacks
    assert session.quota_checks[LEAD]["outcome"] == "switch refused before mutation"
    assert "pending_replacement" not in session.quota_checks[LEAD]
    assert events == [("set", LEAD)]


def _make_fake_fleet_client(server, peer_server_id, fetch_fn, *, dir_self_id="local-daemon"):
    class FakePeer:
        server_info = {"serverId": peer_server_id}

        def fetch_agent(self, agent):
            return fetch_fn(agent)

    class FakeRoot:
        server_info = {"serverId": "local-daemon"}

        def connect(self):
            pass

        def close(self):
            pass

        def host_directory(self):
            return {
                "self": {"serverId": dir_self_id},
                "hosts": [{"serverId": server, "enabled": True, "status": "online", "label": "vps-hub"}],
            }

        @tell.contextmanager
        def routed(self, _srv):
            yield FakePeer()

    return SimpleNamespace(websocket=lambda: FakeRoot())


@pytest.mark.parametrize("case", ["wrong_dir_self", "wrong_peer", "wrong_agent", "transport_error"])
def test_guard_remote_real_fleet_identity_mismatch_is_final_vs_transport_transient(
    quota_sweep, monkeypatch, case,
):
    session, client, _, events = quota_sweep
    guard = tell.ade_send_guard
    session.remote = True
    session.server = "remote-daemon"
    monkeypatch.setattr(client, "verify_server", lambda: None, raising=False)
    monkeypatch.setattr(client, "local_latch_records", lambda: {}, raising=False)
    client.agents[LEAD].update(
        status="error", provider="pi", model=OPENAI, updatedAt="2026-12-26T12:00:00+00:00",
        workspaceId=WORKSPACE, serverId="remote-daemon", labels={},
    )
    client.list_models = lambda provider: [{"id": name} for name in (ZAI, OPENAI)]
    state = {"fail": True}

    def fetch(agent):
        if case == "wrong_agent":
            return {"id": OTHER, "status": "error", "archivedAt": None, "labels": {}}
        if case == "transport_error" and state["fail"]:
            raise tell.DaemonError("routed socket dropped")
        return {"id": agent, "status": "error", "archivedAt": None, "labels": {}}

    peer_sid = "wrong-daemon" if case == "wrong_peer" else "remote-daemon"
    dir_self = "wrong-self" if case == "wrong_dir_self" else "local-daemon"
    monkeypatch.setattr(guard, "_registered_inspect", lambda *_a: (_ for _ in ()).throw(guard._LegacyPaseo()))
    monkeypatch.setattr(guard, "_read_fleet_leads", lambda *_a, **_k: ([], None))
    monkeypatch.setattr(guard, "_resolve_host_and_server", lambda *a, **kw: ("vps-hub", "remote-daemon"))
    monkeypatch.setattr(
        guard.paseo_client, "PaseoClient",
        lambda **kw: _make_fake_fleet_client("remote-daemon", peer_sid, fetch, dir_self_id=dir_self),
    )
    monkeypatch.setattr(guard, "guard", _REAL_GUARD)

    decision = guard.guard(LEAD, env={}, source="tell-all-local", remote_server="remote-daemon")
    assert decision.action == guard.REFUSE
    assert decision.final is (case != "transport_error")

    session.refresh()
    session.deferred_fallbacks[LEAD] = tell.DeferredFallback(
        LEAD, {LEAD}, "codex", frozenset(), True,
        failed_model=OPENAI, failed_updated_at=tell.agent_updated_epoch(client.agents[LEAD]),
    )
    session.deliver()
    if case == "transport_error":
        assert LEAD in session.deferred_fallbacks
        assert events == []
        state["fail"] = False
        session.deliver()
        assert LEAD not in session.deferred_fallbacks
        assert events[-1] == ("send", LEAD)
    else:
        assert LEAD not in session.deferred_fallbacks
        assert events == []


@pytest.mark.parametrize("case", [
    "archived_enrolled", "wrong_dir_self", "wrong_peer", "wrong_agent", "missing_labels",
    "authority_outage", "transport_outage",
])
def test_guard_enrolled_owner_final_vs_transient_through_public_guard(quota_sweep, monkeypatch, case):
    session, client, _, events = quota_sweep
    guard = tell.ade_send_guard
    session.remote = True
    session.server = "remote-daemon"
    monkeypatch.setattr(client, "verify_server", lambda: None, raising=False)
    client.agents[LEAD].update(
        status="error", provider="pi", model=OPENAI, updatedAt="2026-12-26T12:00:00+00:00",
        workspaceId=WORKSPACE, serverId="remote-daemon", labels={},
    )

    class FakeCoord:
        def message_owner_address(self, _target):
            if case == "authority_outage":
                raise tell.ade_coord.CoordinationError("COORD_DOWN")
            return {"agent": LEAD, "server": "remote-daemon"}

    def fetch(agent):
        if case == "archived_enrolled":
            return {"id": agent, "status": "error", "archivedAt": "2026-12-26T12:00:00Z", "labels": {}}
        if case == "wrong_agent":
            return {"id": OTHER, "status": "error", "archivedAt": None, "labels": {}}
        if case == "missing_labels":
            return {"id": agent, "status": "error", "archivedAt": None}
        if case == "transport_outage":
            raise tell.DaemonError("timeout")
        return {"id": agent, "status": "error", "archivedAt": None, "labels": {}}

    peer_sid = "wrong-daemon" if case == "wrong_peer" else "remote-daemon"
    dir_self = "wrong-self" if case == "wrong_dir_self" else "local-daemon"
    monkeypatch.setattr(guard, "_coord", lambda: FakeCoord())
    monkeypatch.setattr(guard, "_registered_inspect", lambda *_a: (_ for _ in ()).throw(guard._LegacyPaseo()))
    monkeypatch.setattr(guard, "_read_fleet_leads", lambda *_a, **_k: ([], None))
    monkeypatch.setattr(guard, "_resolve_host_and_server", lambda *a, **kw: ("vps-hub", "remote-daemon"))
    monkeypatch.setattr(
        guard.paseo_client, "PaseoClient",
        lambda **kw: _make_fake_fleet_client("remote-daemon", peer_sid, fetch, dir_self_id=dir_self),
    )
    monkeypatch.setattr(guard, "guard", _REAL_GUARD)

    decision = guard.guard(LEAD, env={}, source="tell-all-local", remote_server="remote-daemon")
    assert decision.action == guard.REFUSE
    is_transient = case in {"authority_outage", "transport_outage"}
    assert decision.final is (not is_transient)
    if case == "archived_enrolled":
        assert "unavailable" not in decision.reason.lower()

    session.refresh()
    session.deferred_fallbacks[LEAD] = tell.DeferredFallback(
        LEAD, {LEAD}, "codex", frozenset(), True,
        failed_model=OPENAI, failed_updated_at=tell.agent_updated_epoch(client.agents[LEAD]),
    )
    session.deliver()
    assert (LEAD in session.deferred_fallbacks) is is_transient
    assert events == []


def test_local_enrolled_owner_unverifiable_archive_state_is_transient_vs_archived_final(quota_sweep, monkeypatch):
    session, client, _, events = quota_sweep
    guard = tell.ade_send_guard
    client.agents[LEAD].update(
        status="error", provider="pi", model=OPENAI, updatedAt="2026-12-26T12:00:00+00:00",
        workspaceId=WORKSPACE, labels={},
    )
    client.list_models = lambda provider: [{"id": name} for name in (ZAI, OPENAI)]

    class FakeCoord:
        def message_owner_address(self, _target):
            return {"agent": LEAD, "server": "local-daemon"}

        def message_owner(self, _target):
            return LEAD

    inspected = {"Archived": None}
    monkeypatch.setattr(guard, "_coord", lambda: FakeCoord())
    monkeypatch.setattr(guard, "_local_server_id", lambda *_a, **_k: "local-daemon")
    monkeypatch.setattr(guard, "_read_fleet_leads", lambda *_a, **_k: ([], None))
    monkeypatch.setattr(guard, "_resolve_host_and_server", lambda *a, **kw: ("mac", "local-daemon"))
    monkeypatch.setattr(
        guard, "paseo_inspect",
        lambda *_a, **_kw: lambda ident: {"Id": ident, "Archived": inspected["Archived"], "Labels": {}},
    )
    monkeypatch.setattr(guard, "guard", _REAL_GUARD)

    # Unverifiable local archive state stays transient and recovers cleanly.
    d_unverif = guard.guard(LEAD, env={}, source="tell-all-local")
    assert d_unverif.action == guard.REFUSE
    assert d_unverif.final is False
    assert d_unverif.transient is True
    assert "unverifiable" in d_unverif.reason.lower()

    session.refresh()
    session.deferred_fallbacks[LEAD] = tell.DeferredFallback(
        LEAD, {LEAD}, "codex", frozenset(), True,
        failed_model=OPENAI, failed_updated_at=tell.agent_updated_epoch(client.agents[LEAD]),
    )
    session.deliver()
    assert LEAD in session.deferred_fallbacks
    assert events == []

    inspected["Archived"] = False
    session.deliver()
    assert LEAD not in session.deferred_fallbacks
    assert events[-1] == ("send", LEAD)

    # Confirmed archived local enrolled owner is final=True / transient=False and drops cleanly.
    inspected["Archived"] = True
    d_arch = guard.guard(LEAD, env={}, source="tell-all-local")
    assert d_arch.action == guard.REFUSE
    assert d_arch.final is True
    assert d_arch.transient is False

    session.deferred_fallbacks[LEAD] = tell.DeferredFallback(
        LEAD, {LEAD}, "codex", frozenset(), True,
        failed_model=OPENAI, failed_updated_at=tell.agent_updated_epoch(client.agents[LEAD]),
    )
    events.clear()
    session.deliver()
    assert LEAD not in session.deferred_fallbacks
    assert events == []


@pytest.mark.parametrize("bad_status", [" idle ", "idle\n", "\x1b[32midle\x1b[0m", "IDLE", ""])
def test_malformed_string_statuses_stay_unknown_and_keep_cap1_slot_reserved(monkeypatch, bad_status):
    client = Daemon(row(CALLER), row(LEAD, "idle"), row(SECOND, "idle"))
    session, sends = idle_session(monkeypatch, client, "--max-running", "1")
    assert sends == [LEAD]
    client.agents[LEAD]["status"] = bad_status
    session.clock.now += tell.SEND_SETTLE_SECONDS + 1
    session.refresh()
    assert session.snapshot.status(LEAD) == tell.UNKNOWN_STATUS
    assert session.in_flight(refresh_settled=False) == 1
    assert session.in_flight(refresh_settled=True) == 1
    client.agents[LEAD]["status"] = "idle"
    assert session.in_flight(refresh_settled=True) == 0


def test_include_collected_dry_run_previews_quota_and_skips_archived_workspace(quota_sweep):
    session, client, quota, events = quota_sweep
    client.agents[LEAD] = row(LEAD, "closed", provider="pi", model=OPENAI, workspaceId=WORKSPACE)
    client.agents[SECOND] = row(SECOND, "closed", provider="pi", model=OPENAI, workspaceId="wks-gone")
    client.workspaces = [{"workspaceId": WORKSPACE, "name": "Live", "isolation": "local"}]
    session.args = tell.parse_args(["idle", "--delay", "0", "--include-collected", "--dry-run", "/loose"])
    session.refresh()
    plan = session.report("plan", 0, 0)
    checks = {c["id"]: c for c in plan["quota_checks"]}
    assert LEAD in checks
    assert checks[LEAD]["planned_model"] in {ANTHROPIC, ZAI}
    assert SECOND not in checks
    assert events == []

    # Ordinary idle target whose workspace changed after refresh() still gets a quota preview;
    # collected closed target whose workspace changed is omitted.
    client.agents[LEAD] = row(LEAD, "closed", provider="pi", model=OPENAI, workspaceId=WORKSPACE)
    client.agents[SECOND] = row(SECOND, "idle", provider="pi", model=OPENAI, workspaceId=WORKSPACE)
    session2 = monitor(client, command=("idle", "--delay", "0", "--include-collected", "--dry-run", "/loose"))
    session2.refresh()
    client.agents[LEAD]["workspaceId"] = "wks-moved"
    client.agents[SECOND]["workspaceId"] = "wks-moved"
    plan_moved = session2.report("plan", 0, 0)
    moved_checks = {c["id"]: c for c in plan_moved["quota_checks"]}
    assert LEAD not in moved_checks
    assert SECOND in moved_checks
    assert moved_checks[SECOND]["planned_model"] in {ANTHROPIC, ZAI}


def test_remote_and_local_sweep_permission_checks_opt_out_of_archived(monkeypatch):
    from ade_paseo_client import PaseoClient as RealPaseoClient

    seen = []

    class FakeRemote:
        def list_pending_permissions(self, **kwargs):
            seen.append(("remote", kwargs))
            return []

    @tell.contextmanager
    def connect(_client):
        yield FakeRemote()

    monkeypatch.setattr(tell.RemoteIdleClient, "connect", connect)
    rc = tell.RemoteIdleClient("remote-daemon", "wss://remote.example.test:7263", {})
    assert rc.list_pending_permissions() == []

    monkeypatch.setattr(tell, "PaseoClient", RealPaseoClient)

    class FakePaseo(RealPaseoClient):
        def __init__(self):
            pass

        def list_pending_permissions(self, *, cli_rows=False, include_archived=True):
            seen.append(("local", {"cli_rows": cli_rows, "include_archived": include_archived}))
            return []

    assert tell.permissions_by_agent(FakePaseo(), "local-daemon") == {}
    assert seen == [
        ("remote", {"include_archived": False}),
        ("local", {"cli_rows": False, "include_archived": False}),
    ]


def test_remote_host_quota_caches_with_ttl_and_fleet_shares_single_read(monkeypatch):
    reads = []
    quota = {"pi": {"remaining": 0, "age_s": 1},
             "anthropic": {"remaining": 75.0, "age_s": 1},
             "zai": {"remaining": 80.0, "age_s": 1},
             "codex": {"remaining": 80.0, "age_s": 1}}

    def load(*, bypass_memo):
        reads.append(bypass_memo)
        return quota, 1

    monkeypatch.setattr(tell.router, "load_snapshot", load)
    clock = Clock()
    remote_client = Daemon(row(REMOTE, "idle", provider="pi", model=OPENAI))
    remote_client.verify_server = lambda: None
    m_remote = tell.Monitor(
        tell.parse_args(["idle", "/loose"]), remote_client, CALLER, clock=clock, server="remote-daemon"
    )
    assert m_remote.host_quota() is quota
    assert m_remote.host_quota() is quota
    assert reads == [True]
    clock.now += tell.QUOTA_CACHE_TTL_SECONDS - 1
    m_remote.refresh()
    assert m_remote.host_quota() is quota
    assert reads == [True]
    clock.now += 2
    m_remote.refresh()
    assert m_remote.host_quota() is quota
    assert reads == [True, True]

    # FleetIdleSweep shares a single coordinator quota read across local + remote boxes.
    reads.clear()
    local_client = Daemon(row(LEAD, "idle", provider="codex", model="gpt-6-luna"))
    monkeypatch.setattr(
        tell, "connected_idle_hosts",
        lambda _env: [{"label": "mac", "serverId": "remote-daemon", "enabled": True,
                       "status": "online", "targetDescription": "wss://mac.example.test:7263"}],
    )
    monkeypatch.setattr(tell.RemoteIdleClient, "verify_server", lambda _c: None)
    monkeypatch.setattr(tell.RemoteIdleClient, "list_agents", lambda _c, **kw: [row(REMOTE, "idle")])
    monkeypatch.setattr(tell.RemoteIdleClient, "list_workspaces", lambda _c, **kw: [])
    monkeypatch.setattr(tell.RemoteIdleClient, "list_pending_permissions", lambda _c: [])
    monkeypatch.setattr(tell, "local_host_name", lambda: "vps-hub")
    local_mon = tell.Monitor(tell.parse_args(["idle", "/loose"]), local_client, CALLER, clock=clock)
    sweep = tell.FleetIdleSweep(local_mon)
    _, remote_mon = sweep.monitors["remote-daemon"]
    assert local_mon.host_quota() is quota
    assert remote_mon.host_quota() is quota
    assert reads == [True]
    clock.now += tell.QUOTA_CACHE_TTL_SECONDS + 1
    sweep.refresh()
    assert local_mon.host_quota() is quota
    assert remote_mon.host_quota() is quota
    assert reads == [True, True]


def test_fleet_report_isolates_box_daemon_error(monkeypatch):
    local_client = Daemon(row(LEAD, "idle"))
    monkeypatch.setattr(
        tell, "connected_idle_hosts",
        lambda _env: [{"label": "mac", "serverId": "remote-daemon", "enabled": True,
                       "status": "online", "targetDescription": "wss://mac.example.test:7263"}],
    )
    monkeypatch.setattr(tell, "local_host_name", lambda: "vps-hub")
    sweep = tell.FleetIdleSweep(monitor(local_client, command=("idle", "--no-quota-switch", "/loose")))
    _, remote_mon = sweep.monitors["remote-daemon"]
    sweep.monitors["local-daemon"][1].refresh()
    remote_mon.groups = {REMOTE: {REMOTE}}
    remote_mon.deliveries = [tell.Delivery(REMOTE, {REMOTE}, "m-keep", "queued", ack_sender=CALLER)]

    def boom(*_args, **_kwargs):
        raise tell.DaemonError("connection dropped")

    monkeypatch.setattr(remote_mon, "report", boom)
    report = sweep.report("plan", 0, 0)
    assert any(p["target"]["id"] == LEAD for p in report["plan"])
    assert {"server_id": "remote-daemon", "host": "mac", "reason": "plan report failed"} in report["unavailable_hosts"]
    assert any(d["message_id"] == "m-keep" and d["server_id"] == "remote-daemon" for d in report["deliveries"])


def test_idle_jitter_parses_bounds_and_applies_extra_sleep(monkeypatch):
    with pytest.raises(SystemExit):
        tell.parse_args(["idle", "--jitter", "-1", "/loose"])
    with pytest.raises(SystemExit):
        tell.parse_args(["idle", "--jitter", "nan", "/loose"])

    sleeps = []
    jitter_calls = []
    client = Daemon(row(CALLER), row(LEAD, "idle"), row(SECOND, "idle"))
    monkeypatch.setattr(tell, "queue_message", lambda *a: "queued")
    args = tell.parse_args(["idle", "--delay", "10", "--jitter", "3", "--no-quota-switch", "/loose"])
    session = tell.Monitor(
        args, client, CALLER,
        clock=Clock(),
        sleep=sleeps.append,
        jitter_fn=lambda lo, hi: jitter_calls.append((lo, hi)) or 1.75,
    )
    session.refresh()
    session.deliver()
    assert jitter_calls == [(0.0, 3.0), (0.0, 3.0)]
    assert sleeps == [1.75, 11.75]

    sleeps.clear()
    jitter_calls.clear()
    args_zero = tell.parse_args(["idle", "--delay", "10", "--jitter", "0", "--no-quota-switch", "/loose"])
    session_zero = tell.Monitor(
        args_zero, client, CALLER,
        clock=Clock(),
        sleep=sleeps.append,
        jitter_fn=lambda lo, hi: jitter_calls.append((lo, hi)) or 2.0,
    )
    session_zero.refresh()
    session_zero.deliver()
    assert jitter_calls == []
    assert sleeps == [10.0]
