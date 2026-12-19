"""Offline coverage of the tell-all-local CLI and its Paseo boundaries."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import uuid

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import ade_tell_all_local as tell  # noqa: E402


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
        return list(self.agents.values())

    def list_workspaces(self, *, include_background):
        assert include_background
        return [{"workspaceId": WORKSPACE, "serverId": "local-daemon", "name": "Window"},
                {"workspaceId": WORKSPACE, "serverId": "remote-daemon", "name": "Remote window"}]

    def list_pending_permissions(self):
        return self.permissions

    def inspect_agent(self, agent, *, cli_shape=True):
        result = self.agents[agent]
        return tell.snapshot_to_inspect_dict(result) if cli_shape else result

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
    session = monitor(client, command=("idle", "--codex-plan-mode", "/loose\nFollow the skill.", "--delay", "0"))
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

    def fake_cli(*argv, env, allow_status_handshake=False):
        if argv == ("host", "ls"):
            return [host("remote", "remote-daemon", remote_endpoint),
                    host("remote-alias", "remote-daemon", remote_endpoint),
                    host("renamed", "dann-daemon", "wss://dann.example.test:7263"),
                    host("offline", "offline-daemon", "wss://offline.example.test:7263", "offline")]
        assert argv[:2] == ("--host", remote_endpoint)
        command = argv[2:]
        if command == ("daemon", "status"):
            assert allow_status_handshake
            return {"serverId": "remote-daemon", "connectedDaemon": "reachable"}
        if command == ("ls", "-g", "--background"):
            return remote
        if command == ("workspace", "ls"):
            return [{"workspaceId": WORKSPACE, "name": "Remote Window"}]
        if command == ("permit", "ls"):
            return []
        if command[:2] == ("agent", "inspect"):
            return {"Id": command[2], "Archived": False, "ArchivedAt": None, "PendingPermissions": [],
                    "Status": "closed" if command[2] == became_closed else "idle"}
        if command[:2] == ("agent", "logs"):
            return {"agentId": command[2], "items": remote_ack[command[2]]}
        raise AssertionError(command)

    monkeypatch.setattr(tell, "paseo_json", fake_cli)
    monkeypatch.setattr(tell, "local_host_name", lambda: "bigmac")
    sent = []
    def fake_send(client, target, prompt, _env):
        box = "local-daemon" if client is local else client.server
        sent.append((box, target))
        timeline = local.timeline if client is local else remote_ack
        timeline[target] = [{"type": "assistant_message", "text": prompt.splitlines()[-1]}]
        return "queued"

    monkeypatch.setattr(tell, "queue_message", fake_send)
    sweep = tell.FleetIdleSweep(monitor(local, command=("idle", "/loose")))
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
    monkeypatch.setattr(tell, "local_host_name", lambda: "bigmac")
    sweep = tell.FleetIdleSweep(monitor(local, command=("idle", "/loose")))
    sweep.refresh()
    d = sweep.report("plan", 0, 0)
    assert d["plan"][0]["target"]["id"] == LEAD
    assert d["unavailable_hosts"] == [{"host": "remote", "server_id": "remote-daemon",
                                       "reason": "refresh failed"}]
    assert sweep.pending()


def test_remote_queue_uses_registered_endpoint_and_never_falls_back(monkeypatch):
    endpoint = "wss://remote.example.test:7263"
    env = {"PASEO_AGENT_ID": CALLER}
    client = tell.RemoteIdleClient("remote-daemon", endpoint, env)
    calls = []
    def fail_ambiguous(argv, **kwargs):
        calls.append((argv, kwargs["env"]))
        raise tell.subprocess.TimeoutExpired(argv, kwargs["timeout"])
    monkeypatch.setattr(tell.subprocess, "run", fail_ambiguous)
    assert tell.queue_message(client, REMOTE, "sweep prompt", env) == "send outcome unknown (timeout)"
    assert calls == [(["paseo", "--host", endpoint, "send", "--no-wait", "--json", "--behavior", "queue",
                       REMOTE, "--prompt", "sweep prompt"], env)]



def test_remote_endpoint_reassignment_fails_closed_before_inventory_and_before_send(monkeypatch):
    endpoint = "wss://remote.example.test:7263"
    observed = "wrong-daemon"
    reads = []
    def cli(*argv, env, allow_status_handshake=False):
        reads.append(argv)
        assert argv[:2] == ("--host", endpoint)
        if argv[2:] == ("daemon", "status"):
            assert allow_status_handshake
            return {"connectedDaemon": "reachable", "serverId": observed}
        if argv[2:] == ("ls", "-g", "--background"):
            return [row(REMOTE, "idle")]
        return []

    monkeypatch.setattr(tell, "paseo_json", cli)
    monkeypatch.setattr(tell, "queue_message", lambda *_args: pytest.fail("sent to mismatched box"))
    args = tell.parse_args(["idle", "/loose"])
    remote = tell.RemoteIdleClient("remote-daemon", endpoint, {})
    m = tell.Monitor(args, remote, CALLER, server="remote-daemon")
    with pytest.raises(tell.DaemonError, match="registered server ID"):
        m.refresh()
    assert [argv[2:] for argv in reads] == [("daemon", "status")]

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




