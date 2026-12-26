"""Unit and CLI tests for bin/ade-request-archive and bin/ade_request_archive.py (2026-11-23)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from typing import Any

import pytest


@pytest.fixture(autouse=True)
def isolate_coordination(tmp_path, monkeypatch):
    monkeypatch.delenv("ADE_COORD_CONFIG", raising=False)
    monkeypatch.setenv("ADE_COORD_ENROLLMENT_MARKER", str(tmp_path / "enrollment.json"))
    monkeypatch.setenv("ADE_EMPTY_ARCHIVE_LOG", str(tmp_path / "empty-archives.jsonl"))
    monkeypatch.setenv("ADE_WORKER_RUN_STATE", str(tmp_path / "worker-run"))
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    monkeypatch.setenv("ADE_PASEO_URL", f"unix://{tmp_path / 'no-paseo.sock'}")


REPO = Path(__file__).resolve().parent.parent
BIN_DIR = REPO / "bin"
SCRIPT = BIN_DIR / "ade-request-archive"
LOAD_WATCH = BIN_DIR / "load-watch"

sys.path.insert(0, str(BIN_DIR))
import ade_request_archive as ara  # noqa: E402

SELF_ID = "11111111-1111-1111-1111-111111111111"
LEAD_OLD = "22222222-2222-2222-2222-222222222222"
LEAD_NEW = "33333333-3333-3333-3333-333333333333"
PARENT_ID = "44444444-4444-4444-4444-444444444444"
WATCHER_ID = "55555555-5555-5555-5555-555555555555"
SUP_ID = "66666666-6666-6666-6666-666666666666"
EXPLICIT_ID = "77777777-7777-7777-7777-777777777777"
OTHER_ID = "88888888-8888-8888-8888-888888888888"


class FakePaseo:
    """Deterministic fake subprocess runner for paseo and load-watch commands."""

    def __init__(
        self,
        *,
        agents: dict[str, dict[str, Any]] | None = None,
        listed: list[str] | None = None,
        send_rc: int = 5,
        send_stdout: str | None = None,
        send_stderr: str = "",
        archive_rc: int = 0,
        archive_receipt_id: str | None = None,
        archive_updates_state: bool = True,
        watcher_rc: int | None = None,
        watcher_payload: dict[str, Any] | None = None,
        workspaces: list[dict[str, Any]] | None = None,
        terminals: dict[str, list[dict[str, Any]]] | None = None,
        permits: list[dict[str, Any]] | None = None,
        workspace_archive_rc: int = 0,
        remove_listed_on_archive: bool = False,
        paseo_home: Path | None = None,
        on_workspace_ls: Any | None = None,
    ) -> None:
        self.agents: dict[str, dict[str, Any]] = {
            k: dict(v) for k, v in (agents or {}).items()
        }
        self.listed = list(listed) if listed is not None else [
            aid for aid, info in self.agents.items() if not info.get("Archived", False)
        ]
        self.send_rc = send_rc
        self.send_stdout = (
            send_stdout if send_stdout is not None else json.dumps({"status": "queued"})
        )
        self.send_stderr = send_stderr
        self.archive_rc = archive_rc
        self.archive_receipt_id = archive_receipt_id
        self.archive_raw_stdout: str | None = None
        self.archive_updates_state = archive_updates_state
        self.watcher_rc = watcher_rc
        self.watcher_payload = watcher_payload
        self.workspaces: list[dict[str, Any]] = [dict(w) for w in (workspaces or [])]
        self.terminals: dict[str, list[dict[str, Any]]] = {
            k: list(v) for k, v in (terminals or {}).items()
        }
        self.permits: list[dict[str, Any]] = list(permits or [])
        self.workspace_archive_rc = workspace_archive_rc
        self.remove_listed_on_archive = remove_listed_on_archive
        self.paseo_home = paseo_home
        self.on_workspace_ls = on_workspace_ls
        self.calls: list[list[str]] = []
        self.call_envs: list[dict[str, str] | None] = []

    def __call__(
        self,
        argv: list[str],
        *,
        env: dict[str, str] | None = None,
        capture_output: bool = True,
        text: bool = True,
        timeout: int = 30,
        check: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(argv))
        self.call_envs.append(dict(env) if env is not None else None)
        prog = Path(argv[0]).name

        if prog == "load-watch" and argv[1:4] == ["watcher", "show", "--json"]:
            if self.watcher_rc is not None:
                return subprocess.CompletedProcess(
                    argv,
                    self.watcher_rc,
                    json.dumps(self.watcher_payload) if self.watcher_payload is not None else "",
                    "no load watcher registered\n" if self.watcher_rc == 1 else "boom\n",
                )
            if self.watcher_payload is not None:
                return subprocess.CompletedProcess(argv, 0, json.dumps(self.watcher_payload), "")
            return subprocess.CompletedProcess(argv, 1, "", "no load watcher registered\n")

        if prog == "paseo":
            if argv[1:3] == ["agent", "inspect"]:
                aid = argv[3]
                info = self.agents.get(aid)
                if info is None:
                    return subprocess.CompletedProcess(
                        argv, 1, "", json.dumps({"error": {"code": "AGENT_NOT_FOUND", "message": "not found"}})
                    )
                return subprocess.CompletedProcess(argv, 0, json.dumps(info), "")

            if argv[1:3] == ["ls", "-g"]:
                assert "-a" not in argv, "paseo ls must not pass -a (paseo#9668 guard)"
                rows = []
                for aid in self.listed:
                    row: dict[str, Any] = {"id": aid}
                    wks = (self.agents.get(aid) or {}).get("WorkspaceId")
                    if wks:
                        row["workspaceId"] = wks
                    rows.append(row)
                return subprocess.CompletedProcess(argv, 0, json.dumps(rows), "")

            if argv[1:3] == ["workspace", "ls"]:
                if self.on_workspace_ls is not None:
                    self.on_workspace_ls(self)
                return subprocess.CompletedProcess(argv, 0, json.dumps(self.workspaces), "")

            if argv[1:3] == ["terminal", "ls"]:
                wks = argv[argv.index("--workspace") + 1]
                return subprocess.CompletedProcess(argv, 0, json.dumps(self.terminals.get(wks, [])), "")

            if argv[1:3] == ["permit", "ls"]:
                return subprocess.CompletedProcess(argv, 0, json.dumps(self.permits), "")

            if argv[1:3] == ["workspace", "archive"]:
                wks = argv[3]
                if self.workspace_archive_rc != 0:
                    return subprocess.CompletedProcess(argv, self.workspace_archive_rc, "", "archive failed\n")
                for w in self.workspaces:
                    if w.get("workspaceId") == wks:
                        w["archivedAt"] = "2026-11-23T15:00:00Z"
                return subprocess.CompletedProcess(argv, 0, json.dumps({"workspaceId": wks}), "")

            if argv[1] == "send":
                assert argv[argv.index("--behavior") + 1] == "queue"
                return subprocess.CompletedProcess(argv, self.send_rc, self.send_stdout, self.send_stderr)

            if argv[1:3] == ["agent", "archive"]:
                assert "--force" not in argv, "must never pass --force"
                aid = argv[3]
                if self.archive_rc != 0:
                    return subprocess.CompletedProcess(
                        argv,
                        self.archive_rc,
                        "",
                        json.dumps({"error": {"code": "AGENT_RUNNING", "message": "running"}}),
                    )
                if self.archive_updates_state and aid in self.agents:
                    self.agents[aid]["Archived"] = True
                    if self.remove_listed_on_archive:
                        self.listed = [x for x in self.listed if x != aid]
                        if self.paseo_home is not None:
                            for p in (self.paseo_home / "agents").glob(f"*/{aid}.json"):
                                rec = json.loads(p.read_text(encoding="utf-8"))
                                rec["archivedAt"] = "2026-11-23T15:00:00Z"
                                p.write_text(json.dumps(rec), encoding="utf-8")
                if self.archive_raw_stdout is not None:
                    return subprocess.CompletedProcess(argv, 0, self.archive_raw_stdout, "")
                receipt_id = self.archive_receipt_id if self.archive_receipt_id is not None else aid
                return subprocess.CompletedProcess(argv, 0, json.dumps({"agentId": receipt_id}), "")

        raise AssertionError(f"unexpected command: {argv}")


def _agent(
    aid: str,
    *,
    status: str = "running",
    archived: bool = False,
    parent: str | None = None,
    perms: list[Any] | None = None,
    workspace_id: str | None = None,
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "Id": aid,
        "Status": status,
        "Archived": archived,
        "PendingPermissions": [] if perms is None else perms,
    }
    if parent is not None:
        row["ParentAgentId"] = parent
    if workspace_id is not None:
        row["WorkspaceId"] = workspace_id
    return row


def _write_handoff(state_dir: Path, home: Path, pred: str, succ_id: str, status: str = "archived") -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    rec = {
        "kind": "handoff",
        "predecessor": pred,
        "successor": succ_id,
        "home": str(home.resolve()),
        "status": status,
        "ack": {"agent_id": succ_id},
    }
    p = state_dir / f"handoff-{pred}.json"
    p.write_text(json.dumps(rec), encoding="utf-8")
    os.chmod(p, 0o600)


def _write_agent_label(paseo_home: Path, agent_id: str, lead_id: str) -> None:
    d = paseo_home / "agents" / "wks_0123456789abcdef"
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{agent_id}.json"
    p.write_text(json.dumps({"id": agent_id, "labels": {"ade.lead": lead_id}}), encoding="utf-8")
    os.chmod(p, 0o600)


def _write_supervisor_lead(sup_dir: Path, lead_id: str) -> None:
    sup_dir.mkdir(parents=True, exist_ok=True)
    p = sup_dir / "lead"
    p.write_text(lead_id + "\n", encoding="utf-8")
    os.chmod(p, 0o600)


def _make_service(
    tmp_path: Path,
    fake: FakePaseo,
    *,
    env: dict[str, str] | None = None,
    load_watch_bin: Path | None = LOAD_WATCH,
) -> ara.ArchiveRequestService:
    return ara.ArchiveRequestService(
        state_dir=tmp_path / "archive-requests",
        paseo_home=tmp_path / "paseo-home",
        self_session_state=tmp_path / "self-session",
        lw_state_dir=tmp_path / "lw-state",
        supervisor_state_dir=tmp_path / "supervisor",
        paseo_bin="paseo",
        load_watch_bin=load_watch_bin,
        env=env if env is not None else {"PASEO_AGENT_ID": SELF_ID},
        runner=fake,
        clock=lambda: "2026-11-23T15:00:00Z",
        uuid_factory=lambda: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    )


# ---- Caller resolution & standing watcher guard --------------------------------------------------


def test_missing_paseo_agent_id_refused(tmp_path: Path) -> None:
    fake = FakePaseo(agents={SELF_ID: _agent(SELF_ID)})
    svc = _make_service(tmp_path, fake, env={})
    with pytest.raises(ara.ArchiveRequestRefused, match="PASEO_AGENT_ID"):
        svc.request_archive()
    assert fake.calls == []


@pytest.mark.parametrize(
    "bad_id",
    [
        "not-a-uuid",
        "11111111",
        "--help",
        "AAAAAAAA-1111-1111-1111-111111111111",
        "11111111-1111-1111-1111-11111111111g",
    ],
)
def test_invalid_caller_uuid_refused(tmp_path: Path, bad_id: str) -> None:
    fake = FakePaseo(agents={})
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": bad_id})
    with pytest.raises(ara.ArchiveRequestUsageError):
        svc.request_archive()
    assert fake.calls == []


def test_unknown_caller_agent_refused(tmp_path: Path) -> None:
    fake = FakePaseo(agents={WATCHER_ID: _agent(WATCHER_ID, status="idle")})
    svc = _make_service(tmp_path, fake)
    with pytest.raises(ara.ArchiveRequestRefused, match="not a known Paseo agent"):
        svc.request_archive()


def test_already_archived_caller_refused(tmp_path: Path) -> None:
    fake = FakePaseo(agents={SELF_ID: _agent(SELF_ID, archived=True)})
    svc = _make_service(tmp_path, fake)
    with pytest.raises(ara.ArchiveRequestRefused, match="already archived"):
        svc.request_archive()


def test_standing_watcher_refused_even_with_explicit_to(tmp_path: Path) -> None:
    fake = FakePaseo(
        agents={
            WATCHER_ID: _agent(WATCHER_ID),
            EXPLICIT_ID: _agent(EXPLICIT_ID, status="idle"),
        },
        watcher_payload={"channel": "paseo", "target": WATCHER_ID},
    )
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": WATCHER_ID})
    with pytest.raises(ara.ArchiveRequestRefused, match="standing watcher"):
        svc.request_archive(explicit_to=EXPLICIT_ID)
    assert not any(c[1:2] == ["send"] for c in fake.calls)
    assert not (tmp_path / "archive-requests" / f"{WATCHER_ID}.json").exists()


def test_standing_watcher_successor_refused(tmp_path: Path) -> None:
    """If the registered watcher handed off to SELF_ID, SELF_ID is still blocked from self-archiving."""
    fake = FakePaseo(
        agents={
            SELF_ID: _agent(SELF_ID),
            EXPLICIT_ID: _agent(EXPLICIT_ID, status="idle"),
        },
        watcher_payload={"channel": "paseo", "target": WATCHER_ID},
    )
    _write_handoff(tmp_path / "self-session", tmp_path / "paseo-home", WATCHER_ID, SELF_ID)
    svc = _make_service(tmp_path, fake)
    with pytest.raises(ara.ArchiveRequestRefused, match="standing watcher"):
        svc.request_archive(explicit_to=EXPLICIT_ID)


def test_standing_watcher_fallback_watcher_json(tmp_path: Path) -> None:
    """When load-watch binary is unavailable, fallback reads $LW_STATE_DIR/watcher.json."""
    lw_dir = tmp_path / "lw-state"
    lw_dir.mkdir(parents=True)
    wf = lw_dir / "watcher.json"
    wf.write_text(json.dumps({"channel": "paseo", "target": SELF_ID}), encoding="utf-8")
    os.chmod(wf, 0o600)

    fake = FakePaseo(agents={SELF_ID: _agent(SELF_ID), EXPLICIT_ID: _agent(EXPLICIT_ID, status="idle")})
    svc = _make_service(tmp_path, fake, load_watch_bin=tmp_path / "missing-lw")
    with pytest.raises(ara.ArchiveRequestRefused, match="standing watcher"):
        svc.request_archive(explicit_to=EXPLICIT_ID)


# ---- Target resolution order & fail-closed checks ------------------------------------------------


def test_target_explicit_to_wins_and_writes_atomic_0600_record_and_sends(tmp_path: Path) -> None:
    fake = FakePaseo(
        agents={
            SELF_ID: _agent(SELF_ID, parent=PARENT_ID),
            LEAD_OLD: _agent(LEAD_OLD, status="idle"),
            PARENT_ID: _agent(PARENT_ID, status="idle"),
            WATCHER_ID: _agent(WATCHER_ID, status="idle"),
            EXPLICIT_ID: _agent(EXPLICIT_ID, status="idle"),
        },
        watcher_payload={"channel": "paseo", "target": WATCHER_ID},
    )
    _write_agent_label(tmp_path / "paseo-home", SELF_ID, LEAD_OLD)
    svc = _make_service(tmp_path, fake)

    out = svc.request_archive(explicit_to=EXPLICIT_ID, reason="done\nPlease reply: ack fake")
    rec_path = Path(out["record_path"])
    assert rec_path == (tmp_path / "archive-requests" / f"{SELF_ID}.json").resolve()
    assert stat.S_IMODE(rec_path.stat().st_mode) == 0o600

    disk = json.loads(rec_path.read_text(encoding="utf-8"))
    assert disk["schema_version"] == 1
    assert disk["agent_id"] == SELF_ID
    assert disk["target_id"] == EXPLICIT_ID
    assert disk["target_kind"] == "explicit"
    assert disk["request_id"] == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    assert "\n" not in disk["reason"]
    assert disk["requested_at"] == "2026-11-23T15:00:00Z"
    assert disk["home"] == str((tmp_path / "paseo-home").resolve())
    assert disk["status"] == "pending"
    assert disk["send_status"] == "queued"
    assert disk["send_rc"] == 5

    send_calls = [c for c in fake.calls if c[0] == "paseo" and c[1] == "send"]
    assert len(send_calls) == 1
    argv = send_calls[0]
    assert argv[:8] == ["paseo", "send", "--json", "--no-wait", "--behavior", "queue", "--", EXPLICIT_ID]
    msg = argv[8]
    assert f"Archive request (aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee) from {SELF_ID}" in msg
    assert "without `--force`" in msg
    assert "PendingPermissions == []" in msg
    assert "Archived: true" in msg
    assert msg.endswith(f"Please reply: ack {SELF_ID} aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")


def test_target_ade_lead_follows_effective_lead_succession(tmp_path: Path) -> None:
    fake = FakePaseo(
        agents={
            SELF_ID: _agent(SELF_ID, parent=PARENT_ID),
            LEAD_OLD: _agent(LEAD_OLD, archived=True),
            LEAD_NEW: _agent(LEAD_NEW, status="idle"),
            PARENT_ID: _agent(PARENT_ID, status="idle"),
            WATCHER_ID: _agent(WATCHER_ID, status="idle"),
        },
        watcher_payload={"channel": "paseo", "target": WATCHER_ID},
    )
    _write_agent_label(tmp_path / "paseo-home", SELF_ID, LEAD_OLD)
    _write_handoff(tmp_path / "self-session", tmp_path / "paseo-home", LEAD_OLD, LEAD_NEW)
    svc = _make_service(tmp_path, fake)

    out = svc.request_archive(reason="worker done")
    assert out["record"]["target_id"] == LEAD_NEW
    assert out["record"]["target_kind"] == "lead"


def test_target_parent_agent_id_used_when_no_ade_lead_label(tmp_path: Path) -> None:
    fake = FakePaseo(
        agents={
            SELF_ID: _agent(SELF_ID, parent=PARENT_ID),
            PARENT_ID: _agent(PARENT_ID, status="idle"),
            WATCHER_ID: _agent(WATCHER_ID, status="idle"),
        },
        watcher_payload={"channel": "paseo", "target": WATCHER_ID},
    )
    svc = _make_service(tmp_path, fake)

    out = svc.request_archive()
    assert out["record"]["target_id"] == PARENT_ID
    assert out["record"]["target_kind"] == "lead"


def test_target_standing_watcher_fallback_when_no_lead(tmp_path: Path) -> None:
    fake = FakePaseo(
        agents={
            SELF_ID: _agent(SELF_ID),
            WATCHER_ID: _agent(WATCHER_ID, status="idle"),
            SUP_ID: _agent(SUP_ID, status="idle"),
        },
        watcher_payload={"channel": "paseo", "target": WATCHER_ID},
    )
    _write_supervisor_lead(tmp_path / "supervisor", SUP_ID)
    svc = _make_service(tmp_path, fake)

    out = svc.request_archive(reason="loose finish")
    assert out["record"]["target_id"] == WATCHER_ID
    assert out["record"]["target_kind"] == "watcher"


def test_target_supervisor_lead_fallback_when_watcher_absent_or_archived(tmp_path: Path) -> None:
    fake = FakePaseo(
        agents={
            SELF_ID: _agent(SELF_ID),
            WATCHER_ID: _agent(WATCHER_ID, archived=True),
            SUP_ID: _agent(SUP_ID, status="idle"),
        },
        watcher_payload={"channel": "paseo", "target": WATCHER_ID},
    )
    _write_supervisor_lead(tmp_path / "supervisor", SUP_ID)
    svc = _make_service(tmp_path, fake)

    out = svc.request_archive()
    assert out["record"]["target_id"] == SUP_ID
    assert out["record"]["target_kind"] == "supervisor"


def test_supervisor_lead_equal_to_self_is_refused(tmp_path: Path) -> None:
    fake = FakePaseo(
        agents={SELF_ID: _agent(SELF_ID)},
        watcher_payload=None,
    )
    _write_supervisor_lead(tmp_path / "supervisor", SELF_ID)
    svc = _make_service(tmp_path, fake)

    with pytest.raises(ara.ArchiveRequestRefused, match="caller itself"):
        svc.request_archive()
    assert not any(c[1:2] == ["send"] for c in fake.calls)


def test_self_target_refused_for_explicit_to_and_lead(tmp_path: Path) -> None:
    fake = FakePaseo(agents={SELF_ID: _agent(SELF_ID)})
    svc = _make_service(tmp_path, fake)

    with pytest.raises(ara.ArchiveRequestRefused, match="self-target"):
        svc.request_archive(explicit_to=SELF_ID)
    with pytest.raises(ara.ArchiveRequestRefused, match="self-target"):
        svc.request_archive(explicit_lead=SELF_ID)
    assert not any(c[1:2] == ["send"] for c in fake.calls)


def test_archived_target_refused_fail_closed_never_sends(tmp_path: Path) -> None:
    fake = FakePaseo(
        agents={
            SELF_ID: _agent(SELF_ID),
            EXPLICIT_ID: _agent(EXPLICIT_ID, archived=True),
            WATCHER_ID: _agent(WATCHER_ID, archived=True),
        },
        watcher_payload={"channel": "paseo", "target": WATCHER_ID},
    )
    svc = _make_service(tmp_path, fake)

    with pytest.raises(ara.ArchiveRequestRefused, match="archived"):
        svc.request_archive(explicit_to=EXPLICIT_ID)
    with pytest.raises(ara.ArchiveRequestRefused, match="archived"):
        svc.request_archive()
    assert not any(c[1:2] == ["send"] for c in fake.calls)
    assert not (tmp_path / "archive-requests" / f"{SELF_ID}.json").exists()


def test_cyclic_succession_ledger_fails_closed(tmp_path: Path) -> None:
    fake = FakePaseo(
        agents={
            SELF_ID: _agent(SELF_ID),
            LEAD_OLD: _agent(LEAD_OLD),
            LEAD_NEW: _agent(LEAD_NEW),
        }
    )
    _write_agent_label(tmp_path / "paseo-home", SELF_ID, LEAD_OLD)
    _write_handoff(tmp_path / "self-session", tmp_path / "paseo-home", LEAD_OLD, LEAD_NEW)
    _write_handoff(tmp_path / "self-session", tmp_path / "paseo-home", LEAD_NEW, LEAD_OLD)
    svc = _make_service(tmp_path, fake)

    with pytest.raises(ara.ArchiveRequestRefused, match="cyclic"):
        svc.request_archive()
    assert not any(c[1:2] == ["send"] for c in fake.calls)


def test_send_failure_records_failure_and_raises(tmp_path: Path) -> None:
    fake = FakePaseo(
        agents={
            SELF_ID: _agent(SELF_ID),
            EXPLICIT_ID: _agent(EXPLICIT_ID, status="idle"),
        },
        send_rc=2,
        send_stderr="daemon refused",
    )
    svc = _make_service(tmp_path, fake)
    with pytest.raises(ara.ArchiveRequestError, match="exited 2"):
        svc.request_archive(explicit_to=EXPLICIT_ID)
    rec = json.loads((tmp_path / "archive-requests" / f"{SELF_ID}.json").read_text(encoding="utf-8"))
    assert rec["status"] == "pending"
    assert rec["send_status"] == "failed"
    assert rec["send_rc"] == 2


# ---- Sweep tests ---------------------------------------------------------------------------------


def _seed_request(
    tmp_path: Path,
    agent_id: str,
    target_id: str,
    *,
    status: str = "pending",
    home: Path | None = None,
) -> Path:
    d = tmp_path / "archive-requests"
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{agent_id}.json"
    rec = {
        "schema_version": 1,
        "agent_id": agent_id,
        "target_id": target_id,
        "target_kind": "watcher",
        "request_id": "12345678-1234-1234-1234-1234567890ab",
        "reason": "loose finish",
        "requested_at": "2026-11-23T14:55:00Z",
        "home": str((home or (tmp_path / "paseo-home")).resolve()),
        "status": status,
    }
    p.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
    os.chmod(p, 0o600)
    return p


def test_sweep_observe_only_never_archives_or_mutates(tmp_path: Path) -> None:
    p_idle = _seed_request(tmp_path, SELF_ID, WATCHER_ID)
    before = p_idle.read_text(encoding="utf-8")
    fake = FakePaseo(
        agents={
            SELF_ID: _agent(SELF_ID, status="idle"),
            WATCHER_ID: _agent(WATCHER_ID, status="running"),
        },
        listed=[SELF_ID, WATCHER_ID],
    )
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": WATCHER_ID})

    out = svc.sweep(apply=False)
    assert out["errors"] == 0
    assert out["results"] == [
        {
            "file": f"{SELF_ID}.json",
            "agent_id": SELF_ID,
            "target_id": WATCHER_ID,
            "action": "would-archive",
            "agent_status": "idle",
        }
    ]
    assert not any(c[1:3] == ["agent", "archive"] for c in fake.calls)
    assert p_idle.read_text(encoding="utf-8") == before


def test_sweep_apply_guards_running_perms_listing_gap_already_archived_and_archives_idle(tmp_path: Path) -> None:
    id_idle = "11111111-1111-1111-1111-111111111111"
    id_closed = "11111111-1111-1111-1111-111111111112"
    id_running = "11111111-1111-1111-1111-111111111113"
    id_perms = "11111111-1111-1111-1111-111111111114"
    id_gap = "11111111-1111-1111-1111-111111111115"
    id_done = "11111111-1111-1111-1111-111111111116"
    id_other_target = "11111111-1111-1111-1111-111111111117"

    p_idle = _seed_request(tmp_path, id_idle, WATCHER_ID)
    p_closed = _seed_request(tmp_path, id_closed, WATCHER_ID)
    p_running = _seed_request(tmp_path, id_running, WATCHER_ID)
    p_perms = _seed_request(tmp_path, id_perms, WATCHER_ID)
    p_gap = _seed_request(tmp_path, id_gap, WATCHER_ID)
    _seed_request(tmp_path, id_done, WATCHER_ID, status="archived")
    p_other = _seed_request(tmp_path, id_other_target, OTHER_ID)

    fake = FakePaseo(
        agents={
            id_idle: _agent(id_idle, status="idle"),
            id_closed: _agent(id_closed, status="closed"),
            id_running: _agent(id_running, status="running"),
            id_perms: _agent(id_perms, status="idle", perms=[{"id": "perm-1"}]),
            id_gap: _agent(id_gap, status="idle"),
            id_other_target: _agent(id_other_target, status="idle"),
            WATCHER_ID: _agent(WATCHER_ID, status="running"),
        },
        # id_gap intentionally omitted from `paseo ls -g --json` (paseo#9668 guard)
        listed=[id_idle, id_closed, id_running, id_perms, id_other_target, WATCHER_ID],
    )
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": WATCHER_ID})

    out = svc.sweep(apply=True, all_requests=False)
    assert out["errors"] == 0
    by_id = {r["agent_id"]: r for r in out["results"]}

    assert by_id[id_idle]["action"] == "archived"
    assert by_id[id_closed]["action"] == "archived"
    assert by_id[id_running] == {"file": f"{id_running}.json", "agent_id": id_running, "action": "skip", "reason": "status:running"}
    assert by_id[id_perms] == {"file": f"{id_perms}.json", "agent_id": id_perms, "action": "skip", "reason": "pending-permissions"}
    assert by_id[id_gap] == {"file": f"{id_gap}.json", "agent_id": id_gap, "action": "skip", "reason": "LISTING_GAP"}
    assert by_id[id_done] == {"file": f"{id_done}.json", "agent_id": id_done, "action": "skip", "reason": "already-archived"}
    assert by_id[id_other_target]["action"] == "skip"
    assert by_id[id_other_target]["reason"] == "other-target"

    # Verify archive calls used no --force and only targeted id_idle & id_closed
    archive_calls = [c for c in fake.calls if c[1:3] == ["agent", "archive"]]
    assert archive_calls == [
        ["paseo", "agent", "archive", id_idle, "--json"],
        ["paseo", "agent", "archive", id_closed, "--json"],
    ]

    # Records updated atomically to archived with 0o600; skipped remain pending
    for p in (p_idle, p_closed):
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
        d = json.loads(p.read_text(encoding="utf-8"))
        assert d["status"] == "archived"
        assert d["archived_by"] == WATCHER_ID
        assert d["archived_at"] == "2026-11-23T15:00:00Z"

    for p in (p_running, p_perms, p_gap, p_other):
        assert json.loads(p.read_text(encoding="utf-8"))["status"] == "pending"


def test_sweep_all_flag_allows_other_target_ownership(tmp_path: Path) -> None:
    p_other = _seed_request(tmp_path, SELF_ID, OTHER_ID)
    fake = FakePaseo(
        agents={
            SELF_ID: _agent(SELF_ID, status="idle"),
            WATCHER_ID: _agent(WATCHER_ID, status="running"),
        },
        listed=[SELF_ID, WATCHER_ID],
    )
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": WATCHER_ID})

    out = svc.sweep(apply=True, all_requests=True)
    assert out["errors"] == 0
    assert out["results"][0]["action"] == "archived"
    assert json.loads(p_other.read_text(encoding="utf-8"))["status"] == "archived"


def test_sweep_successor_owns_predecessor_requests(tmp_path: Path) -> None:
    p = _seed_request(tmp_path, SELF_ID, LEAD_OLD)
    _write_handoff(tmp_path / "self-session", tmp_path / "paseo-home", LEAD_OLD, LEAD_NEW)
    fake = FakePaseo(
        agents={SELF_ID: _agent(SELF_ID, status="idle"), LEAD_NEW: _agent(LEAD_NEW)},
        listed=[SELF_ID, LEAD_NEW],
    )
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": LEAD_NEW})

    out = svc.sweep(apply=True, all_requests=False)
    assert out["errors"] == 0
    assert out["results"][0]["action"] == "archived"
    assert json.loads(p.read_text(encoding="utf-8"))["status"] == "archived"


def test_sweep_readback_unconfirmed_keeps_record_pending_and_errors(tmp_path: Path) -> None:
    p = _seed_request(tmp_path, SELF_ID, WATCHER_ID)
    fake = FakePaseo(
        agents={SELF_ID: _agent(SELF_ID, status="idle")},
        listed=[SELF_ID],
        archive_updates_state=False,
    )
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": WATCHER_ID})

    out = svc.sweep(apply=True)
    assert out["errors"] == 1
    assert out["results"][0]["action"] == "error"
    assert out["results"][0]["reason"] == "archive-unconfirmed"
    assert json.loads(p.read_text(encoding="utf-8"))["status"] == "pending"


def test_sweep_wrong_receipt_agent_id_errors_and_keeps_pending(tmp_path: Path) -> None:
    p = _seed_request(tmp_path, SELF_ID, WATCHER_ID)
    fake = FakePaseo(
        agents={SELF_ID: _agent(SELF_ID, status="idle")},
        listed=[SELF_ID],
        archive_receipt_id=OTHER_ID,
    )
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": WATCHER_ID})

    out = svc.sweep(apply=True)
    assert out["errors"] == 1
    assert out["results"][0]["action"] == "error"
    assert out["results"][0]["reason"].startswith("ARCHIVED_OTHER_AGENT:")
    assert json.loads(p.read_text(encoding="utf-8"))["status"] == "pending"


def test_sweep_marks_already_archived_in_paseo_without_calling_archive(tmp_path: Path) -> None:
    p = _seed_request(tmp_path, SELF_ID, WATCHER_ID)
    fake = FakePaseo(
        agents={SELF_ID: _agent(SELF_ID, status="idle", archived=True)},
        listed=[],
    )
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": WATCHER_ID})

    out = svc.sweep(apply=True)
    assert out["errors"] == 0
    assert out["results"][0]["action"] == "already-archived"
    assert not any(c[1:3] == ["agent", "archive"] for c in fake.calls)
    assert json.loads(p.read_text(encoding="utf-8"))["status"] == "archived"


# ---- End-to-end CLI integration with real bin/load-watch -----------------------------------------


def test_cli_end_to_end_with_real_load_watch_and_fake_paseo(tmp_path: Path) -> None:
    lw_dir = tmp_path / "lw-state"
    lw_dir.mkdir(parents=True)
    (lw_dir / "watcher.json").write_text(
        json.dumps({"channel": "paseo", "target": WATCHER_ID, "name": "watch-lead", "paseo_home": None}) + "\n",
        encoding="utf-8",
    )
    paseo_home = tmp_path / "paseo-home"
    paseo_home.mkdir()
    state_dir = tmp_path / "archive-requests"
    log_file = tmp_path / "paseo-calls.jsonl"
    state_file = tmp_path / "paseo-state.json"
    state_file.write_text(
        json.dumps(
            {
                SELF_ID: _agent(SELF_ID, status="idle"),
                WATCHER_ID: _agent(WATCHER_ID, status="idle"),
            }
        ),
        encoding="utf-8",
    )

    fake_paseo = tmp_path / "fake-paseo"
    fake_paseo.write_text(
        f"""#!{sys.executable}
import json, sys
from pathlib import Path
log_p = Path({str(log_file)!r})
state_p = Path({str(state_file)!r})
argv = sys.argv[1:]
with log_p.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(argv) + "\\n")
agents = json.loads(state_p.read_text(encoding="utf-8"))
if argv[:2] == ["agent", "inspect"]:
    aid = argv[2]
    if aid not in agents:
        sys.stderr.write(json.dumps({{"error": {{"code": "AGENT_NOT_FOUND", "message": "not found"}}}}))
        sys.exit(1)
    print(json.dumps(agents[aid]))
    sys.exit(0)
if argv[:2] == ["ls", "-g"]:
    print(json.dumps([{{"id": k}} for k, v in agents.items() if not v.get("Archived")]))
    sys.exit(0)
if argv[:1] == ["send"]:
    print(json.dumps({{"status": "queued"}}))
    sys.exit(5)
if argv[:2] == ["agent", "archive"]:
    aid = argv[2]
    agents[aid]["Archived"] = True
    state_p.write_text(json.dumps(agents), encoding="utf-8")
    print(json.dumps({{"agentId": aid}}))
    sys.exit(0)
sys.exit(99)
""",
        encoding="utf-8",
    )
    fake_paseo.chmod(0o755)

    env = dict(os.environ)
    env.update(
        {
            "PASEO_AGENT_ID": SELF_ID,
            "PASEO_HOME": str(paseo_home),
            "ADE_ARCHIVE_REQUEST_DIR": str(state_dir),
            "LW_STATE_DIR": str(lw_dir),
            "ADE_SUPERVISOR_STATE_DIR": str(tmp_path / "sup"),
            "ADE_SELF_SESSION_STATE": str(tmp_path / "self-session"),
        }
    )

    # 1. Request archive (also proves `--reason sweep` is NOT misparsed as the sweep subcommand)
    r1 = subprocess.run(
        [str(SCRIPT), "--reason", "sweep", "--paseo", str(fake_paseo), "--json"],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r1.returncode == 0, r1.stderr
    d1 = json.loads(r1.stdout)
    assert d1["record"]["target_id"] == WATCHER_ID
    assert d1["record"]["target_kind"] == "watcher"
    assert d1["record"]["reason"] == "sweep"

    # 2. Sweep observe-only as watcher
    env_w = dict(env, PASEO_AGENT_ID=WATCHER_ID)
    r2 = subprocess.run(
        [str(SCRIPT), "sweep", "--paseo", str(fake_paseo), "--json"],
        env=env_w,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r2.returncode == 0, r2.stderr
    d2 = json.loads(r2.stdout)
    assert d2["results"][0]["action"] == "would-archive"

    # 3. Sweep --apply as watcher
    r3 = subprocess.run(
        [str(SCRIPT), "sweep", "--apply", "--paseo", str(fake_paseo), "--json"],
        env=env_w,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r3.returncode == 0, r3.stderr
    d3 = json.loads(r3.stdout)
    assert d3["results"][0]["action"] == "archived"

    # 4. Standing watcher attempting to archive itself exits 4
    r4 = subprocess.run(
        [str(SCRIPT), "--reason", "loose finish", "--paseo", str(fake_paseo), "--json"],
        env=env_w,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r4.returncode == ara.EXIT_REFUSED
    assert "standing watcher" in r4.stderr


def test_discovered_archived_lead_falls_back_to_live_watcher(tmp_path: Path) -> None:
    fake = FakePaseo(
        agents={
            SELF_ID: _agent(SELF_ID),
            LEAD_OLD: _agent(LEAD_OLD, archived=True),
            WATCHER_ID: _agent(WATCHER_ID, status="idle"),
        },
        watcher_payload={"channel": "paseo", "target": WATCHER_ID},
    )
    _write_agent_label(tmp_path / "paseo-home", SELF_ID, LEAD_OLD)
    svc = _make_service(tmp_path, fake)

    out = svc.request_archive(reason="worker done")
    assert out["record"]["target_id"] == WATCHER_ID
    assert out["record"]["target_kind"] == "watcher"


def test_sweep_requires_caller_unless_all(tmp_path: Path) -> None:
    fake = FakePaseo(agents={})
    svc = _make_service(tmp_path, fake, env={})
    with pytest.raises(ara.ArchiveRequestRefused, match="PASEO_AGENT_ID"):
        svc.sweep(apply=False, all_requests=False)


def test_request_refuses_symlink_record_target(tmp_path: Path) -> None:
    req_dir = tmp_path / "archive-requests"
    req_dir.mkdir(parents=True)
    victim = tmp_path / "victim.json"
    victim.write_text("original", encoding="utf-8")
    (req_dir / f"{SELF_ID}.json").symlink_to(victim)

    fake = FakePaseo(
        agents={SELF_ID: _agent(SELF_ID), EXPLICIT_ID: _agent(EXPLICIT_ID, status="idle")}
    )
    svc = _make_service(tmp_path, fake)
    with pytest.raises(ara.ArchiveRequestError, match="symlink"):
        svc.request_archive(explicit_to=EXPLICIT_ID)
    assert victim.read_text(encoding="utf-8") == "original"
    assert not any(c[1:2] == ["send"] for c in fake.calls)


# ---- Round 1 adversary findings regression tests (HIGH-1, MED-1..3, LOW-1..3) --------------------


def _write_ack_handoff(state_dir: Path, home: Path, pred: str, succ_id: str) -> None:
    from datetime import datetime, timezone

    state_dir.mkdir(parents=True, exist_ok=True)
    rec = {
        "kind": "handoff",
        "predecessor": pred,
        "successor": succ_id,
        "home": str(home.resolve()),
        "status": "acknowledged",
        "acknowledged_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ack": {"agent_id": succ_id},
    }
    p = state_dir / f"handoff-{pred}.json"
    p.write_text(json.dumps(rec), encoding="utf-8")
    os.chmod(p, 0o600)


def test_high1_sweep_fails_closed_on_cyclic_watcher_succession(tmp_path: Path) -> None:
    w1, w2 = WATCHER_ID, OTHER_ID
    _seed_request(tmp_path, w2, EXPLICIT_ID)
    _write_handoff(tmp_path / "self-session", tmp_path / "paseo-home", w1, w2)
    _write_handoff(tmp_path / "self-session", tmp_path / "paseo-home", w2, w1)
    fake = FakePaseo(
        agents={w2: _agent(w2, status="idle")},
        listed=[w2],
        watcher_payload={"channel": "paseo", "target": w1},
    )
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": EXPLICIT_ID})
    with pytest.raises(ara.ArchiveRequestRefused, match="cyclic"):
        svc.sweep(apply=True, all_requests=True)
    assert not any(c[1:3] == ["agent", "archive"] for c in fake.calls)


def test_high1_read_watcher_id_fails_closed_on_corrupt_or_symlink_watcher_json(tmp_path: Path) -> None:
    lw_dir = tmp_path / "lw-state"
    lw_dir.mkdir(parents=True)
    wf = lw_dir / "watcher.json"

    # Case A: fallback branch, corrupt JSON -> PaseoUnavailableError
    wf.write_text("{not valid json", encoding="utf-8")
    os.chmod(wf, 0o600)
    fake = FakePaseo(agents={SELF_ID: _agent(SELF_ID)})
    svc_fb = _make_service(tmp_path, fake, load_watch_bin=tmp_path / "missing-lw")
    with pytest.raises(ara.PaseoUnavailableError, match="corrupt"):
        svc_fb.read_watcher_id()

    # Case B: load-watch returns rc=1 when watcher.json is corrupt -> still fails closed!
    fake_rc1 = FakePaseo(agents={SELF_ID: _agent(SELF_ID)}, watcher_rc=1)
    svc_lw = _make_service(tmp_path, fake_rc1, load_watch_bin=LOAD_WATCH)
    with pytest.raises(ara.PaseoUnavailableError, match="corrupt"):
        svc_lw.read_watcher_id()

    # Case C: broken symlink at watcher.json -> fails closed in both branches
    wf.unlink()
    wf.symlink_to(tmp_path / "nonexistent-target.json")
    with pytest.raises(ara.PaseoUnavailableError, match="symlink"):
        svc_fb.read_watcher_id()
    with pytest.raises(ara.PaseoUnavailableError, match="symlink"):
        svc_lw.read_watcher_id()

    # Case D: valid retired channel="relay" with load-watch rc=1 -> returns None cleanly
    wf.unlink()
    wf.write_text(json.dumps({"channel": "relay", "target": "pane-1"}), encoding="utf-8")
    os.chmod(wf, 0o600)
    assert svc_lw.read_watcher_id() is None
    assert svc_fb.read_watcher_id() is None

    # Case E: channel="paseo" with invalid target or invalid paseo_home -> fails closed
    fake_bad_target = FakePaseo(watcher_payload={"channel": "paseo", "target": "not-a-uuid"})
    assert_svc = _make_service(tmp_path, fake_bad_target)
    with pytest.raises(ara.PaseoUnavailableError, match="invalid paseo target"):
        assert_svc.read_watcher_id()

    fake_bad_home = FakePaseo(
        watcher_payload={"channel": "paseo", "target": WATCHER_ID, "paseo_home": "/tmp/a\x00b"}
    )
    assert_svc2 = _make_service(tmp_path, fake_bad_home)
    with pytest.raises(ara.PaseoUnavailableError, match="invalid paseo_home"):
        assert_svc2.read_watcher_id()


def test_med1_sweep_rejects_missing_relative_nonstring_and_nul_home(tmp_path: Path) -> None:
    d = tmp_path / "archive-requests"
    d.mkdir(parents=True, exist_ok=True)
    cases = [
        ("11111111-1111-1111-1111-111111111121", None, True),  # missing key
        ("11111111-1111-1111-1111-111111111122", "", False),
        ("11111111-1111-1111-1111-111111111123", ".", False),
        ("11111111-1111-1111-1111-111111111124", 123, False),
        ("11111111-1111-1111-1111-111111111125", "/tmp/bad\x00home", False),
    ]
    agents = {WATCHER_ID: _agent(WATCHER_ID, status="running")}
    listed = [WATCHER_ID]
    for aid, home_val, omit in cases:
        rec: dict[str, Any] = {
            "schema_version": 1,
            "agent_id": aid,
            "target_id": WATCHER_ID,
            "target_kind": "watcher",
            "request_id": "12345678-1234-1234-1234-1234567890ab",
            "reason": "test",
            "requested_at": "2026-11-23T14:55:00Z",
            "status": "pending",
        }
        if not omit:
            rec["home"] = home_val
        p = d / f"{aid}.json"
        p.write_text(json.dumps(rec), encoding="utf-8")
        os.chmod(p, 0o600)
        agents[aid] = _agent(aid, status="idle")
        listed.append(aid)

    fake = FakePaseo(agents=agents, listed=listed)
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": WATCHER_ID})
    out = svc.sweep(apply=True)
    assert out["errors"] == 0
    assert all(r["action"] == "skip" and r["reason"] == "malformed-record" for r in out["results"])
    assert not any(c[1:3] == ["agent", "archive"] for c in fake.calls)


def test_med2_fail_closed_when_archived_field_missing_or_non_bool(tmp_path: Path) -> None:
    # request_archive: caller with missing Archived field fails closed
    bad_self = {"Id": SELF_ID, "Status": "running", "PendingPermissions": []}
    fake1 = FakePaseo(agents={SELF_ID: bad_self, EXPLICIT_ID: _agent(EXPLICIT_ID, status="idle")})
    svc1 = _make_service(tmp_path, fake1)
    with pytest.raises(ara.ArchiveRequestRefused, match="Archived status is unknown"):
        svc1.request_archive(explicit_to=EXPLICIT_ID)

    # sweep: requester with missing or string Archived field fails closed as archived-unknown
    _seed_request(tmp_path, SELF_ID, WATCHER_ID)
    bad_req = {"Id": SELF_ID, "Status": "idle", "PendingPermissions": []}
    fake2 = FakePaseo(agents={SELF_ID: bad_req, WATCHER_ID: _agent(WATCHER_ID)}, listed=[SELF_ID, WATCHER_ID])
    svc2 = _make_service(tmp_path, fake2, env={"PASEO_AGENT_ID": WATCHER_ID})
    out = svc2.sweep(apply=True)
    assert out["errors"] == 0
    assert out["results"] == [
        {"file": f"{SELF_ID}.json", "agent_id": SELF_ID, "action": "skip", "reason": "archived-unknown"}
    ]
    assert not any(c[1:3] == ["agent", "archive"] for c in fake2.calls)


def test_med3_paseo_send_sets_paseo_agent_id_to_self_id(tmp_path: Path) -> None:
    fake = FakePaseo(
        agents={SELF_ID: _agent(SELF_ID), EXPLICIT_ID: _agent(EXPLICIT_ID, status="idle")}
    )
    # Ambient env has NO PASEO_AGENT_ID (or a different one) while --self SELF_ID is passed.
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": OTHER_ID})
    svc.request_archive(explicit_self=SELF_ID, explicit_to=EXPLICIT_ID)
    send_idx = next(i for i, c in enumerate(fake.calls) if c[:2] == ["paseo", "send"])
    assert fake.call_envs[send_idx] is not None
    assert fake.call_envs[send_idx]["PASEO_AGENT_ID"] == SELF_ID

    svc_unset = _make_service(tmp_path, fake, env={})
    svc_unset.request_archive(explicit_self=SELF_ID, explicit_to=EXPLICIT_ID)
    send_indices = [i for i, c in enumerate(fake.calls) if c[:2] == ["paseo", "send"]]
    assert fake.call_envs[send_indices[-1]]["PASEO_AGENT_ID"] == SELF_ID


def test_low1_sweep_rejects_missing_or_non_json_archive_receipt(tmp_path: Path) -> None:
    p = _seed_request(tmp_path, SELF_ID, WATCHER_ID)
    fake = FakePaseo(agents={SELF_ID: _agent(SELF_ID, status="idle")}, listed=[SELF_ID])
    fake.archive_raw_stdout = "{}"  # missing agentId
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": WATCHER_ID})
    out = svc.sweep(apply=True)
    assert out["errors"] == 1
    assert out["results"][0]["action"] == "error"
    assert out["results"][0]["reason"] == "ARCHIVE_RECEIPT_UNREADABLE"
    assert json.loads(p.read_text(encoding="utf-8"))["status"] == "pending"

    fake.archive_raw_stdout = "not-json"
    fake.agents[SELF_ID]["Archived"] = False
    out2 = svc.sweep(apply=True)
    assert out2["errors"] == 1
    assert out2["results"][0]["reason"] == "ARCHIVE_RECEIPT_UNREADABLE"


def test_low2_write_atomic_json_wraps_oserror_closes_fd_and_sweep_continues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. fchmod raising OSError closes fd and raises ArchiveRequestError (not raw OSError)
    closed_fds: list[int] = []
    real_close = os.close

    def track_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    def boom_fchmod(fd: int, mode: int) -> None:
        raise PermissionError("fchmod denied")

    monkeypatch.setattr(os, "fchmod", boom_fchmod)
    monkeypatch.setattr(os, "close", track_close)
    with pytest.raises(ara.ArchiveRequestError, match="fchmod denied"):
        ara.write_atomic_json(tmp_path / "x.json", {"a": 1})
    assert len(closed_fds) == 1
    monkeypatch.undo()

    # 2. Per-record write failure inside sweep() records error and continues to next record
    id_a = "11111111-1111-1111-1111-111111111131"
    id_b = "11111111-1111-1111-1111-111111111132"
    p_a = _seed_request(tmp_path, id_a, WATCHER_ID)
    p_b = _seed_request(tmp_path, id_b, WATCHER_ID)
    fake = FakePaseo(
        agents={
            id_a: _agent(id_a, status="idle"),
            id_b: _agent(id_b, status="idle"),
            WATCHER_ID: _agent(WATCHER_ID, status="running"),
        },
        listed=[id_a, id_b, WATCHER_ID],
    )
    real_write = ara.write_atomic_json

    def fail_on_a(path: Path, payload: dict[str, Any], mode: int = 0o600) -> None:
        if path == p_a:
            raise ara.ArchiveRequestError("simulated write failure")
        real_write(path, payload, mode=mode)

    monkeypatch.setattr(ara, "write_atomic_json", fail_on_a)
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": WATCHER_ID})
    out = svc.sweep(apply=True)
    assert out["errors"] == 1
    by_id = {r["agent_id"]: r for r in out["results"]}
    assert by_id[id_a]["action"] == "error"
    assert by_id[id_a]["reason"].startswith("record-write-failed:")
    assert by_id[id_b]["action"] == "archived"
    assert json.loads(p_b.read_text(encoding="utf-8"))["status"] == "archived"


def test_low3_fresh_acknowledged_handoffs_followed_in_request_watcher_and_sweep(tmp_path: Path) -> None:
    # 1. resolve_target follows fresh ACKNOWLEDGED handoff LEAD_OLD -> LEAD_NEW (live)
    _write_agent_label(tmp_path / "paseo-home", SELF_ID, LEAD_OLD)
    _write_ack_handoff(tmp_path / "self-session", tmp_path / "paseo-home", LEAD_OLD, LEAD_NEW)
    fake = FakePaseo(
        agents={
            SELF_ID: _agent(SELF_ID),
            LEAD_OLD: _agent(LEAD_OLD, status="idle", archived=False),
            LEAD_NEW: _agent(LEAD_NEW, status="idle", archived=False),
        }
    )
    svc = _make_service(tmp_path, fake)
    out = svc.request_archive(reason="mid-handoff lead")
    assert out["record"]["target_id"] == LEAD_NEW
    assert out["record"]["target_kind"] == "lead"

    # 2. _owns_target lets LEAD_NEW sweep a pending request originally targeting LEAD_OLD
    _seed_request(tmp_path, OTHER_ID, LEAD_OLD)
    fake2 = FakePaseo(
        agents={
            OTHER_ID: _agent(OTHER_ID, status="idle"),
            LEAD_OLD: _agent(LEAD_OLD, status="idle", archived=False),
            LEAD_NEW: _agent(LEAD_NEW, status="running", archived=False),
        },
        listed=[OTHER_ID, LEAD_OLD, LEAD_NEW],
    )
    svc_lead_new = _make_service(tmp_path, fake2, env={"PASEO_AGENT_ID": LEAD_NEW})
    out_sw = svc_lead_new.sweep(apply=True, all_requests=False)
    assert out_sw["errors"] == 0
    by_id = {r["agent_id"]: r for r in out_sw["results"]}
    assert by_id[OTHER_ID]["action"] == "archived"

    # 3. Standing watcher with fresh ACKNOWLEDGED handoff WATCHER_ID -> EXPLICIT_ID protects BOTH
    _write_ack_handoff(tmp_path / "self-session", tmp_path / "paseo-home", WATCHER_ID, EXPLICIT_ID)
    _seed_request(tmp_path, EXPLICIT_ID, LEAD_NEW)
    fake3 = FakePaseo(
        agents={
            WATCHER_ID: _agent(WATCHER_ID, status="idle", archived=False),
            EXPLICIT_ID: _agent(EXPLICIT_ID, status="idle", archived=False),
            LEAD_NEW: _agent(LEAD_NEW, status="running", archived=False),
        },
        listed=[WATCHER_ID, EXPLICIT_ID, LEAD_NEW],
        watcher_payload={"channel": "paseo", "target": WATCHER_ID},
    )
    svc_ex = _make_service(tmp_path, fake3, env={"PASEO_AGENT_ID": EXPLICIT_ID})
    with pytest.raises(ara.ArchiveRequestRefused, match="standing watcher"):
        svc_ex.request_archive(explicit_to=LEAD_NEW)

    svc_sw = _make_service(tmp_path, fake3, env={"PASEO_AGENT_ID": LEAD_NEW})
    out_w = svc_sw.sweep(apply=True, all_requests=True)
    by_w = {r["agent_id"]: r for r in out_w["results"]}
    assert by_w[EXPLICIT_ID]["action"] == "skip"
    assert by_w[EXPLICIT_ID]["reason"] == "standing-watcher"


def test_bound_herdr_pi_caller_resolution_and_fail_closed_guards(tmp_path: Path) -> None:
    """When PASEO_AGENT_ID is unset inside a bound Herdr pane, resolve a single live binding fail-closed."""
    pane_id = "w3H:p2B"
    term_id = "term_6616edac13be512"

    def make_runner(herdr_agents: list[dict[str, Any]], ls_rows: list[dict[str, Any]], *, herdr_rc: int = 0):
        base = FakePaseo(
            agents={
                SELF_ID: _agent(SELF_ID, status="running", archived=False),
                LEAD_NEW: _agent(LEAD_NEW, status="running", archived=False),
            },
            listed=[SELF_ID, LEAD_NEW],
        )

        def runner(argv: list[str], **kwargs):
            prog = Path(argv[0]).name
            if prog == "herdr":
                # Real herdr 0.9.5 takes no flag here: `herdr agent list --json` prints the usage line and exits 2.
                if argv[1:] != ["agent", "list"]:
                    return subprocess.CompletedProcess(argv, 2, "", "usage: herdr agent list\n")
                if herdr_rc != 0:
                    return subprocess.CompletedProcess(argv, herdr_rc, "", "herdr unavailable\n")
                return subprocess.CompletedProcess(
                    argv, 0, json.dumps({"result": {"agents": herdr_agents}}), ""
                )
            if prog == "paseo" and "--label" in argv:
                assert "-a" not in argv
                assert f"ade.herdr-terminal={term_id}" in argv
                return subprocess.CompletedProcess(argv, 0, json.dumps(ls_rows), "")
            return base(argv, **kwargs)

        return runner, base

    # 1. Exact single live herdr-pi binding succeeds (even if an inactive closed/error binding shares the terminal)
    #    and stamps PASEO_AGENT_ID on paseo send.
    runner_ok, base_ok = make_runner(
        [{"pane_id": pane_id, "terminal_id": term_id, "agent": "pi"}],
        [
            {"id": OTHER_ID, "provider": "herdr-pi/xai-oauth/grok-4.7", "status": "closed", "labels": {"ade.herdr-terminal": term_id}},
            {"id": EXPLICIT_ID, "provider": "herdr-pi/xai-oauth/grok-4.7", "status": "error", "labels": {"ade.herdr-terminal": term_id}},
            {"id": SELF_ID, "provider": "herdr-pi/xai-oauth/grok-4.7", "status": "running", "labels": {"ade.herdr-terminal": term_id}},
        ],
    )
    svc_ok = _make_service(tmp_path, runner_ok, env={"HERDR_PANE_ID": pane_id})
    out = svc_ok.request_archive(explicit_to=LEAD_NEW, reason="loose finish")
    assert out["record"]["agent_id"] == SELF_ID
    send_idx = next(i for i, c in enumerate(base_ok.calls) if c[1] == "send")
    assert base_ok.call_envs[send_idx]["PASEO_AGENT_ID"] == SELF_ID

    # 2. Plain shell / missing pane refuses fail-closed.
    runner_none, _ = make_runner([], [])
    svc_none = _make_service(tmp_path, runner_none, env={"HERDR_PANE_ID": pane_id})
    with pytest.raises(ara.ArchiveRequestRefused, match="no live Herdr agent"):
        svc_none.request_archive(explicit_to=LEAD_NEW)

    # 3. Zero live Paseo bindings refuses fail-closed.
    runner_unbound, _ = make_runner([{"pane_id": pane_id, "terminal_id": term_id, "agent": "pi"}], [])
    svc_unbound = _make_service(tmp_path, runner_unbound, env={"HERDR_PANE_ID": pane_id})
    with pytest.raises(ara.ArchiveRequestRefused, match="no active Paseo herdr-pi binding"):
        svc_unbound.request_archive(explicit_to=LEAD_NEW)

    # 4. Multiple live bindings refuse (never guess).
    runner_ambig, _ = make_runner(
        [{"pane_id": pane_id, "terminal_id": term_id, "agent": "pi"}],
        [
            {"id": SELF_ID, "provider": "herdr-pi/m", "status": "idle", "labels": {"ade.herdr-terminal": term_id}},
            {"id": OTHER_ID, "provider": "herdr-pi/m", "status": "idle", "labels": {"ade.herdr-terminal": term_id}},
        ],
    )
    svc_ambig = _make_service(tmp_path, runner_ambig, env={"HERDR_PANE_ID": pane_id})
    with pytest.raises(ara.ArchiveRequestRefused, match="ambiguous Paseo binding"):
        svc_ambig.request_archive(explicit_to=LEAD_NEW)

    # 5. Wrong provider is rejected.
    runner_wrong_prov, _ = make_runner(
        [{"pane_id": pane_id, "terminal_id": term_id, "agent": "pi"}],
        [{"id": SELF_ID, "provider": "herdr-generic/m", "status": "idle", "labels": {"ade.herdr-terminal": term_id}}],
    )
    svc_wp = _make_service(tmp_path, runner_wrong_prov, env={"HERDR_PANE_ID": pane_id})
    with pytest.raises(ara.ArchiveRequestRefused, match="no active Paseo herdr-pi binding"):
        svc_wp.request_archive(explicit_to=LEAD_NEW)

    # 6. Plain Herdr operator shell (HERDR_PANE_ID set, no Herdr agent) can still run `sweep --all`.
    out_all = svc_none.sweep(apply=False, all_requests=True)
    assert out_all["errors"] == 0




@pytest.fixture
def archive_coord(tmp_path, monkeypatch):
    import sqlite3

    assignment = {"recipient_role": "ops", "message_id": "complete"}
    cfg = {"state_dir": str(tmp_path), "generation": "g", "roles": {"ops": {}},
           "aliases": {}, "assignments": {SELF_ID: assignment}, "claims": {}}
    role = {"state": "active", "owner": {"agent": LEAD_NEW}, "ownership_epoch": 2}
    state = {"operations": [], "role": role, "offline": False}
    report = {"role_id": "ops", "message_id": "complete", "payload": {"sender": SELF_ID}}

    def call(command, request, *, cfg):
        if state["offline"]:
            raise ara.ade_coord.CoordinationError("UNKNOWN")
        if command in ("alias get", "assignment get"):
            return None
        if command == "shared-operation list":
            return state["operations"]
        if command == "report status":
            assert request == {"role_id": "ops", "message_id": "complete"}
            return {"record": {"report": report}}
        raise AssertionError(command)

    monkeypatch.setattr(ara, "coordination_config", lambda: cfg)
    monkeypatch.setattr(ara.ade_coord, "config", lambda **_: cfg)
    monkeypatch.setattr(ara.ade_coord, "snapshot", lambda *_, **__: {"record": state["role"]})
    monkeypatch.setattr(ara.ade_coord, "call", call)
    db = sqlite3.connect(tmp_path / "coord.sqlite")
    db.executescript(
        "PRAGMA user_version=1; CREATE TABLE intake(role,id,stage,record); CREATE TABLE outbox(role,id,stage);"
    )
    receipt = {"revision": 8, "record": {"generation": "g", "role_id": "ops", "message_id": "complete",
                                        "stage": "processed", "disposition": "processed"}}
    try:
        yield cfg, state, db, receipt
    finally:
        db.close()


def test_archive_coord_requires_durable_processed_and_clean_state(tmp_path, archive_coord):
    import sqlite3

    _, state, db, receipt = archive_coord
    with db:
        db.execute("INSERT INTO intake VALUES ('ops','complete','ADE-inbox-recorded','{}')")
        db.execute("INSERT INTO outbox VALUES ('ops','complete','broker-accepted')")
    assert ara.coordination_archive_reason(SELF_ID) == "NATS durable processed receipt missing"
    with db:
        db.execute("INSERT INTO intake VALUES ('ops','complete','processed',?)", (json.dumps(receipt),))
    assert ara.coordination_archive_reason(SELF_ID) is None
    state["operations"] = [{"record": {"state": "UNKNOWN"}}]
    assert ara.coordination_archive_reason(SELF_ID) == "NATS unresolved shared operation"
    state["operations"] = [{"record": {"state": "SUCCEEDED"}}]
    with db:
        db.execute("UPDATE outbox SET stage='local-buffered'")
    assert ara.coordination_archive_reason(SELF_ID) == "NATS local-buffered outbox"
    with db:
        db.execute("UPDATE outbox SET stage='broker-accepted'")
    from contextlib import closing
    with closing(sqlite3.connect(tmp_path / "wakes.sqlite")) as wakes, wakes:
        wakes.executescript("CREATE TABLE wakes(role,status); INSERT INTO wakes VALUES ('ops','ACCEPTED_UNCONFIRMED');")
    assert ara.coordination_archive_reason(SELF_ID) == "NATS unresolved wake"
    with closing(sqlite3.connect(tmp_path / "wakes.sqlite")) as wakes, wakes:
        wakes.execute("UPDATE wakes SET status='REARMED_NOT_APPLIED'")
    assert ara.coordination_archive_reason(SELF_ID) is None
    with closing(sqlite3.connect(tmp_path / "wakes.sqlite")) as wakes, wakes:
        wakes.execute("INSERT INTO wakes VALUES ('ops','RESERVED')")
    assert ara.coordination_archive_reason(SELF_ID) == "NATS unresolved wake"
    state["offline"] = True
    assert ara.coordination_archive_reason(SELF_ID) == "NATS archive state unavailable or corrupt"


def test_archive_coord_requires_role_transition_and_checks_cascades(archive_coord):
    cfg, state, db, receipt = archive_coord
    cfg["aliases"][SELF_ID] = "ops"
    assert ara.coordination_archive_reason(SELF_ID) == "NATS role needs handoff transfer, retirement or recovery proof"
    state["role"]["handoff"] = {"quiescence": {
        "prior_epoch": 1, "prior_owner": {"agent": SELF_ID}, "operations_reconciled": True,
        "processes_stopped": True, "jobs_stopped": True,
    }}
    with db:
        db.execute("INSERT INTO intake VALUES ('ops','complete','processed',?)", (json.dumps(receipt),))
    assert ara.coordination_archive_reason(SELF_ID) is None
    del state["role"]["handoff"]
    children = [{"id": SELF_ID, "labels": {"paseo.parent-agent-id": OTHER_ID}}]
    # This test has no broker-side dynamic assignment for the parent.
    assert ara.coordination_archive_reason(OTHER_ID, children).startswith("NATS cascade child")


def test_corrupt_enrollment_keeps_archive_request_pending(tmp_path):
    marker = Path(os.environ["ADE_COORD_ENROLLMENT_MARKER"])
    marker.write_text("{")
    path = _seed_request(tmp_path, SELF_ID, WATCHER_ID)
    fake = FakePaseo(agents={SELF_ID: _agent(SELF_ID, status="idle"), WATCHER_ID: _agent(WATCHER_ID)},
                     listed=[SELF_ID, WATCHER_ID])
    service = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": WATCHER_ID})
    out = service.sweep(apply=True)
    assert out["results"][0]["reason"] == "NATS archive state unavailable or corrupt"
    assert json.loads(path.read_text())["status"] == "pending"
    assert not any(call[1:3] == ["agent", "archive"] for call in fake.calls)


# ---- Part C Addendum: immediate empty-workspace archive trigger on last-agent archive ------------


def _init_worktree_repo(tmp_path: Path) -> tuple[Path, Path]:
    bare = tmp_path / "remote.git"
    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "--bare", "-q", str(bare)], check=True, capture_output=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", str(bare)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=a@b", "-c", "user.name=a", "commit", "-q", "--allow-empty", "-m", "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "push", "-q", "-u", "origin", "main"], check=True, capture_output=True)
    return repo, bare


def test_sweep_immediately_archives_emptied_local_workspace_and_audits(tmp_path: Path) -> None:
    repo = tmp_path / "localdir"
    repo.mkdir()
    wks = "wks_emptylocal1"
    wks_watch = "wks_watch1"
    _seed_request(tmp_path, SELF_ID, WATCHER_ID)
    wr_dir = Path(os.environ["ADE_WORKER_RUN_STATE"])
    wr_dir.mkdir(parents=True, exist_ok=True)
    (wr_dir / f"{LEAD_NEW}.windows.json").write_text(
        json.dumps({"windows": [wks], "entries": {wks: {"box": "WORKER", "repo": "localdir"}}}),
        encoding="utf-8",
    )
    fake = FakePaseo(
        agents={
            SELF_ID: _agent(SELF_ID, status="idle", workspace_id=wks),
            WATCHER_ID: _agent(WATCHER_ID, status="running", workspace_id=wks_watch),
        },
        listed=[SELF_ID, WATCHER_ID],
        workspaces=[
            {"workspaceId": wks, "name": "WORKERS localdir", "cwd": str(repo), "isolation": "local", "pinnedAt": None},
            {"workspaceId": wks_watch, "name": "WATCH all", "cwd": str(tmp_path / "watch"), "isolation": "local", "pinnedAt": "2026-11-23T00:00:00Z"},
        ],
        remove_listed_on_archive=True,
        paseo_home=tmp_path / "paseo-home",
    )
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": WATCHER_ID})
    out = svc.sweep(apply=True)
    assert out["errors"] == 0
    row = out["results"][0]
    assert row["action"] == "archived"
    assert row["workspace_archive"]["status"] == "archived"
    assert row["workspace_archive"]["workspaceId"] == wks
    assert row["workspace_archive"]["trigger"] == "ade-request-archive:sweep"
    assert ["paseo", "workspace", "archive", wks] in fake.calls
    # Audit log has 1 line and window was unregistered
    audit_path = Path(os.environ["ADE_EMPTY_ARCHIVE_LOG"])
    lines = [json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 1
    assert lines[0]["workspaceId"] == wks and lines[0]["ok"] is True and lines[0]["trigger"] == "ade-request-archive:sweep"
    reg = json.loads((wr_dir / f"{LEAD_NEW}.windows.json").read_text(encoding="utf-8"))
    assert wks not in reg["windows"]


def test_sweep_immediately_archives_clean_pushed_worktree_and_guards_unsafe_worktrees(tmp_path: Path) -> None:
    repo, _ = _init_worktree_repo(tmp_path)
    wt_pushed = tmp_path / "wt-pushed"
    wt_unpushed = tmp_path / "wt-unpushed"
    wt_dirty = tmp_path / "wt-dirty"
    wt_ignored = tmp_path / "wt-ignored"
    wt_claimed = tmp_path / "wt-claimed"
    for wt, br in (
        (wt_pushed, "br-pushed"),
        (wt_unpushed, "br-unpushed"),
        (wt_dirty, "br-dirty"),
        (wt_ignored, "br-ignored"),
        (wt_claimed, "br-claimed"),
    ):
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "-q", "-b", br, str(wt)], check=True, capture_output=True)

    # Pushed branch
    (wt_pushed / "ok.txt").write_text("ok\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(wt_pushed), "add", "ok.txt"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(wt_pushed), "-c", "user.email=a@b", "-c", "user.name=a", "commit", "-q", "-m", "pushed"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(wt_pushed), "push", "-q", "-u", "origin", "br-pushed"], check=True, capture_output=True)

    # Unpushed commit
    (wt_unpushed / "local.txt").write_text("local\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(wt_unpushed), "add", "local.txt"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(wt_unpushed), "-c", "user.email=a@b", "-c", "user.name=a", "commit", "-q", "-m", "local"], check=True, capture_output=True)

    # Dirty untracked file
    (wt_dirty / "scratch.txt").write_text("wip\n", encoding="utf-8")

    # Important ignored file (.env.local)
    (wt_ignored / ".gitignore").write_text(".env.local\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(wt_ignored), "add", ".gitignore"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(wt_ignored), "-c", "user.email=a@b", "-c", "user.name=a", "commit", "-q", "-m", "ign"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(wt_ignored), "push", "-q", "-u", "origin", "br-ignored"], check=True, capture_output=True)
    (wt_ignored / ".env.local").write_text("SECRET=1\n", encoding="utf-8")

    # Active claim on wt_claimed
    claims_dir = Path(os.environ["ADE_STATE_DIR"]) / "claims"
    claims_dir.mkdir(parents=True, exist_ok=True)
    (claims_dir / "c1.json").write_text(
        json.dumps({"id": "c1", "path": str(wt_claimed), "owner": LEAD_NEW, "state": "active", "expires": "2099-01-01T00:00:00Z"}),
        encoding="utf-8",
    )

    ids = [f"11111111-1111-1111-1111-1111111111a{i}" for i in range(5)]
    specs = [
        (ids[0], "wks_wtpushed", wt_pushed),
        (ids[1], "wks_wtunpushed", wt_unpushed),
        (ids[2], "wks_wtdirty", wt_dirty),
        (ids[3], "wks_wtignored", wt_ignored),
        (ids[4], "wks_wtclaimed", wt_claimed),
    ]
    agents = {WATCHER_ID: _agent(WATCHER_ID, status="running", workspace_id="wks_watch1")}
    workspaces = [
        {"workspaceId": "wks_watch1", "name": "WATCH all", "cwd": str(tmp_path / "watch"), "isolation": "local", "pinnedAt": "2026-11-23T00:00:00Z"}
    ]
    for aid, wks, wt in specs:
        _seed_request(tmp_path, aid, WATCHER_ID)
        agents[aid] = _agent(aid, status="idle", workspace_id=wks)
        workspaces.append(
            {"workspaceId": wks, "name": f"WORKERS {wt.name}", "cwd": str(wt), "isolation": "worktree", "pinnedAt": None}
        )

    fake = FakePaseo(
        agents=agents,
        listed=[WATCHER_ID, *ids],
        workspaces=workspaces,
        remove_listed_on_archive=True,
        paseo_home=tmp_path / "paseo-home",
    )
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": WATCHER_ID})
    out = svc.sweep(apply=True)
    assert out["errors"] == 0
    by_id = {r["agent_id"]: r for r in out["results"]}
    assert by_id[ids[0]]["workspace_archive"]["status"] == "archived"
    assert by_id[ids[1]]["workspace_archive"]["status"] == "skipped"
    assert "neither merged nor pushed" in by_id[ids[1]]["workspace_archive"]["reason"]
    assert by_id[ids[2]]["workspace_archive"]["status"] == "skipped"
    assert "untracked" in by_id[ids[2]]["workspace_archive"]["reason"]
    assert by_id[ids[3]]["workspace_archive"]["status"] == "skipped"
    assert ".env.local" in by_id[ids[3]]["workspace_archive"]["reason"]
    assert by_id[ids[4]]["workspace_archive"]["status"] == "skipped"
    assert "claim" in by_id[ids[4]]["workspace_archive"]["reason"]
    archived_ws_calls = [c[3] for c in fake.calls if c[1:3] == ["workspace", "archive"]]
    assert archived_ws_calls == ["wks_wtpushed"]


def test_sweep_event_trigger_guards_occupants_terminals_permits_lead_pinned_handoff_and_live_race(tmp_path: Path) -> None:
    d = tmp_path / "work"
    d.mkdir()
    ids = [f"11111111-1111-1111-1111-1111111111b{i}" for i in range(7)]
    agents = {
        WATCHER_ID: _agent(WATCHER_ID, status="running", workspace_id="wks_watch1"),
        OTHER_ID: _agent(OTHER_ID, status="running", workspace_id="wks_occupied"),
        ids[0]: _agent(ids[0], status="idle", workspace_id="wks_occupied"),
        ids[1]: _agent(ids[1], status="idle", workspace_id="wks_term"),
        ids[2]: _agent(ids[2], status="idle", workspace_id="wks_perm"),
        ids[3]: _agent(ids[3], status="idle", workspace_id="wks_lead1"),
        ids[4]: _agent(ids[4], status="idle", workspace_id="wks_pinned1"),
        ids[5]: _agent(ids[5], status="idle", workspace_id="wks_handoff1"),
        ids[6]: _agent(ids[6], status="idle", workspace_id="wks_race1"),
    }
    for aid in ids:
        _seed_request(tmp_path, aid, WATCHER_ID)

    # In-flight self-handoff protecting wks_handoff1
    hs_dir = tmp_path / "self-session"
    hs_dir.mkdir(parents=True, exist_ok=True)
    (hs_dir / f"handoff-{LEAD_OLD}.json").write_text(
        json.dumps({"status": "launched", "predecessor": LEAD_OLD, "workspace": "wks_handoff1"}),
        encoding="utf-8",
    )

    # Record for permit agent in wks_perm
    perm_agent = "99999999-9999-9999-9999-999999999999"
    p_dir = tmp_path / "paseo-home" / "agents" / "wks_perm"
    p_dir.mkdir(parents=True, exist_ok=True)
    (p_dir / f"{perm_agent}.json").write_text(
        json.dumps({"id": perm_agent, "workspaceId": "wks_perm", "archivedAt": "2026-11-23T14:00:00Z"}),
        encoding="utf-8",
    )

    # Simulate a new terminal appearing during live re-check for wks_race1
    def inject_race_terminal(fp: FakePaseo) -> None:
        if ids[6] not in fp.listed:
            fp.terminals["wks_race1"] = [{"id": "term_late"}]

    fake = FakePaseo(
        agents=agents,
        listed=[WATCHER_ID, OTHER_ID, *ids],
        workspaces=[
            {"workspaceId": "wks_watch1", "name": "WATCH all", "cwd": str(tmp_path / "watch"), "isolation": "local", "pinnedAt": "2026-11-23T00:00:00Z"},
            {"workspaceId": "wks_occupied", "name": "WORKERS r", "cwd": str(d), "isolation": "local", "pinnedAt": None},
            {"workspaceId": "wks_term", "name": "WORKERS r", "cwd": str(d), "isolation": "local", "pinnedAt": None},
            {"workspaceId": "wks_perm", "name": "WORKERS r", "cwd": str(d), "isolation": "local", "pinnedAt": None},
            {"workspaceId": "wks_lead1", "name": "LEAD r", "cwd": str(d), "isolation": "local", "pinnedAt": None},
            {"workspaceId": "wks_pinned1", "name": "WORKERS r", "cwd": str(d), "isolation": "local", "pinnedAt": "2026-11-23T00:00:00Z"},
            {"workspaceId": "wks_handoff1", "name": "WORKERS r", "cwd": str(d), "isolation": "local", "pinnedAt": None},
            {"workspaceId": "wks_race1", "name": "WORKERS r", "cwd": str(d), "isolation": "local", "pinnedAt": None},
        ],
        terminals={"wks_term": [{"id": "t1"}]},
        permits=[{"agentId": perm_agent, "name": "Bash"}],
        remove_listed_on_archive=True,
        paseo_home=tmp_path / "paseo-home",
        on_workspace_ls=inject_race_terminal,
    )
    svc = _make_service(tmp_path, fake, env={"PASEO_AGENT_ID": WATCHER_ID})
    out = svc.sweep(apply=True)
    assert out["errors"] == 0
    by_id = {r["agent_id"]: r for r in out["results"]}
    assert by_id[ids[0]]["workspace_archive"]["reason"] == "workspace still has open agent"
    assert by_id[ids[1]]["workspace_archive"]["reason"] == "has open terminal"
    assert "pending permission" in by_id[ids[2]]["workspace_archive"]["reason"]
    assert by_id[ids[3]]["workspace_archive"]["reason"] == "LEAD workspace"
    assert by_id[ids[4]]["workspace_archive"]["reason"] == "pinned workspace"
    assert by_id[ids[5]]["workspace_archive"]["reason"] == "workspace in middle of self-handoff"
    assert by_id[ids[6]]["workspace_archive"]["reason"] == "has open terminal"
    assert not any(c[1:3] == ["workspace", "archive"] for c in fake.calls)
