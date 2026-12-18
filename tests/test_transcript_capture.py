"""Tests for bin/ade_transcript_capture.py, ade_paseo_client.get_agent_activity,
and ade_self_session pre-archive transcript capture."""

from __future__ import annotations

import hashlib
import json
import os
import runpy
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"
sys.path.insert(0, str(BIN))

# Plain imports: one module object per name for the whole run. This file used to load fresh copies into sys.modules, so a
# test file imported after it got another SessionError class than the one the shared self-session fixtures raise (issue 1163).
import ade_paseo_client as pc  # noqa: E402
import ade_self_session as ss  # noqa: E402
import ade_transcript_capture as cap  # noqa: E402


def test_importing_this_file_keeps_the_modules_already_imported():
    names = ("ade_paseo_client", "ade_self_session", "ade_transcript_capture")
    before = [sys.modules[name] for name in names]
    runpy.run_path(__file__, run_name="reimport_probe")
    assert all(sys.modules[name] is module for name, module in zip(names, before, strict=True))


class FakeClient:
    def __init__(self, activities=None, inspects=None, agents=None, *, mcp_only=False):
        self.activities = dict(activities or {})
        self.inspects = dict(inspects or {})
        self.agents = list(agents or [])
        self.target = SimpleNamespace(mcp_only=mcp_only)
        self.calls = []
        self.mcp = self

    def get_agent_activity(self, agent_id, *, limit=None, server_id=None):
        self.calls.append(("get_agent_activity", agent_id, limit, server_id))
        val = self.activities[agent_id]
        if callable(val):
            return val(limit=limit, server_id=server_id)
        if isinstance(val, Exception):
            raise val
        return dict(val)

    def inspect_agent(self, agent_id, *, cli_shape=True):
        self.calls.append(("inspect_agent", agent_id, cli_shape))
        if agent_id not in self.inspects:
            raise pc.DaemonError("not found")
        val = self.inspects[agent_id]
        if isinstance(val, Exception):
            raise val
        return pc.snapshot_to_inspect_dict(val) if cli_shape else dict(val)

    def list_agents(self, **kwargs):
        self.calls.append(("list_agents", kwargs))
        return list(self.agents)


def test_mcp_and_paseo_client_get_agent_activity():
    seen = []

    def fake_opener(url, body, headers, timeout):
        req = json.loads(body.decode("utf-8"))
        seen.append(req)
        assert req["method"] == "tools/call"
        assert req["params"]["name"] == "get_agent_activity"
        resp = {
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": {
                "structuredContent": {
                    "agentId": req["params"]["arguments"]["agentId"],
                    "updateCount": 144,
                    "content": "Showing all 144 activities\n\n[User] hello",
                    "currentModeId": "full-access",
                    "serverId": "srv_local",
                }
            },
        }
        return 200, "application/json", json.dumps(resp).encode("utf-8")

    client = pc.PaseoClient(url="http://127.0.0.1:7263", opener=fake_opener)
    out = client.get_agent_activity("agent-archived-1", limit=50, server_id="srv_remote")
    assert out["updateCount"] == 144
    assert "Showing all 144 activities" in out["content"]
    assert seen[0]["params"]["arguments"] == {
        "agentId": "agent-archived-1",
        "limit": 50,
        "serverId": "srv_remote",
    }

    with pytest.raises(ValueError):
        client.get_agent_activity("")
    with pytest.raises(ValueError):
        client.get_agent_activity("a", limit=0)
    with pytest.raises(ValueError):
        client.get_agent_activity("a", limit=True)


def test_capture_live_archived_real_snapshot_metadata_and_coverage_guards(tmp_path):
    store = tmp_path / "captures"
    aid = "29102b5b-61ab-430f-8877-e451a7a0cab5"
    # Real Paseo snapshot shape (`title`, `workspaceId`, `archivedAt`, `config.model`)
    raw_snapshot = {
        "id": aid,
        "title": "Dann Chat 5",
        "provider": "claude",
        "config": {"model": "opus"},
        "cwd": "/tmp/repo",
        "workspaceId": "wks_1",
        "status": "idle",
        "archivedAt": "2026-11-28T20:00:00Z",
        "labels": {"ade.lead": "lead-1"},
    }
    full_text = "Showing all 84 activities\n\n[User] Earlier context.\n[User] Quoted ruling text here."
    limited_text = "Showing 10 of 84 activities\n\n[User] Quoted ruling text here."
    client = FakeClient(
        activities={
            aid: lambda limit=None, server_id=None: {
                "agentId": aid,
                "updateCount": 84,  # Paseo returns raw timeline.length even when --limit truncates
                "content": limited_text if limit is not None else full_text,
                "currentModeId": "full-access",
                "serverId": server_id or "srv_local",
            }
        },
        inspects={aid: raw_snapshot},
    )

    # Also verify _extract_metadata works on snapshot_to_inspect_dict (`Name` field)
    cli_meta = cap._extract_metadata(pc.snapshot_to_inspect_dict(raw_snapshot))
    assert cli_meta["title"] == "Dann Chat 5"
    assert cli_meta["archived"] is True

    summary = cap.capture_agent(aid, client=client, store_dir=store, now_fn=lambda: "2026-11-29T02:00:00Z")
    assert summary["status"] == "captured"
    assert summary["update_count"] == 84
    assert summary["limit"] is None
    assert summary["archived"] is True
    assert summary["title"] == "Dann Chat 5"
    assert summary["workspace_id"] == "wks_1"

    out_file = store / f"{aid}.json"
    assert stat.S_IMODE(store.stat().st_mode) == 0o700
    assert stat.S_IMODE(out_file.stat().st_mode) == 0o600

    # Identical re-capture reports unchanged
    again = cap.capture_agent(aid, client=client, store_dir=store)
    assert again["status"] == "unchanged"

    # R1 Finding 1: Limited feed with EQUAL raw updateCount=84 MUST NOT overwrite full capture
    preserved_limited = cap.capture_agent(aid, client=client, store_dir=store, limit=10)
    assert preserved_limited["status"] == "preserved_existing"
    assert cap.load_capture(aid, store_dir=store)["content"] == full_text
    assert cap.load_capture(aid, store_dir=store)["limit"] is None

    # R2 Finding 1: Limited feed with HIGHER raw updateCount AND LARGER bytes STILL MUST NOT overwrite full capture
    bigger_limited = "Showing 10 of 120 activities\n\n" + ("huge recent reply " * 40)
    assert len(bigger_limited) > len(full_text)
    client.activities[aid] = {"agentId": aid, "updateCount": 120, "content": bigger_limited, "serverId": "srv_local"}
    preserved_bigger = cap.capture_agent(aid, client=client, store_dir=store, limit=10)
    assert preserved_bigger["status"] == "preserved_existing"
    assert cap.load_capture(aid, store_dir=store)["content"] == full_text

    # Empty capture does not clobber richer capture
    client.activities[aid] = {"agentId": aid, "updateCount": 0, "content": ""}
    preserved_empty = cap.capture_agent(aid, client=client, store_dir=store)
    assert preserved_empty["status"] == "preserved_existing"
    assert cap.load_capture(aid, store_dir=store)["update_count"] == 84

    # With force=True it overwrites
    forced = cap.capture_agent(aid, client=client, store_dir=store, force=True)
    assert forced["status"] == "captured"
    assert cap.load_capture(aid, store_dir=store)["update_count"] == 0


def test_capture_rejects_mismatched_agent_id_and_separates_server_id_keys(tmp_path):
    store = tmp_path / "captures"
    bad_client = FakeClient(
        activities={"agent-a": {"agentId": "agent-other", "updateCount": 1, "content": "wrong"}}
    )
    with pytest.raises(cap.CaptureError, match="mismatched agentId"):
        cap.capture_agent("agent-a", client=bad_client, store_dir=store)

    # Same agent_id on two remote servers stored separately without collision
    c = FakeClient(
        activities={
            "agent-a": lambda limit=None, server_id=None: {
                "agentId": "agent-a",
                "updateCount": 5,
                "content": f"from {server_id}",
                "serverId": server_id,
            }
        }
    )
    r1 = cap.capture_agent("agent-a", client=c, store_dir=store, server_id="srv_1")
    r2 = cap.capture_agent("agent-a", client=c, store_dir=store, server_id="srv_2")
    assert r1["path"] != r2["path"]
    assert cap.load_capture("agent-a", server_id="srv_1", store_dir=store)["content"] == "from srv_1"
    assert cap.load_capture("agent-a", server_id="srv_2", store_dir=store)["content"] == "from srv_2"


def test_capture_rejects_traversal_symlinks_fifo_and_non_private_modes(tmp_path):
    store = tmp_path / "captures"
    client = FakeClient(activities={"good-1": {"agentId": "good-1", "updateCount": 5, "content": "ok content"}})

    for bad_id in ("../escape", "a/b", ".hidden", "foo..bar", ""):
        with pytest.raises(ValueError):
            cap.capture_agent(bad_id, client=client, store_dir=store)

    # Symlink store rejected
    real_dir = tmp_path / "real"
    real_dir.mkdir(mode=0o700)
    sym_store = tmp_path / "sym"
    sym_store.symlink_to(real_dir)
    with pytest.raises(cap.CaptureError, match="symlink"):
        cap.capture_agent("good-1", client=client, store_dir=sym_store)

    # Group/world readable or writable store modes (0755, 0750, 0775) rejected without chmodding
    for mode in (0o755, 0o750, 0o775):
        unsafe = tmp_path / f"unsafe-{oct(mode)}"
        unsafe.mkdir()
        os.chmod(unsafe, mode)
        with pytest.raises(cap.CaptureError, match="unsafe permissions"):
            cap.capture_agent("good-1", client=client, store_dir=unsafe)
        assert stat.S_IMODE(unsafe.stat().st_mode) == mode

    # Existing 0644 capture file rejected on capture, unchanged, preserved_existing, and load
    priv = tmp_path / "priv"
    cap.capture_agent("good-1", client=client, store_dir=priv)
    os.chmod(priv / "good-1.json", 0o644)
    with pytest.raises(cap.CaptureError, match="unsafe permissions"):
        cap.capture_agent("good-1", client=client, store_dir=priv)
    with pytest.raises(cap.CaptureError, match="unsafe permissions"):
        cap.load_capture("good-1", store_dir=priv)

    # R1 Finding 5: Existing FIFO at capture path fails immediately (O_NONBLOCK), never hangs
    fifo_store = tmp_path / "fifo-store"
    fifo_store.mkdir(mode=0o700)
    os.mkfifo(fifo_store / "good-1.json", 0o600)
    t0 = time.monotonic()
    with pytest.raises(cap.CaptureError, match="not a regular file"):
        cap.capture_agent("good-1", client=client, store_dir=fifo_store)
    assert time.monotonic() - t0 < 2.0


def test_concurrent_captures_serialize_and_retain_richer_record(tmp_path, monkeypatch):
    store = tmp_path / "captures"
    aid = "concurrent-1"
    rich_text = "Showing all 50 activities\n\n" + ("rich line\n" * 40)
    small_text = "Showing all 10 activities\n\nshort"

    rich_client = FakeClient(activities={aid: {"agentId": aid, "updateCount": 50, "content": rich_text}})
    small_client = FakeClient(activities={aid: {"agentId": aid, "updateCount": 10, "content": small_text}})

    # Force thread 1 (rich) to pause inside the lock while thread 2 (small) contends on the same lock
    entered_lock = threading.Event()
    release_rich = threading.Event()
    real_write = cap._atomic_write_at

    def slow_write(dfd, filename, data):
        if len(data) > 200 and not entered_lock.is_set():
            entered_lock.set()
            release_rich.wait(timeout=5.0)
        return real_write(dfd, filename, data)

    monkeypatch.setattr(cap, "_atomic_write_at", slow_write)

    out = {}
    t_rich = threading.Thread(
        target=lambda: out.__setitem__("rich", cap.capture_agent(aid, client=rich_client, store_dir=store))
    )
    t_small = threading.Thread(
        target=lambda: out.__setitem__("small", cap.capture_agent(aid, client=small_client, store_dir=store))
    )

    t_rich.start()
    assert entered_lock.wait(timeout=5.0)
    t_small.start()
    time.sleep(0.05)
    release_rich.set()
    t_rich.join(timeout=5.0)
    t_small.join(timeout=5.0)

    assert out["rich"]["status"] == "captured"
    assert out["small"]["status"] == "preserved_existing"
    assert cap.load_capture(aid, store_dir=store)["update_count"] == 50


def test_batch_capture_paginated_filters_and_mcp_cap_error(tmp_path):
    store = tmp_path / "captures"
    repo_dir = tmp_path / "my-repo"
    repo_dir.mkdir()
    client = FakeClient(
        agents=[
            {"id": "seat-1", "cwd": str(repo_dir), "updatedAt": "2026-11-29T01:00:00Z"},
            {"id": "seat-old", "cwd": str(repo_dir), "updatedAt": "2026-10-01T00:00:00Z"},
            {"id": "seat-other-cwd", "cwd": str(tmp_path), "updatedAt": "2026-11-29T01:00:00Z"},
            {"id": "seat-bad", "cwd": str(repo_dir), "updatedAt": "2026-11-29T01:00:00Z"},
        ],
        activities={
            "seat-1": {"agentId": "seat-1", "updateCount": 10, "content": "one"},
            "seat-bad": pc.DaemonError("boom"),
        },
        inspects={"seat-1": {"id": "seat-1", "name": "Dann Chat 5", "archivedAt": "2026-11-29T00:00:00Z"}},
    )
    import datetime

    res = cap.batch_capture(
        client=client,
        store_dir=store,
        include_archived=True,
        cwd=str(repo_dir),
        since_hours=48,
        now_dt=datetime.datetime(2026, 11, 29, 2, 0, tzinfo=datetime.timezone.utc),
    )
    assert res["total"] == 2
    assert res["captured"] == 1
    assert res["truncated"] is False
    assert len(res["errors"]) == 1
    assert res["errors"][0]["agent_id"] == "seat-bad"

    listed = cap.list_captures(store_dir=store)
    assert [r["agent_id"] for r in listed] == ["seat-1"]
    assert listed[0]["title"] == "Dann Chat 5"

    # Codex Bot #2: MCP-only transport hitting 200-agent cap fails explicitly as truncated
    capped_agents = [{"id": f"a-{i}", "updatedAt": "2026-11-29T01:00:00Z"} for i in range(pc.AGENT_PAGE_LIMIT)]
    capped_client = FakeClient(
        agents=capped_agents,
        activities={a["id"]: {"agentId": a["id"], "updateCount": 1, "content": "x"} for a in capped_agents},
        mcp_only=True,
    )
    res_cap = cap.batch_capture(
        client=capped_client,
        store_dir=tmp_path / "cap200",
        now_dt=datetime.datetime(2026, 11, 29, 2, 0, tzinfo=datetime.timezone.utc),
    )
    assert res_cap["truncated"] is True
    assert any(e["agent_id"] == "*" and "200" in e["error"] for e in res_cap["errors"])


def test_tty_sanitizer_strips_ansi_and_control_chars():
    raw = "hello \x1b[31mRED\x1b[0m\x07\x08\x9b31mC1\n\tworld\x1b]0;pwn\x07"
    assert cap._sanitize_for_tty(raw) == "hello RED31mC1\n\tworld"


def test_out_rejects_writable_dir_and_bounded_lock_timeout_and_bg_filter(tmp_path):
    aid = "agent-r3"
    client = FakeClient(
        agents=[
            {"id": "fg-1", "background": False, "updatedAt": "2026-11-29T01:00:00Z"},
            {"id": "bg-1", "background": True, "updatedAt": "2026-11-29T01:00:00Z"},
        ],
        activities={
            aid: {"agentId": aid, "updateCount": 5, "content": "ok", "serverId": "srv_1"},
            "fg-1": {"agentId": "fg-1", "updateCount": 2, "content": "fg"},
            "bg-1": {"agentId": "bg-1", "updateCount": 2, "content": "bg"},
        },
    )

    # R2 Finding 4: --out into a group-writable directory is rejected
    writable = tmp_path / "group-writable"
    writable.mkdir()
    os.chmod(writable, 0o775)
    with pytest.raises(cap.CaptureError, match="unsafe permissions"):
        cap.capture_agent(aid, client=client, out_path=writable / "out.json")

    # R2 Finding 3: batch --no-background excludes background agents even when include_archived=True
    import datetime

    bg_store = tmp_path / "bg-store"
    res = cap.batch_capture(
        client=client,
        store_dir=bg_store,
        include_archived=True,
        include_background=False,
        now_dt=datetime.datetime(2026, 11, 29, 2, 0, tzinfo=datetime.timezone.utc),
    )
    assert res["captured"] == 1
    assert [r["agent_id"] for r in cap.list_captures(store_dir=bg_store)] == ["fg-1"]

    # R2 Finding 3 + R3 Finding 1: WS request must NOT set includeBackground when include_background=False,
    # even when include_archived=True, so an unflagged foreground agent in a background workspace is excluded by server.
    seen_ws_reqs = []

    class FakeWsClient:
        def __init__(self):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def rpc(self, req, *, expected_type, timeout=None):
            seen_ws_reqs.append(req)
            flt = req.get("filter") or {}
            inc_bg = bool(flt.get("includeBackground", False))
            entries = [
                {"agent": {"id": "fg-visible", "cwd": str(tmp_path), "updatedAt": "2026-11-29T01:00:00Z", "archivedAt": "2026-11-29T00:00:00Z"}},
            ]
            if inc_bg:
                # Foreground agent inside a background workspace (no agent-level background flag!)
                entries.append(
                    {"agent": {"id": "fg-in-bg-ws", "cwd": str(tmp_path), "updatedAt": "2026-11-29T01:00:00Z", "archivedAt": "2026-11-29T00:00:00Z"}}
                )
            return {"type": expected_type, "entries": entries, "nextCursor": None}, {}

    real_ws = pc.WsClient("ws://127.0.0.1:7263/ws")
    real_ws.rpc = FakeWsClient().rpc
    ws_agents = real_ws.fetch_agents(include_background=False, include_archived=True)
    assert seen_ws_reqs[0]["filter"] == {"includeArchived": True}
    assert "includeBackground" not in seen_ws_reqs[0]["filter"]
    assert [a["id"] for a in ws_agents] == ["fg-visible"]

    # R2 Finding 2: bounded lock_timeout fails fast on lock contention instead of hanging
    lock_store = tmp_path / "lock-store"
    lock_store.mkdir(mode=0o700)
    dfd = cap._open_dir(lock_store, create=False, require_private=True)
    try:
        with cap._destination_lock(dfd, f"{aid}.json"):
            t0 = time.monotonic()
            with pytest.raises(cap.CaptureError, match="destination lock busy"):
                cap.capture_agent(aid, client=client, store_dir=lock_store, lock_timeout=0.05)
            assert time.monotonic() - t0 < 2.0
    finally:
        os.close(dfd)

    # Defensive: mismatched serverId rejected before writing
    with pytest.raises(cap.CaptureError, match="mismatched serverId"):
        cap.capture_agent(aid, client=client, store_dir=lock_store, server_id="srv_other")


def _make_finish_fixture(tmp_path, pred_id, succ_id, events, *, archive_refusals=0):
    state_dir = tmp_path / "self-session"
    paseo_home = tmp_path / "paseo"
    paseo_home.mkdir()
    ckpt = tmp_path / "HANDOFF_test.md"
    ckpt.write_text("# Handoff\n", encoding="utf-8")
    refusals_left = {"n": archive_refusals}

    def fake_runner(cmd, **kwargs):
        if cmd[0] == "git":
            return subprocess.CompletedProcess(cmd, 0, "a" * 40 + "\n", "")
        if cmd[4:6] == ["agent", "inspect"]:
            aid = cmd[6]
            archived = aid == pred_id and ("archive", pred_id) in events
            return subprocess.CompletedProcess(
                cmd,
                0,
                json.dumps({
                    "Id": aid,
                    "Status": "idle",
                    "Archived": archived,
                    "PendingPermissions": [],
                    "Cwd": str(tmp_path),
                    "Provider": "claude",
                    "Model": "opus",
                    "ParentAgentId": None,
                    "Title": "Predecessor" if aid == pred_id else "Successor",
                    "Labels": {},
                }),
                "",
            )
        if cmd[4:6] == ["agent", "ls"]:
            if ("archive", pred_id) in events:
                events.append(("successor_listed", succ_id))
                return subprocess.CompletedProcess(
                    cmd, 0, json.dumps([{"id": succ_id, "status": "running"}]), ""
                )
            events.append(("listed", pred_id))
            return subprocess.CompletedProcess(
                cmd, 0, json.dumps([{"id": pred_id, "status": "idle"}, {"id": succ_id, "status": "running"}]), ""
            )
        if cmd[4:6] == ["agent", "archive"]:
            if refusals_left["n"] > 0:
                refusals_left["n"] -= 1
                events.append(("archive_refused", cmd[6]))
                err = json.dumps({"error": {"code": "AGENT_RUNNING", "message": "agent is running"}})
                return subprocess.CompletedProcess(cmd, 1, "", err)
            events.append(("archive", cmd[6]))
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"agentId": cmd[6], "archived": True}), "")
        if cmd[4:6] == ["agent", "update"]:
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"success": True}), "")
        return subprocess.CompletedProcess(cmd, 0, "{}", "")

    record = {
        "schema_version": 1,
        "token": "tok-1",
        "home": str(paseo_home.resolve()),
        "predecessor": pred_id,
        "successor": succ_id,
        "cwd": str(tmp_path),
        "head": "a" * 40,
        "provider": "claude",
        "model": "opus",
        "mode_plan": {"mode_id": "bypassPermissions"},
        "checkpoint": str(ckpt),
        "checkpoint_sha256": hashlib.sha256(ckpt.read_bytes()).hexdigest(),
        "status": "acknowledged",
        "ack": {"by": succ_id, "at": "2026-11-29T00:00:00Z"},
    }
    return state_dir, paseo_home, ckpt, fake_runner, record


def test_self_session_finish_captures_before_final_guards_and_refreshes_after_refusal(tmp_path, monkeypatch):
    monkeypatch.setattr(ss.socket, "gethostname", lambda: "test-host")
    events = []
    capture_dir = tmp_path / "captures"
    pred_id = "11111111-1111-4111-8111-111111111111"
    succ_id = "22222222-2222-4222-8222-222222222222"
    state_dir, paseo_home, _ckpt, fake_runner, record = _make_finish_fixture(
        tmp_path, pred_id, succ_id, events, archive_refusals=1
    )

    calls = {"n": 0}

    def growing_capturer(agent_id):
        calls["n"] += 1
        events.append(("capture", calls["n"]))
        count = 12 if calls["n"] == 1 else 18
        text = "first capture" if calls["n"] == 1 else "first capture\nnew work after refusal"
        return cap.capture_agent(
            agent_id,
            client=FakeClient(activities={agent_id: {"agentId": agent_id, "updateCount": count, "content": text}}),
            store_dir=capture_dir,
        )

    svc = ss.Service(
        state_dir,
        paseo_home,
        env={"PASEO_AGENT_ID": succ_id, "ADE_TRANSCRIPT_CAPTURE_DIR": str(capture_dir)},
        runner=fake_runner,
        verifier=lambda _plan, _row: {"ok": True},
        clock=lambda: 0.0,
        sleep=lambda _: None,
        transcript_capturer=growing_capturer,
    )
    target = state_dir / f"handoff-{pred_id}.json"
    state_dir.mkdir(parents=True, exist_ok=True)
    svc.save(target, record)

    out = svc.finish(target, stable=0, timeout=60)
    assert out["status"] == "archived"
    # Capture ran BEFORE listed/archive, refreshed after AGENT_RUNNING refusal, and captured newer work!
    assert events == [
        ("capture", 1),
        ("listed", pred_id),
        ("archive_refused", pred_id),
        ("capture", 2),
        ("listed", pred_id),
        ("archive", pred_id),
        ("successor_listed", succ_id),
    ]
    assert out["transcript_capture"]["update_count"] == 18
    assert "new work after refusal" in cap.load_capture(pred_id, store_dir=capture_dir)["content"]


def test_self_session_finish_aborts_archive_if_checkpoint_drifts_during_capture_and_refreshes_on_recovery(tmp_path):
    events = []
    capture_dir = tmp_path / "captures"
    pred_id = "55555555-5555-4555-8555-555555555555"
    succ_id = "66666666-6666-4666-8666-666666666666"
    state_dir, paseo_home, ckpt, fake_runner, record = _make_finish_fixture(tmp_path, pred_id, succ_id, events)
    orig_ckpt = ckpt.read_text(encoding="utf-8")
    calls = {"n": 0}

    def mutating_then_fresh_capturer(agent_id):
        calls["n"] += 1
        events.append(("capture", calls["n"]))
        if calls["n"] == 1:
            ckpt.write_text("# Mutated while capture ran\n", encoding="utf-8")
            return cap.capture_agent(
                agent_id,
                client=FakeClient(activities={agent_id: {"agentId": agent_id, "updateCount": 5, "content": "pre-abort"}}),
                store_dir=capture_dir,
            )
        return cap.capture_agent(
            agent_id,
            client=FakeClient(
                activities={agent_id: {"agentId": agent_id, "updateCount": 14, "content": "post-abort new work"}}
            ),
            store_dir=capture_dir,
        )

    svc = ss.Service(
        state_dir,
        paseo_home,
        env={"PASEO_AGENT_ID": succ_id, "ADE_TRANSCRIPT_CAPTURE_DIR": str(capture_dir)},
        runner=fake_runner,
        verifier=lambda _plan, _row: {"ok": True},
        clock=lambda: 0.0,
        sleep=lambda _: None,
        transcript_capturer=mutating_then_fresh_capturer,
    )
    target = state_dir / f"handoff-{pred_id}.json"
    state_dir.mkdir(parents=True, exist_ok=True)
    svc.save(target, record)

    # First attempt aborts on checkpoint drift -> NO archive issued
    with pytest.raises(ss.SessionError):
        svc.finish(target, stable=0, timeout=0)
    assert ("capture", 1) in events
    assert ("archive", pred_id) not in events

    # Restore checkpoint so guards pass on retry; a fresh Service MUST refresh capture to get intervening work
    ckpt.write_text(orig_ckpt, encoding="utf-8")
    svc2 = ss.Service(
        state_dir,
        paseo_home,
        env={"PASEO_AGENT_ID": succ_id, "ADE_TRANSCRIPT_CAPTURE_DIR": str(capture_dir)},
        runner=fake_runner,
        verifier=lambda _plan, _row: {"ok": True},
        clock=lambda: 0.0,
        sleep=lambda _: None,
        transcript_capturer=mutating_then_fresh_capturer,
    )
    out = svc2.finish(target, stable=0, timeout=0)
    assert out["status"] == "archived"
    assert ("capture", 2) in events
    assert out["transcript_capture"]["update_count"] == 14
    assert cap.load_capture(pred_id, store_dir=capture_dir)["content"] == "post-abort new work"


def test_self_session_finish_capture_error_never_blocks_retirement_and_recovers_on_rerun(tmp_path):
    events = []
    capture_dir = tmp_path / "captures"
    pred_id = "33333333-3333-4333-8333-333333333333"
    succ_id = "44444444-4444-4444-8444-444444444444"
    state_dir, paseo_home, _ckpt, fake_runner, record = _make_finish_fixture(tmp_path, pred_id, succ_id, events)

    attempts = {"n": 0}

    def flaky_capturer(agent_id):
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise pc.DaemonError("mcp unavailable")
        return cap.capture_agent(
            agent_id,
            client=FakeClient(
                activities={agent_id: {"agentId": agent_id, "updateCount": 9, "content": "post-archive recovery"}}
            ),
            store_dir=capture_dir,
        )

    progress_lines = []
    svc = ss.Service(
        state_dir,
        paseo_home,
        env={"PASEO_AGENT_ID": succ_id, "ADE_TRANSCRIPT_CAPTURE_DIR": str(capture_dir)},
        runner=fake_runner,
        verifier=lambda _plan, _row: {"ok": True},
        clock=lambda: 0.0,
        sleep=lambda _: None,
        progress=progress_lines.append,
        transcript_capturer=flaky_capturer,
    )
    target = state_dir / f"handoff-{pred_id}.json"
    state_dir.mkdir(parents=True, exist_ok=True)
    svc.save(target, record)

    out = svc.finish(target, stable=0, timeout=0)
    assert out["status"] == "archived"
    assert out["transcript_capture"]["status"] == "error"
    assert "DaemonError" in out["transcript_capture"]["error"]
    assert out["transcript_capture"]["recoverable"] is True
    recovery = out["transcript_capture"]["recovery"]
    assert "ade-transcript-capture" in recovery
    import shlex
    rec_tokens = shlex.split(recovery)
    assert rec_tokens[0] == f"PASEO_HOME={paseo_home}"
    # Verify the emitted recovery command actually parses with ade-transcript-capture's real argparse CLI
    parsed = cap._build_parser().parse_args(rec_tokens[2:])
    assert parsed.cmd == "capture"
    assert parsed.store_dir == capture_dir
    assert parsed.agent_id == pred_id
    assert any("retirement is NOT blocked" in line and pred_id in line for line in progress_lines)

    out2 = svc.finish(target, stable=0, timeout=0)
    assert out2["transcript_capture"]["status"] == "captured"
    assert "recoverable" not in out2["transcript_capture"]
    assert cap.load_capture(pred_id, store_dir=capture_dir)["content"] == "post-archive recovery"


def test_capture_agent_recovers_archived_via_ws_when_mcp_returns_401(tmp_path):
    """Regression for D1.9a daemon.auth.password HTTP 401 and F1 updateCount parity:
    capture_agent succeeds via /ws localCredential fallback, reports projected row count (not raw maxSeq),
    and a subsequent fresher MCP capture with higher merged-row count is captured rather than preserved_existing."""
    sys.path.insert(0, str(ROOT / "tests"))
    from test_ade_paseo_client import FakeUnixPaseoDaemon, _sample_agent  # noqa: E402

    aid = "66b06430-a1ff-4021-b631-9ccf95079ba8"
    archived = _sample_agent(aid, title="ShizukuPlus lead", status="idle", archived_at="2026-11-29T10:55:00Z")
    archived["currentModeId"] = "full-access"
    # Merged rows with seqEnd >> len(rows) (simulates streamed delta chunks: maxSeq=240 across 3 projected rows)
    rows = [
        {"seqStart": 1, "seqEnd": 1, "item": {"type": "user_message", "text": "merge tendcf"}},
        {"seqStart": 2, "seqEnd": 180, "item": {"type": "assistant_message", "text": "working..."}},
        {"seqStart": 181, "seqEnd": 240, "item": {"type": "assistant_message", "text": "merged and verified"}},
    ]
    paseo_home = tmp_path / ".paseo"
    paseo_home.mkdir()
    (paseo_home / "local-credential").write_text("bigmac-local-cred\n")
    store = tmp_path / "captures"
    with FakeUnixPaseoDaemon(
        tmp_path / "paseo.sock",
        agents=[archived],
        timelines={aid: rows},
        require_password="daemon-password-only-for-mcp",
        require_local_cred="bigmac-local-cred",
    ) as daemon:
        client = pc.PaseoClient(url=daemon.url, paseo_home=paseo_home, env={}, timeout=5.0)
        res = cap.capture_agent(aid, client=client, store_dir=store)
        assert res["status"] == "captured"
        assert res["update_count"] == 3  # projected rows, NOT raw maxSeq 240
        loaded = cap.load_capture(aid, store_dir=store)
        assert loaded["current_mode_id"] == "full-access"
        assert "[User] merge tendcf" in loaded["content"]
        assert "merged and verified" in loaded["content"]
        assert daemon.mcp_calls == []

    # Subsequent fresher MCP capture (4 merged rows > 3) MUST update cleanly, NOT return preserved_existing
    mcp_client = FakeClient(
        activities={
            aid: {
                "agentId": aid,
                "updateCount": 4,
                "content": "Showing all 4 activities\n\n[User] merge tendcf\nworking...\nmerged and verified\nfollow-up",
                "currentModeId": "full-access",
            }
        }
    )
    res_mcp = cap.capture_agent(aid, client=mcp_client, store_dir=store)
    assert res_mcp["status"] == "captured"
    assert res_mcp["update_count"] == 4
    assert "follow-up" in cap.load_capture(aid, store_dir=store)["content"]


def test_self_session_finish_restart_after_recorded_agent_running_refreshes_capture(tmp_path):
    """R2 Finding 5: even if a process died after saving AGENT_RUNNING (with or without stale flag),
    a fresh Service restart treats the prior capture as stale and refreshes it."""
    events = []
    capture_dir = tmp_path / "captures"
    pred_id = "77777777-7777-4777-8777-777777777777"
    succ_id = "88888888-8888-4888-8888-888888888888"
    state_dir, paseo_home, _ckpt, fake_runner, record = _make_finish_fixture(tmp_path, pred_id, succ_id, events)

    # Simulate legacy/crashed record: prior capture succeeded, AGENT_RUNNING refusal persisted, no stale flag
    record["transcript_capture"] = {
        "status": "captured",
        "path": str(capture_dir / f"{pred_id}.json"),
        "update_count": 5,
        "content_bytes": 10,
        "content_sha256": "0" * 64,
    }
    record["native_error"] = {
        "op": "agent archive",
        "code": "AGENT_RUNNING",
        "rc": 1,
        "stderr_tail": "",
        "message": "agent is running",
    }

    def fresh_capturer(agent_id):
        events.append(("capture_refresh", agent_id))
        return cap.capture_agent(
            agent_id,
            client=FakeClient(
                activities={agent_id: {"agentId": agent_id, "updateCount": 25, "content": "post-restart capture"}}
            ),
            store_dir=capture_dir,
        )

    svc = ss.Service(
        state_dir,
        paseo_home,
        env={"PASEO_AGENT_ID": succ_id, "ADE_TRANSCRIPT_CAPTURE_DIR": str(capture_dir)},
        runner=fake_runner,
        verifier=lambda _plan, _row: {"ok": True},
        clock=lambda: 0.0,
        sleep=lambda _: None,
        transcript_capturer=fresh_capturer,
    )
    target = state_dir / f"handoff-{pred_id}.json"
    state_dir.mkdir(parents=True, exist_ok=True)
    svc.save(target, record)

    out = svc.finish(target, stable=0, timeout=0)
    assert out["status"] == "archived"
    assert ("capture_refresh", pred_id) in events
    assert out["transcript_capture"]["update_count"] == 25
    assert cap.load_capture(pred_id, store_dir=capture_dir)["content"] == "post-restart capture"
