"""Fault-injection tests for Phase 2D single-epoch CAS lead authority & fenced cross-host handoff."""
from __future__ import annotations

import copy
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_claims  # noqa: E402
import ade_fleet_config as afc  # noqa: E402
import ade_fleet_leads as afl  # noqa: E402


class _MockLeadStore:
    """In-memory atomic NATS CAS store for deterministic Phase 2D fault injection."""

    def __init__(self) -> None:
        self.seq = 0
        self.records: dict[str, tuple[int, dict[str, Any]]] = {}

    def get_lead(self, repo: str) -> tuple[int, dict[str, Any] | None, str | None]:
        cur = self.records.get(repo)
        if cur is None:
            return 0, None, None
        return cur[0], copy.deepcopy(cur[1]), None

    def cas_lead(self, repo: str, expected_seq: int, record: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        cur = self.records.get(repo)
        cur_seq = cur[0] if cur is not None else 0
        if expected_seq != cur_seq:
            raise afl.FleetLeadConflictError(f"CAS mismatch: expected {expected_seq}, got {cur_seq}")
        self.seq += 1
        self.records[repo] = (self.seq, copy.deepcopy(record))
        return self.seq, copy.deepcopy(record)

    def list_leads(self) -> tuple[list[dict[str, Any]], str | None]:
        return [copy.deepcopy(v[1]) for v in self.records.values()], None


def _init_git_repo_with_remote(tmp_path: Path) -> Path:
    remote = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)
    repo = tmp_path / "demo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q", "-b", "main"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", str(remote)], check=True)
    (repo / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
    subprocess.run(["git", "-C", str(repo), "push", "-q", "-u", "origin", "main"], check=True)
    return repo


def test_phase2d_gate1_and_gate2_concurrent_ensure_and_standby_crash_recovery() -> None:
    """Gates 1 & 2 (§XII.E.2 & §XII.F): concurrent ensure spawns 1 lead; creator crash between standby spawn & commit orphans standby cleanly."""
    store = _MockLeadStore()
    t0 = 1_700_000_000_000
    a1 = "11111111-1111-4111-8111-111111111111"
    a2 = "22222222-2222-4222-8222-222222222222"

    # 1. Bigmac begins creation (epoch 1, state=creating, fence=t0+90s).
    r1 = afl.begin_lead_create(
        store, "demo", attempt_id="att-bigmac", target_host="vps-hub", target_server_id="srv_VPS",
        inspect_owner_fn=lambda _o: "absent", now_ms=t0,
    )
    assert r1["status"] == "creating" and r1["epoch"] == 1

    # 2. Concurrent ensure from vps-hub before fence_deadline_ms observes `in_progress` — NEVER spawns 2nd lead!
    r_conc = afl.begin_lead_create(
        store, "demo", attempt_id="att-vps", target_host="mac", target_server_id="srv_MAC",
        inspect_owner_fn=lambda _o: "absent", now_ms=t0 + 30_000,
    )
    assert r_conc["status"] == "in_progress" and r_conc["epoch"] == 1

    # 3. Simulated creator crash after spawning standby candidate `a1` (ade.creating_attempt=att-bigmac) BEFORE commit CAS!
    #    Before deadline: a1 is NOT yet an orphan; once deadline elapses (t0+90s), a1 IS flagged as orphan!
    _, cur_rec, _ = store.get_lead("demo")
    assert afl.is_orphaned_standby_candidate({"ade.creating_attempt": "att-bigmac"}, a1, cur_rec, now_ms=t0 + 45_000) is False
    assert afl.is_orphaned_standby_candidate({"ade.creating_attempt": "att-bigmac"}, a1, cur_rec, now_ms=t0 + 91_000) is True

    # 3b. Late creator cannot commit after fence_deadline_ms EVEN IF sequence did not change (prevents orphan-cleanup race)!
    late_before_takeover = afl.commit_lead_create(
        store, "demo", expected_seq=r1["seq"], epoch=1, attempt_id="att-bigmac",
        host="vps-hub", server_id="srv_VPS", agent_id=a1, now_ms=t0 + 91_000,
    )
    assert late_before_takeover["status"] == "aborted_orphan"
    assert late_before_takeover.get("reason") == "fence_expired"
    seq_after_late, rec_after_late, _ = store.get_lead("demo")
    assert seq_after_late == r1["seq"] and rec_after_late is not None and rec_after_late["state"] == "creating"

    # 4. After fence expires, vps-hub recovers cleanly at epoch 2 and commits `a2`!
    r2 = afl.begin_lead_create(
        store, "demo", attempt_id="att-vps-2", target_host="vps-hub", target_server_id="srv_VPS",
        inspect_owner_fn=lambda _o: "absent", now_ms=t0 + 95_000,
    )
    assert r2["status"] == "creating" and r2["epoch"] == 2
    c2 = afl.commit_lead_create(
        store, "demo", expected_seq=r2["seq"], epoch=2, attempt_id="att-vps-2",
        host="vps-hub", server_id="srv_VPS", agent_id=a2, now_ms=t0 + 96_000,
    )
    assert c2["status"] == "active"

    # 5. Late bigmac creator wakes up and tries to commit `a1` -> `aborted_orphan`, AND `a1` is detected as orphan!
    late = afl.commit_lead_create(
        store, "demo", expected_seq=r1["seq"], epoch=1, attempt_id="att-bigmac",
        host="vps-hub", server_id="srv_VPS", agent_id=a1, now_ms=t0 + 97_000,
    )
    assert late["status"] == "aborted_orphan"
    _, active_rec, _ = store.get_lead("demo")
    assert afl.is_orphaned_standby_candidate({"ade.creating_attempt": "att-bigmac"}, a1, active_rec, now_ms=t0 + 96_000) is True
    assert afl.is_orphaned_standby_candidate({"ade.creating_attempt": "att-vps-2"}, a2, active_rec, now_ms=t0 + 96_000) is False

    # 6. Network partition on active owner server fails closed (`owner_unreachable`, NEVER spawns duplicate)!
    r_part = afl.begin_lead_create(
        store, "demo", attempt_id="att-part", target_host="mac", target_server_id="srv_MAC",
        inspect_owner_fn=lambda _o: "unreachable", now_ms=t0 + 100_000,
    )
    assert r_part["status"] == "owner_unreachable"


def test_phase2d_gate3_handoff_transfer_fence_rollback_and_redirect() -> None:
    """Gate 3 & 5 (§XII.E.3): mid-handoff defer_transferring, deadline rollback fences late successor, successful accept redirects."""
    store = _MockLeadStore()
    t0 = 1_700_000_000_000
    pred_id = "11111111-1111-4111-8111-111111111111"
    succ_a = "22222222-2222-4222-8222-222222222222"
    succ_b = "33333333-3333-4333-8333-333333333333"

    # Seed active lead on bigmac at epoch 1.
    store.cas_lead("demo", 0, {
        "repo": "demo", "epoch": 1, "state": "active",
        "owner": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": pred_id},
        "candidate": None, "predecessor": None,
    })

    # Step 1: Begin transfer to vps-hub -> state=transferring, guard defers sends to pred_id!
    x1 = afl.begin_lead_transfer(
        store, "demo", predecessor_agent_id=pred_id, target_host="vps-hub", target_server_id="srv_VPS",
        attempt_id="xfer-1", now_ms=t0,
    )
    assert x1["status"] == "transferring"
    leads_now, _ = store.list_leads()
    fence = afl.lookup_lead_send_fence(pred_id, leads_now, now_ms=t0 + 10_000)
    assert fence is not None and fence["action"] == "defer_transferring"

    # Rollback refused before fence_deadline_ms (t0+120s)!
    rb_early = afl.rollback_lead_transfer(store, "demo", predecessor_agent_id=pred_id, now_ms=t0 + 60_000)
    assert rb_early["status"] == "fence_not_expired"

    # Simulated NATS drop -> deadline elapses -> P rolls back bumping epoch 1 -> 2, permanently fencing late succ_a!
    rb = afl.rollback_lead_transfer(store, "demo", predecessor_agent_id=pred_id, abandoned_agent_id=succ_a, now_ms=t0 + 125_000)
    assert rb["status"] == "rolled_back" and rb["epoch"] == 2
    late_accept = afl.accept_lead_transfer(
        store, "demo", expected_seq=x1["seq"], expected_epoch=1, attempt_id="xfer-1",
        successor_host="vps-hub", successor_server_id="srv_VPS", successor_agent_id=succ_a, now_ms=t0 + 126_000,
    )
    assert late_accept["status"] == "aborted_fenced"

    # Second clean handoff -> succ_b accepts atomically at epoch 3 -> guard redirects pred_id -> (srv_VPS, succ_b)!
    x2 = afl.begin_lead_transfer(
        store, "demo", predecessor_agent_id=pred_id, target_host="vps-hub", target_server_id="srv_VPS",
        attempt_id="xfer-2", now_ms=t0 + 200_000,
    )
    assert x2["status"] == "transferring" and x2["epoch"] == 2
    acc = afl.accept_lead_transfer(
        store, "demo", expected_seq=x2["seq"], expected_epoch=2, attempt_id="xfer-2",
        successor_host="vps-hub", successor_server_id="srv_VPS", successor_agent_id=succ_b, now_ms=t0 + 205_000,
    )
    assert acc["status"] == "accepted" and acc["epoch"] == 3
    leads_after, _ = store.list_leads()
    redir = afl.lookup_lead_send_fence(pred_id, leads_after, now_ms=t0 + 206_000)
    assert redir == {
        "action": "redirect",
        "repo": "demo",
        "epoch": 3,
        "target_agent_id": succ_b,
        "target_server_id": "srv_VPS",
        "target_host": "vps-hub",
    }


def test_begin_lead_create_reconciles_expired_transfer_predecessor() -> None:
    """Expired `transferring` records reconcile predecessor: fail closed on unreachable, roll back if live, preserve lineage if absent."""
    t0 = 1_700_000_000_000
    pred_id = "11111111-1111-4111-8111-111111111111"
    pred_owner = {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": pred_id}

    def _seed_expired_transfer() -> _MockLeadStore:
        s = _MockLeadStore()
        s.cas_lead("demo", 0, {
            "repo": "demo", "epoch": 4, "state": "transferring",
            "owner": pred_owner,
            "candidate": {"host": "vps-hub", "server_id": "srv_VPS", "agent_id": None, "attempt_id": "xf-4", "fence_deadline_ms": t0 + 120_000},
            "predecessor": None,
        })
        return s

    # 1. Unreachable predecessor -> fail closed (`owner_unreachable`), never spawn duplicate!
    s_unreach = _seed_expired_transfer()
    r_unreach = afl.begin_lead_create(
        s_unreach, "demo", attempt_id="att-new", target_host="mac", target_server_id="srv_MAC",
        inspect_owner_fn=lambda _o: "unreachable", now_ms=t0 + 130_000,
    )
    assert r_unreach["status"] == "owner_unreachable" and r_unreach["owner"] == pred_owner

    # 2. Live predecessor -> fenced rollback CAS bumping epoch 4 -> 5, retaining pred_owner!
    s_live = _seed_expired_transfer()
    r_live = afl.begin_lead_create(
        s_live, "demo", attempt_id="att-new", target_host="mac", target_server_id="srv_MAC",
        inspect_owner_fn=lambda _o: "live", now_ms=t0 + 130_000,
    )
    assert r_live["status"] == "rolled_back" and r_live["epoch"] == 5 and r_live["owner"] == pred_owner
    _, rec_live, _ = s_live.get_lead("demo")
    assert rec_live is not None and rec_live["state"] == "active" and rec_live["owner"] == pred_owner

    # 3. Absent predecessor -> transitions to creating(epoch=5) while preserving `predecessor = pred_owner`!
    s_absent = _seed_expired_transfer()
    r_absent = afl.begin_lead_create(
        s_absent, "demo", attempt_id="att-new", target_host="mac", target_server_id="srv_MAC",
        inspect_owner_fn=lambda _o: "absent", now_ms=t0 + 130_000,
    )
    assert r_absent["status"] == "creating" and r_absent["epoch"] == 5
    assert r_absent["record"]["predecessor"] == pred_owner


def test_phase2d_gate4_and_gate6_preflight_blocks_dirty_stash_claims_workers_and_local_pin(tmp_path: Path) -> None:
    """Gate 4 & 6 (§XII.E.1 & §XII.E.3): unlabeled chat, lead_host=local, stash, local claim, in-flight worker all force local handoff."""
    repo = _init_git_repo_with_remote(tmp_path)
    lead_id = "11111111-1111-4111-8111-111111111111"
    claims_dir = tmp_path / "claims"
    reports_dir = tmp_path / "reports"
    claims_dir.mkdir()
    (reports_dir / lead_id).mkdir(parents=True)

    # 1. Clean repo + headless opt-in -> OK!
    ok = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=reports_dir, labels={"ade.lead_mode": "headless"}
    )
    assert ok["ok"] is True and ok["blockers"] == []

    # 2. Unlabeled human chat -> blocked!
    unlab = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=reports_dir, labels={}
    )
    assert unlab["ok"] is False and "lead_not_headless_opt_in" in unlab["blockers"]

    # 3. .ade/fleet.toml `lead_host = "local"` pins hardware-bound repo locally (and rejects invalid values)!
    (repo / ".ade").mkdir()
    (repo / ".ade" / "fleet.toml").write_text('schema = 1\nlead_host = "local"\n', encoding="utf-8")
    assert afc.load_repo_fleet_config(repo)["lead_host"] == "local"
    pinned = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=reports_dir, labels={"ade.lead_mode": "headless"}
    )
    assert pinned["ok"] is False and "repo_pinned_local" in pinned["blockers"]
    (repo / ".ade" / "fleet.toml").write_text('schema = 1\nlead_host = "bogus"\n', encoding="utf-8")
    with pytest.raises(afc.FleetConfigError, match="lead_host"):
        afc.load_repo_fleet_config(repo)
    (repo / ".ade" / "fleet.toml").unlink()
    (repo / ".ade").rmdir()

    # 4. Non-empty git stash -> blocked!
    (repo / "README.md").write_text("stashed\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "stash", "push", "-q", "-m", "wip"], check=True)
    stashed = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=reports_dir, labels={"ade.lead_mode": "headless"}
    )
    assert stashed["ok"] is False and "non_empty_stash" in stashed["blockers"]
    subprocess.run(["git", "-C", str(repo), "stash", "clear"], check=True)

    # 5. Active local claim created via authoritative ade_claims.make_claim() (`owner.agent == lead_id`, no `lead`) -> blocked!
    #    Also verifies `ADE_STATE_DIR` discovery when `claims_dir=None`, and that expired/released claims do NOT block.
    real_claim = ade_claims.make_claim(
        id="demo-wt",
        path=str(repo),
        repo_origin="",
        branch="main",
        base_sha="0" * 40,
        owner_agent=lead_id,
    )
    cfile = claims_dir / "demo-wt.json"
    cfile.write_text(json.dumps(real_claim), encoding="utf-8")
    claimed = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=reports_dir, labels={"ade.lead_mode": "headless"}
    )
    assert claimed["ok"] is False and "active_local_claim:demo-wt" in claimed["blockers"]

    # Check ADE_STATE_DIR auto-discovery when claims_dir is omitted.
    state_env_dir = tmp_path / "ade-state"
    (state_env_dir / "claims").mkdir(parents=True)
    (state_env_dir / "claims" / "demo-env.json").write_text(
        json.dumps({**real_claim, "id": "demo-env"}), encoding="utf-8"
    )
    old_state_env = os.environ.get("ADE_STATE_DIR")
    os.environ["ADE_STATE_DIR"] = str(state_env_dir)
    try:
        claimed_env = afl.check_cross_host_handoff_preflight(
            repo, lead_id=lead_id, reports_dir=reports_dir, labels={"ade.lead_mode": "headless"}
        )
        assert claimed_env["ok"] is False and "active_local_claim:demo-env" in claimed_env["blockers"]
    finally:
        if old_state_env is None:
            os.environ.pop("ADE_STATE_DIR", None)
        else:
            os.environ["ADE_STATE_DIR"] = old_state_env

    # Expired claim does NOT block.
    expired_claim = {**real_claim, "expires_at": "2020-01-01T00:00:00Z"}
    cfile.write_text(json.dumps(expired_claim), encoding="utf-8")
    not_blocked = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=reports_dir, labels={"ade.lead_mode": "headless"}
    )
    assert not_blocked["ok"] is True
    cfile.unlink()

    # 6. In-flight worker (`STATUS: working`) or unacked `.done` -> blocked!
    rep = reports_dir / lead_id / "s1-report.md"
    rep.write_text("STATUS: working\n", encoding="utf-8")
    inflight = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=reports_dir, labels={"ade.lead_mode": "headless"}
    )
    assert inflight["ok"] is False and any(b.startswith("in_flight_worker:") for b in inflight["blockers"])
    rep.write_text("STATUS: done\n", encoding="utf-8")
    done = reports_dir / lead_id / "s1-report.md.done"
    done.write_text("DONE\n", encoding="utf-8")
    unacked = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=reports_dir, labels={"ade.lead_mode": "headless"}
    )
    assert unacked["ok"] is False and any(b.startswith("unacked_worker_done:") for b in unacked["blockers"])
    (reports_dir / lead_id / "s1-report.md.done.ack").write_text("ack\n", encoding="utf-8")
    clean_again = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=reports_dir, labels={"ade.lead_mode": "headless"}
    )
    assert clean_again["ok"] is True


def test_coord_fleet_lead_client_over_unix_coord_sock() -> None:
    """Verify CoordFleetLeadClient get_lead / cas_lead / list_leads over a real Unix coord.sock."""
    stored: dict[str, tuple[int, dict[str, Any]]] = {}
    seq_box = [0]
    with tempfile.TemporaryDirectory(prefix="lead-", dir="/tmp") as sdir:
        os.chmod(sdir, 0o700)
        sock_path = Path(sdir) / "coord.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(8)
        stop = threading.Event()

        def _serve() -> None:
            srv.settimeout(0.1)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    conn.settimeout(2.0)
                    buf = b""
                    while b"\n" not in buf:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        buf += chunk
                    raw = buf.split(b"\n", 1)[0].decode("utf-8").strip()
                    if not raw:
                        continue
                    req = json.loads(raw)
                    cmd = req.get("command")
                    inp = req.get("input") or {}
                    if cmd == "fleet lead get":
                        cur = stored.get(inp["repo"])
                        resp = {"ok": True, "result": {"repo": inp["repo"], "seq": cur[0] if cur else 0, "record": cur[1] if cur else None}}
                    elif cmd == "fleet lead cas":
                        cur = stored.get(inp["repo"])
                        cur_seq = cur[0] if cur else 0
                        if inp["expected_seq"] != cur_seq:
                            resp = {"ok": False, "error": {"code": "CAS_CONFLICT"}}
                        else:
                            seq_box[0] += 1
                            stored[inp["repo"]] = (seq_box[0], inp["record"])
                            resp = {"ok": True, "result": {"repo": inp["repo"], "seq": seq_box[0], "record": inp["record"]}}
                    elif cmd == "fleet lead list":
                        resp = {"ok": True, "result": {"leads": [{"repo": k, "seq": v[0], "record": v[1]} for k, v in stored.items()]}}
                    else:
                        resp = {"ok": False, "error": {"code": "UNKNOWN"}}
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            srv.close()

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        try:
            client = afl.CoordFleetLeadClient(sock_path=sock_path, timeout_s=2.0)
            s0, r0, e0 = client.get_lead("demo")
            assert (s0, r0, e0) == (0, None, None)
            rec = {"repo": "demo", "epoch": 1, "state": "active", "owner": {"host": "vps-hub", "server_id": "srv_VPS", "agent_id": "11111111-1111-4111-8111-111111111111"}, "candidate": None, "predecessor": None}
            s1, c1 = client.cas_lead("demo", 0, rec)
            assert s1 == 1 and c1 == rec
            with pytest.raises(afl.FleetLeadConflictError):
                client.cas_lead("demo", 0, rec)
            listed, err = client.list_leads()
            assert err is None and listed == [rec]
        finally:
            stop.set()
            t.join(timeout=2)


def test_coderabbit_hardening_invariants(tmp_path: Path) -> None:
    """Regression coverage for CodeRabbit review findings on PR #1436."""
    repo = _init_git_repo_with_remote(tmp_path)
    lead_id = "11111111-1111-4111-8111-111111111111"
    succ_id = "22222222-2222-4222-8222-222222222222"

    # 1. `repo_lead_host="auto"` must NOT override `.ade/fleet.toml` `lead_host = "local"`.
    (repo / ".ade").mkdir()
    (repo / ".ade" / "fleet.toml").write_text('schema = 1\nlead_host = "local"\n', encoding="utf-8")
    ok_pin, why_pin = afl.is_headless_lead_eligible({"ade.lead_mode": "headless"}, repo_dir=repo, repo_lead_host="auto")
    assert ok_pin is False and why_pin == "repo_pinned_local"
    (repo / ".ade" / "fleet.toml").unlink()
    (repo / ".ade").rmdir()

    # 2. Transferring owner carrying `ade.creating_attempt` is NOT flagged as an orphan standby candidate.
    xfer_rec = {
        "repo": "demo", "epoch": 2, "state": "transferring",
        "owner": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": lead_id},
        "candidate": {"host": "vps-hub", "server_id": "srv_VPS", "attempt_id": "xf-2", "fence_deadline_ms": 1_700_000_200_000},
        "predecessor": None,
    }
    assert afl.is_orphaned_standby_candidate({"ade.creating_attempt": "att-orig"}, lead_id, xfer_rec, now_ms=1_700_000_050_000) is False
    assert afl.is_orphaned_standby_candidate({"ade.creating_attempt": "att-other"}, succ_id, xfer_rec, now_ms=1_700_000_050_000) is True

    # 3. `accept_lead_transfer` rejects mismatched successor host/server_id even when seq/epoch/attempt match.
    store = _MockLeadStore()
    t0 = 1_700_000_000_000
    s1, _ = store.cas_lead("demo", 0, {
        "repo": "demo", "epoch": 1, "state": "transferring",
        "owner": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": lead_id},
        "candidate": {"host": "mac", "server_id": "srv_MAC", "attempt_id": "xf-1", "fence_deadline_ms": t0 + 120_000},
        "predecessor": None,
    })
    bad_host = afl.accept_lead_transfer(
        store, "demo", expected_seq=s1, expected_epoch=1, attempt_id="xf-1",
        successor_host="vps-hub", successor_server_id="srv_VPS", successor_agent_id=succ_id, now_ms=t0 + 5_000,
    )
    assert bad_host["status"] == "aborted_fenced"

    # 4. Detached HEAD local-only commit blocks cross-host handoff preflight.
    subprocess.run(["git", "-C", str(repo), "checkout", "-q", "--detach", "HEAD"], check=True)
    (repo / "README.md").write_text("detached local commit\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-am", "detached"], check=True)
    claims_dir = tmp_path / "c_empty"
    reports_dir = tmp_path / "r_empty"
    claims_dir.mkdir()
    reports_dir.mkdir()
    det = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=reports_dir, labels={"ade.lead_mode": "headless"}
    )
    assert det["ok"] is False and "unpushed_local_commits" in det["blockers"]

    # 5. Unprovisioned `provisioned: false` response returns distinct error instead of empty success.
    class _UnprovClient:
        def _call(self, cmd: str, _body: dict[str, Any]):
            if cmd == "fleet lead get":
                return {"provisioned": False, "repo": "demo", "seq": 0, "record": None}, None
            return {"provisioned": False, "leads": []}, None

    uc = afl.CoordFleetLeadClient(coord_client=_UnprovClient())  # type: ignore[arg-type]
    assert uc.get_lead("demo") == (0, None, "fleet_leads_not_provisioned")
    assert uc.list_leads() == (None, "fleet_leads_not_provisioned")

    # 6. Pre-Phase-2D daemon returning INVALID without `fleet_leads_v1` degrades to `fleet_leads_not_provisioned`,
    # whereas an upgraded daemon advertising `fleet_leads_v1` fails closed with `coord_error:INVALID`.
    class _LegacyInvalidClient:
        def _call(self, cmd: str, _body: dict[str, Any]):
            if cmd == "daemon stats":
                return {"running": True, "connected": True, "release_id": "ff308c6ed7d6"}, None
            return None, "coord_error:INVALID"

    class _CapableInvalidClient:
        def _call(self, cmd: str, _body: dict[str, Any]):
            if cmd == "daemon stats":
                return {"running": True, "connected": True, "capabilities": ["fleet_leads_v1"]}, None
            return None, "coord_error:INVALID"

    lc = afl.CoordFleetLeadClient(coord_client=_LegacyInvalidClient())  # type: ignore[arg-type]
    assert lc.get_lead("demo") == (0, None, "fleet_leads_not_provisioned")
    assert lc.list_leads() == (None, "fleet_leads_not_provisioned")
    cc = afl.CoordFleetLeadClient(coord_client=_CapableInvalidClient())  # type: ignore[arg-type]
    assert cc.get_lead("demo") == (0, None, "coord_error:INVALID")
    assert cc.list_leads() == (None, "coord_error:INVALID")


def test_git_out_fails_closed_on_errors_and_bad_inputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """_git_out rejects NUL/non-str inputs and catches timeout, OSError, and non-int return codes."""
    assert afl._git_out(tmp_path / "bad\x00dir", ["status"]) == (1, "")
    assert afl._git_out(tmp_path, ["status", "bad\x00arg"]) == (1, "")
    assert afl._git_out(tmp_path, [123]) == (1, "")  # type: ignore[list-item]
    assert afl._git_out(b"bytes-path", ["status"]) == (1, "")  # type: ignore[arg-type]

    def _timeout(*_a: Any, **_kw: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd=["git"], timeout=15)

    monkeypatch.setattr(subprocess, "run", _timeout)
    assert afl._git_out(tmp_path, ["status"]) == (1, "")

    def _oserr(*_a: Any, **_kw: Any) -> Any:
        raise OSError("git missing")

    monkeypatch.setattr(subprocess, "run", _oserr)
    assert afl._git_out(tmp_path, ["status"]) == (1, "")

    class _BadResult:
        def __init__(self, rc: Any, stdout: Any) -> None:
            self.returncode = rc
            self.stdout = stdout

    for bad_rc in (True, False, "0", None):
        monkeypatch.setattr(subprocess, "run", lambda *_a, _rc=bad_rc, **_kw: _BadResult(_rc, "ok"))
        assert afl._git_out(tmp_path, ["status"]) == (1, "")

    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: _BadResult(0, b"bytes"))
    assert afl._git_out(tmp_path, ["status"]) == (0, "")

    # Preflight records git_*_failed blockers when git subprocess fails.
    seen_kwargs: list[dict[str, Any]] = []

    def _capture_timeout(*_a: Any, **kw: Any) -> Any:
        seen_kwargs.append(kw)
        raise subprocess.TimeoutExpired(cmd=["git"], timeout=15)

    monkeypatch.setattr(subprocess, "run", _capture_timeout)
    res = afl.check_cross_host_handoff_preflight(
        tmp_path,
        lead_id="11111111-1111-4111-8111-111111111111",
        claims_dir=tmp_path / "no-claims",
        reports_dir=tmp_path / "no-reports",
        labels={"ade.lead_mode": "headless"},
    )
    assert res["ok"] is False
    assert "git_status_failed" in res["blockers"]
    assert "git_stash_check_failed" in res["blockers"]
    assert "git_submodule_check_failed" in res["blockers"]
    assert "git_unpushed_check_failed" in res["blockers"]
    assert seen_kwargs and seen_kwargs[0]["stdin"] is subprocess.DEVNULL
    assert seen_kwargs[0]["encoding"] == "utf-8"
    assert seen_kwargs[0]["errors"] == "replace"
    assert seen_kwargs[0]["check"] is False


def test_preflight_claims_safe_io_and_strict_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """claims_dir rejects symlinks, FIFOs, oversized files, non-finite JSON, 1e999, dup keys, and RecursionError."""
    repo = _init_git_repo_with_remote(tmp_path)
    lead_id = "11111111-1111-4111-8111-111111111111"
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()

    def _run_case(name: str, setup: Any) -> dict[str, Any]:
        cdir = tmp_path / f"claims-{name}"
        cdir.mkdir()
        setup(cdir)
        return afl.check_cross_host_handoff_preflight(
            repo, lead_id=lead_id, claims_dir=cdir, reports_dir=reports_dir, labels={"ade.lead_mode": "headless"}
        )

    target = tmp_path / "outside.json"
    target.write_text("{}", encoding="utf-8")
    r_sym = _run_case("sym", lambda d: (d / "sym.json").symlink_to(target))
    assert r_sym["ok"] is False and "claims_unreadable:sym.json" in r_sym["blockers"]

    r_fifo = _run_case("fifo", lambda d: os.mkfifo(d / "pipe.json"))
    assert r_fifo["ok"] is False and "claims_unreadable:pipe.json" in r_fifo["blockers"]

    r_big = _run_case("big", lambda d: (d / "big.json").write_bytes(b" " * (afl.MAX_CLAIM_BYTES + 1)))
    assert r_big["ok"] is False and "claims_unreadable:big.json" in r_big["blockers"]

    for label, payload in (
        ("nan", '{"x": NaN}'),
        ("inf", '{"x": Infinity}'),
        ("ninf", '{"x": -Infinity}'),
        ("overflow", '{"x": 1e999}'),
        ("dup", '{"x": 1, "x": 2}'),
        ("list", '[]'),
    ):
        r_bad = _run_case(label, lambda d, p=payload, n=label: (d / f"{n}.json").write_text(p, encoding="utf-8"))
        assert r_bad["ok"] is False and f"claims_unreadable:{label}.json" in r_bad["blockers"]

    cdir_rec = tmp_path / "claims-rec"
    cdir_rec.mkdir()
    (cdir_rec / "deep.json").write_text("{}", encoding="utf-8")
    real_loads = json.loads

    def _recurse(*_a: Any, **_kw: Any) -> Any:
        raise RecursionError("max depth")

    monkeypatch.setattr(json, "loads", _recurse)
    r_rec = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=cdir_rec, reports_dir=reports_dir, labels={"ade.lead_mode": "headless"}
    )
    monkeypatch.setattr(json, "loads", real_loads)
    assert r_rec["ok"] is False and "claims_unreadable:deep.json" in r_rec["blockers"]

    # Unhashable `lead` field in claim JSON does not crash owner matching.
    r_unhash = _run_case(
        "unhash",
        lambda d: (d / "u.json").write_text(json.dumps({"state": "active", "lead": ["bad"]}), encoding="utf-8"),
    )
    assert r_unhash["ok"] is True


def test_preflight_reports_safe_io_ack_lstat_and_safe_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """reports_dir rejects symlinks/FIFOs, checks .ack via lstat regular file, guards glob, and never falls back to pwd."""
    repo = _init_git_repo_with_remote(tmp_path)
    lead_id = "11111111-1111-4111-8111-111111111111"
    claims_dir = tmp_path / "claims"
    claims_dir.mkdir()

    # FIFO report fails closed without blocking.
    r_fifo_base = tmp_path / "rep-fifo"
    (r_fifo_base / lead_id).mkdir(parents=True)
    os.mkfifo(r_fifo_base / lead_id / "w1.md")
    res_fifo = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=r_fifo_base, labels={"ade.lead_mode": "headless"}
    )
    assert res_fifo["ok"] is False and "reports_unreadable:w1.md" in res_fifo["blockers"]

    # Symlink report fails closed.
    r_sym_base = tmp_path / "rep-sym"
    (r_sym_base / lead_id).mkdir(parents=True)
    ext = tmp_path / "ext.md"
    ext.write_text("STATUS: done\n", encoding="utf-8")
    (r_sym_base / lead_id / "w2.md").symlink_to(ext)
    res_sym = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=r_sym_base, labels={"ade.lead_mode": "headless"}
    )
    assert res_sym["ok"] is False and "reports_unreadable:w2.md" in res_sym["blockers"]

    # Dangling or non-regular .ack symlink does not satisfy .done acknowledgement.
    r_ack_base = tmp_path / "rep-ack"
    (r_ack_base / lead_id).mkdir(parents=True)
    (r_ack_base / lead_id / "w3.done").write_text("DONE\n", encoding="utf-8")
    (r_ack_base / lead_id / "w3.done.ack").symlink_to(tmp_path / "missing-target")
    res_ack = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=r_ack_base, labels={"ade.lead_mode": "headless"}
    )
    assert res_ack["ok"] is False and "unacked_worker_done:w3.done" in res_ack["blockers"]

    # Oversized report (>4096 bytes) is read boundedly without failing as unreadable.
    r_big_base = tmp_path / "rep-big"
    (r_big_base / lead_id).mkdir(parents=True)
    (r_big_base / lead_id / "w4.md").write_text("STATUS: working\n" + ("x" * 10_000), encoding="utf-8")
    res_big = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=r_big_base, labels={"ade.lead_mode": "headless"}
    )
    assert res_big["ok"] is False and "in_flight_worker:w4.md" in res_big["blockers"]

    # OSError from lead_rdir.glob fails closed with reports_unreadable.
    r_glob_base = tmp_path / "rep-glob"
    (r_glob_base / lead_id).mkdir(parents=True)
    real_glob = Path.glob

    def _boom_glob(self: Path, pattern: str) -> Any:
        if self == r_glob_base / lead_id:
            raise OSError("permission denied")
        return real_glob(self, pattern)

    monkeypatch.setattr(Path, "glob", _boom_glob)
    res_glob = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=r_glob_base, labels={"ade.lead_mode": "headless"}
    )
    monkeypatch.setattr(Path, "glob", real_glob)
    assert res_glob["ok"] is False and "reports_unreadable" in res_glob["blockers"]

    # Invalid HOME with reports_dir=None fails closed without calling Path.home().
    def _no_path_home() -> Path:
        raise AssertionError("Path.home() must not be called")

    monkeypatch.setattr(Path, "home", _no_path_home)
    for bad_home in (None, "", "   ", " /abs", "/abs ", "rel/path", "/bad\nhome", "/bad\u202ehome"):
        if bad_home is None:
            monkeypatch.delenv("HOME", raising=False)
        else:
            monkeypatch.setenv("HOME", bad_home)
        res_home = afl.check_cross_host_handoff_preflight(
            repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=None, labels={"ade.lead_mode": "headless"}
        )
        assert res_home["ok"] is False and "reports_unreadable" in res_home["blockers"]
    monkeypatch.setattr(afl.os, "environ", {"HOME": "/bad\x00home"})
    res_nul_home = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=None, labels={"ade.lead_mode": "headless"}
    )
    assert res_nul_home["ok"] is False and "reports_unreadable" in res_nul_home["blockers"]


def test_preflight_lead_id_and_submodule_path_traversal_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Invalid lead_id fails closed without touching filesystem; escaping submodule path fails closed."""
    def _no_is_dir(self: Path) -> bool:
        raise AssertionError("filesystem must not be touched for invalid lead_id")

    monkeypatch.setattr(Path, "is_dir", _no_is_dir)
    for bad_id in ("../other", "a/b", "a\\b", ".", "..", "a.b", "", " lead ", "a\x00b", "a\u202eb", 42):
        res = afl.check_cross_host_handoff_preflight(
            tmp_path / "nonexistent", lead_id=bad_id, labels={"ade.lead_mode": "headless"}  # type: ignore[arg-type]
        )
        assert res == {"ok": False, "blockers": ["invalid_lead_id"]}
    monkeypatch.undo()

    repo = _init_git_repo_with_remote(tmp_path)
    outside = tmp_path / "outside-sub"
    outside.mkdir()
    (repo / "link-sub").symlink_to(outside)
    claims_dir = tmp_path / "c-sub"
    reports_dir = tmp_path / "r-sub"
    claims_dir.mkdir()
    reports_dir.mkdir()
    real_git_out = afl._git_out

    for bad_sub in ("../outside-sub", str(outside), "link-sub", "sub\x00evil", "."):
        def _fake_git(rdir: Path | str, args: list[str], _sub: str = bad_sub) -> tuple[int, str]:
            if args == ["submodule", "status", "--recursive"]:
                return 0, f" {'0' * 40} {_sub}\n"
            return real_git_out(rdir, args)

        monkeypatch.setattr(afl, "_git_out", _fake_git)
        res = afl.check_cross_host_handoff_preflight(
            repo,
            lead_id="11111111-1111-4111-8111-111111111111",
            claims_dir=claims_dir,
            reports_dir=reports_dir,
            labels={"ade.lead_mode": "headless"},
        )
        assert res["ok"] is False and "dirty_or_unpushed_submodule" in res["blockers"]


def test_cas_lead_strict_validation_and_malformed_epoch_or_fence() -> None:
    """cas_lead rejects bool/negative seq and non-dict records; malformed epoch/fence_deadline_ms fail closed."""
    class _FakeCoord:
        def __init__(self, resp: dict[str, Any]) -> None:
            self.resp = resp

        def _call(self, _cmd: str, _body: dict[str, Any]) -> tuple[dict[str, Any], None]:
            return self.resp, None

    rec = {"repo": "demo", "epoch": 1, "state": "active"}
    client_ok = afl.CoordFleetLeadClient(coord_client=_FakeCoord({"seq": 2, "record": {}}))  # type: ignore[arg-type]
    assert client_ok.cas_lead("demo", 1, rec) == (2, {})
    client_none = afl.CoordFleetLeadClient(coord_client=_FakeCoord({"seq": 2, "record": None}))  # type: ignore[arg-type]
    assert client_none.cas_lead("demo", 1, rec) == (2, rec)

    for bad_seq in (True, False, -1, "1", 1.0):
        with pytest.raises(afl.FleetLeadError):
            client_ok.cas_lead("demo", bad_seq, rec)  # type: ignore[arg-type]
    with pytest.raises(afl.FleetLeadError):
        client_ok.cas_lead("demo", 0, ["not-a-dict"])  # type: ignore[arg-type]

    for bad_resp in ({"seq": True}, {"seq": -1}, {"seq": "1"}, {"seq": 1, "record": "bad"}, {"seq": 1, "record": []}):
        bad_client = afl.CoordFleetLeadClient(coord_client=_FakeCoord(bad_resp))  # type: ignore[arg-type]
        with pytest.raises(afl.FleetLeadError):
            bad_client.cas_lead("demo", 0, rec)

    # Strict string/int checks on create/transfer helpers.
    store = _MockLeadStore()
    t0 = 1_700_000_000_000
    a1 = "11111111-1111-4111-8111-111111111111"
    with pytest.raises(afl.FleetLeadError):
        afl.begin_lead_create(
            store, "demo", attempt_id="bad\u202eatt", target_host="vps", target_server_id="srv_VPS",
            inspect_owner_fn=lambda _o: "absent", now_ms=t0,
        )
    with pytest.raises(afl.FleetLeadError):
        afl.begin_lead_create(
            store, "demo", attempt_id="att-1", target_host="vps", target_server_id="srv_VPS",
            inspect_owner_fn=lambda _o: "absent", now_ms=t0, fence_ms=0,
        )
    with pytest.raises(afl.FleetLeadError):
        afl.begin_lead_create(
            store, "demo", attempt_id="att-1", target_host="vps", target_server_id="srv_VPS",
            inspect_owner_fn=lambda _o: "absent", now_ms=True,  # type: ignore[arg-type]
        )

    # Malformed epoch / fence_deadline_ms fail closed everywhere.
    for bad_val in ("bad", True, -1, None):
        s_ep = _MockLeadStore()
        s_ep.records["demo"] = (1, {
            "repo": "demo", "epoch": bad_val, "state": "active",
            "owner": {"host": "h", "server_id": "s", "agent_id": a1},
            "candidate": None, "predecessor": None,
        })
        assert afl.begin_lead_create(
            s_ep, "demo", attempt_id="a", target_host="h", target_server_id="s",
            inspect_owner_fn=lambda _o: "absent", now_ms=t0,
        ) == {"status": "error", "error": "coord_bad_epoch"}
        assert afl.begin_lead_transfer(
            s_ep, "demo", predecessor_agent_id=a1, target_host="h2", target_server_id="s2",
            attempt_id="xf", now_ms=t0,
        ) == {"status": "error", "error": "coord_bad_epoch"}

        s_fd = _MockLeadStore()
        s_fd.records["demo"] = (1, {
            "repo": "demo", "epoch": 1, "state": "creating", "owner": None,
            "candidate": {"host": "h", "server_id": "s", "attempt_id": "a", "fence_deadline_ms": bad_val},
            "predecessor": None,
        })
        assert afl.begin_lead_create(
            s_fd, "demo", attempt_id="a2", target_host="h", target_server_id="s",
            inspect_owner_fn=lambda _o: "absent", now_ms=t0,
        ) == {"status": "error", "error": "coord_bad_fence_deadline"}
        assert afl.commit_lead_create(
            s_fd, "demo", expected_seq=1, epoch=1, attempt_id="a", host="h", server_id="s", agent_id=a1, now_ms=t0
        )["status"] == "aborted_orphan"
        assert afl.is_orphaned_standby_candidate(
            {"ade.creating_attempt": "a"}, a1, s_fd.records["demo"][1], now_ms=t0
        ) is True

        s_xf = _MockLeadStore()
        s_xf.records["demo"] = (1, {
            "repo": "demo", "epoch": 1, "state": "transferring",
            "owner": {"host": "h", "server_id": "s", "agent_id": a1},
            "candidate": {"host": "h2", "server_id": "s2", "attempt_id": "xf", "fence_deadline_ms": bad_val},
            "predecessor": None,
        })
        assert afl.accept_lead_transfer(
            s_xf, "demo", expected_seq=1, expected_epoch=1, attempt_id="xf",
            successor_host="h2", successor_server_id="s2", successor_agent_id=a1, now_ms=t0,
        )["status"] == "aborted_fenced"
        assert afl.rollback_lead_transfer(
            s_xf, "demo", predecessor_agent_id=a1, now_ms=t0
        ) == {"status": "error", "error": "coord_bad_fence_deadline"}
        fence = afl.lookup_lead_send_fence(a1, [s_xf.records["demo"][1]], now_ms=t0)
        assert fence is not None and fence["action"] == "defer_transferring" and fence["fence_expired"] is False


def test_transfer_helpers_validate_predecessor_and_owner_agent_id() -> None:
    """begin_lead_transfer and rollback_lead_transfer fail closed on invalid predecessor_agent_id or empty owner."""
    t0 = 1_700_000_000_000
    a1 = "11111111-1111-4111-8111-111111111111"

    s_active = _MockLeadStore()
    s_active.records["demo"] = (1, {
        "repo": "demo", "epoch": 1, "state": "active", "owner": {}, "candidate": None, "predecessor": None,
    })
    s_xfer = _MockLeadStore()
    s_xfer.records["demo"] = (1, {
        "repo": "demo", "epoch": 1, "state": "transferring", "owner": {},
        "candidate": {"host": "h2", "server_id": "s2", "attempt_id": "xf", "fence_deadline_ms": t0},
        "predecessor": None,
    })

    for bad_pred in (None, "", "   ", f"{a1}\u202e"):
        with pytest.raises(afl.FleetLeadError):
            afl.begin_lead_transfer(
                s_active, "demo", predecessor_agent_id=bad_pred,  # type: ignore[arg-type]
                target_host="h2", target_server_id="s2", attempt_id="xf", now_ms=t0,
            )
        with pytest.raises(afl.FleetLeadError):
            afl.rollback_lead_transfer(
                s_xfer, "demo", predecessor_agent_id=bad_pred, now_ms=t0 + 1,  # type: ignore[arg-type]
            )

    assert afl.begin_lead_transfer(
        s_active, "demo", predecessor_agent_id=a1,
        target_host="h2", target_server_id="s2", attempt_id="xf", now_ms=t0,
    )["status"] == "refused"
    assert afl.rollback_lead_transfer(
        s_xfer, "demo", predecessor_agent_id=a1, now_ms=t0 + 1,
    )["status"] == "refused"


def test_read_bounded_regular_file_and_loads_strict_json_edge_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_read_bounded_regular_file rejects bool max_bytes and non-path values; _loads_strict_json wraps RecursionError."""
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"hello")
    assert afl._read_bounded_regular_file(sample, 5) == b"hello"

    for bad_max in (True, False, -1, "5"):
        with pytest.raises(ValueError, match="max_bytes"):
            afl._read_bounded_regular_file(sample, bad_max)  # type: ignore[arg-type]
    for bad_path in (None, 123, b"bytes-path"):
        with pytest.raises(ValueError, match="invalid path"):
            afl._read_bounded_regular_file(bad_path, 5)  # type: ignore[arg-type]

    def _recurse(*_a: Any, **_kw: Any) -> Any:
        raise RecursionError("max depth")

    monkeypatch.setattr(json, "loads", _recurse)
    with pytest.raises(ValueError, match="recursion depth exceeded"):
        afl._loads_strict_json("{}")


def test_preflight_rejects_and_sanitizes_ctrl_or_bidi_in_paths_and_blockers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """repo_dir/claims_dir reject bidi chars and interpolated blocker strings strip Cc/Cf/Zl/Zp chars."""
    lead_id = "11111111-1111-4111-8111-111111111111"
    repo = _init_git_repo_with_remote(tmp_path)
    claims_dir = tmp_path / "claims"
    reports_dir = tmp_path / "reports"
    claims_dir.mkdir()
    reports_dir.mkdir()

    # repo_dir with bidi char fails closed without invoking fleet config error text containing \u202e.
    res_repo = afl.check_cross_host_handoff_preflight(
        f"{repo}\u202e", lead_id=lead_id, claims_dir=claims_dir, reports_dir=reports_dir,
        labels={"ade.lead_mode": "headless"},
    )
    assert res_repo == {"ok": False, "blockers": ["repo_missing"]}

    # claims_dir with bidi char fails closed cleanly.
    res_cdir = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=f"{claims_dir}\u202e",  # type: ignore[arg-type]
        reports_dir=reports_dir, labels={"ade.lead_mode": "headless"},
    )
    assert res_cdir["ok"] is False and "claims_unreadable" in res_cdir["blockers"]
    assert all("\u202e" not in b for b in res_cdir["blockers"])

    # Interpolated FleetConfigError message strips bidi/control characters.
    def _bad_cfg(_repo_dir: Path | str) -> dict[str, Any]:
        raise afl.fleet_cfg.FleetConfigError("bad\u202e\nconfig")

    monkeypatch.setattr(afl.fleet_cfg, "load_repo_fleet_config", _bad_cfg)
    ok_opt, why_opt = afl.is_headless_lead_eligible({"ade.lead_mode": "headless"}, repo_dir=repo)
    assert ok_opt is False and why_opt == "invalid_repo_fleet_config:badconfig"
    monkeypatch.undo()

    # Interpolated claim and report filenames strip bidi characters in blockers.
    (claims_dir / "bad\u202eclaim.json").write_text("{not-json", encoding="utf-8")
    lead_rdir = reports_dir / lead_id
    lead_rdir.mkdir()
    (lead_rdir / "w\u202e1.done").write_text("DONE\n", encoding="utf-8")
    (lead_rdir / "w\u202e2.md").write_text("STATUS: working\n", encoding="utf-8")
    res_names = afl.check_cross_host_handoff_preflight(
        repo, lead_id=lead_id, claims_dir=claims_dir, reports_dir=reports_dir,
        labels={"ade.lead_mode": "headless"},
    )
    assert res_names["ok"] is False
    assert "claims_unreadable:badclaim.json" in res_names["blockers"]
    assert "unacked_worker_done:w1.done" in res_names["blockers"]
    assert "in_flight_worker:w2.md" in res_names["blockers"]
    assert all("\u202e" not in b for b in res_names["blockers"])
