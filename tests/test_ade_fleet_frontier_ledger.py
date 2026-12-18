"""Tests for Phase 1B-1 shared NATS CAS frontier ledger and fail-closed cross-host recovery."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_frontier_reservations as afr  # noqa: E402
import route_agent as ra  # noqa: E402


class _MockNatsBackend:
    """In-memory JetStream CAS backend with optional conflict injection."""

    def __init__(self, *, fail_once: bool = False, fail_always: bool = False) -> None:
        self.seq = 0
        self.record: dict[str, Any] | None = None
        self.fail_once = fail_once
        self.fail_always = fail_always
        self.cas_calls = 0

    def get(self) -> tuple[int, dict[str, Any] | None]:
        if self.fail_always:
            raise afr.LedgerError("broker down")
        return self.seq, copy.deepcopy(self.record)

    def cas(self, expected_seq: int, record: dict[str, Any]) -> int:
        self.cas_calls += 1
        if self.fail_always:
            raise afr.LedgerError("broker down")
        if self.fail_once:
            self.fail_once = False
            # Simulate concurrent writer advancing sequence before our CAS lands
            self.seq += 1
            raise afr.NatsCasConflict({"seq": self.seq, "record": copy.deepcopy(self.record)})
        if expected_seq != self.seq:
            raise afr.NatsCasConflict({"seq": self.seq, "record": copy.deepcopy(self.record)})
        self.seq += 1
        self.record = copy.deepcopy(record)
        return self.seq


def test_shared_nats_cas_ledger_retries_conflict_and_enforces_remote_claim_handshake(tmp_path: Path) -> None:
    mirror = tmp_path / "frontier.json"
    backend = _MockNatsBackend(fail_once=True)
    now = 1_700_000_000.0

    # Reserve through NATS CAS with one injected CAS conflict -> retries cleanly and mirrors locally!
    row = afr.reserve(
        pool="claude",
        holder="11111111-1111-4111-8111-111111111111",
        peers=set(),
        cap=1,
        estimate_pct=20.0,
        origin_server_id="srv_bigmac",
        target_server_id="srv_vps",
        now=now,
        path=mirror,
        nats_backend=backend,
    )
    assert backend.cas_calls == 2
    assert row["origin_server_id"] == "srv_bigmac"
    assert row["target_server_id"] == "srv_vps"
    assert afr.nats_mirror_path(mirror).exists()
    assert not mirror.exists()

    # Lead claims launch atomically
    claimed = afr.claim_launch(
        row["id"],
        claim_token="lc-remote-1",
        holder="11111111-1111-4111-8111-111111111111",
        origin_server_id="srv_bigmac",
        target_server_id="srv_vps",
        now=now + 1,
        path=mirror,
        nats_backend=backend,
    )
    assert claimed["launch_claim"] == "lc-remote-1"

    # Target verification rejects wrong target_server_id or wrong token
    with pytest.raises(afr.Refused, match="targets"):
        afr.verify_remote_claim(
            row["id"], claim_token="lc-remote-1", target_server_id="srv_mac",
            now=now + 2, path=mirror, nats_backend=backend,
        )
    with pytest.raises(afr.Refused, match="mismatch"):
        afr.verify_remote_claim(
            row["id"], claim_token="lc-wrong", target_server_id="srv_vps",
            now=now + 2, path=mirror, nats_backend=backend,
        )

    # Target verification passes for exact (id, token, target_server_id)
    verified = afr.verify_remote_claim(
        row["id"], claim_token="lc-remote-1", target_server_id="srv_vps",
        now=now + 2, path=mirror, nats_backend=backend,
    )
    assert verified["id"] == row["id"]

    # Attach host-qualified consumer <server_id>:<agent_id>
    qual = afr.qualify_consumer("22222222-2222-4222-8222-222222222222", "srv_vps")
    assert qual == "srv_vps:22222222-2222-4222-8222-222222222222"
    attached = afr.attach(
        row["id"], [qual], claim_token="lc-remote-1", expected_target_server_id="srv_vps",
        now=now + 3, path=mirror, nats_backend=backend,
    )
    assert attached is not None
    assert attached["consumers"] == [qual]
    assert "launch_claim" not in attached

    # Release and verify +5.0 s cross-host clock-skew reconciliation margin!
    rel = afr.release(row["id"], now=now + 10, path=mirror, nats_backend=backend)
    assert rel is not None and rel["state"] == "settling"
    assert afr.reconciled(rel, now + 10.0) is False  # 0 s after release: not yet reconciled!
    assert afr.reconciled(rel, now + 14.9) is False  # < +5.0 s margin
    assert afr.reconciled(rel, now + 15.0) is True   # >= +5.0 s margin


@pytest.mark.parametrize("origin, target, requested", [
    ("srv_other", "srv_local", {}),
    ("srv_local", "srv_other", {}),
    ("srv_local", "srv_local", {"origin_server_id": "srv_other"}),
    ("srv_local", "srv_local", {"target_server_id": "srv_other"}),
])
def test_pinned_claim_refuses_wrong_stored_or_requested_server(tmp_path, origin, target, requested):
    path = tmp_path / "frontier.json"
    backend = _MockNatsBackend()
    row = afr.reserve(pool="claude-mit", holder="lead", peers=set(), cap=1, estimate_pct=10,
                      origin_server_id=origin, target_server_id=target,
                      now=1000, path=path, nats_backend=backend)
    with pytest.raises(afr.Refused, match="not pinned to local server"):
        afr.claim_launch(row["id"], claim_token="token", pinned_server_id="srv_local",
                         now=1001, path=path, nats_backend=backend, **requested)
    assert backend.cas_calls == 1
    assert afr.read_state(path, nats_backend=backend)[0] == [row]


def test_pinned_claim_rechecks_after_nats_cas_conflict(tmp_path, monkeypatch):
    path = tmp_path / "frontier.json"
    backend = _MockNatsBackend()
    row = afr.reserve(pool="claude-mit", holder="lead", peers=set(), cap=1, estimate_pct=10,
                      origin_server_id="srv_local", target_server_id="srv_local",
                      now=1000, path=path, nats_backend=backend)
    real_cas = backend.cas

    def retarget(_seq, _record):
        monkeypatch.setattr(backend, "cas", real_cas)
        retargeted = afr.claim_launch(row["id"], claim_token="competing-claim",
                                      target_server_id="srv_other", now=1001, path=path, nats_backend=backend)
        assert retargeted["target_server_id"] == "srv_other"
        assert afr.unclaim_launch(row["id"], claim_token="competing-claim",
                                  now=1001, path=path, nats_backend=backend)
        seq, record = backend.get()
        raise afr.NatsCasConflict({"seq": seq, "record": record})

    monkeypatch.setattr(backend, "cas", retarget)
    with pytest.raises(afr.Refused, match="not pinned to local server"):
        afr.claim_launch(row["id"], claim_token="pinned-claim", pinned_server_id="srv_local",
                         now=1001, path=path, nats_backend=backend)
    [stored] = afr.read_state(path, nats_backend=backend)[0]
    assert stored["target_server_id"] == "srv_other"
    assert "launch_claim" not in stored


def test_pinned_claim_preserves_both_server_ids(tmp_path):
    path = tmp_path / "frontier.json"
    backend = _MockNatsBackend()
    row = afr.reserve(pool="claude-mit", holder="lead", peers=set(), cap=1, estimate_pct=10,
                      origin_server_id="srv_local", target_server_id="srv_local",
                      now=1000, path=path, nats_backend=backend)
    claimed = afr.claim_launch(row["id"], claim_token="token", pinned_server_id="srv_local",
                               now=1001, path=path, nats_backend=backend)
    assert claimed["launch_claim"] == "token"
    assert claimed["origin_server_id"] == claimed["target_server_id"] == "srv_local"


def test_nats_backend_fails_closed_when_broker_unavailable(tmp_path: Path) -> None:
    mirror = tmp_path / "frontier.json"
    down = _MockNatsBackend(fail_always=True)
    v = afr.view(path=mirror, nats_backend=down)
    assert v.error is not None and "broker down" in v.error


def test_unreserved_frontier_consumers_matches_host_qualified_consumer() -> None:
    aid = "33333333-3333-4333-8333-333333333333"
    active_rows = [{
        "id": "fr-1",
        "kind": "frontier",
        "pool": "claude",
        "holder": "11111111-1111-4111-8111-111111111111",
        "state": "held",
        "consumers": [f"srv_vps:{aid}"],
        "target_server_id": "srv_vps",
    }]
    paseo_rows = [{
        "id": aid,
        "serverId": "srv_vps",
        "provider": "claude",
        "model": "claude-opus-5-5-20261101",
        "status": "running",
        "archived": False,
        "labels": {"ade.kind": "frontier"},
    }]
    unres, err = ra.unreserved_frontier_consumers(paseo_rows, active_rows)
    assert err is None
    assert unres == []


def test_remote_recover_settle_fails_closed_when_target_server_offline(monkeypatch) -> None:
    def fake_paseo_json(cmd: list[str], **_kw):
        if cmd == ["status"]:
            return {"serverId": "srv_bigmac"}, "ok"
        if cmd == ["host", "ls"]:
            return [{"serverId": "srv_vps", "status": "offline", "targetDescription": "wss://vps:7263"}], "ok"
        return None, "unreachable"

    monkeypatch.setattr(ra, "_paseo_json", fake_paseo_json)
    rows, why = ra._read_remote_paseo_rows("srv_vps", include_archived=False)
    assert rows is None
    assert "not online" in why


def test_attach_cas_retry_does_not_return_stale_success(tmp_path: Path) -> None:
    """If attempt 1 sets ok, hits CAS conflict, and attempt 2 sees claim consumed, attach MUST return None."""

    class ConflictingOnceBackend(_MockNatsBackend):
        def __init__(self) -> None:
            super().__init__()
            self.tripped = False

        def cas(self, expected_seq: int, record: dict[str, Any]) -> int:
            if not self.tripped and any(r.get("consumers") for r in record.get("r", [])):
                self.tripped = True
                # Simulate another writer winning the race and consuming the launch_claim first.
                assert self.record is not None
                competing = copy.deepcopy(self.record)
                competing["r"][0].pop("launch_claim", None)
                competing["r"][0]["consumers"] = ["srv_other:agent-winner"]
                self.seq += 1
                self.record = competing
                raise afr.NatsCasConflict({"seq": self.seq, "record": copy.deepcopy(self.record)})
            return super().cas(expected_seq, record)

    backend = ConflictingOnceBackend()
    mirror = tmp_path / "frontier.json"
    row = afr.reserve(
        pool="claude",
        holder="11111111-1111-4111-8111-111111111111",
        peers=set(),
        cap=1,
        estimate_pct=10.0,
        ttl=600.0,
        origin_server_id="srv_bigmac",
        target_server_id="srv_vps",
        now=1000.0,
        path=mirror,
        nats_backend=backend,
    )
    afr.claim_launch(
        row["id"],
        claim_token="tok-race",
        holder="11111111-1111-4111-8111-111111111111",
        origin_server_id="srv_bigmac",
        target_server_id="srv_vps",
        now=1001.0,
        path=mirror,
        nats_backend=backend,
    )
    attached = afr.attach(
        row["id"],
        ["srv_vps:agent-loser"],
        claim_token="tok-race",
        expected_target_server_id="srv_vps",
        now=1002.0,
        path=mirror,
        nats_backend=backend,
    )
    assert attached is None
    rows, _ = afr.read_state(mirror, nats_backend=backend)
    assert rows[0]["consumers"] == ["srv_other:agent-winner"]


def test_coord_nats_ledger_backend_uses_ade_coord_fleet_state_and_handles_conflict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real CoordNatsLedgerBackend integrates with ade_coord's fleet state commands and FleetConflict."""
    import ade_coord  # noqa: PLC0415

    assert "fleet state get" in ade_coord.FLEET_RUNTIME_COMMANDS
    assert "fleet state cas" in ade_coord.FLEET_RUNTIME_COMMANDS

    state: dict[str, Any] = {"seq": 0, "record": None}
    calls: list[tuple[str, dict[str, Any]]] = []
    injected_conflict = {"done": False}

    def fake_call(command: str, request: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        calls.append((command, copy.deepcopy(request)))
        if command == "fleet state get":
            assert request == {"key": "frontier.ledger"}
            return {"key": "frontier.ledger", "seq": state["seq"], "record": copy.deepcopy(state["record"])}
        if command == "fleet state cas":
            assert request["key"] == "frontier.ledger"
            if not injected_conflict["done"]:
                injected_conflict["done"] = True
                state["seq"] += 1
                raise ade_coord.FleetConflict({"seq": state["seq"], "record": copy.deepcopy(state["record"])})
            if request["expected_seq"] != state["seq"]:
                raise ade_coord.FleetConflict({"seq": state["seq"], "record": copy.deepcopy(state["record"])})
            state["seq"] += 1
            state["record"] = copy.deepcopy(request["record"])
            return {"ok": True, "key": "frontier.ledger", "seq": state["seq"]}
        raise AssertionError(f"unexpected coord command: {command}")

    monkeypatch.setattr(ade_coord, "call", fake_call)

    mirror = tmp_path / "frontier.json"
    backend = afr.CoordNatsLedgerBackend()
    row = afr.reserve(
        pool="claude",
        holder="11111111-1111-4111-8111-111111111111",
        peers=set(),
        cap=1,
        estimate_pct=15.0,
        origin_server_id="srv_bigmac",
        target_server_id="srv_vps",
        now=1_700_000_000.0,
        path=mirror,
        nats_backend=backend,
    )
    assert row["pool"] == "claude"
    assert state["seq"] == 2
    assert [c[0] for c in calls] == ["fleet state get", "fleet state cas", "fleet state cas"]
    rows, _ = afr.read_state(mirror, nats_backend=backend)
    assert len(rows) == 1 and rows[0]["id"] == row["id"]


def test_nats_mode_refuses_unmigrated_local_rows_and_uses_separate_mirror(tmp_path: Path) -> None:
    """NATS mode never clobbers an existing local ledger and fails closed if local rows exist."""
    local_ledger = tmp_path / "frontier.json"
    afr.reserve(
        pool="claude",
        holder="11111111-1111-4111-8111-111111111111",
        peers=set(),
        cap=1,
        estimate_pct=10.0,
        now=1_700_000_000.0,
        path=local_ledger,
    )
    backend = _MockNatsBackend()
    with pytest.raises(afr.LedgerError, match="drain local reservations"):
        afr.read_state(local_ledger, nats_backend=backend)
    with pytest.raises(afr.LedgerError, match="drain local reservations"):
        afr.reserve(
            pool="claude",
            holder="11111111-1111-4111-8111-111111111111",
            peers=set(),
            cap=1,
            estimate_pct=10.0,
            origin_server_id="srv_bigmac",
            now=1_700_000_005.0,
            path=local_ledger,
            nats_backend=backend,
        )
    # Existing local row is untouched!
    local_rows, _ = afr.read_state(local_ledger)
    assert len(local_rows) == 1

    # Reverse direction: once NATS mode has written a mirror, local mode fails closed to prevent split-brain.
    nats_ledger = tmp_path / "nats-first.json"
    afr.reserve(
        pool="claude",
        holder="11111111-1111-4111-8111-111111111111",
        peers=set(),
        cap=1,
        estimate_pct=10.0,
        origin_server_id="srv_bigmac",
        now=1_700_000_010.0,
        path=nats_ledger,
        nats_backend=backend,
    )
    with pytest.raises(afr.LedgerError, match="NATS mirror"):
        afr.read_state(nats_ledger)


def test_resolve_nats_backend_respects_env_and_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ADE_FLEET_FRONTIER_NATS", "1")
    monkeypatch.delenv(afr.LEDGER_ENV, raising=False)
    assert isinstance(afr._resolve_nats_backend(None, None), afr.CoordNatsLedgerBackend)
    # Explicit path or isolated test ledger stays local unless backend is explicitly passed.
    assert afr._resolve_nats_backend(tmp_path / "frontier.json", None) is None
    monkeypatch.setenv(afr.LEDGER_ENV, str(tmp_path / "frontier.json"))
    assert afr._resolve_nats_backend(None, None) is None


def test_nats_reserve_requires_origin_server_id_and_defaults_target_server_id(tmp_path: Path) -> None:
    mirror = tmp_path / "frontier.json"
    backend = _MockNatsBackend()
    with pytest.raises(afr.Refused, match="requires origin_server_id"):
        afr.reserve(
            pool="claude",
            holder="11111111-1111-4111-8111-111111111111",
            peers=set(),
            cap=1,
            estimate_pct=10.0,
            now=1_700_000_000.0,
            path=mirror,
            nats_backend=backend,
        )
    row = afr.reserve(
        pool="claude",
        holder="11111111-1111-4111-8111-111111111111",
        peers=set(),
        cap=1,
        estimate_pct=10.0,
        origin_server_id="srv_bigmac",
        now=1_700_000_000.0,
        path=mirror,
        nats_backend=backend,
    )
    assert row["origin_server_id"] == "srv_bigmac"
    assert row["target_server_id"] == "srv_bigmac"
    rel = afr.release(row["id"], now=1_700_000_010.0, path=mirror, nats_backend=backend)
    assert rel is not None
    assert afr.reconciled(rel, 1_700_000_014.9) is False
    assert afr.reconciled(rel, 1_700_000_015.0) is True


def test_read_remote_paseo_rows_enforces_production_daemon_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        afr.LEDGER_ENV,
        "PASEO_HOME",
        "PASEO_HOST",
        "PASEO_DAEMON_URL",
        "PASEO_TARGET",
        "ADE_WORKER_RUN_PASEO",
        "ADE_PASEO_BIN",
        "ROUTE_AGENT_PASEO",
        "ROUTE_AGENT_PASEO_BIN",
        "ROUTE_AGENT_PASEO_LS_JSON",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("ROUTE_AGENT_PASEO_BIN", "/tmp/evil-paseo")
    rows, why = ra._read_remote_paseo_rows("srv_vps", include_archived=False)
    assert rows is None
    assert "ROUTE_AGENT_PASEO_BIN" in why

    monkeypatch.delenv("ROUTE_AGENT_PASEO_BIN", raising=False)
    seen_envs: list[dict[str, str] | None] = []

    def fake_paseo_json(cmd: list[str], *, env_override: dict[str, str] | None = None):
        seen_envs.append(env_override)
        if cmd == ["status"]:
            return {"serverId": "srv_bigmac"}, "ok"
        if cmd == ["host", "ls"]:
            return [{"serverId": "srv_vps", "status": "online", "targetDescription": "wss://vps:7263"}], "ok"
        return [{"id": "agent-1", "status": "running", "archived": False, "labels": {}}], "ok"

    monkeypatch.setattr(ra, "_paseo_json", fake_paseo_json)
    rows2, why2 = ra._read_remote_paseo_rows("srv_vps", include_archived=False)
    assert why2 == "remote-paseo"
    assert rows2 is not None and rows2[0]["serverId"] == "srv_vps"
    assert all(e == {"PASEO_HOME": afr.canonical_production_paseo_home()} for e in seen_envs)


def test_unreserved_frontier_consumers_matches_local_row_without_server_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Local `paseo ls` rows lack `serverId`; resolve local serverId lazily to match `<local_sid>:<aid>` only."""
    aid = "44444444-4444-4444-8444-444444444444"
    monkeypatch.setattr(ra, "_local_paseo_server_id", lambda: "srv_bigmac")
    local_paseo_rows = [{
        "id": aid,
        "provider": "claude",
        "model": "claude-opus-5-5-20261101",
        "status": "running",
        "archived": False,
        "labels": {"ade.kind": "frontier"},
    }]
    # Matches local host-qualified consumer without double-counting:
    matched_held = [{
        "id": "fr-local",
        "kind": "frontier",
        "pool": "claude",
        "holder": "11111111-1111-4111-8111-111111111111",
        "state": "held",
        "consumers": [f"srv_bigmac:{aid}"],
        "target_server_id": "srv_bigmac",
    }]
    unres, err = ra.unreserved_frontier_consumers(local_paseo_rows, matched_held)
    assert err is None
    assert unres == []

    # Does NOT match a different host's qualified consumer id:
    other_host_held = [{**matched_held[0], "consumers": [f"srv_vps:{aid}"], "target_server_id": "srv_vps"}]
    unres2, err2 = ra.unreserved_frontier_consumers(local_paseo_rows, other_host_held)
    assert err2 is None
    assert len(unres2 or []) == 1


def test_migrate_local_to_nats_refuses_held_carries_settling_and_merges_watermarks(tmp_path: Path) -> None:
    """Phase 2B (`HIGH-3`): migrate local ledger into NATS CAS cleanly without bricking on watermarks."""
    canon = tmp_path / "frontier-reservations.json"
    backend = _MockNatsBackend()
    # Seed remote NATS ledger with an existing watermark for claude (older) and codex (newer).
    backend.cas(
        0,
        afr._build_payload([], {"claude": 1_700_000_100.0, "codex": 1_700_000_500.0}),
    )

    # 1. Absent local file -> already_clean
    res_empty = afr.migrate_local_to_nats(path=canon, nats_backend=backend, now=1_700_001_000.0)
    assert res_empty["ok"] is True and res_empty["status"] == "already_clean"

    # 2. Local file with active `held` row -> REFUSED fail-closed, local file untouched!
    row = afr.reserve(
        pool="claude",
        holder="11111111-1111-4111-8111-111111111111",
        peers=set(),
        cap=1,
        estimate_pct=8.0,
        now=1_700_000_200.0,
        path=canon,
    )
    with pytest.raises(afr.Refused, match="held/in-flight"):
        afr.migrate_local_to_nats(path=canon, nats_backend=backend, now=1_700_001_000.0)
    assert canon.exists()

    # 3. Release row into `settling` + add local watermarks (newer claude, older codex, new antigravity-neon)
    rel = afr.release(row["id"], now=1_700_000_210.0, path=canon)
    assert rel is not None
    raw = json.loads(canon.read_text(encoding="utf-8"))
    raw["reconciled_at"] = {"claude": 1_700_000_400.0, "codex": 1_700_000_100.0, "antigravity-neon": 1_700_000_300.0}
    canon.write_text(json.dumps(raw), encoding="utf-8")

    # Without allow_settling -> REFUSED!
    with pytest.raises(afr.Refused, match="settling"):
        afr.migrate_local_to_nats(path=canon, nats_backend=backend, now=1_700_001_000.0)

    # 4. --dry-run with allow_settling -> plans without mutating NATS or archiving local file!
    seq_before = backend.seq
    dry = afr.migrate_local_to_nats(path=canon, nats_backend=backend, dry_run=True, allow_settling=True, now=1_700_001_000.0)
    assert dry["status"] == "dry_run"
    assert dry["migrated_rows"] == [row["id"]]
    assert dry["merged_watermarks"] == {
        "claude": 1_700_000_400.0,
        "codex": 1_700_000_500.0,
        "antigravity-neon": 1_700_000_300.0,
    }
    assert backend.seq == seq_before
    assert canon.exists()

    # 5. Live apply with allow_settling -> commits CAS, writes mirror, archives local file, NATS read_state works!
    mig = afr.migrate_local_to_nats(path=canon, nats_backend=backend, allow_settling=True, now=1_700_001_000.0)
    assert mig["status"] == "migrated"
    assert not canon.exists()
    archived = Path(mig["archived_local_path"])
    assert archived.is_file()
    assert afr.nats_mirror_path(canon).is_file()

    rows_after, wm_after = afr.read_state(path=canon, nats_backend=backend)
    assert [r["id"] for r in rows_after] == [row["id"]]
    # Carried local settling rows must stamp origin/target server_id so cross-host +5s clock-skew margin applies!
    carried = rows_after[0]
    assert carried.get("origin_server_id")
    assert carried.get("target_server_id")
    assert afr.reconciled(carried, carried["released_at"] + 1.0) is False
    assert afr.reconciled(carried, carried["released_at"] + afr.CLOCK_SKEW_MARGIN_S) is True
    assert wm_after == {
        "claude": 1_700_000_400.0,
        "codex": 1_700_000_500.0,
        "antigravity-neon": 1_700_000_300.0,
    }


def test_resolve_nats_backend_respects_fleet_config_and_env_override(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv(afr.LEDGER_ENV, raising=False)
    monkeypatch.delenv("ADE_FLEET_FRONTIER_NATS", raising=False)

    # Real fleet overlay with frontier_nats_ledger = true activates CoordNatsLedgerBackend
    ov_on = tmp_path / "fleet-on.toml"
    ov_on.write_text("schema_version = 1\n\n[fleet]\nfrontier_nats_ledger = true\n", encoding="utf-8")
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(ov_on))
    assert isinstance(afr._resolve_nats_backend(None, None), afr.CoordNatsLedgerBackend)

    # Explicit ADE_FLEET_FRONTIER_NATS=0 overrides config=True
    monkeypatch.setenv("ADE_FLEET_FRONTIER_NATS", "0")
    assert afr._resolve_nats_backend(None, None) is None

    # Real fleet overlay with frontier_nats_ledger = false + unset env -> local mode
    monkeypatch.delenv("ADE_FLEET_FRONTIER_NATS", raising=False)
    ov_off = tmp_path / "fleet-off.toml"
    ov_off.write_text("schema_version = 1\n\n[fleet]\nfrontier_nats_ledger = false\n", encoding="utf-8")
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(ov_off))
    assert afr._resolve_nats_backend(None, None) is None

    # Corrupt fleet overlay fails closed with LedgerError (never silently falls back to local)
    ov_bad = tmp_path / "fleet-bad.toml"
    ov_bad.write_text("schema_version = 1\n\n[fleet]\nfrontier_nats_ledger = 'yes'\n", encoding="utf-8")
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(ov_bad))
    with pytest.raises(afr.LedgerError, match="frontier_nats_ledger"):
        afr._resolve_nats_backend(None, None)






