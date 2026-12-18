"""Local effect receipts, including real process contention and abrupt exit."""
from __future__ import annotations

import json
import multiprocessing
import os
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, call

import pytest

BIN = Path(__file__).resolve().parents[1] / "bin"
sys.path.insert(0, str(BIN))
from ade_effect_ledger import (  # noqa: E402
    EffectBusy,
    EffectConflict,
    EffectError,
    EffectFailed,
    EffectLedger,
    EffectUncertain,
    Replay,
    StaleEpoch,
    _enable_wal,
)


@pytest.fixture
def ledger(tmp_path):
    store = EffectLedger(tmp_path / "state" / "ledger.sqlite")
    store.advance_epoch("lead-a", 1)
    return store


def test_commit_replays_json_result_and_binds_action(ledger):
    claim = ledger.claim("effect", "digest", "lead-a", 1, 30)
    with pytest.raises(EffectBusy):
        ledger.claim("effect", "digest", "lead-a", 1, 30)
    with pytest.raises(EffectConflict):
        ledger.claim("effect", "other", "lead-a", 1, 30)
    with pytest.raises(EffectConflict):
        replace(claim, _token="another-claim").commit("wrong claim token")
    result = {"receipt": ["ok", None, 42]}
    claim.commit(result)
    with pytest.raises(EffectConflict):
        claim.fail("late failure")
    reopened = EffectLedger(ledger.path)
    assert reopened.claim("effect", "digest", "lead-a", 1, 30) == Replay(result)
    with pytest.raises(EffectConflict):
        reopened.claim("effect", "other", "lead-a", 1, 30)
    assert reopened.inspect("effect", show_outcome=True)["outcome"] == result
    assert reopened.list()[0]["status"] == "committed"
    assert "outcome" not in reopened.list()[0]


def test_failure_is_terminal_and_replays_error(ledger):
    claim = ledger.claim("effect", "digest", "lead-a", 1, 30)
    error = {"code": "rejected", "receipt": 7}
    claim.fail(error)
    with pytest.raises(EffectFailed) as caught:
        EffectLedger(ledger.path).claim("effect", "digest", "lead-a", 1, 30)
    assert caught.value.error == error
    assert ledger.inspect("effect", show_outcome=True)["status"] == "failed"


def test_deadline_is_inclusive_and_cannot_be_reclaimed(ledger, monkeypatch):
    monkeypatch.setattr("ade_effect_ledger.time.time", lambda: 100.0)
    claim = ledger.claim("effect", "digest", "lead-a", 1, 5)
    monkeypatch.setattr("ade_effect_ledger.time.time", lambda: 105.0)
    with pytest.raises(EffectUncertain):
        claim.commit("late result")
    with pytest.raises(EffectUncertain):
        claim.fail("late error")
    with pytest.raises(EffectUncertain):
        ledger.claim("effect", "digest", "lead-a", 1, 5)
    assert ledger.inspect("effect", show_outcome=True)["status"] == "uncertain"
    with closing(sqlite3.connect(ledger.path)) as db:
        assert db.execute("SELECT status, outcome FROM effects").fetchone() == ("claimed", None)


def test_authority_rejects_unregistered_current_stale_and_wrong_owner(tmp_path):
    ledger = EffectLedger(tmp_path / "ledger")
    with pytest.raises(StaleEpoch):
        ledger.claim("effect", "digest", "lead-a", 1, 30)
    assert not ledger.path.exists()
    ledger.advance_epoch("lead-a", 4)
    ledger.advance_epoch("lead-a", 4)
    when_committed = ledger.claim("done", "digest", "lead-a", 4, 30)
    when_committed.commit(None)
    pending = ledger.claim("pending", "digest", "lead-a", 4, 30)
    for owner, epoch in (("lead-a", 3), ("lead-b", 4), ("lead-a", 5)):
        with pytest.raises(StaleEpoch):
            ledger.claim("different-key", "digest", owner, epoch, 30)
    with pytest.raises(StaleEpoch):
        ledger.advance_epoch("lead-b", 4)

    EffectLedger(ledger.path).advance_epoch("lead-b", 5)
    with pytest.raises(StaleEpoch):
        ledger.advance_epoch("lead-a", 4)
    with pytest.raises(StaleEpoch):
        ledger.claim("done", "digest", "lead-a", 4, 30)
    with pytest.raises(StaleEpoch):
        pending.commit("late")
    with pytest.raises(EffectUncertain):
        ledger.claim("pending", "digest", "lead-b", 5, 30)
    assert ledger.claim("done", "digest", "lead-b", 5, 30) == Replay(None)
    ledger.claim("fresh", "digest", "lead-b", 5, 30).commit("new owner")


@pytest.mark.parametrize("lease", [False, 0, -1, float("inf"), float("nan"), 1e-30])
def test_invalid_lease_never_creates_effect(ledger, lease):
    with pytest.raises(ValueError):
        ledger.claim("effect", "digest", "lead-a", 1, lease)
    assert ledger.list() == []


def test_invalid_result_does_not_settle_claim(ledger):
    claim = ledger.claim("effect", "digest", "lead-a", 1, 30)
    with pytest.raises(ValueError):
        claim.commit(float("nan"))
    assert ledger.inspect("effect")["status"] == "claimed"
    claim.commit("valid")
    assert ledger.claim("effect", "digest", "lead-a", 1, 30) == Replay("valid")


def _contender(path, barrier, release, queue):
    ledger = EffectLedger(path)
    barrier.wait(timeout=30)
    ledger.advance_epoch("lead-a", 1)
    try:
        claim = ledger.claim("shared", "digest", "lead-a", 1, 60)
    except EffectBusy:
        queue.put("busy")
        return
    queue.put("claimed")
    if not release.wait(30):
        raise TimeoutError("parent did not release winning claim")
    claim.commit({"pid": os.getpid()})


def test_concurrent_first_open_grants_one_process(tmp_path):
    path = tmp_path / "concurrent ledger?multi.sqlite"
    ctx = multiprocessing.get_context("spawn")
    n = 6
    barrier, release, queue = ctx.Barrier(n), ctx.Event(), ctx.Queue()
    processes = [
        ctx.Process(target=_contender, args=(path, barrier, release, queue)) for _ in range(n)
    ]
    try:
        for process in processes:
            process.start()
        assert sorted(queue.get(timeout=30) for _ in processes) == ["busy"] * (n - 1) + ["claimed"]
        assert EffectLedger(path).inspect("shared")["status"] == "claimed"
        release.set()
        for process in processes:
            process.join(30)
            assert process.exitcode == 0
        result = EffectLedger(path).claim("shared", "digest", "lead-a", 1, 15)
        assert isinstance(result, Replay)
        assert result.result["pid"] in {process.pid for process in processes}
    finally:
        release.set()
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join(5)
        queue.close()
        queue.join_thread()


def _crash_after_claim(path):
    EffectLedger(path).claim("crashed", "digest", "lead-a", 1, 30)
    os._exit(23)


def test_abrupt_process_exit_leaves_durable_intent(ledger, monkeypatch):
    ctx = multiprocessing.get_context("spawn")
    process = ctx.Process(target=_crash_after_claim, args=(ledger.path,))
    process.start()
    try:
        process.join(30)
        assert process.exitcode == 23
    finally:
        if process.is_alive():
            process.terminate()
            process.join(5)
    reopened = EffectLedger(ledger.path)
    record = reopened.inspect("crashed")
    assert record["status"] == "claimed"
    assert record["lease_until"] <= time.time() + 30
    monkeypatch.setattr("ade_effect_ledger.time.time", lambda: record["lease_until"])
    with pytest.raises(EffectUncertain):
        reopened.claim("crashed", "digest", "lead-a", 1, 30)


def _cli(path, *args):
    return subprocess.run(
        [sys.executable, "-I", str(BIN / "ade_effect_ledger.py"), *args],
        env={**os.environ, "ADE_EFFECT_LEDGER_DB": str(path)},
        capture_output=True, text=True, check=True,
    ).stdout


def test_cli_reads_metadata_by_default_and_does_not_initialize(tmp_path):
    path = tmp_path / "missing" / "ledger.sqlite"
    assert json.loads(_cli(path, "list")) == []
    assert json.loads(_cli(path, "inspect", "absent")) is None
    assert not path.parent.exists()

    ledger = EffectLedger(path)
    ledger.advance_epoch("lead-a", 1)
    ledger.claim("example", "digest", "lead-a", 1, 30).commit("receipt")
    before = path.read_bytes()
    assert "outcome" not in json.loads(_cli(path, "list"))[0]
    assert "outcome" not in json.loads(_cli(path, "inspect", "example"))
    assert json.loads(_cli(path, "inspect", "example", "--show-outcome"))["outcome"] == "receipt"
    assert path.read_bytes() == before


def test_cli_reads_uncheckpointed_wal_and_files_are_private(ledger):
    with closing(sqlite3.connect(ledger.path)) as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        db.execute("BEGIN")
        db.execute("SELECT * FROM effects").fetchall()
        ledger.claim("in-wal", "digest", "lead-a", 1, 30).commit("receipt")
        for suffix in ("", "-wal", "-shm"):
            assert Path(str(ledger.path) + suffix).stat().st_mode & 0o777 == 0o600
        assert json.loads(_cli(ledger.path, "inspect", "in-wal", "--show-outcome"))["outcome"] == "receipt"
        db.rollback()


def test_unrelated_database_and_symlink_are_refused_without_writes(tmp_path):
    path = tmp_path / "unrelated"
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE other (data TEXT)")
    path.chmod(0o600)
    original = path.read_bytes()
    with pytest.raises(EffectError, match="different application"):
        EffectLedger(path).advance_epoch("lead", 1)
    assert path.read_bytes() == original
    alias = tmp_path / "alias"
    alias.symlink_to(path)
    with pytest.raises(EffectError, match="regular ledger file"):
        EffectLedger(alias).list()


@pytest.mark.parametrize("operation", ["advance_epoch", "claim", "commit", "fail", "inspect", "list"])
def test_every_open_rejects_existing_ledger_in_writable_parent(ledger, operation):
    pending = ledger.claim("pending", "digest", "lead-a", 1, 30)
    operations = {
        "advance_epoch": lambda: ledger.advance_epoch("lead-b", 2),
        "claim": lambda: ledger.claim("fresh", "digest", "lead-a", 1, 30),
        "commit": lambda: pending.commit("receipt"),
        "fail": lambda: pending.fail("known failure"),
        "inspect": lambda: ledger.inspect("pending"),
        "list": ledger.list,
    }
    parent = ledger.path.parent
    parent.chmod(0o770)
    try:
        with pytest.raises(EffectError, match="owner-controlled"):
            operations[operation]()
    finally:
        parent.chmod(0o700)
    assert [row["status"] for row in ledger.list()] == ["claimed"]


def test_missing_ledger_reads_as_empty_in_writable_parent(tmp_path):
    parent = tmp_path / "shared"
    parent.mkdir()
    parent.chmod(0o777)
    store = EffectLedger(parent / "ledger.sqlite")
    try:
        assert store.inspect("missing") is None
        assert store.list() == []
        assert list(parent.iterdir()) == []
    finally:
        parent.chmod(0o700)


@pytest.mark.parametrize("during_probe", [True, False], ids=["probe", "enable"])
def test_enable_wal_retries_extended_busy(during_probe, monkeypatch):
    probe = Mock()
    probe.fetchone.return_value = ("delete",)
    enabled = Mock()
    enabled.fetchone.return_value = ("wal",)
    busy = sqlite3.OperationalError("database is busy")
    busy.sqlite_errorcode = (
        sqlite3.SQLITE_BUSY_RECOVERY if during_probe else sqlite3.SQLITE_BUSY_SNAPSHOT
    )
    db = Mock()
    db.execute.side_effect = [busy, probe, enabled] if during_probe else [probe, busy, probe, enabled]
    monkeypatch.setattr("ade_effect_ledger.time.sleep", Mock())

    _enable_wal(db)

    expected = [call("PRAGMA journal_mode")]
    if not during_probe:
        expected.append(call("PRAGMA journal_mode = WAL"))
    expected += [call("PRAGMA journal_mode"), call("PRAGMA journal_mode = WAL")]
    assert db.execute.call_args_list == expected


def test_whitespace_only_env_is_rejected_but_explicit_path_still_works(tmp_path, monkeypatch):
    monkeypatch.setenv("ADE_EFFECT_LEDGER_DB", " \t ")
    with pytest.raises(ValueError, match="ADE_EFFECT_LEDGER_DB"):
        EffectLedger()
    assert json.loads(_cli(" \t ", "--db", str(tmp_path / "explicit.sqlite"), "list")) == []


def test_cli_reports_whitespace_only_env_as_configuration_error(tmp_path):
    result = subprocess.run(
        [sys.executable, "-I", str(BIN / "ade_effect_ledger.py"), "list"],
        cwd=tmp_path,
        env={**os.environ, "ADE_EFFECT_LEDGER_DB": "   "},
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 1
    assert "ADE_EFFECT_LEDGER_DB" in result.stderr
    assert "Traceback" not in result.stderr
    assert result.stdout == ""
    assert list(tmp_path.iterdir()) == []


def test_same_epoch_claim_for_different_recorded_owner_is_uncertain(ledger):
    ledger.claim("pending", "digest", "lead-a", 1, 30)
    # Fixture-only inconsistent row to exercise the same-epoch owner check.
    with closing(sqlite3.connect(ledger.path)) as db, db:
        db.execute("UPDATE effects SET owner = ? WHERE effect_key = ?", ("lead-b", "pending"))

    assert ledger.inspect("pending")["status"] == "uncertain"
    with pytest.raises(EffectUncertain):
        ledger.claim("pending", "digest", "lead-a", 1, 30)
