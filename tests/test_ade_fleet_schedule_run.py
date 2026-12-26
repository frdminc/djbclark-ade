"""Unit and regression tests for bin/ade-fleet-schedule-run."""
from __future__ import annotations

import base64
import fcntl
import importlib.machinery
import importlib.util
import json
import os
import shlex
import stat
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "bin" / "ade-fleet-schedule-run"
UUID_1 = "11111111-1111-4111-8111-111111111111"
UUID_2 = "22222222-2222-4222-8222-222222222222"


def _load_mod():
    loader = importlib.machinery.SourceFileLoader("ade_fleet_schedule_run", str(SCRIPT))
    spec = importlib.util.spec_from_loader("ade_fleet_schedule_run", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


mod = _load_mod()

FLEET_TOML = """
schema_version = 1

[fleet]
default_interactive = "bigmac"

[[fleet.host]]
name = "bigmac"
ssh_alias = "bigmac"
os = "macos"
eligible_workers = {bigmac_workers}
eligible_builds = true
interactive_candidate = true
exec_path = "/Users/djbclark/.local/bin:/usr/bin:/bin"
repo_roots = ["/Users/djbclark/src"]

[[fleet.host]]
name = "mac"
ssh_alias = "mac"
os = "macos"
eligible_workers = {mac_workers}
eligible_builds = true
interactive_candidate = true
exec_path = "/Users/djbclark/.local/bin:/usr/bin:/bin"
repo_roots = ["/Users/djbclark/src"]

[[fleet.host]]
name = "vps-hub"
ssh_alias = "vps-hub"
os = "linux"
eligible_workers = {vps_workers}
eligible_builds = true
interactive_candidate = false
exec_path = "/home/djbclark/.local/bin:/usr/bin:/bin"
repo_roots = ["/home/djbclark/src"]

[[fleet.host]]
name = "dann"
os = "macos"
eligible_workers = false
eligible_builds = false
interactive_candidate = false
"""


def _write_fleet(tmp_path: Path, *, bigmac: bool = True, mac: bool = True, vps: bool = True, name: str = "fleet.toml") -> Path:
    p = tmp_path / name
    p.write_text(
        FLEET_TOML.format(
            bigmac_workers="true" if bigmac else "false",
            mac_workers="true" if mac else "false",
            vps_workers="true" if vps else "false",
        ),
        encoding="utf-8",
    )
    os.chmod(p, 0o600)
    return p


def _write_beacons(tmp_path: Path, entries: dict[str, dict]) -> tuple[Path, Path]:
    bf = tmp_path / "fleet_beacons.json"
    lb = tmp_path / "beacon.json"
    bf.write_text(json.dumps({"beacons": entries}), encoding="utf-8")
    os.chmod(bf, 0o600)
    return bf, lb


def _setup_home(tmp_path: Path, monkeypatch) -> Path:
    home = tmp_path / "home"
    home.mkdir(mode=0o700, exist_ok=True)
    os.chmod(home, 0o700)
    monkeypatch.setenv("HOME", str(home))
    return home / ".local" / "state" / "djbclark-ade" / "fleet-schedule"


def _extract_wrapper_cfg(argv: list[str]) -> dict:
    script = shlex.split(argv[-1])[-1]
    marker = "base64.b64decode('"
    idx = script.index(marker) + len(marker)
    end = script.index("'", idx)
    return json.loads(base64.b64decode(script[idx:end]).decode("utf-8"))


def _make_wrapper_sentinel(payload: dict) -> bytes:
    return (f"\n{mod.WRAPPER_SENTINEL}{json.dumps(payload, separators=(',', ':'))}\n").encode("utf-8")


def _make_writer_ack(status: str = "ok") -> bytes:
    return (f"\n{mod.WRITER_ACK_SENTINEL}{json.dumps({'version': 1, 'status': status}, separators=(',', ':'))}\n").encode("utf-8")


def _bproc(
    rc: int | None = 0,
    out: bytes = b"",
    err: bytes = b"",
    *,
    timed_out: bool = False,
    terminated: bool = True,
    signaled: bool = False,
) -> dict:
    return {
        "rc": rc,
        "signaled": signaled,
        "stdout_bytes": out,
        "stderr_bytes": err,
        "timed_out": timed_out,
        "terminated": terminated,
    }


def _is_reader_cmd(argv: list[str]) -> bool:
    return argv[0] == "ssh" and "legacy_done_name" in argv[-1] and mod.WRAPPER_SENTINEL not in argv[-1]


def _is_wrapper_cmd(argv: list[str]) -> bool:
    return argv[0] == "ssh" and mod.WRAPPER_SENTINEL in argv[-1]


def _is_writer_cmd(argv: list[str]) -> bool:
    return argv[0] == "ssh" and mod.WRITER_ACK_SENTINEL in argv[-1]


def _ssh_target_alias(argv: list[str]) -> str:
    idx = argv.index("--")
    return argv[idx + 1]


def _empty_reader() -> dict:
    return _bproc(0, json.dumps({"state_exists": False, "state": None, "legacy_done": None}).encode("utf-8"))


def test_default_ordering_exclusions_and_beacons(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    now = time.time()
    bf, lb = _write_beacons(tmp_path, {
        "vps-hub": {"ts_epoch": now, "admit_workers_ok": False},
        "mac": {"ts_epoch": now, "admit_workers_ok": True},
        "bigmac": {"ts_epoch": now, "admit_workers_ok": True},
    })
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    rc = mod.main([
        "--job", "context-budget",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--dry-run", "--json",
        "--", "echo", "hi",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["candidates"] == ["mac", "bigmac", "vps-hub"]
    assert out["skipped"] == {"dann": "excluded"}


def test_failover_primary_to_secondary_and_writer_ack(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    def fake_bounded(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        if _is_writer_cmd(argv):
            # Typed ack required; bare rc=0 without ack would yield unconfirmed_ack
            return _bproc(0, _make_writer_ack("ok"), b"")
        return _bproc(1, b"SECRET_SHOULD_NOT_PERSIST", b"stderr_secret")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bounded)
    rc = mod.main([
        "--job", "context-budget",
        "--window-key", "2026-12-26",
        "--allow-exit", "0,1",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "__ADE__/bin/context-budget-check", "--instruction-lint",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["executor_host"] == "mac"
    assert out["exit_code"] == 1
    assert [a["reason_code"] for a in out["attempts"]] == ["ssh_preconnect_255", "ok"]
    assert out["replication"]["vps-hub"] == "ok"
    # Pre-dispatch journal was cleared on confirmed pre-connect failure & completion
    assert not (state / "context-budget" / "2026-12-26.journal.json").exists()
    raw = (state / "context-budget" / "2026-12-26.state.json").read_text(encoding="utf-8")
    assert "SECRET_SHOULD_NOT_PERSIST" not in raw
    assert "stderr_secret" not in raw


def test_monotonic_publication_protects_live_running_and_succeeded_under_concurrent_locks(tmp_path: Path):
    """Crossed start / local exec vs initiator cache/replica: monotonic publication under .exec lock never clobbers."""
    state = tmp_path / "state"
    jdir = state / "mono-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir, 0o700)
    digest = mod.compute_command_digest(mode="exec", job="mono-job", raw_cmd=["true"], allow_exit={0})
    now = time.time()
    dfd = os.open(jdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        # 1. Local target holds .exec lock and has a live running record -> initiator cache write MUST NOT clobber it!
        run_rec = mod._make_running_state(
            attempt_id="att-local-run", job="mono-job", window_key="2026-12-26",
            command_digest=digest, initiator_host="vps-hub", executor_host="mac",
            pid=os.getpid(), now_ts=now, ttl_s=300.0,
        )
        mod._atomic_write_json_in_dir(dfd, "2026-12-26.state.json", run_rec)

        exec_fd = mod._open_and_verify_lock_fd(dfd, ".exec.2026-12-26.lock")
        fcntl.flock(exec_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            peer_succ = {
                "schema_version": 1, "state": "succeeded", "job": "mono-job",
                "window_key": "2026-12-26", "command_digest": digest,
                "executor_host": "vps-hub", "attempt_id": "att-peer-1", "exit_code": 0,
            }
            out_status, _ = mod._publish_state_monotonic_locked(
                dfd, job="mono-job", window_key="2026-12-26", command_digest=digest,
                new_record=peer_succ, valid_non_excluded_hosts={"mac", "vps-hub"},
            )
            assert out_status == "claimed_busy"
            assert json.loads((jdir / "2026-12-26.state.json").read_text())["state"] == "running"
        finally:
            fcntl.flock(exec_fd, fcntl.LOCK_UN)
            os.close(exec_fd)

        # 2. Even after lock released, another attempt_id cannot overwrite an unexpired running record
        out_status2, _ = mod._publish_state_monotonic_locked(
            dfd, job="mono-job", window_key="2026-12-26", command_digest=digest,
            new_record={
                "schema_version": 1, "state": "succeeded", "job": "mono-job",
                "window_key": "2026-12-26", "command_digest": digest,
                "executor_host": "vps-hub", "attempt_id": "att-other", "exit_code": 0,
            },
            valid_non_excluded_hosts={"mac", "vps-hub"},
        )
        assert out_status2 == "claimed_busy"

        # 3. Same attempt_id transitions running -> succeeded; subsequent publish NEVER overwrites succeeded
        out_ok, _ = mod._publish_state_monotonic_locked(
            dfd, job="mono-job", window_key="2026-12-26", command_digest=digest,
            new_record={
                "schema_version": 1, "state": "succeeded", "job": "mono-job",
                "window_key": "2026-12-26", "command_digest": digest,
                "executor_host": "mac", "attempt_id": "att-local-run", "exit_code": 0,
            },
            valid_non_excluded_hosts={"mac", "vps-hub"},
        )
        assert out_ok == "ok"

        out_dup, eff = mod._publish_state_monotonic_locked(
            dfd, job="mono-job", window_key="2026-12-26", command_digest=digest,
            new_record={
                "schema_version": 1, "state": "ambiguous", "job": "mono-job",
                "window_key": "2026-12-26", "command_digest": digest,
                "executor_host": "vps-hub", "attempt_id": "att-late", "started_epoch": now,
                "reason_code": "ssh_transport_ambiguous",
            },
            valid_non_excluded_hosts={"mac", "vps-hub"},
        )
        assert out_dup == "already_succeeded"
        assert eff is not None and eff["executor_host"] == "mac"
    finally:
        os.close(dfd)


def test_pre_dispatch_journal_peer_reconciliation_bounded_timeout_and_safe_pruning(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # 1. Bounded --timeout > 86340 rejected with exit 2
    rc_to = mod.main([
        "--job", "to-job", "--timeout", "86341", "--fleet-overlay", str(fleet),
        "--state-dir", str(state), "--dry-run", "--", "true",
    ])
    assert rc_to == 2
    capsys.readouterr()

    # 2. Pre-dispatch journal is written BEFORE SSH runs; lost SSH leaves ambiguous locally;
    #    on NEXT run, peer reconciliation finds vps-hub's succeeded state and exits 0 (reconciled_succeeded)!
    journal_seen_during_ssh = []
    digest = mod.compute_command_digest(mode="exec", job="rec-job", raw_cmd=["do-work"], allow_exit={0})

    def fake_drop(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            jpath = state / "rec-job" / "2026-12-26.journal.json"
            journal_seen_during_ssh.append(jpath.exists())
            return _bproc(255, b"", b"client_loop: send disconnect: Broken pipe")
        return _bproc(0, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_drop)
    rc1 = mod.main([
        "--job", "rec-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "do-work",
    ])
    assert rc1 == 1
    assert journal_seen_during_ssh == [True]
    assert json.loads((state / "rec-job" / "2026-12-26.state.json").read_text())["state"] == "ambiguous"
    capsys.readouterr()

    # Next invocation: vps-hub has durable succeeded -> reconciles locally to succeeded (exit 0) without running!
    exec_called = []

    def fake_reconcile(argv, **kwargs):
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
            succ = {
                "schema_version": 1, "state": "succeeded", "job": "rec-job",
                "window_key": "2026-12-26", "command_digest": digest,
                "executor_host": "vps-hub", "exit_code": 0,
            }
            return _bproc(0, json.dumps({"state_exists": True, "state": succ, "legacy_done": None}).encode("utf-8"))
        if _is_reader_cmd(argv):
            return _empty_reader()
        exec_called.append(argv)
        return _bproc(0, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_reconcile)
    rc2 = mod.main([
        "--job", "rec-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "do-work",
    ])
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["status"] == "reconciled_succeeded"
    assert out2["executor_host"] == "vps-hub"
    assert exec_called == []
    assert json.loads((state / "rec-job" / "2026-12-26.state.json").read_text())["state"] == "succeeded"

    # 3. prune_old_markers NEVER auto-prunes ambiguous or journal files, ONLY old succeeded files!
    jdir = state / "prune-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(jdir, 0o700)
    old_ts = time.time() - 60 * 86400
    f_succ = jdir / "2026-01-01.state.json"
    f_amb = jdir / "2026-01-02.state.json"
    f_jour = jdir / "2026-01-03.journal.json"
    f_succ.write_text(json.dumps({"state": "succeeded"}), encoding="utf-8")
    f_amb.write_text(json.dumps({"state": "ambiguous"}), encoding="utf-8")
    f_jour.write_text(json.dumps({"status": "dispatched"}), encoding="utf-8")
    for f in (f_succ, f_amb, f_jour):
        os.chmod(f, 0o600)
        os.utime(f, (old_ts, old_ts))
    mod.prune_old_markers(state, "prune-job", retention_days=30)
    assert not f_succ.exists()
    assert f_amb.exists()
    assert f_jour.exists()


def test_physical_target_host_identity_enforces_hard_zero_agent_hold(tmp_path: Path):
    """Two-entry inventory (vps-hub eligible, bigmac held): wrapper executing on bigmac refuses even if initiator asked for vps-hub."""
    target_fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True, name="target_fleet.toml")
    rstate = tmp_path / "rstate"
    marker_file = tmp_path / "should_not_exist"
    digest = mod.compute_command_digest(
        mode="paseo-agent", job="hold-job", provider="claude/sonnet", paseo_mode="auto", prompt="hi", allow_exit={0}
    )
    base_cfg = {
        "state_dir": str(rstate),
        "job": "hold-job",
        "window_key": "2026-12-26",
        "command_digest": digest,
        "initiator_host": "mac",
        "mode": "paseo-agent",
        "allow_exit": [0],
        "allow_overlap_on_ambiguous": False,
        "valid_non_excluded_hosts": ["bigmac", "mac", "vps-hub"],
        "argv": [sys.executable, "-c", f"open({str(marker_file)!r}, 'w').write('ran')"],
        "exec_path_list": ["/usr/bin", "/bin"],
        "timeout_s": 10,
        "grace_s": 2.0,
        "claim_ttl_s": 120.0,
        "max_capture_bytes": mod.MAX_CAPTURE_BYTES,
        "max_marker_bytes": mod.MAX_MARKER_BYTES,
        "state_name": "2026-12-26.state.json",
        "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }

    # Case A: Initiator asked for eligible "vps-hub", but SSH landed on held physical host "bigmac" -> REFUSED (target_host_mismatch)!
    cfg_mis = {**base_cfg, "attempt_id": "att-mis-1", "target_host": "vps-hub"}
    env = dict(os.environ)
    env["ADE_FLEET_TARGET_OVERLAY"] = str(target_fleet)
    env["ADE_FLEET_LOCAL_HOST"] = "bigmac"
    proc1 = mod._run_subprocess_bounded([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg_mis)], env=env, timeout_s=10)
    assert proc1["rc"] == 0
    s1 = mod._parse_and_validate_wrapper_sentinel(proc1["stdout_bytes"], expected_attempt_id="att-mis-1")
    assert s1 is not None and s1["reason_code"] == "target_host_mismatch" and s1["done_written"] is False
    assert not marker_file.exists()

    # Case B: Initiator asked for "bigmac" (stale overlay), physical host is "bigmac" (held) -> REFUSED (target_zero_agent_hold)!
    cfg_hold = {**base_cfg, "attempt_id": "att-hold-2", "target_host": "bigmac"}
    proc2 = mod._run_subprocess_bounded([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg_hold)], env=env, timeout_s=10)
    assert proc2["rc"] == 0
    s2 = mod._parse_and_validate_wrapper_sentinel(proc2["stdout_bytes"], expected_attempt_id="att-hold-2")
    assert s2 is not None and s2["reason_code"] == "target_zero_agent_hold" and s2["done_written"] is False
    assert not marker_file.exists()


def test_complete_sentinel_schema_posix_signal_contradictory_flags_and_nested_records(tmp_path: Path):
    digest = "a" * 64
    base_frame = {
        "version": 1, "attempt_id": "att-1", "status": "executed",
        "child_rc": 0, "timed_out": False, "terminated": True,
        "done_written": True, "ambiguous": False, "reason_code": "ok",
        "agent_id": None, "agent_status": None, "diag_preview": "",
    }
    # 1. Omitted required field (child_rc) rejected cleanly without KeyError
    missing_rc = {k: v for k, v in base_frame.items() if k != "child_rc"}
    assert mod._parse_and_validate_wrapper_sentinel(_make_wrapper_sentinel(missing_rc), expected_attempt_id="att-1") is None

    # 2. POSIX negative signal exit (-15 = SIGTERM) normalized to 143 + signaled=True (NOT malformed!)
    sig_frame = {
        **base_frame, "child_rc": -15, "done_written": False, "reason_code": "signaled_exit",
    }
    parsed_sig = mod._parse_and_validate_wrapper_sentinel(_make_wrapper_sentinel(sig_frame), expected_attempt_id="att-1")
    assert parsed_sig is not None
    assert parsed_sig["child_rc"] == 143
    assert parsed_sig["signaled"] is True

    # 3. Contradictory flags rejected
    bad_combo1 = {**base_frame, "child_rc": None, "timed_out": True, "terminated": False, "done_written": False, "ambiguous": False, "reason_code": "timeout_unconfirmed"}
    assert mod._parse_and_validate_wrapper_sentinel(_make_wrapper_sentinel(bad_combo1), expected_attempt_id="att-1") is None
    bad_combo2 = {**base_frame, "child_rc": None, "timed_out": False, "done_written": False, "reason_code": "exit_nonzero"}
    assert mod._parse_and_validate_wrapper_sentinel(_make_wrapper_sentinel(bad_combo2), expected_attempt_id="att-1") is None

    # 4. Invalid nested ambiguous_existing record rejected
    bad_nested = {
        "version": 1, "attempt_id": "att-1", "status": "ambiguous_existing",
        "state_record": {"state": "ambiguous", "garbage": [1, 2, 3]},
    }
    assert mod._parse_and_validate_wrapper_sentinel(
        _make_wrapper_sentinel(bad_nested), expected_attempt_id="att-1",
        job="j", window_key="2026-12-26", command_digest=digest,
        valid_non_excluded_hosts={"vps-hub"}, queried_peer_host="vps-hub",
    ) is None

    # 5. Real wrapper execution with a POSIX SIGTERM-killed child normalizes cleanly
    rstate = tmp_path / "sig_state"
    cfg = {
        "state_dir": str(rstate), "job": "sig-job", "window_key": "2026-12-26",
        "command_digest": digest, "attempt_id": "att-sig-real", "initiator_host": "mac",
        "target_host": "vps-hub", "mode": "exec", "allow_exit": [0],
        "allow_overlap_on_ambiguous": False, "valid_non_excluded_hosts": ["vps-hub", "mac"],
        "argv": [sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGTERM)"],
        "exec_path_list": ["/usr/bin", "/bin"], "timeout_s": 10, "grace_s": 2.0,
        "claim_ttl_s": 120.0, "max_capture_bytes": 65536, "max_marker_bytes": 65536,
        "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }
    proc = mod._run_subprocess_bounded([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg)], timeout_s=10)
    assert proc["rc"] == 0
    s_real = mod._parse_and_validate_wrapper_sentinel(proc["stdout_bytes"], expected_attempt_id="att-sig-real")
    assert s_real is not None and s_real["child_rc"] == 143 and s_real["reason_code"] == "signaled_exit" and s_real["ambiguous"] is False


def test_200kib_remote_output_through_real_outer_capture_cap(tmp_path: Path):
    rstate = tmp_path / "rstate"
    digest = mod.compute_command_digest(mode="exec", job="bigout-job", raw_cmd=["big"], allow_exit={0})
    cfg = {
        "state_dir": str(rstate), "job": "bigout-job", "window_key": "2026-12-26",
        "command_digest": digest, "attempt_id": "att-big-200k", "initiator_host": "mac",
        "target_host": "vps-hub", "mode": "exec", "allow_exit": [0],
        "allow_overlap_on_ambiguous": False, "valid_non_excluded_hosts": ["mac", "vps-hub"],
        "argv": [sys.executable, "-c", "import sys; sys.stdout.write('A' * 215040); sys.stderr.write('B' * 51200)"],
        "exec_path_list": ["/usr/bin", "/bin"], "timeout_s": 10, "grace_s": 2.0,
        "claim_ttl_s": 120.0, "max_capture_bytes": mod.MAX_CAPTURE_BYTES,
        "max_marker_bytes": mod.MAX_MARKER_BYTES,
        "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }
    proc = mod._run_subprocess_bounded([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg)], timeout_s=15)
    assert proc["rc"] == 0 and len(proc["stdout_bytes"]) < mod.MAX_SENTINEL_BYTES
    sentinel = mod._parse_and_validate_wrapper_sentinel(proc["stdout_bytes"], expected_attempt_id="att-big-200k")
    assert sentinel is not None and sentinel["done_written"] is True and sentinel["reason_code"] == "ok"


def test_full_peer_conflict_scan_legacy_v1_provenance_and_writer_ack(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    digest = mod.compute_command_digest(mode="exec", job="scan-job", raw_cmd=["true"], allow_exit={0})
    # Peer "bigmac" has succeeded, peer "vps-hub" has config_conflict -> conflict MUST NOT be masked!
    bigmac_succ = {
        "schema_version": 1, "state": "succeeded", "job": "scan-job",
        "window_key": "2026-12-26", "command_digest": digest,
        "executor_host": "bigmac", "exit_code": 0,
    }
    vps_conflict = {
        "schema_version": 1, "state": "succeeded", "job": "scan-job",
        "window_key": "2026-12-26", "command_digest": "f" * 64,
        "executor_host": "vps-hub", "exit_code": 0,
    }

    def fake_scan(argv, **kwargs):
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "bigmac":
            return _bproc(0, json.dumps({"state_exists": True, "state": bigmac_succ, "legacy_done": None}).encode("utf-8"))
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
            return _bproc(0, json.dumps({"state_exists": True, "state": vps_conflict, "legacy_done": None}).encode("utf-8"))
        return _empty_reader()

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_scan)
    rc = mod.main([
        "--job", "scan-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json", "--", "true",
    ])
    assert rc == 2
    assert json.loads(capsys.readouterr().out)["status"] == "config_conflict"

    # Legacy Round 1 .done.json preserves legacy_v1=True without fabricating command_digest,
    # AND is NEVER consulted when .state.json exists (even if corrupt)!
    jdir = state / "leg-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(jdir, 0o700)
    leg = {"schema_version": 1, "status": "succeeded", "job": "leg-job", "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0}
    (jdir / "2026-12-26.done.json").write_text(json.dumps(leg), encoding="utf-8")
    os.chmod(jdir / "2026-12-26.done.json", 0o600)
    k1, r1 = mod.read_local_state(
        state, "leg-job", "2026-12-26", command_digest=digest, now_ts=time.time(),
        valid_non_excluded_hosts={"mac", "bigmac", "vps-hub"},
    )
    assert k1 == "succeeded" and r1 is not None and r1.get("legacy_v1") is True and "command_digest" not in r1

    # Now write a corrupt .state.json -> legacy .done.json must NOT be consulted!
    (jdir / "2026-12-26.state.json").write_text("{corrupt", encoding="utf-8")
    os.chmod(jdir / "2026-12-26.state.json", 0o600)
    k2, r2 = mod.read_local_state(
        state, "leg-job", "2026-12-26", command_digest=digest, now_ts=time.time(),
        valid_non_excluded_hosts={"mac", "bigmac", "vps-hub"},
    )
    assert k2 is None and r2 is None

    # Real remote writer emits typed __ADE_FLEET_WRITER_ACK__ and refuses to overwrite succeeded
    rstate = tmp_path / "rep_ack_state"
    rec = {"schema_version": 1, "state": "succeeded", "job": "ack-job", "window_key": "2026-12-26", "command_digest": digest, "executor_host": "vps-hub", "host": "vps-hub", "exit_code": 0}
    s1 = mod._build_remote_writer_script(str(rstate), "ack-job", "2026-12-26.state.json", ".exec.2026-12-26.lock", digest, json.dumps(rec).encode("utf-8"))
    p1 = subprocess.run(["sh", "-c", mod._remote_python_cmd(s1)], capture_output=True, timeout=10, check=False)
    assert p1.returncode == 0 and mod._parse_writer_ack(p1.stdout) == "ok"
    p2 = subprocess.run(["sh", "-c", mod._remote_python_cmd(s1)], capture_output=True, timeout=10, check=False)
    assert p2.returncode == 0 and mod._parse_writer_ack(p2.stdout) == "already_succeeded"
    # Bare rc=0 stdout without typed ack -> None (yields unconfirmed_ack)
    assert mod._parse_writer_ack(b"ok\n") is None


def test_raw_remote_path_effective_alias_uniqueness_anchored_ssh_and_sanitization(tmp_path: Path, monkeypatch):
    # 1. Raw --remote-state-dir validation BEFORE PurePosixPath normalization
    for bad in ("/", "///", "//var/state", "/var/./state", "/var/../state", "/var//state", "__HOME__", "__HOME__/./x", "rel/path", "/var/a\x07b"):
        with pytest.raises(ValueError):
            mod._resolve_remote_state_template(tmp_path / "outside", bad)
    assert mod._resolve_remote_state_template(tmp_path / "outside", "/var/lib/ade-sched") == "/var/lib/ade-sched"

    # 2. Effective SSH destination uniqueness (explicit ssh_alias colliding with another host's implicit name)
    coll = tmp_path / "coll.toml"
    coll.write_text(
        '[fleet]\n'
        '[[fleet.host]]\nname = "mac"\neligible_workers = true\n'
        '[[fleet.host]]\nname = "other"\nssh_alias = "mac"\neligible_workers = true\n',
        encoding="utf-8",
    )
    os.chmod(coll, 0o600)
    with pytest.raises(ValueError, match="duplicate effective SSH destination"):
        mod.load_fleet_overlay(coll)

    # 3. Line-anchored SSH pre-connect regexes (unanchored substrings rejected; rc 127 shortcut removed)
    assert mod._is_ssh_preconnect_error("ssh: connect to host vps-hub port 22: Connection refused\n", b"") is True
    assert mod._is_ssh_preconnect_error("ssh: Could not resolve hostname vps-hub: Name or service not known\n", b"") is True
    assert mod._is_ssh_preconnect_error("user@vps-hub: Permission denied (publickey).\n", b"") is True
    # Unanchored / non-OpenSSH proxy or command text rejected!
    assert mod._is_ssh_preconnect_error("remote proxy says: Connection refused\n", b"") is False
    assert mod._is_ssh_preconnect_error("fatal: Permission denied\n", b"") is False
    assert mod._is_ssh_preconnect_error("ssh: connect to host x: Connection refused\n", b"output") is False

    # 4. Control characters stripped from inherited PATH
    merged = mod._merge_exec_path("/bad\x7f/bin:/bad\x07/bin:.:/good/shim", "/usr/bin")
    assert merged == "/good/shim:/usr/bin"

    # 5. Strict peer-record sanitization: unhashable / malformed types never raise TypeError
    malformed_peer = {
        "schema_version": 1, "state": "succeeded", "job": "j", "window_key": "2026-12-26",
        "command_digest": "a" * 64, "executor_host": "vps-hub",
        "started_at": "NOT-AN-ISO-DATE-INJECTION", "agent_status": ["unhashable", "list"],
        "attempts": [{"host": "vps-hub", "reason_code": {"bad": "dict"}, "agent_status": ["bad"]}],
    }
    clean = mod._validate_and_sanitize_state_record(malformed_peer)
    assert clean is not None
    assert "started_at" not in clean
    assert "agent_status" not in clean
    assert clean["attempts"][0]["reason_code"] == "remote_wrapper_error"


def test_rc127_without_sentinel_is_ambiguous_and_paseo_local_target_overlay(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # rc=127 without sentinel MUST fail closed as ssh_transport_ambiguous (shortcut removed!)
    def fake_rc127(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(127, b"", b"sh: python3: command not found")
        return _bproc(0, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_rc127)
    rc = mod.main([
        "--job", "rc127-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "ambiguous_fail_closed"
    assert out["attempts"][0]["reason_code"] == "ssh_transport_ambiguous"

    # Caller permissive --fleet-overlay CANNOT override restrictive authoritative target policy (ADE_FLEET_TARGET_OVERLAY)!
    permissive = _write_fleet(tmp_path, bigmac=True, mac=True, vps=False, name="caller_perm.toml")
    restrictive = _write_fleet(tmp_path, bigmac=False, mac=False, vps=False, name="target_restrict.toml")
    monkeypatch.setenv("ADE_FLEET_TARGET_OVERLAY", str(restrictive))
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: _empty_reader() if _is_reader_cmd(argv) else _bproc(0))
    rc_p = mod.main([
        "--job", "hold-local", "--mode", "paseo-agent",
        "--provider", "claude/sonnet", "--paseo-mode", "auto", "--prompt", "hi",
        "--hosts", "mac", "--window-key", "2026-12-26",
        "--fleet-overlay", str(permissive), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json",
    ])
    assert rc_p == 1
    out_p = json.loads(capsys.readouterr().out)
    assert out_p["attempts"][0]["reason_code"] == "target_zero_agent_hold"

    # With permissive target policy, local paseo-agent with valid UUID succeeds
    monkeypatch.setenv("ADE_FLEET_TARGET_OVERLAY", str(permissive))
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: (
        _empty_reader() if _is_reader_cmd(argv)
        else _make_writer_ack("ok") if False
        else (_bproc(0, _make_writer_ack("ok")) if _is_writer_cmd(argv)
              else _bproc(0, json.dumps({"agentId": UUID_2, "status": "completed"}).encode("utf-8")))
    ))
    rc_ok = mod.main([
        "--job", "hold-local", "--mode", "paseo-agent",
        "--provider", "claude/sonnet", "--paseo-mode", "auto", "--prompt", "hi",
        "--hosts", "mac", "--window-key", "2026-12-27",
        "--fleet-overlay", str(permissive), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json",
    ])
    assert rc_ok == 0
    assert json.loads(capsys.readouterr().out)["agent_id"] == UUID_2


def test_local_pgid_kill_lock_hardlink_intermediate_symlink_and_dst_keys(tmp_path: Path):
    # Grandchild pgid kill
    pid_file = tmp_path / "gc.pid"
    script = (
        "import subprocess, sys, time\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(p.pid))\n"
        "time.sleep(60)\n"
    )
    res = mod._run_subprocess_bounded([sys.executable, "-c", script], timeout_s=0.6, grace_s=0.5)
    assert res["timed_out"] is True and res["terminated"] is True
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid_file.read_text().strip()), 0)

    # Hardlinked lock rejected before fchmod
    jdir = tmp_path / "lock_test"
    jdir.mkdir(mode=0o700)
    os.chmod(jdir, 0o700)
    lf = jdir / ".exec.2026-12-26.lock"
    lf.write_text("", encoding="utf-8")
    os.chmod(lf, 0o644)
    os.link(lf, jdir / "copy")
    dfd = os.open(jdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with pytest.raises(PermissionError, match="hardlink"):
            mod._open_and_verify_lock_fd(dfd, ".exec.2026-12-26.lock")
        assert stat.S_IMODE(lf.stat().st_mode) == 0o644
    finally:
        os.close(dfd)

    # Intermediate parent symlink rejected
    real_p = tmp_path / "real_p"
    real_p.mkdir(mode=0o700)
    sym_p = tmp_path / "sym_p"
    sym_p.symlink_to(real_p)
    with pytest.raises(PermissionError, match="symlink"):
        mod._open_trusted_dir_chain(sym_p / "sub" / "job", create=True)

    # DST hourly disambiguation
    tz = ZoneInfo("America/New_York")
    t1 = datetime(2026, 11, 1, 1, 30, tzinfo=tz, fold=0).timestamp()
    t2 = datetime(2026, 11, 1, 1, 30, tzinfo=tz, fold=1).timestamp()
    assert mod.compute_window_key("hourly", "America/New_York", now_ts=t1) == "2026-11-01T01-0400"
    assert mod.compute_window_key("hourly", "America/New_York", now_ts=t2) == "2026-11-01T01-0500"
