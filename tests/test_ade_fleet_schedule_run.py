"""Unit and regression tests for bin/ade-fleet-schedule-run."""
from __future__ import annotations

import base64
import errno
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


def _write_fleet(
    tmp_path: Path, *, bigmac: bool = True, mac: bool = True, vps: bool = True, name: str = "fleet.toml"
) -> Path:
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


def _extract_embedded_cfg(argv: list[str]) -> dict:
    script = shlex.split(argv[-1])[-1]
    marker = "base64.b64decode('"
    idx = script.index(marker) + len(marker)
    end = script.index("'", idx)
    return json.loads(base64.b64decode(script[idx:end]).decode("utf-8"))


def _make_wrapper_sentinel(payload: dict) -> bytes:
    return (f"\n{mod.WRAPPER_SENTINEL}{json.dumps(payload, separators=(',', ':'))}\n").encode("utf-8")


def _make_writer_ack(
    status: str = "ok",
    *,
    attempt_id: str = "",
    command_digest: str = "",
    durability_warning: str | None = None,
) -> bytes:
    obj = {
        "version": 1,
        "status": status,
        "attempt_id": attempt_id,
        "command_digest": command_digest,
        "durability_warning": durability_warning,
    }
    return (f"\n{mod.WRITER_ACK_SENTINEL}{json.dumps(obj, separators=(',', ':'))}\n").encode("utf-8")


def _make_bound_writer_ack(argv: list[str], status: str = "ok", durability_warning: str | None = None) -> bytes:
    cfg = _extract_embedded_cfg(argv)
    return _make_writer_ack(
        status,
        attempt_id=cfg["attempt_id"],
        command_digest=cfg["command_digest"],
        durability_warning=durability_warning,
    )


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
    return (
        argv[0] == "ssh"
        and "legacy_done_name" in argv[-1]
        and mod.WRAPPER_SENTINEL not in argv[-1]
        and mod.WRITER_ACK_SENTINEL not in argv[-1]
    )


def _is_wrapper_cmd(argv: list[str]) -> bool:
    return argv[0] == "ssh" and mod.WRAPPER_SENTINEL in argv[-1]


def _is_writer_cmd(argv: list[str]) -> bool:
    return argv[0] == "ssh" and mod.WRITER_ACK_SENTINEL in argv[-1]


def _ssh_target_alias(argv: list[str]) -> str:
    idx = argv.index("--")
    return argv[idx + 1]


def _empty_reader() -> dict:
    return _bproc(0, json.dumps({
        "status": "ok", "state_exists": False, "state": None,
        "legacy_done": None, "journal_exists": False, "journal": None,
    }).encode("utf-8"))


# --- 1. Host selection, ordering, beacons, dry-run ---


def test_default_ordering_and_exclusions(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    rc = mod.main([
        "--job", "context-budget", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--dry-run", "--json", "--", "echo", "hi",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["candidates"] == ["vps-hub", "mac", "bigmac"]
    assert out["skipped"] == {"dann": "excluded"}


def test_beacon_demotes_overloaded_and_skips_ineligible(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    now = time.time()
    bf, lb = _write_beacons(tmp_path, {
        "vps-hub": {"ts_epoch": now, "admit_workers_ok": False},
        "mac": {"ts_epoch": now, "admit_workers_ok": True},
    })
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    rc = mod.main([
        "--job", "test-job", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--dry-run", "--json", "--", "true",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["candidates"] == ["mac", "vps-hub"]
    assert out["skipped"]["bigmac"] == "not_eligible_workers"


def test_dry_run_writes_no_state_and_pings_nothing(tmp_path: Path, monkeypatch):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=False, vps=False)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    calls = []
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: calls.append(argv) or _bproc(0))
    rc = mod.main([
        "--job", "dry-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--dry-run", "--", "echo", "hi",
    ])
    assert rc == 3 and calls == [] and not state.exists()


# --- 2. Failover, transport 255 vs workload 255, recheck before 2nd candidate ---


def test_failover_primary_to_secondary_stripped_output_and_bound_writer_ack(tmp_path: Path, monkeypatch, capsys):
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
            return _bproc(0, _make_bound_writer_ack(argv, "ok"), b"")
        return _bproc(1, b"SECRET_SHOULD_NOT_PERSIST", b"stderr_secret")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bounded)
    rc = mod.main([
        "--job", "context-budget", "--window-key", "2026-12-26", "--allow-exit", "0,1",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json",
        "--", "__ADE__/bin/context-budget-check", "--instruction-lint",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["executor_host"] == "mac" and out["exit_code"] == 1
    assert [a["reason_code"] for a in out["attempts"]] == ["ssh_preconnect_255", "ok"]
    assert out["replication"]["vps-hub"] == "ok"
    assert not (state / "context-budget" / "2026-12-26.journal.json").exists()
    raw = (state / "context-budget" / "2026-12-26.state.json").read_text(encoding="utf-8")
    assert "SECRET_SHOULD_NOT_PERSIST" not in raw and "stderr_secret" not in raw


def test_transport_255_vs_workload_255_and_recheck_before_second_candidate(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # SSH transport 255 NEVER counts as success even with --allow-exit 0,255; workload 255 DOES
    def fake_t255(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        if _is_writer_cmd(argv):
            return _bproc(0, _make_bound_writer_ack(argv, "ok"), b"")
        return _bproc(255, b"work-255", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_t255)
    rc = mod.main([
        "--job", "e255", "--window-key", "2026-12-26", "--allow-exit", "0,255",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json", "--", "run-it",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["attempts"][0]["reason_code"] == "ssh_preconnect_255"
    assert out["executor_host"] == "mac" and out["exit_code"] == 255

    # Peer re-check before 2nd candidate observes peer completion and short-circuits
    digest = mod.compute_command_digest(mode="exec", job="rc-job", raw_cmd=["run-it"], allow_exit={0})
    reads = {"n": 0}
    local_called = []

    def fake_recheck(argv, **kwargs):
        if _is_reader_cmd(argv):
            reads["n"] += 1
            if reads["n"] >= 3 and _ssh_target_alias(argv) == "vps-hub":
                done = {
                    "schema_version": 1, "state": "succeeded", "job": "rc-job",
                    "window_key": "2026-12-26", "command_digest": digest,
                    "executor_host": "vps-hub", "exit_code": 0,
                }
                return _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": done, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8"))
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        local_called.append(argv)
        return _bproc(0, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_recheck)
    rc2 = mod.main([
        "--job", "rc-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json", "--", "run-it",
    ])
    assert rc2 == 0 and json.loads(capsys.readouterr().out)["status"] == "already_succeeded_peer"
    assert local_called == []


# --- 3. Real concurrent target wrappers & crossed initiator/target locks ---


def test_real_concurrent_target_wrappers_mutual_exclusion(tmp_path: Path):
    rstate = tmp_path / "target state"
    digest = mod.compute_command_digest(mode="exec", job="conc-job", raw_cmd=["sleep"], allow_exit={0})
    base_cfg = {
        "state_dir": str(rstate), "job": "conc-job", "window_key": "2026-12-26", "is_daily": True,
        "command_digest": digest, "initiator_host": "mac", "target_host": "vps-hub",
        "mode": "exec", "allow_exit": [0], "allow_overlap_on_ambiguous": False, "allow_legacy": True,
        "valid_non_excluded_hosts": ["mac", "vps-hub"],
        "exec_path_list": ["/usr/bin", "/bin"], "timeout_s": 10, "grace_s": 2.0,
        "claim_ttl_s": 120.0, "max_capture_bytes": 65536, "max_marker_bytes": 65536,
        "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }
    cfg1 = {**base_cfg, "attempt_id": "att-1", "argv": [sys.executable, "-c", "import time; time.sleep(1.2)"]}
    cfg2 = {**base_cfg, "attempt_id": "att-2", "argv": [sys.executable, "-c", "print('nope')"]}

    p1 = subprocess.Popen([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg1)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    st_path = rstate / "conc-job" / "2026-12-26.state.json"
    dl = time.monotonic() + 5.0
    while not st_path.exists() and time.monotonic() < dl:
        time.sleep(0.05)
    assert st_path.exists() and json.loads(st_path.read_text())["state"] == "running"

    p2 = subprocess.run([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg2)], capture_output=True, timeout=10, check=False)
    out1, _ = p1.communicate(timeout=10)
    assert p1.returncode == 0 and p2.returncode == 0
    s2 = mod._parse_and_validate_wrapper_sentinel(p2.stdout, expected_attempt_id="att-2")
    s1 = mod._parse_and_validate_wrapper_sentinel(out1, expected_attempt_id="att-1")
    assert s2 is not None and s2["status"] == "claimed_busy"
    assert s1 is not None and s1["status"] == "executed" and s1["done_written"] is True
    assert json.loads(st_path.read_text())["state"] == "succeeded"


def test_crossed_initiator_and_target_locks_do_not_deadlock(tmp_path: Path):
    state = tmp_path / "state"
    jdir = state / "cross-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir, 0o700)
    init_fd = os.open(jdir / ".init.2026-12-26.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(init_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        digest = mod.compute_command_digest(mode="exec", job="cross-job", raw_cmd=["true"], allow_exit={0})
        cfg = {
            "state_dir": str(state), "job": "cross-job", "window_key": "2026-12-26", "is_daily": True,
            "command_digest": digest, "attempt_id": "att-cross", "initiator_host": "mac",
            "target_host": "vps-hub", "mode": "exec", "allow_exit": [0],
            "allow_overlap_on_ambiguous": False, "allow_legacy": True, "valid_non_excluded_hosts": ["mac", "vps-hub"],
            "argv": [sys.executable, "-c", "print('ran')"], "exec_path_list": ["/usr/bin", "/bin"],
            "timeout_s": 10, "grace_s": 2.0, "claim_ttl_s": 120.0,
            "max_capture_bytes": 65536, "max_marker_bytes": 65536,
            "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
            "lock_name": ".exec.2026-12-26.lock",
        }
        proc = mod._run_subprocess_bounded([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg)], timeout_s=10)
        assert proc["rc"] == 0
        s = mod._parse_and_validate_wrapper_sentinel(proc["stdout_bytes"], expected_attempt_id="att-cross")
        assert s is not None and s["status"] == "executed" and s["done_written"] is True
    finally:
        fcntl.flock(init_fd, fcntl.LOCK_UN)
        os.close(init_fd)


def test_monotonic_publication_protects_running_and_succeeded_under_concurrent_locks(tmp_path: Path):
    state = tmp_path / "state"
    jdir = state / "mono-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir, 0o700)
    digest = mod.compute_command_digest(mode="exec", job="mono-job", raw_cmd=["true"], allow_exit={0})
    now = time.time()
    dfd = os.open(jdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        run_rec = mod._make_running_state(
            attempt_id="att-local-run", job="mono-job", window_key="2026-12-26",
            command_digest=digest, initiator_host="vps-hub", executor_host="mac",
            pid=os.getpid(), now_ts=now, ttl_s=300.0,
        )
        mod._atomic_write_json_in_dir(dfd, "2026-12-26.state.json", run_rec)

        exec_fd = mod._open_and_verify_lock_fd(dfd, ".exec.2026-12-26.lock")
        fcntl.flock(exec_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            out_status, _, _ = mod._publish_state_monotonic_locked(
                dfd, job="mono-job", window_key="2026-12-26", command_digest=digest,
                new_record={
                    "schema_version": 1, "state": "succeeded", "job": "mono-job",
                    "window_key": "2026-12-26", "command_digest": digest,
                    "executor_host": "vps-hub", "attempt_id": "att-peer-1", "exit_code": 0,
                },
                valid_non_excluded_hosts={"mac", "vps-hub"},
            )
            assert out_status == "claimed_busy"
            assert json.loads((jdir / "2026-12-26.state.json").read_text())["state"] == "running"
        finally:
            fcntl.flock(exec_fd, fcntl.LOCK_UN)
            os.close(exec_fd)

        # Same attempt transitions running -> succeeded; subsequent publish NEVER overwrites succeeded
        out_ok, _, _ = mod._publish_state_monotonic_locked(
            dfd, job="mono-job", window_key="2026-12-26", command_digest=digest,
            new_record={
                "schema_version": 1, "state": "succeeded", "job": "mono-job",
                "window_key": "2026-12-26", "command_digest": digest,
                "executor_host": "mac", "attempt_id": "att-local-run", "exit_code": 0,
            },
            valid_non_excluded_hosts={"mac", "vps-hub"},
        )
        assert out_ok == "ok"
        out_dup, eff, _ = mod._publish_state_monotonic_locked(
            dfd, job="mono-job", window_key="2026-12-26", command_digest=digest,
            new_record={
                "schema_version": 1, "state": "ambiguous", "job": "mono-job",
                "window_key": "2026-12-26", "command_digest": digest,
                "executor_host": "vps-hub", "attempt_id": "att-late", "started_epoch": now,
                "reason_code": "ssh_transport_ambiguous",
            },
            valid_non_excluded_hosts={"mac", "vps-hub"},
        )
        assert out_dup == "already_succeeded" and eff is not None and eff["executor_host"] == "mac"
    finally:
        os.close(dfd)


# --- 4. Round 5 HIGH II.1 regressions: per-attempt journal, expired running -> ambiguous, corrupt fail-closed ---


def test_per_attempt_journal_survives_override_preconnect_failure(tmp_path: Path, monkeypatch, capsys):
    """Interrupted A -> override B -> B pre-connect failure -> default run (no override) STILL fails closed on A!"""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    digest = mod.compute_command_digest(mode="exec", job="j-multi", raw_cmd=["work"], allow_exit={0})
    jdir = state / "j-multi"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir, 0o700)
    # Seed interrupted attempt A in journal (simulating killed initiator mid-SSH to vps-hub)
    dfd = os.open(jdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        mod._journal_add_attempt(
            dfd, attempt_id="att-interrupted-A", job="j-multi", window_key="2026-12-26",
            command_digest=digest, initiator_host="mac", target_host="vps-hub",
            started_ts=time.time() - 60.0, valid_non_excluded_hosts={"mac", "bigmac", "vps-hub"},
        )
    finally:
        os.close(dfd)

    # Override run targets bigmac (B), which gets anchored pre-connect failure -> deletes ONLY B, leaves A intact!
    def fake_b_refused(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host bigmac port 22: Connection refused")
        return _bproc(1, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_b_refused)
    rc_ov = mod.main([
        "--job", "j-multi", "--window-key", "2026-12-26", "--hosts", "bigmac",
        "--allow-overlap-on-ambiguous", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "work",
    ])
    assert rc_ov == 1
    capsys.readouterr()

    # Journal MUST still contain att-interrupted-A!
    jdata = json.loads((jdir / "2026-12-26.journal.json").read_text())
    assert list(jdata["unresolved"].keys()) == ["att-interrupted-A"]

    # Subsequent DEFAULT run (no override) MUST fail closed on A without executing!
    ran_exec = []
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: _empty_reader() if _is_reader_cmd(argv) else ran_exec.append(argv) or _bproc(0))
    rc_def = mod.main([
        "--job", "j-multi", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "work",
    ])
    assert rc_def == 1
    out_def = json.loads(capsys.readouterr().out)
    assert out_def["status"] == "ambiguous_fail_closed"
    assert out_def["state_record"]["attempt_id"] == "att-interrupted-A"
    assert ran_exec == []


def test_expired_running_becomes_ambiguous_and_preserves_prior_ambiguous_ids(tmp_path: Path):
    """Expired unconfirmed running -> ambiguous; interrupted override running -> restores original prior_ambiguous IDs!"""
    digest = "a" * 64
    now = time.time()
    # 1. Plain expired running -> ambiguous (expired_running_unconfirmed), never absent!
    expired_run = {
        "schema_version": 1, "state": "running", "job": "j", "window_key": "2026-12-26",
        "command_digest": digest, "attempt_id": "att-crashed", "executor_host": "vps-hub",
        "initiator_host": "mac", "started_epoch": now - 600.0, "ttl_s": 120.0,
        "expires_epoch": now - 480.0, "agent_id": UUID_1,
    }
    k, rec = mod._classify_state_record(
        expired_run, job="j", window_key="2026-12-26", command_digest=digest,
        now_ts=now, valid_non_excluded_hosts={"vps-hub", "mac"}, queried_peer_host="vps-hub",
    )
    assert k == "ambiguous" and rec["reason_code"] == "expired_running_unconfirmed"
    assert rec["attempt_id"] == "att-crashed" and rec["agent_id"] == UUID_1

    # 2. Target unresolved_attempts [A] -> interrupted replacement B (running expired) -> preserves BOTH A & B flat!
    orig_amb = mod._make_ambiguous_state(
        attempt_id="att-orig-1", job="j", window_key="2026-12-26", command_digest=digest,
        initiator_host="mac", executor_host="vps-hub", started_ts=now - 1000.0,
        reason_code="paseo_permission", agent_id=UUID_2, agent_status="permission",
    )
    override_expired = {
        **expired_run, "attempt_id": "att-override-2", "unresolved_attempts": orig_amb["unresolved_attempts"],
    }
    k2, rec2 = mod._classify_state_record(
        override_expired, job="j", window_key="2026-12-26", command_digest=digest,
        now_ts=now, valid_non_excluded_hosts={"vps-hub", "mac"}, queried_peer_host="vps-hub",
    )
    assert k2 == "ambiguous"
    by_id = {u["attempt_id"]: u for u in rec2["unresolved_attempts"]}
    assert set(by_id.keys()) == {"att-orig-1", "att-override-2"}
    assert by_id["att-orig-1"]["agent_id"] == UUID_2 and by_id["att-orig-1"]["reason_code"] == "paseo_permission"
    assert by_id["att-override-2"]["agent_id"] == UUID_1 and by_id["att-override-2"]["reason_code"] == "expired_running_unconfirmed"


def test_corrupt_state_and_corrupt_journal_fail_closed(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # Corrupt .state.json fails closed (exit 1), NEVER treated as absent!
    jdir1 = state / "corrupt-st"
    jdir1.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir1, 0o700)
    (jdir1 / "2026-12-26.state.json").write_text("{corrupt json", encoding="utf-8")
    os.chmod(jdir1 / "2026-12-26.state.json", 0o600)
    ran = []
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: ran.append(argv) or _bproc(0))
    rc1 = mod.main([
        "--job", "corrupt-st", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc1 == 1 and ran == []
    assert json.loads(capsys.readouterr().out)["state_record"]["reason_code"] == "corrupt_state_file"

    # Corrupt .journal.json fails closed (exit 1), NEVER treated as absent!
    jdir2 = state / "corrupt-j"
    jdir2.mkdir(parents=True, mode=0o700)
    os.chmod(jdir2, 0o700)
    (jdir2 / "2026-12-26.journal.json").write_text("not-json", encoding="utf-8")
    os.chmod(jdir2 / "2026-12-26.journal.json", 0o600)
    rc2 = mod.main([
        "--job", "corrupt-j", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc2 == 1 and ran == []
    assert json.loads(capsys.readouterr().out)["state_record"]["reason_code"] == "corrupt_journal_file"


# --- 5. Round 5 HIGH II.2 regressions: post-rename fsync fault injection & lock-protected pruning ---


def test_post_rename_dir_fsync_error_preserves_visible_succeeded(tmp_path: Path, monkeypatch, capsys):
    """Fault-injected post-rename os.fsync(dirfd) EIO MUST preserve visible succeeded and emit durability_warning."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=False)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # Pre-create the job directory so this test specifically exercises post-rename succeeded dir fsync (not ancestor mkdir fsync)
    fdir = state / "fsync-job"
    fdir.mkdir(parents=True, mode=0o700)
    for anc in (state.parent.parent.parent, state.parent.parent, state.parent, state, fdir):
        if anc.exists():
            os.chmod(anc, 0o700)

    real_fsync = os.fsync
    st_file = fdir / "2026-12-26.state.json"

    def failing_post_succeeded_dir_fsync(fd):
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode) and st_file.exists():
            try:
                if json.loads(st_file.read_text(encoding="utf-8")).get("state") == "succeeded":
                    raise OSError(errno.EIO, "simulated post-succeeded dir fsync I/O error")
            except ValueError:
                pass
        return real_fsync(fd)

    monkeypatch.setattr(mod.os, "fsync", failing_post_succeeded_dir_fsync)
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: _empty_reader() if _is_reader_cmd(argv) else _bproc(0, b"ok"))
    rc = mod.main([
        "--job", "fsync-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "succeeded"
    assert out["durability_warning"] == "dir_fsync_failed"
    assert out["local_cache_status"] == "ok_durability_warning"
    # Visible state file on disk MUST remain succeeded (NEVER overwritten with ambiguous!)
    saved = json.loads((state / "fsync-job" / "2026-12-26.state.json").read_text())
    assert saved["state"] == "succeeded"


def test_prune_old_markers_skips_locked_window_and_preserves_ambiguous_and_journal(tmp_path: Path):
    state = tmp_path / "state"
    jdir = state / "prune-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir, 0o700)
    old_ts = time.time() - 60 * 86400

    f_free = jdir / "2026-01-01.state.json"
    f_locked = jdir / "2026-01-02.state.json"
    f_amb = jdir / "2026-01-03.state.json"
    f_jour = jdir / "2026-01-04.journal.json"
    f_free.write_text(json.dumps({"state": "succeeded"}), encoding="utf-8")
    f_locked.write_text(json.dumps({"state": "succeeded"}), encoding="utf-8")
    f_amb.write_text(json.dumps({"state": "ambiguous"}), encoding="utf-8")
    f_jour.write_text(json.dumps({"unresolved": {}}), encoding="utf-8")
    for f in (f_free, f_locked, f_amb, f_jour):
        os.chmod(f, 0o600)
        os.utime(f, (old_ts, old_ts))

    # Hold .exec.2026-01-02.lock -> prune_old_markers MUST skip 2026-01-02!
    lfd = os.open(jdir / ".exec.2026-01-02.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        mod.prune_old_markers(state, "prune-job", retention_days=30)
    finally:
        fcntl.flock(lfd, fcntl.LOCK_UN)
        os.close(lfd)

    assert not f_free.exists()
    assert f_locked.exists()
    assert f_amb.exists()
    assert f_jour.exists()


# --- 6. Reconciliation, override consistency, third-host replica, live TTL & clock skew ---


def test_peer_reconciliation_and_direct_allow_overlap_on_ambiguous(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    digest = mod.compute_command_digest(mode="exec", job="rec-job", raw_cmd=["do-work"], allow_exit={0})

    # 1. Lost SSH -> ambiguous locally; next run reconciles to vps-hub's succeeded (reconciled_succeeded, exit 0)
    def fake_drop(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"client_loop: send disconnect: Broken pipe")
        return _bproc(0)

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_drop)
    assert mod.main([
        "--job", "rec-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "do-work",
    ]) == 1
    capsys.readouterr()

    def fake_reconcile(argv, **kwargs):
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
            succ = {
                "schema_version": 1, "state": "succeeded", "job": "rec-job",
                "window_key": "2026-12-26", "command_digest": digest,
                "executor_host": "vps-hub", "exit_code": 0,
            }
            return _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": succ, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8"))
        return _empty_reader()

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_reconcile)
    rc_rec = mod.main([
        "--job", "rec-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "do-work",
    ])
    assert rc_rec == 0 and json.loads(capsys.readouterr().out)["status"] == "reconciled_succeeded"

    # 2. Direct --allow-overlap-on-ambiguous bypasses unresolved ambiguity and succeeds on mac
    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_drop)
    assert mod.main([
        "--job", "rec-job", "--window-key", "2026-12-27",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "do-work",
    ]) == 1
    capsys.readouterr()

    ran = []

    def fake_ov(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        if _is_writer_cmd(argv):
            return _bproc(0, _make_bound_writer_ack(argv, "ok"), b"")
        ran.append(argv)
        return _bproc(0, b"ok")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_ov)
    rc_ov = mod.main([
        "--job", "rec-job", "--window-key", "2026-12-27", "--allow-overlap-on-ambiguous",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "do-work",
    ])
    assert rc_ov == 0 and len(ran) == 1
    assert json.loads(capsys.readouterr().out)["executor_host"] == "mac"


def test_third_host_replica_accepted_and_excluded_executor_rejected(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    digest = mod.compute_command_digest(mode="exec", job="rep-job", raw_cmd=["true"], allow_exit={0})
    valid_replica = {
        "schema_version": 1, "state": "succeeded", "job": "rep-job", "window_key": "2026-12-26",
        "command_digest": digest, "executor_host": "vps-hub", "replicated_from": "vps-hub", "exit_code": 0,
    }
    ran = []

    def fake_rep(argv, **kwargs):
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "bigmac":
            return _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": valid_replica, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8"))
        if _is_reader_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        ran.append(argv)
        return _bproc(0)

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_rep)
    rc = mod.main([
        "--job", "rep-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json", "--", "true",
    ])
    assert rc == 0 and ran == []
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "already_succeeded_peer" and out["executor_host"] == "vps-hub" and out["replicated_from"] == "bigmac"

    # Excluded executor "dann" rejected as corrupt_state
    k_bad, _ = mod._classify_state_record(
        {**valid_replica, "executor_host": "dann"}, job="rep-job", window_key="2026-12-26",
        command_digest=digest, now_ts=time.time(),
        valid_non_excluded_hosts={"mac", "bigmac", "vps-hub"}, queried_peer_host="bigmac",
    )
    assert k_bad == "corrupt_state"


def test_live_running_ttl_clock_skew_bounded_timestamps_and_missing_exit_code():
    now = time.time()
    digest = "a" * 64
    # Live running bounded by attempt's own ttl_s
    valid_run = {
        "schema_version": 1, "state": "running", "job": "j", "window_key": "2026-12-26",
        "command_digest": digest, "attempt_id": "a1", "executor_host": "vps-hub",
        "started_epoch": now - 200.0, "ttl_s": 600.0, "expires_epoch": now + 400.0,
    }
    k, _ = mod._classify_state_record(
        valid_run, job="j", window_key="2026-12-26", command_digest=digest,
        now_ts=now, valid_non_excluded_hosts={"vps-hub"}, queried_peer_host="vps-hub",
    )
    assert k == "running"

    # Future clock skew > 60s -> corrupt_state
    k_skew, _ = mod._classify_state_record(
        {**valid_run, "started_epoch": now + 120.0, "expires_epoch": now + 720.0},
        job="j", window_key="2026-12-26", command_digest=digest,
        now_ts=now, valid_non_excluded_hosts={"vps-hub"}, queried_peer_host="vps-hub",
    )
    assert k_skew == "corrupt_state"

    # Out-of-range finite timestamp (e.g. 1e20) rejected cleanly WITHOUT raising OverflowError/ValueError!
    assert mod._validate_and_sanitize_state_record({**valid_run, "started_epoch": 1e20, "expires_epoch": 1e20}) is None
    assert mod._validate_and_sanitize_state_record({**valid_run, "started_epoch": -50.0}) is None

    # Missing or invalid exit_code on succeeded record rejected (never defaults to 0!)
    no_ec = {
        "schema_version": 1, "state": "succeeded", "job": "j", "window_key": "2026-12-26",
        "command_digest": digest, "executor_host": "vps-hub",
    }
    assert mod._validate_and_sanitize_state_record(no_ec) is None
    assert mod._validate_and_sanitize_state_record({**no_ec, "exit_code": True}) is None
    assert mod._validate_and_sanitize_state_record({**no_ec, "exit_code": 0}) is not None


# --- 7. Round 5 MEDIUM II.3 regressions: daily-only legacy, never reconciles journal, peer conflict scan, bound writer ack ---


def test_daily_only_legacy_done_and_never_reconciles_journal(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    digest = mod.compute_command_digest(mode="exec", job="leg-job", raw_cmd=["true"], allow_exit={0})

    # 1. Non-daily window (hourly) NEVER consults legacy .done.json!
    jdir = state / "leg-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir, 0o700)
    hr_leg = {"schema_version": 1, "status": "succeeded", "job": "leg-job", "window_key": "2026-12-26T01-0500", "host": "vps-hub", "exit_code": 0}
    (jdir / "2026-12-26T01-0500.done.json").write_text(json.dumps(hr_leg), encoding="utf-8")
    os.chmod(jdir / "2026-12-26T01-0500.done.json", 0o600)
    kh, rh = mod.read_local_state(
        state, "leg-job", "2026-12-26T01-0500", command_digest=digest, now_ts=time.time(),
        valid_non_excluded_hosts={"mac", "vps-hub"},
    )
    assert kh is None and rh is None

    # 2. Daily legacy .done.json NEVER reconciles/clears an unresolved journal!
    dfd = os.open(jdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        mod._journal_add_attempt(
            dfd, attempt_id="att-unres-1", job="leg-job", window_key="2026-12-26",
            command_digest=digest, initiator_host="mac", target_host="vps-hub",
            started_ts=time.time() - 30.0, valid_non_excluded_hosts={"mac", "vps-hub"},
        )
    finally:
        os.close(dfd)

    daily_leg = {"schema_version": 1, "status": "succeeded", "job": "leg-job", "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0}
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: (
        _bproc(0, json.dumps({"status": "ok", "state_exists": False, "state": None, "legacy_done": daily_leg, "journal_exists": False, "journal": None}).encode("utf-8"))
        if _is_reader_cmd(argv) else _bproc(0)
    ))
    rc = mod.main([
        "--job", "leg-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc == 1
    assert json.loads(capsys.readouterr().out)["status"] == "ambiguous_fail_closed"
    assert (jdir / "2026-12-26.journal.json").exists()


def test_full_peer_conflict_scan_and_bound_writer_ack_and_legacy_respect(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    digest = mod.compute_command_digest(mode="exec", job="scan-job", raw_cmd=["true"], allow_exit={0})

    bigmac_succ = {
        "schema_version": 1, "state": "succeeded", "job": "scan-job",
        "window_key": "2026-12-26", "command_digest": digest, "executor_host": "bigmac", "exit_code": 0,
    }
    vps_conflict = {
        "schema_version": 1, "state": "succeeded", "job": "scan-job",
        "window_key": "2026-12-26", "command_digest": "f" * 64, "executor_host": "vps-hub", "exit_code": 0,
    }

    def fake_scan(argv, **kwargs):
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "bigmac":
            return _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": bigmac_succ, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8"))
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
            return _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": vps_conflict, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8"))
        return _empty_reader()

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_scan)
    rc = mod.main([
        "--job", "scan-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json", "--", "true",
    ])
    assert rc == 2 and json.loads(capsys.readouterr().out)["status"] == "config_conflict"

    # Real remote writer: bound ack (attempt_id + command_digest) & respects existing daily legacy .done.json!
    rstate = tmp_path / "rep_ack_state"
    jdir = rstate / "ack-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(rstate, 0o700)
    os.chmod(jdir, 0o700)
    (jdir / "2026-12-26.done.json").write_text(json.dumps({
        "schema_version": 1, "status": "succeeded", "job": "ack-job",
        "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0,
    }), encoding="utf-8")
    os.chmod(jdir / "2026-12-26.done.json", 0o600)

    rec = {
        "schema_version": 1, "state": "succeeded", "job": "ack-job", "window_key": "2026-12-26",
        "command_digest": digest, "executor_host": "mac", "host": "mac", "exit_code": 0, "attempt_id": "att-w1",
    }
    s = mod._build_remote_writer_script(
        str(rstate), "ack-job", "2026-12-26", digest, "att-w1", {"mac", "vps-hub"}, json.dumps(rec).encode("utf-8"),
    )
    p = subprocess.run(["sh", "-c", mod._remote_python_cmd(s)], capture_output=True, timeout=10, check=False)
    assert p.returncode == 0
    ack_st, _ = mod._parse_writer_ack(p.stdout, expected_attempt_id="att-w1", expected_command_digest=digest)
    assert ack_st == "already_succeeded"
    # Mismatched attempt_id or digest rejected!
    assert mod._parse_writer_ack(p.stdout, expected_attempt_id="att-WRONG", expected_command_digest=digest) == (None, None)
    assert mod._parse_writer_ack(p.stdout, expected_attempt_id="att-w1", expected_command_digest="0" * 64) == (None, None)


# --- 8. Round 5 MEDIUM II.4 regressions: negative-outcome frame checks, journal preservation, signal never matches allow-exit ---


def test_negative_outcome_frame_consistency_journal_retention_and_signal_allow_exit(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    digest = "a" * 64

    base_frame = {
        "version": 1, "attempt_id": "att-1", "status": "executed",
        "child_rc": 1, "timed_out": False, "terminated": True,
        "done_written": False, "ambiguous": False, "reason_code": "exit_nonzero",
        "agent_id": None, "agent_status": None, "diag_preview": "",
    }
    # terminated=False, timed_out=False, ambiguous=False MUST be rejected!
    assert mod._parse_and_validate_wrapper_sentinel(
        _make_wrapper_sentinel({**base_frame, "terminated": False}), expected_attempt_id="att-1"
    ) is None
    # agent_status="permission" with ambiguous=False MUST be rejected!
    assert mod._parse_and_validate_wrapper_sentinel(
        _make_wrapper_sentinel({**base_frame, "agent_status": "permission", "reason_code": "paseo_permission"}),
        expected_attempt_id="att-1",
    ) is None
    # config_conflict with non-hex or matching digest MUST be rejected!
    assert mod._parse_and_validate_wrapper_sentinel(
        _make_wrapper_sentinel({"version": 1, "attempt_id": "att-1", "status": "config_conflict", "state_record": {"found_digest": "not-hex"}}),
        expected_attempt_id="att-1", command_digest=digest,
    ) is None
    assert mod._parse_and_validate_wrapper_sentinel(
        _make_wrapper_sentinel({"version": 1, "attempt_id": "att-1", "status": "config_conflict", "state_record": {"found_digest": digest}}),
        expected_attempt_id="att-1", command_digest=digest,
    ) is None

    # End-to-end: rejected frame (terminated=False, ambiguous=False) AND nonzero outer SSH with valid frame
    # BOTH fail closed AND retain the unresolved journal entry!
    for wkey, bad_kind in (("2026-12-26", "unterminated_false_amb"), ("2026-12-27", "nonzero_ssh_with_frame")):
        def fake_bad(argv, _bk=bad_kind, **kwargs):
            if _is_reader_cmd(argv):
                return _empty_reader()
            if _is_wrapper_cmd(argv):
                cfg = _extract_embedded_cfg(argv)
                if _bk == "unterminated_false_amb":
                    return _bproc(0, _make_wrapper_sentinel({**base_frame, "attempt_id": cfg["attempt_id"], "terminated": False}))
                good = {**base_frame, "attempt_id": cfg["attempt_id"], "child_rc": 0, "done_written": True, "reason_code": "ok"}
                return _bproc(1, _make_wrapper_sentinel(good), b"ssh dropped")
            return _bproc(0)

        monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bad)
        rc = mod.main([
            "--job", "neg-frame", "--window-key", wkey,
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--no-notify", "--json", "--", "run-it",
        ])
        assert rc == 1
        assert json.loads(capsys.readouterr().out)["status"] == "ambiguous_fail_closed"
        assert (state / "neg-frame" / f"{wkey}.journal.json").exists()

    # POSIX signal-killed exit (-15 -> 143) NEVER matches --allow-exit even when 143 is in allow_exit!
    sig_res = mod._evaluate_execution_result(
        host="mac", attempt_id="att-s", mode="exec", allow_exit={0, 143},
        started_at=mod._utc_now_iso(), rc=-15, stdout_bytes=b"", stderr_bytes=b"",
        timed_out=False, terminated=True, signaled=True,
    )
    assert sig_res["ok"] is False and sig_res["rc"] == 143 and sig_res["reason_code"] == "signaled_exit"


def test_200kib_remote_output_and_real_signal_in_wrapper(tmp_path: Path):
    rstate = tmp_path / "rstate"
    digest = mod.compute_command_digest(mode="exec", job="bigout-job", raw_cmd=["big"], allow_exit={0})
    base_cfg = {
        "state_dir": str(rstate), "job": "bigout-job", "window_key": "2026-12-26", "is_daily": True,
        "command_digest": digest, "initiator_host": "mac", "target_host": "vps-hub",
        "mode": "exec", "allow_exit": [0, 143], "allow_overlap_on_ambiguous": False, "allow_legacy": True,
        "valid_non_excluded_hosts": ["mac", "vps-hub"],
        "exec_path_list": ["/usr/bin", "/bin"], "timeout_s": 10, "grace_s": 2.0,
        "claim_ttl_s": 120.0, "max_capture_bytes": mod.MAX_CAPTURE_BYTES,
        "max_marker_bytes": mod.MAX_MARKER_BYTES,
        "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }
    # 1. Real 210 KiB stdout + 50 KiB stderr through real outer 256 KiB capture
    cfg_big = {**base_cfg, "attempt_id": "att-big", "argv": [sys.executable, "-c", "import sys; sys.stdout.write('A'*215040); sys.stderr.write('B'*51200)"]}
    p_big = mod._run_subprocess_bounded([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg_big)], timeout_s=15)
    assert p_big["rc"] == 0 and len(p_big["stdout_bytes"]) < mod.MAX_SENTINEL_BYTES
    s_big = mod._parse_and_validate_wrapper_sentinel(p_big["stdout_bytes"], expected_attempt_id="att-big")
    assert s_big is not None and s_big["done_written"] is True and s_big["reason_code"] == "ok"

    # 2. Real SIGTERM child with 143 in allow_exit MUST STILL NOT succeed (signaled_exit)!
    cfg_sig = {**base_cfg, "window_key": "2026-12-27", "state_name": "2026-12-27.state.json", "lock_name": ".exec.2026-12-27.lock", "attempt_id": "att-sig", "argv": [sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGTERM)"]}
    p_sig = mod._run_subprocess_bounded([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg_sig)], timeout_s=10)
    s_sig = mod._parse_and_validate_wrapper_sentinel(p_sig["stdout_bytes"], expected_attempt_id="att-sig")
    assert s_sig is not None and s_sig["child_rc"] == 143 and s_sig["signaled"] is True and s_sig["reason_code"] == "signaled_exit" and s_sig["done_written"] is False


# --- 9. Round 5 MEDIUM II.5 + behavioral Paseo tests: target hold inside .exec lock, no prod env override, quota ignored on success ---


def test_physical_target_hold_revalidated_inside_exec_lock_and_no_env_override(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    target_fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True, name="target_fleet.toml")
    rstate = tmp_path / "rstate"
    marker_file = tmp_path / "should_not_exist"
    digest = mod.compute_command_digest(
        mode="paseo-agent", job="hold-job", provider="claude/sonnet", paseo_mode="auto", prompt="hi", allow_exit={0}
    )
    base_cfg = {
        "state_dir": str(rstate), "job": "hold-job", "window_key": "2026-12-26", "is_daily": True,
        "command_digest": digest, "initiator_host": "mac", "mode": "paseo-agent",
        "allow_exit": [0], "allow_overlap_on_ambiguous": False, "allow_legacy": True,
        "valid_non_excluded_hosts": ["bigmac", "mac", "vps-hub"],
        "argv": [sys.executable, "-c", f"open({str(marker_file)!r}, 'w').write('ran')"],
        "exec_path_list": ["/usr/bin", "/bin"], "timeout_s": 10, "grace_s": 2.0,
        "claim_ttl_s": 120.0, "max_capture_bytes": mod.MAX_CAPTURE_BYTES,
        "max_marker_bytes": mod.MAX_MARKER_BYTES,
        "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }
    env = dict(os.environ)
    env["ADE_FLEET_LOCAL_HOST"] = "bigmac"

    # Wrong physical host (initiator asked for vps-hub, landed on bigmac) -> target_host_mismatch
    s_mis = mod._build_remote_exec_wrapper_script({**base_cfg, "attempt_id": "att-m", "target_host": "vps-hub"}, _target_policy_path=str(target_fleet))
    p1 = mod._run_subprocess_bounded([sys.executable, "-c", s_mis], env=env, timeout_s=10)
    r1 = mod._parse_and_validate_wrapper_sentinel(p1["stdout_bytes"], expected_attempt_id="att-m")
    assert r1 is not None and r1["reason_code"] == "target_host_mismatch" and not marker_file.exists()

    # Right host name (bigmac) but held -> target_zero_agent_hold
    s_hold = mod._build_remote_exec_wrapper_script({**base_cfg, "attempt_id": "att-h", "target_host": "bigmac"}, _target_policy_path=str(target_fleet))
    p2 = mod._run_subprocess_bounded([sys.executable, "-c", s_hold], env=env, timeout_s=10)
    r2 = mod._parse_and_validate_wrapper_sentinel(p2["stdout_bytes"], expected_attempt_id="att-h")
    assert r2 is not None and r2["reason_code"] == "target_zero_agent_hold" and not marker_file.exists()

    # Production ADE_FLEET_TARGET_OVERLAY env var is IGNORED (fixed ~/.config/djbclark-ade/fleet.toml via seam)
    monkeypatch.setenv("ADE_FLEET_TARGET_OVERLAY", str(target_fleet))
    assert mod._target_policy_overlay_path() == Path.home() / ".config/djbclark-ade/fleet.toml"

    # Local hold revalidated inside .exec lock: if lock is held, returns claimed_busy BEFORE hold check runs
    jdir = state / "lock-order"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir, 0o700)
    hold_checked = []
    monkeypatch.setattr(mod, "_check_local_target_zero_agent_hold", lambda h: hold_checked.append(h) or "target_zero_agent_hold")
    lfd = os.open(jdir / ".exec.2026-12-26.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        res = mod.execute_on_host(
            "mac", {"name": "mac", "eligible_workers": True}, "mac", ["paseo"],
            job="lock-order", window_key="2026-12-26", command_digest=digest,
            mode="paseo-agent", allow_exit={0}, timeout_s=10, ssh_timeout_s=5,
            state_dir=state, remote_state_template="__HOME__/x",
            valid_non_excluded_hosts={"mac"},
        )
        assert res["short_circuit"] == "claimed_busy"
        assert hold_checked == []  # Proves hold check happens INSIDE .exec lock!
    finally:
        fcntl.flock(lfd, fcntl.LOCK_UN)
        os.close(lfd)


def test_paseo_behavioral_quota_ignored_on_completed_preserves_id_on_permission_and_rejects_bad_uuid(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    monkeypatch.setattr(mod, "_target_policy_overlay_path", lambda: fleet)

    # 1. Quota text inside completed exit 0 with valid UUID is IGNORED -> SUCCEEDS!
    seen_argv = []

    def fake_ok(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            cfg = _extract_embedded_cfg(argv)
            return _bproc(0, _make_wrapper_sentinel({
                "version": 1, "attempt_id": cfg["attempt_id"], "status": "executed",
                "child_rc": 0, "timed_out": False, "terminated": True,
                "done_written": False, "ambiguous": False, "reason_code": "quota_error",
                "agent_id": UUID_1, "agent_status": "error", "diag_preview": "",
            }))
        if _is_writer_cmd(argv):
            return _bproc(0, _make_bound_writer_ack(argv, "ok"), b"")
        seen_argv.append(argv)
        return _bproc(0, json.dumps({"agentId": UUID_2, "status": "completed", "title": "insufficient_quota discussion"}).encode("utf-8"))

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_ok)
    rc = mod.main([
        "--job", "ag-ok", "--mode", "paseo-agent", "--provider", "claude/sonnet",
        "--paseo-mode", "auto", "--repo", "my-repo", "--prompt=--dash prompt",
        "--window-key", "2026-12-26", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb), "--state-dir", str(state), "--json",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["agent_id"] == UUID_2 and out["attempts"][0]["reason_code"] == "quota_error"
    assert "--json" in seen_argv[0] and "ade.repo=my-repo" in seen_argv[0] and seen_argv[0][seen_argv[0].index("--") + 1] == "--dash prompt"

    # 2. Permission status preserves valid UUID agent_id in durable ambiguous state
    def fake_perm(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        return _bproc(0, json.dumps({"agentId": UUID_1, "status": "permission"}).encode("utf-8"))

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_perm)
    rc_p = mod.main([
        "--job", "ag-perm", "--mode", "paseo-agent", "--provider", "claude/sonnet",
        "--paseo-mode", "auto", "--prompt", "hi", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json",
    ])
    assert rc_p == 1
    out_p = json.loads(capsys.readouterr().out)
    assert out_p["state_record"]["agent_id"] == UUID_1 and out_p["state_record"]["reason_code"] == "paseo_permission"

    # 3. Missing/invalid UUID on completed fails closed (paseo_missing_agent_id)
    def fake_bad_uuid(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        return _bproc(0, json.dumps({"agentId": "not-a-uuid", "status": "completed"}).encode("utf-8"))

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bad_uuid)
    rc_u = mod.main([
        "--job", "ag-uuid", "--mode", "paseo-agent", "--provider", "claude/sonnet",
        "--paseo-mode", "auto", "--prompt", "hi", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json",
    ])
    assert rc_u == 1 and json.loads(capsys.readouterr().out)["attempts"][1]["reason_code"] == "paseo_missing_agent_id"


# --- 10. Real remote reader (spaces/apostrophes, oversized, symlinks), enrollment, path/alias/SSH/sanitization/pgid/locks ---


def test_real_remote_reader_spaces_apostrophes_oversized_and_unsafe_files(tmp_path: Path):
    rstate = tmp_path / "dir with space's"
    jdir = rstate / "job1"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(rstate, 0o700)
    os.chmod(jdir, 0o700)
    st_obj = {"schema_version": 1, "state": "succeeded", "job": "job1", "window_key": "2026-12-26"}
    st_file = jdir / "2026-12-26.state.json"
    st_file.write_text(json.dumps(st_obj), encoding="utf-8")
    os.chmod(st_file, 0o600)

    script = mod._build_remote_reader_script(str(rstate), "job1", "2026-12-26")
    p1 = subprocess.run(["sh", "-c", mod._remote_python_cmd(script)], capture_output=True, text=True, timeout=10, check=False)
    assert p1.returncode == 0 and json.loads(p1.stdout)["state"] == st_obj

    # Oversized (> 64 KiB) returns state_exists=True, state=None (fail-closed corrupt_state!)
    st_file.write_text("{" + " " * (mod.MAX_MARKER_BYTES + 100) + "}", encoding="utf-8")
    p2 = subprocess.run(["sh", "-c", mod._remote_python_cmd(script)], capture_output=True, text=True, timeout=10, check=False)
    res2 = json.loads(p2.stdout)
    assert p2.returncode == 0 and res2["state_exists"] is True and res2["state"] is None

    # World-writable file rejected
    st_file.write_text(json.dumps(st_obj), encoding="utf-8")
    os.chmod(st_file, 0o666)
    p3 = subprocess.run(["sh", "-c", mod._remote_python_cmd(script)], capture_output=True, text=True, timeout=10, check=False)
    assert p3.returncode == 0 and json.loads(p3.stdout)["state"] is None


def test_enrollment_trust_checks_and_overlay_hardening(tmp_path: Path, monkeypatch):
    coord_state = tmp_path / "pilots" / "hub"
    coord_state.mkdir(parents=True, mode=0o700)
    os.chmod(coord_state.parent, 0o700)
    os.chmod(coord_state, 0o700)
    cfg = coord_state / "config.json"
    cfg.write_text(json.dumps({"state_dir": str(coord_state)}), encoding="utf-8")
    os.chmod(cfg, 0o600)
    marker = tmp_path / "enrollment.json"
    marker.write_text(json.dumps({"config": str(cfg)}), encoding="utf-8")
    os.chmod(marker, 0o600)
    monkeypatch.delenv("ADE_COORD_CONFIG", raising=False)
    monkeypatch.setenv("ADE_COORD_ENROLLMENT_MARKER", str(marker))
    assert mod._discover_coord_beacons_file() == coord_state / "fleet_beacons.json"
    os.chmod(marker, 0o666)
    assert mod._discover_coord_beacons_file() == Path.home() / ".local/state/ade-coord/fleet_beacons.json"

    # Effective SSH destination uniqueness + bad bool + symlink overlay
    coll = tmp_path / "coll.toml"
    coll.write_text('[fleet]\n[[fleet.host]]\nname = "mac"\neligible_workers = true\n[[fleet.host]]\nname = "other"\nssh_alias = "mac"\n', encoding="utf-8")
    os.chmod(coll, 0o600)
    with pytest.raises(ValueError, match="duplicate effective SSH destination"):
        mod.load_fleet_overlay(coll)
    sym = tmp_path / "sym.toml"
    sym.symlink_to(coll)
    with pytest.raises(ValueError, match="symlink"):
        mod.load_fleet_overlay(sym)


def test_raw_paths_anchored_ssh_rc127_timeout_bounds_sanitization_pgid_locks_and_dst(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # Raw remote path checks + bounded timeout > 86340
    for bad in ("/", "///", "//var/state", "/var/./state", "/var/../state", "__HOME__", "rel/path", "/var/a\x07b"):
        with pytest.raises(ValueError):
            mod._resolve_remote_state_template(tmp_path / "outside", bad)
    assert mod.main(["--job", "t", "--timeout", "86341", "--fleet-overlay", str(fleet), "--state-dir", str(state), "--dry-run", "--", "true"]) == 2
    capsys.readouterr()

    # Anchored SSH preconnect + rc 127 ambiguous + control-char PATH stripping
    assert mod._is_ssh_preconnect_error("ssh: connect to host vps-hub port 22: Connection refused\n", b"") is True
    assert mod._is_ssh_preconnect_error("proxy: Connection refused\n", b"") is False
    assert mod._merge_exec_path("/bad\x7f/bin:/bad\x07/bin:.:/good/shim", "/usr/bin") == "/good/shim:/usr/bin"

    orig_run = mod._run_subprocess_bounded
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: _empty_reader() if _is_reader_cmd(argv) else _bproc(127, b"", b"sh: python3: not found"))
    assert mod.main(["--job", "rc127", "--window-key", "2026-12-26", "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb), "--state-dir", str(state), "--no-notify", "--json", "--", "true"]) == 1
    assert json.loads(capsys.readouterr().out)["attempts"][0]["reason_code"] == "ssh_transport_ambiguous"
    monkeypatch.setattr(mod, "_run_subprocess_bounded", orig_run)

    # Unhashable peer record fields never raise TypeError
    clean = mod._validate_and_sanitize_state_record({
        "schema_version": 1, "state": "succeeded", "job": "j", "window_key": "2026-12-26",
        "command_digest": "a" * 64, "executor_host": "vps-hub", "exit_code": 0,
        "started_at": "NOT-ISO", "agent_status": ["unhashable"],
        "attempts": [{"host": "vps-hub", "reason_code": {"bad": 1}, "agent_status": ["bad"]}],
    })
    assert clean is not None and "started_at" not in clean and clean["attempts"][0]["reason_code"] == "remote_wrapper_error"

    # Local pgid grandchild kill
    pid_file = tmp_path / "gc.pid"
    res = mod._run_subprocess_bounded(
        [
            sys.executable, "-c",
            f"import subprocess, sys, time; "
            f"p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); "
            f"f=open({str(pid_file)!r},'w'); f.write(str(p.pid)); f.flush(); f.close(); "
            f"time.sleep(60)",
        ],
        timeout_s=0.8,
        grace_s=0.5,
    )
    assert res["timed_out"] is True and res["terminated"] is True
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid_file.read_text().strip()), 0)

    # Hardlinked lock rejected before fchmod + intermediate symlink rejected + DST hourly keys
    jdir = tmp_path / "lk"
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

    sym_p = tmp_path / "sym_p"
    sym_p.symlink_to(jdir)
    with pytest.raises(PermissionError, match="symlink"):
        mod._open_trusted_dir_chain(sym_p / "sub" / "job", create=True)

    tz = ZoneInfo("America/New_York")
    assert mod.compute_window_key("hourly", "America/New_York", now_ts=datetime(2026, 11, 1, 1, 30, tzinfo=tz, fold=0).timestamp()) == "2026-11-01T01-0400"
    assert mod.compute_window_key("hourly", "America/New_York", now_ts=datetime(2026, 11, 1, 1, 30, tzinfo=tz, fold=1).timestamp()) == "2026-11-01T01-0500"


# --- 12. Round 6 regressions (HIGH II.1, HIGH II.2, MEDIUM II.3, MEDIUM II.4) ---


def test_r6_journal_capacity_full_and_pre_dispatch_durability_gate(tmp_path: Path, monkeypatch, capsys):
    """Full 16-entry journal refuses 17th dispatch untouched; pre-dispatch dir fsync EIO aborts BEFORE SSH/child."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # 1. Full 16-entry journal -> 17th override dispatch refused fail-closed, SSH never called, all 16 intact!
    digest = mod.compute_command_digest(mode="exec", job="j-cap", raw_cmd=["work"], allow_exit={0})
    jdir = state / "j-cap"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(jdir, 0o700)
    now = time.time()
    full_unresolved = {
        f"att-{i:02d}": {
            "attempt_id": f"att-{i:02d}",
            "target_host": "vps-hub",
            "initiator_host": "mac",
            "started_at": mod._utc_now_iso(now - 200 + i),
            "started_epoch": now - 200 + i,
        }
        for i in range(mod.MAX_JOURNAL_ENTRIES)
    }
    jpath = jdir / "2026-12-26.journal.json"
    jpath.write_text(json.dumps({
        "schema_version": 1, "job": "j-cap", "window_key": "2026-12-26",
        "command_digest": digest, "unresolved": full_unresolved,
    }), encoding="utf-8")
    os.chmod(jpath, 0o600)

    ssh_exec_calls: list[list[str]] = []

    def fake_cap(argv, **kw):
        if _is_reader_cmd(argv):
            return _empty_reader()
        ssh_exec_calls.append(argv)
        return _bproc(0, b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_cap)
    rc_cap = mod.main([
        "--job", "j-cap", "--window-key", "2026-12-26", "--hosts", "vps-hub",
        "--allow-overlap-on-ambiguous", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "work",
    ])
    assert rc_cap == 1
    out_cap = json.loads(capsys.readouterr().out)
    assert out_cap["status"] == "journal_capacity_full"
    assert ssh_exec_calls == []
    saved_j = json.loads(jpath.read_text(encoding="utf-8"))
    assert set(saved_j["unresolved"].keys()) == set(full_unresolved.keys())

    # 2. Pre-dispatch journal dir_fsync EIO aborts BEFORE SSH is invoked
    real_fsync = os.fsync

    def eio_on_dir(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "simulated pre-dispatch EIO")
        return real_fsync(fd)

    monkeypatch.setattr(mod.os, "fsync", eio_on_dir)
    rc_jdur = mod.main([
        "--job", "j-dur-remote", "--window-key", "2026-12-26", "--hosts", "vps-hub",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "work",
    ])
    assert rc_jdur == 1
    assert json.loads(capsys.readouterr().out)["status"] == "pre_dispatch_durability_failed"
    assert ssh_exec_calls == []

    # 3. Pre-dispatch target running dir_fsync EIO on LOCAL execution aborts BEFORE spawning child
    child_calls: list[list[str]] = []

    def fake_local_child(argv, **kw):
        if _is_reader_cmd(argv):
            return _empty_reader()
        child_calls.append(argv)
        return _bproc(0, b"ok")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_local_child)
    rc_ldur = mod.main([
        "--job", "j-dur-local", "--window-key", "2026-12-26", "--hosts", "mac",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "work",
    ])
    assert rc_ldur == 1
    assert json.loads(capsys.readouterr().out)["status"] == "pre_dispatch_durability_failed"
    assert child_calls == []
    monkeypatch.setattr(mod.os, "fsync", real_fsync)

    # 4. Pre-dispatch target running dir_fsync EIO inside REAL remote wrapper aborts BEFORE spawning child
    marker_file = tmp_path / "should-not-run.txt"
    w_state = tmp_path / "wrap_dur_state"
    w_state.mkdir(mode=0o700)
    os.chmod(w_state, 0o700)
    wcfg = {
        "state_dir": str(w_state), "job": "wdur", "window_key": "2026-12-26", "is_daily": True,
        "command_digest": "d" * 64, "attempt_id": "att-wdur-1", "initiator_host": "mac",
        "target_host": "vps-hub", "mode": "exec", "allow_exit": [0],
        "allow_overlap_on_ambiguous": False, "allow_legacy": True, "valid_non_excluded_hosts": ["vps-hub", "mac"],
        "argv": [sys.executable, "-c", f"open({str(marker_file)!r}, 'w').write('ran')"],
        "exec_path_list": ["/usr/bin"], "timeout_s": 5, "grace_s": 1, "claim_ttl_s": 120,
        "max_capture_bytes": 65536, "max_marker_bytes": 65536,
        "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }
    wscript = mod._build_remote_exec_wrapper_script(wcfg)
    inject_prefix = (
        "import os as _os, stat as _st, errno as _er\n"
        "_orig_fsync = _os.fsync\n"
        "def _fail_dir_fsync(fd):\n"
        "    if _st.S_ISDIR(_os.fstat(fd).st_mode): raise OSError(_er.EIO, 'eio')\n"
        "    return _orig_fsync(fd)\n"
        "_os.fsync = _fail_dir_fsync\n"
    )
    proc_w = subprocess.run([sys.executable, "-c", inject_prefix + wscript], capture_output=True, timeout=15)
    assert proc_w.returncode == 0
    sent_w = mod._parse_and_validate_wrapper_sentinel(proc_w.stdout, expected_attempt_id="att-wdur-1")
    assert sent_w is not None and sent_w["status"] == "pre_dispatch_durability_failed"
    assert not marker_file.exists()


def test_r6_flat_unresolved_attempts_preserves_both_a_and_b_and_capacity(tmp_path: Path, monkeypatch, capsys):
    """Flat unresolved_attempts preserves BOTH A (with UUID) and B across ambiguity, expiry, C restore, and caps at 16."""
    w_state = tmp_path / "u_state"
    w_state.mkdir(mode=0o700)
    os.chmod(w_state, 0o700)
    digest = "b" * 64

    # 1. Real target wrapper: Paseo A becomes ambiguous (permission + UUID_1) -> override B ALSO becomes ambiguous (running + UUID_2)
    target_fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    env_t = dict(os.environ)
    env_t["ADE_FLEET_LOCAL_HOST"] = "vps-hub"

    def run_wrapper(attempt_id: str, argv: list[str], *, mode: str = "paseo-agent", allow_overlap: bool = False):
        cfg = {
            "state_dir": str(w_state), "job": "u-job", "window_key": "2026-12-26", "is_daily": True,
            "command_digest": digest, "attempt_id": attempt_id, "initiator_host": "mac",
            "target_host": "vps-hub", "mode": mode, "allow_exit": [0],
            "allow_overlap_on_ambiguous": allow_overlap, "allow_legacy": True, "valid_non_excluded_hosts": ["vps-hub", "mac"],
            "argv": argv, "exec_path_list": ["/usr/bin"], "timeout_s": 5, "grace_s": 1, "claim_ttl_s": 120,
            "max_capture_bytes": 65536, "max_marker_bytes": 65536,
            "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
            "lock_name": ".exec.2026-12-26.lock",
        }
        sc = mod._build_remote_exec_wrapper_script(cfg, _target_policy_path=str(target_fleet))
        p = subprocess.run([sys.executable, "-c", sc], env=env_t, capture_output=True, timeout=15)
        assert p.returncode == 0
        return mod._parse_and_validate_wrapper_sentinel(
            p.stdout, expected_attempt_id=attempt_id, job="u-job", window_key="2026-12-26",
            command_digest=digest, valid_non_excluded_hosts={"vps-hub", "mac"}, queried_peer_host="vps-hub",
        )

    sa = run_wrapper("att-A", [sys.executable, "-c", f"import json; print(json.dumps({{'data': {{'agentId': {UUID_1!r}, 'status': 'permission'}}}}))"])
    assert sa is not None and sa["ambiguous"] is True and sa["agent_id"] == UUID_1

    sb = run_wrapper("att-B", [sys.executable, "-c", f"import json; print(json.dumps({{'data': {{'agentId': {UUID_2!r}, 'status': 'running'}}}}))"], allow_overlap=True)
    assert sb is not None and sb["ambiguous"] is True and sb["agent_id"] == UUID_2

    saved_ab = json.loads((w_state / "u-job" / "2026-12-26.state.json").read_text(encoding="utf-8"))
    assert saved_ab["state"] == "ambiguous" and "prior_ambiguous" not in saved_ab
    by_id = {u["attempt_id"]: u for u in saved_ab["unresolved_attempts"]}
    assert set(by_id.keys()) == {"att-A", "att-B"}
    assert by_id["att-A"]["agent_id"] == UUID_1 and by_id["att-A"]["reason_code"] == "paseo_permission"
    assert by_id["att-B"]["agent_id"] == UUID_2 and by_id["att-B"]["reason_code"] == "paseo_running"

    # Override C fails definitively (status=error) -> restores BOTH A and B without C!
    sc_fail = run_wrapper("att-C", [sys.executable, "-c", "import json, sys; print(json.dumps({'data': {'status': 'error'}})); sys.exit(1)"], allow_overlap=True)
    assert sc_fail is not None and sc_fail["ambiguous"] is False and sc_fail["reason_code"] == "paseo_error"
    saved_restored = json.loads((w_state / "u-job" / "2026-12-26.state.json").read_text(encoding="utf-8"))
    assert [u["attempt_id"] for u in saved_restored["unresolved_attempts"]] == ["att-A", "att-B"]

    # 2. Simulate interrupted/expired override running D on top of [A, B] -> next default run sees [A, B, D] preserved!
    now = time.time()
    (w_state / "u-job" / "2026-12-26.state.json").write_text(json.dumps({
        "schema_version": 1, "state": "running", "job": "u-job", "window_key": "2026-12-26",
        "command_digest": digest, "attempt_id": "att-D", "executor_host": "vps-hub", "host": "vps-hub",
        "initiator_host": "mac", "started_epoch": now - 400.0, "ttl_s": 120.0,
        "expires_epoch": now - 280.0, "unresolved_attempts": saved_restored["unresolved_attempts"],
    }), encoding="utf-8")
    os.chmod(w_state / "u-job" / "2026-12-26.state.json", 0o600)
    sd_check = run_wrapper("att-E", [sys.executable, "-c", "print('nope')"], mode="exec", allow_overlap=False)
    assert sd_check is not None and sd_check["status"] == "ambiguous_existing"
    assert [u["attempt_id"] for u in sd_check["state_record"]["unresolved_attempts"]] == ["att-A", "att-B", "att-D"]

    # 3. Capacity-16 refusal on BOTH real remote wrapper and local execution
    cap16_entries = [
        {
            "attempt_id": f"u-{i:02d}", "executor_host": "vps-hub", "initiator_host": "mac",
            "started_epoch": now - 300 + i, "started_at": mod._utc_now_iso(now - 300 + i),
            "reason_code": "timeout_paseo",
        }
        for i in range(mod.MAX_UNRESOLVED_TARGET_ATTEMPTS)
    ]
    cap16_amb = mod._make_ambiguous_from_unresolved(
        job="u-job", window_key="2026-12-26", command_digest=digest, unresolved_attempts=cap16_entries,
    )
    (w_state / "u-job" / "2026-12-26.state.json").write_text(json.dumps(cap16_amb), encoding="utf-8")
    os.chmod(w_state / "u-job" / "2026-12-26.state.json", 0o600)
    marker17 = tmp_path / "cap17.txt"
    s17 = run_wrapper("att-17", [sys.executable, "-c", f"open({str(marker17)!r}, 'w').write('x')"], mode="exec", allow_overlap=True)
    assert s17 is not None and s17["status"] == "target_unresolved_full"
    assert not marker17.exists()
    assert len(json.loads((w_state / "u-job" / "2026-12-26.state.json").read_text())["unresolved_attempts"]) == 16

    # Local execution path: A unresolved -> override B ambiguous -> BOTH preserved; capacity 16 -> refused!
    loc_root = tmp_path / "loc"
    loc_root.mkdir(mode=0o700)
    os.chmod(loc_root, 0o700)
    state = _setup_home(loc_root, monkeypatch)
    fleet_l = _write_fleet(loc_root, bigmac=False, mac=True, vps=False)
    bf, lb = _write_beacons(loc_root, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    monkeypatch.setattr(mod, "_target_policy_overlay_path", lambda: fleet_l)
    calls = {"n": 0}

    def fake_paseo_amb(argv, **kw):
        if _is_reader_cmd(argv):
            return _empty_reader()
        calls["n"] += 1
        uid = UUID_1 if calls["n"] == 1 else UUID_2
        return _bproc(0, json.dumps({"data": {"agentId": uid, "status": "permission"}}).encode("utf-8"))

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_paseo_amb)
    base_args = [
        "--job", "loc-u", "--mode", "paseo-agent", "--provider", "codex", "--paseo-mode", "bypass",
        "--prompt", "hi", "--window-key", "2026-12-26", "--fleet-overlay", str(fleet_l),
        "--beacons-file", str(bf), "--local-beacon", str(lb), "--state-dir", str(state),
        "--no-notify", "--json",
    ]
    assert mod.main(base_args) == 1
    capsys.readouterr()
    assert mod.main([*base_args, "--allow-overlap-on-ambiguous"]) == 1
    capsys.readouterr()
    loc_saved = json.loads((state / "loc-u" / "2026-12-26.state.json").read_text(encoding="utf-8"))
    assert {u["agent_id"] for u in loc_saved["unresolved_attempts"]} == {UUID_1, UUID_2}

    # Local capacity-16 refusal
    loc_digest = loc_saved["command_digest"]
    loc_cap16 = mod._make_ambiguous_from_unresolved(
        job="loc-u", window_key="2026-12-26", command_digest=loc_digest,
        unresolved_attempts=[{**e, "executor_host": "mac"} for e in cap16_entries],
    )
    (state / "loc-u" / "2026-12-26.state.json").write_text(json.dumps(loc_cap16), encoding="utf-8")
    os.chmod(state / "loc-u" / "2026-12-26.state.json", 0o600)
    calls_before = calls["n"]
    rc_l17 = mod.main([*base_args, "--allow-overlap-on-ambiguous"])
    assert rc_l17 == 1
    assert json.loads(capsys.readouterr().out)["status"] == "target_unresolved_full"
    assert calls["n"] == calls_before


def test_r6_remote_writer_classifier_matrix_overflow_and_reader_inaccessible(tmp_path: Path, monkeypatch):
    """Remote writer shares classifier (refuses unknown state, bad ambiguous, bad running, 400-digit int epoch); reader distinguishes ENOENT vs inaccessible."""
    # 1. Overflow-safe local helpers on 400-digit integer
    huge = 10**400
    assert mod._valid_epoch(huge) is None
    assert mod._valid_ttl(huge) is None
    assert mod._safe_float(huge) is None

    # 2. Real remote writer matrix: refuses to overwrite ANY malformed/unknown state (ack=corrupt_existing)
    rstate = tmp_path / "rw_state"
    jdir = rstate / "mat-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(rstate, 0o700)
    os.chmod(jdir, 0o700)
    digest = "c" * 64
    now = time.time()
    good_replica = mod._validate_and_sanitize_state_record({
        "schema_version": 1, "state": "succeeded", "job": "mat-job", "window_key": "2026-12-26",
        "command_digest": digest, "executor_host": "mac", "exit_code": 0, "attempt_id": "att-rep-1",
    })
    assert good_replica is not None
    payload_bytes = mod._encode_bounded_state_json(good_replica)
    writer_script = mod._build_remote_writer_script(
        str(rstate), "mat-job", "2026-12-26", digest, "att-rep-1", {"mac", "vps-hub"}, payload_bytes,
    )

    bad_records = [
        # Unknown state string
        {"schema_version": 1, "state": "mystery", "job": "mat-job", "window_key": "2026-12-26", "command_digest": digest, "executor_host": "vps-hub"},
        # Malformed ambiguous missing started_epoch
        {"schema_version": 1, "state": "ambiguous", "job": "mat-job", "window_key": "2026-12-26", "command_digest": digest, "executor_host": "vps-hub", "attempt_id": "a1"},
        # Invalid running missing/bad attempt_id
        {"schema_version": 1, "state": "running", "job": "mat-job", "window_key": "2026-12-26", "command_digest": digest, "executor_host": "vps-hub", "attempt_id": "bad id!", "started_epoch": now, "ttl_s": 120, "expires_epoch": now + 120},
        # 400-digit integer epoch (must not raise OverflowError!)
        {"schema_version": 1, "state": "ambiguous", "job": "mat-job", "window_key": "2026-12-26", "command_digest": digest, "executor_host": "vps-hub", "attempt_id": "a2", "started_epoch": huge},
    ]
    st_file = jdir / "2026-12-26.state.json"
    for bad in bad_records:
        raw_before = json.dumps(bad)
        st_file.write_text(raw_before, encoding="utf-8")
        os.chmod(st_file, 0o600)
        p = subprocess.run([sys.executable, "-c", writer_script], capture_output=True, timeout=15)
        assert p.returncode == 0
        ack, _ = mod._parse_writer_ack(p.stdout, expected_attempt_id="att-rep-1", expected_command_digest=digest)
        assert ack == "corrupt_existing"
        assert st_file.read_text(encoding="utf-8") == raw_before

    # 3. Real remote reader distinguishes ENOENT (absent) vs inaccessible (symlink/untrusted/chmod 000)
    absent_script = mod._build_remote_reader_script(str(rstate), "no-such-job", "2026-12-26")
    p_abs = subprocess.run([sys.executable, "-c", absent_script], capture_output=True, timeout=10)
    assert p_abs.returncode == 0 and json.loads(p_abs.stdout.decode())["status"] == "absent"

    sym_dir = rstate / "sym-job"
    sym_dir.symlink_to(jdir)
    inacc_script = mod._build_remote_reader_script(str(rstate), "sym-job", "2026-12-26")
    p_inacc = subprocess.run([sys.executable, "-c", inacc_script], capture_output=True, timeout=10)
    assert p_inacc.returncode == 0 and json.loads(p_inacc.stdout.decode())["status"] == "inaccessible"

    # check_peer_state maps reader status='inaccessible' to fail-closed corrupt_state (peer_state_inaccessible)
    hosts = {
        "mac": {"name": "mac", "eligible_workers": True, "home": str(tmp_path)},
        "vps-hub": {"name": "vps-hub", "eligible_workers": True, "home": str(tmp_path), "ssh_alias": "vps-hub"},
    }
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: _bproc(0, p_inacc.stdout))
    pk, prec = mod.check_peer_state(
        hosts, "mac", str(rstate), "sym-job", "2026-12-26",
        command_digest=digest, now_ts=now, valid_non_excluded_hosts={"mac", "vps-hub"},
    )
    assert pk == "corrupt_state" and prec is not None and prec["reason_code"] == "peer_state_inaccessible"


def test_r6_legacy_journal_blocks_local_and_wrapper_and_reconciliation_cache_races(tmp_path: Path, monkeypatch, capsys):
    """Legacy .done.json cannot short-circuit a live journal locally OR via wrapper; busy/corrupt/fsync cache races stay honest."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    now = time.time()

    def write_live_journal(jdir: Path, job: str, digest: str):
        jdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(jdir, 0o700)
        jp = jdir / "2026-12-26.journal.json"
        jp.write_text(json.dumps({
            "schema_version": 1, "job": job, "window_key": "2026-12-26", "command_digest": digest,
            "unresolved": {"att-prior": {"attempt_id": "att-prior", "target_host": "vps-hub", "initiator_host": "mac", "started_at": mod._utc_now_iso(now - 60), "started_epoch": now - 60}},
        }), encoding="utf-8")
        os.chmod(jp, 0o600)
        return jp

    # (a) Local digest-less legacy .done.json WITH live .journal.json MUST NOT short-circuit to 0!
    dig_a = mod.compute_command_digest(mode="exec", job="leg-loc", raw_cmd=["true"], allow_exit={0})
    jdir_a = state / "leg-loc"
    jp_a = write_live_journal(jdir_a, "leg-loc", dig_a)
    (jdir_a / "2026-12-26.done.json").write_text(json.dumps({
        "schema_version": 1, "status": "succeeded", "job": "leg-loc",
        "window_key": "2026-12-26", "host": "mac", "exit_code": 0,
    }), encoding="utf-8")
    os.chmod(jdir_a / "2026-12-26.done.json", 0o600)
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: _empty_reader())
    rc_a = mod.main([
        "--job", "leg-loc", "--window-key", "2026-12-26", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc_a == 1
    assert json.loads(capsys.readouterr().out)["status"] == "ambiguous_fail_closed"
    assert jp_a.exists()

    # (b) Remote wrapper returning legacy_v1 already_succeeded WITH live .journal.json MUST NOT short-circuit to 0!
    dig_b = mod.compute_command_digest(mode="exec", job="leg-wrap", raw_cmd=["true"], allow_exit={0})
    jdir_b = state / "leg-wrap"
    jp_b = write_live_journal(jdir_b, "leg-wrap", dig_b)

    def fake_wrap_legacy(argv, **kw):
        if _is_reader_cmd(argv):
            return _empty_reader()
        cfg = _extract_embedded_cfg(argv)
        return _bproc(0, _make_wrapper_sentinel({
            "version": 1, "attempt_id": cfg["attempt_id"], "status": "already_succeeded",
            "state_record": {
                "schema_version": 1, "state": "succeeded", "job": "leg-wrap",
                "window_key": "2026-12-26", "legacy_v1": True, "executor_host": "vps-hub", "exit_code": 0,
            },
        }))

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_wrap_legacy)
    rc_b = mod.main([
        "--job", "leg-wrap", "--window-key", "2026-12-26", "--hosts", "vps-hub",
        "--allow-overlap-on-ambiguous", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc_b == 1
    assert json.loads(capsys.readouterr().out)["status"] == "ambiguous_fail_closed"
    assert jp_b.exists()

    # (c) Peer reconciliation when local .exec lock is busy -> peer_succeeded_local_cache_busy + preserves journal!
    dig_c = mod.compute_command_digest(mode="exec", job="rec-busy", raw_cmd=["true"], allow_exit={0})
    jdir_c = state / "rec-busy"
    jp_c = write_live_journal(jdir_c, "rec-busy", dig_c)
    peer_ok = {
        "schema_version": 1, "state": "succeeded", "job": "rec-busy", "window_key": "2026-12-26",
        "command_digest": dig_c, "executor_host": "vps-hub", "exit_code": 0, "attempt_id": "att-peer-1",
    }
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": peer_ok, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8")))
    dfd_c = os.open(jdir_c, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    lfd_c = mod._open_and_verify_lock_fd(dfd_c, ".exec.2026-12-26.lock")
    fcntl.flock(lfd_c, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        rc_c = mod.main([
            "--job", "rec-busy", "--window-key", "2026-12-26", "--fleet-overlay", str(fleet),
            "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--no-notify", "--json", "--", "true",
        ])
        assert rc_c == 0
        out_c = json.loads(capsys.readouterr().out)
        assert out_c["status"] == "peer_succeeded_local_cache_busy"
        assert out_c["local_cache_status"] == "skipped_busy"
        assert jp_c.exists()
    finally:
        fcntl.flock(lfd_c, fcntl.LOCK_UN)
        os.close(lfd_c)
        os.close(dfd_c)

    # (d) Corrupt local cache racing during peer reconciliation AND normal closeout -> local_cache_corrupt (exit 1, preserves journal)!
    orig_pub = mod._publish_state_monotonic_locked
    monkeypatch.setattr(mod, "_publish_state_monotonic_locked", lambda *a, **kw: ("corrupt_state", {"reason_code": "corrupt_state_file"}, None))
    rc_d1 = mod.main([
        "--job", "rec-busy", "--window-key", "2026-12-26", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc_d1 == 1
    out_d1 = json.loads(capsys.readouterr().out)
    assert out_d1["status"] == "local_cache_corrupt" and out_d1["local_cache_status"] == "corrupt"
    assert jp_c.exists()

    # Normal remote closeout racing with corrupt local cache -> local_cache_corrupt (exit 1), NOT ok!
    def fake_remote_ok(argv, **kw):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_writer_cmd(argv):
            return _bproc(0, _make_bound_writer_ack(argv, "ok"))
        cfg = _extract_embedded_cfg(argv)
        return _bproc(0, _make_wrapper_sentinel({
            "version": 1, "attempt_id": cfg["attempt_id"], "status": "executed",
            "child_rc": 0, "signaled": False, "timed_out": False, "terminated": True,
            "done_written": True, "ambiguous": False, "reason_code": "ok",
            "agent_id": None, "agent_status": None, "diag_preview": "", "durability_warning": None,
        }))

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_remote_ok)
    rc_d2 = mod.main([
        "--job", "close-corrupt", "--window-key", "2026-12-26", "--hosts", "vps-hub",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc_d2 == 1
    out_d2 = json.loads(capsys.readouterr().out)
    assert out_d2["status"] == "local_cache_corrupt" and out_d2["local_cache_status"] == "corrupt"
    assert (state / "close-corrupt" / "2026-12-26.journal.json").exists()

    # (e) Peer reconciliation with local dir_fsync_failed -> ok_durability_warning, NOT clean reconciled_succeeded, keeps journal!
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": peer_ok, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8")))
    monkeypatch.setattr(mod, "_publish_state_monotonic_locked", lambda *a, **kw: ("ok", peer_ok, "dir_fsync_failed"))
    rc_e = mod.main([
        "--job", "rec-busy", "--window-key", "2026-12-26", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc_e == 0
    out_e = json.loads(capsys.readouterr().out)
    assert out_e["status"] == "peer_succeeded_durability_warning"
    assert out_e["local_cache_status"] == "ok_durability_warning"
    assert out_e["durability_warning"] == "dir_fsync_failed"
    assert jp_c.exists()
    monkeypatch.setattr(mod, "_publish_state_monotonic_locked", orig_pub)


# --- 13. Round 7 regressions (HIGH II.1, HIGH II.2, MEDIUM II.3, MEDIUM II.4) ---


def test_r7_ancestor_dir_fsync_and_strict_ebadf_erofs_pre_dispatch_gate(tmp_path: Path, monkeypatch, capsys):
    """Newly created ancestor dir fsync EIO aborts BEFORE SSH/child; EBADF and EROFS fail closed pre-dispatch."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    real_fsync = os.fsync
    ran: list[list[str]] = []

    def track_sub(argv, **kw):
        if _is_reader_cmd(argv):
            return _empty_reader()
        ran.append(argv)
        return _bproc(0, b"ok")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", track_sub)

    # 1. Brand-new nested state/job hierarchy with EIO on ancestor parent_fd fsync -> pre_dispatch_durability_failed, zero SSH/child!
    nested_state = Path(os.environ["HOME"]) / "nested-root" / "sub-a" / "fleet-state"

    def fail_first_dir_fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "ancestor parent dir fsync EIO")
        return real_fsync(fd)

    monkeypatch.setattr(mod.os, "fsync", fail_first_dir_fsync)
    rc_anc = mod.main([
        "--job", "brand-new-job", "--window-key", "2026-12-26", "--hosts", "vps-hub",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(nested_state), "--no-notify", "--json", "--", "work",
    ])
    assert rc_anc == 1 and ran == []
    assert json.loads(capsys.readouterr().out)["status"] == "pre_dispatch_durability_failed"

    # 2. Brand-new nested hierarchy inside REAL remote wrapper with ancestor dir fsync EIO -> pre_dispatch_durability_failed, zero child!
    w_nested = tmp_path / "wrap-new-root" / "sub-b"
    marker_w = tmp_path / "wrap-anc-child.txt"
    wcfg = {
        "state_dir": str(w_nested), "job": "new-wrap-job", "window_key": "2026-12-26", "is_daily": True,
        "command_digest": "e" * 64, "attempt_id": "att-wanc-1", "initiator_host": "mac",
        "target_host": "vps-hub", "mode": "exec", "allow_exit": [0],
        "allow_overlap_on_ambiguous": False, "allow_legacy": True, "valid_non_excluded_hosts": ["vps-hub", "mac"],
        "argv": [sys.executable, "-c", f"open({str(marker_w)!r}, 'w').write('ran')"],
        "exec_path_list": ["/usr/bin"], "timeout_s": 5, "grace_s": 1, "claim_ttl_s": 120,
        "max_capture_bytes": 65536, "max_marker_bytes": 65536,
        "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }
    wscript = mod._build_remote_exec_wrapper_script(wcfg)
    inject_anc = (
        "import os as _os, stat as _st, errno as _er\n"
        "_orig_fsync = _os.fsync\n"
        "def _fail_dir(fd):\n"
        "    if _st.S_ISDIR(_os.fstat(fd).st_mode): raise OSError(_er.EIO, 'anc eio')\n"
        "    return _orig_fsync(fd)\n"
        "_os.fsync = _fail_dir\n"
    )
    pw = subprocess.run([sys.executable, "-c", inject_anc + wscript], capture_output=True, timeout=15)
    assert pw.returncode == 0
    sw = mod._parse_and_validate_wrapper_sentinel(pw.stdout, expected_attempt_id="att-wanc-1")
    assert sw is not None and sw["status"] == "pre_dispatch_durability_failed"
    assert not marker_w.exists()

    # 3. Strict pre-dispatch policy: EBADF and EROFS MUST fail closed (never treated as clean durability!)
    monkeypatch.setattr(mod.os, "fsync", real_fsync)
    pre_dir = state / "strict-err"
    pre_dir.mkdir(parents=True, mode=0o700)
    for anc in (state.parent.parent.parent, state.parent.parent, state.parent, state, pre_dir):
        if anc.exists():
            os.chmod(anc, 0o700)

    for err_no in (errno.EBADF, errno.EROFS):
        def _fail_err(fd, _e=err_no):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(_e, "simulated strict err")
            return real_fsync(fd)

        monkeypatch.setattr(mod.os, "fsync", _fail_err)
        rc_e = mod.main([
            "--job", "strict-err", "--window-key", "2026-12-26", "--hosts", "vps-hub",
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--no-notify", "--json", "--", "work",
        ])
        assert rc_e == 1 and ran == []
        assert json.loads(capsys.readouterr().out)["status"] == "pre_dispatch_durability_failed"
    monkeypatch.setattr(mod.os, "fsync", real_fsync)


def test_r7_two_invocation_durability_reconfirmation_before_journal_clear(tmp_path: Path, monkeypatch, capsys):
    """Persistent EIO across two runs keeps journal & warns on BOTH runs; healthy run 2 confirms durability, clears journal, and reconciles."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    now = time.time()

    digest = mod.compute_command_digest(mode="exec", job="dur-two", raw_cmd=["true"], allow_exit={0})
    jdir = state / "dur-two"
    jdir.mkdir(parents=True, mode=0o700)
    for anc in (state.parent.parent.parent, state.parent.parent, state.parent, state, jdir):
        if anc.exists():
            os.chmod(anc, 0o700)
    jp = jdir / "2026-12-26.journal.json"
    jp.write_text(json.dumps({
        "schema_version": 1, "job": "dur-two", "window_key": "2026-12-26", "command_digest": digest,
        "unresolved": {"att-1": {"attempt_id": "att-1", "target_host": "vps-hub", "initiator_host": "mac", "started_at": mod._utc_now_iso(now - 30), "started_epoch": now - 30}},
    }), encoding="utf-8")
    os.chmod(jp, 0o600)

    peer_ok = {
        "schema_version": 1, "state": "succeeded", "job": "dur-two", "window_key": "2026-12-26",
        "command_digest": digest, "executor_host": "vps-hub", "exit_code": 0, "attempt_id": "att-1",
    }
    monkeypatch.setattr(
        mod, "_run_subprocess_bounded",
        lambda argv, **kw: _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": peer_ok, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8")),
    )

    real_fsync = os.fsync

    def eio_dir(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "persistent dir EIO")
        return real_fsync(fd)

    args = [
        "--job", "dur-two", "--window-key", "2026-12-26", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ]

    # Invocation 1 (EIO active): writes visible succeeded, warns peer_succeeded_durability_warning, keeps journal
    monkeypatch.setattr(mod.os, "fsync", eio_dir)
    assert mod.main(args) == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["status"] == "peer_succeeded_durability_warning"
    assert out1["durability_warning"] == "dir_fsync_failed"
    assert (jdir / "2026-12-26.state.json").exists()
    assert jp.exists()

    # Invocation 2 (EIO STILL active!): MUST NOT clear journal or return clean already_succeeded!
    assert mod.main(args) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["status"] == "local_succeeded_durability_warning"
    assert out2["durability_warning"] == "dir_fsync_failed"
    assert (jdir / "2026-12-26.state.json").exists()
    assert jp.exists()

    # Invocation 3 (fsync healed!): confirms strict durability under .exec lock, clears journal, reports reconciled_succeeded!
    monkeypatch.setattr(mod.os, "fsync", real_fsync)
    assert mod.main(args) == 0
    out3 = json.loads(capsys.readouterr().out)
    assert out3["status"] == "reconciled_succeeded"
    assert out3["local_cache_status"] == "ok"
    assert not jp.exists()

    # Invocation 4 (clean window): ordinary already_succeeded
    assert mod.main(args) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "already_succeeded"


def test_r7_peer_precedence_inaccessible_and_running_never_masked_by_legacy_v1(tmp_path: Path, monkeypatch, capsys):
    """Peer scan ranks inaccessible/corrupt & running ABOVE digest-less legacy_v1 across both unresolved and clean journals."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    now = time.time()

    def seed_journal(job: str, digest: str):
        jdir = state / job
        jdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(jdir, 0o700)
        jp = jdir / "2026-12-26.journal.json"
        jp.write_text(json.dumps({
            "schema_version": 1, "job": job, "window_key": "2026-12-26", "command_digest": digest,
            "unresolved": {"att-p": {"attempt_id": "att-p", "target_host": "vps-hub", "initiator_host": "mac", "started_at": mod._utc_now_iso(now - 30), "started_epoch": now - 30}},
        }), encoding="utf-8")
        os.chmod(jp, 0o600)

    # 1. Local unresolved journal + peer bigmac legacy_v1 + peer vps-hub running + --allow-overlap-on-ambiguous -> exit 4 (in_progress), zero launch!
    dig1 = mod.compute_command_digest(mode="exec", job="prec-run", raw_cmd=["true"], allow_exit={0})
    seed_journal("prec-run", dig1)
    launches: list[list[str]] = []

    def fake_legacy_and_running(argv, **kw):
        if _is_reader_cmd(argv):
            if "bigmac" in argv:
                return _bproc(0, json.dumps({
                    "status": "ok", "state_exists": False, "state": None,
                    "legacy_done": {"schema_version": 1, "status": "succeeded", "job": "prec-run", "window_key": "2026-12-26", "host": "bigmac", "exit_code": 0},
                    "journal_exists": False, "journal": None,
                }).encode("utf-8"))
            return _bproc(0, json.dumps({
                "status": "ok", "state_exists": True, "legacy_done": None,
                "state": {
                    "schema_version": 1, "state": "running", "job": "prec-run", "window_key": "2026-12-26",
                    "command_digest": dig1, "attempt_id": "att-live", "executor_host": "vps-hub",
                    "started_epoch": now - 10.0, "ttl_s": 120.0, "expires_epoch": now + 110.0,
                },
                "journal_exists": False, "journal": None,
            }).encode("utf-8"))
        launches.append(argv)
        return _bproc(0, b"ok")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_legacy_and_running)
    rc1 = mod.main([
        "--job", "prec-run", "--window-key", "2026-12-26", "--allow-overlap-on-ambiguous",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc1 == 4 and launches == []
    assert json.loads(capsys.readouterr().out)["status"] == "in_progress"

    # 2. Local unresolved journal + peer bigmac legacy_v1 + peer vps-hub inaccessible + --allow-overlap-on-ambiguous -> exit 1 (peer_state_inaccessible), zero launch!
    dig2 = mod.compute_command_digest(mode="exec", job="prec-inacc-u", raw_cmd=["true"], allow_exit={0})
    seed_journal("prec-inacc-u", dig2)

    def fake_legacy_and_inacc(job_name: str):
        def _fn(argv, **kw):
            if _is_reader_cmd(argv):
                if "bigmac" in argv:
                    return _bproc(0, json.dumps({
                        "status": "ok", "state_exists": False, "state": None,
                        "legacy_done": {"schema_version": 1, "status": "succeeded", "job": job_name, "window_key": "2026-12-26", "host": "bigmac", "exit_code": 0},
                        "journal_exists": False, "journal": None,
                    }).encode("utf-8"))
                return _bproc(0, json.dumps({"status": "inaccessible", "state_exists": False, "state": None, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8"))
            launches.append(argv)
            return _bproc(0, b"ok")
        return _fn

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_legacy_and_inacc("prec-inacc-u"))
    rc2 = mod.main([
        "--job", "prec-inacc-u", "--window-key", "2026-12-26", "--allow-overlap-on-ambiguous",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc2 == 1 and launches == []
    assert json.loads(capsys.readouterr().out)["state_record"]["reason_code"] == "peer_state_inaccessible"

    # 3. Clean empty journal + peer bigmac legacy_v1 + peer vps-hub inaccessible -> exit 1 (peer_state_inaccessible), NOT exit 0!
    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_legacy_and_inacc("prec-inacc-clean"))
    rc3 = mod.main([
        "--job", "prec-inacc-clean", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc3 == 1 and launches == []
    assert json.loads(capsys.readouterr().out)["state_record"]["reason_code"] == "peer_state_inaccessible"


def test_r7_unified_readback_legacy_with_corrupt_journal_under_contention_and_dry_run(tmp_path: Path, monkeypatch, capsys):
    """Daily legacy .done.json + corrupt (or live) .journal.json fails closed under BOTH initiator-lock contention AND --dry-run."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # (1) Daily legacy .done.json + CORRUPT .journal.json
    jdir = state / "unif-corrupt"
    jdir.mkdir(parents=True, mode=0o700)
    for anc in (state.parent.parent.parent, state.parent.parent, state.parent, state, jdir):
        if anc.exists():
            os.chmod(anc, 0o700)
    (jdir / "2026-12-26.done.json").write_text(json.dumps({
        "schema_version": 1, "status": "succeeded", "job": "unif-corrupt",
        "window_key": "2026-12-26", "host": "mac", "exit_code": 0,
    }), encoding="utf-8")
    os.chmod(jdir / "2026-12-26.done.json", 0o600)
    (jdir / "2026-12-26.journal.json").write_text("{broken-json", encoding="utf-8")
    os.chmod(jdir / "2026-12-26.journal.json", 0o600)

    # (a) Under --dry-run -> exit 1 (ambiguous_fail_closed / corrupt_journal_file), NOT exit 0!
    rc_dry = mod.main([
        "--job", "unif-corrupt", "--window-key", "2026-12-26", "--dry-run",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json", "--", "true",
    ])
    assert rc_dry == 1
    out_dry = json.loads(capsys.readouterr().out)
    assert out_dry["status"] == "ambiguous_fail_closed"
    assert out_dry["state_record"]["reason_code"] == "corrupt_journal_file"

    # (b) Under an independently held .init.<window-key>.lock -> exit 1 (corrupt_journal_file), NOT exit 0!
    dfd = os.open(jdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    lfd = mod._open_and_verify_lock_fd(dfd, ".init.2026-12-26.lock")
    fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        rc_cont = mod.main([
            "--job", "unif-corrupt", "--window-key", "2026-12-26",
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--no-notify", "--json", "--", "true",
        ])
        assert rc_cont == 1
        out_cont = json.loads(capsys.readouterr().out)
        assert out_cont["status"] == "ambiguous_fail_closed"
        assert out_cont["state_record"]["reason_code"] == "corrupt_journal_file"
    finally:
        fcntl.flock(lfd, fcntl.LOCK_UN)
        os.close(lfd)
        os.close(dfd)

    # (2) Daily legacy .done.json + LIVE unresolved .journal.json
    dig_u = mod.compute_command_digest(mode="exec", job="unif-live", raw_cmd=["true"], allow_exit={0})
    jdir2 = state / "unif-live"
    jdir2.mkdir(parents=True, mode=0o700)
    os.chmod(jdir2, 0o700)
    (jdir2 / "2026-12-26.done.json").write_text(json.dumps({
        "schema_version": 1, "status": "succeeded", "job": "unif-live",
        "window_key": "2026-12-26", "host": "mac", "exit_code": 0,
    }), encoding="utf-8")
    os.chmod(jdir2 / "2026-12-26.done.json", 0o600)
    now = time.time()
    (jdir2 / "2026-12-26.journal.json").write_text(json.dumps({
        "schema_version": 1, "job": "unif-live", "window_key": "2026-12-26", "command_digest": dig_u,
        "unresolved": {"att-u": {"attempt_id": "att-u", "target_host": "vps-hub", "initiator_host": "mac", "started_at": mod._utc_now_iso(now - 20), "started_epoch": now - 20}},
    }), encoding="utf-8")
    os.chmod(jdir2 / "2026-12-26.journal.json", 0o600)

    # (a) --dry-run -> exit 1 (unresolved_journal), NOT already_succeeded!
    rc_dry2 = mod.main([
        "--job", "unif-live", "--window-key", "2026-12-26", "--dry-run",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json", "--", "true",
    ])
    assert rc_dry2 == 1
    assert json.loads(capsys.readouterr().out)["status"] == "unresolved_journal"

    # (b) Contended .init lock -> exit 4 (locked_busy), NOT exit 0!
    dfd2 = os.open(jdir2, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    lfd2 = mod._open_and_verify_lock_fd(dfd2, ".init.2026-12-26.lock")
    fcntl.flock(lfd2, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        rc_cont2 = mod.main([
            "--job", "unif-live", "--window-key", "2026-12-26",
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--no-notify", "--json", "--", "true",
        ])
        assert rc_cont2 == 4
        assert json.loads(capsys.readouterr().out)["status"] == "locked_busy"
    finally:
        fcntl.flock(lfd2, fcntl.LOCK_UN)
        os.close(lfd2)
        os.close(dfd2)


# --- 14. Round 8 regressions (HIGH II.1, MEDIUM II.2, MEDIUM II.3, MEDIUM II.4) ---


def test_r8_persistent_ancestor_eio_blocks_both_run1_and_run2_local_and_wrapper(tmp_path: Path, monkeypatch, capsys):
    """Persistent EIO on ONE specific ancestor parent_fd blocks BOTH Run 1 (create) AND Run 2 (already-visible) locally and in remote wrapper."""
    _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    home_dir = Path(os.environ["HOME"])
    home_stat = home_dir.stat()
    target_key = (home_stat.st_dev, home_stat.st_ino)
    nested_state = home_dir / "nested-r8" / "sub" / "state"

    real_fsync = os.fsync
    ran: list[list[str]] = []

    def fail_only_home_parent(fd):
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) == target_key:
            raise OSError(errno.EIO, "persistent ancestor parent EIO")
        return real_fsync(fd)

    monkeypatch.setattr(mod.os, "fsync", fail_only_home_parent)
    monkeypatch.setattr(
        mod, "_run_subprocess_bounded",
        lambda argv, **kw: _empty_reader() if _is_reader_cmd(argv) else (ran.append(argv) or _bproc(0, b"ok")),
    )

    args = [
        "--job", "retry-anc", "--window-key", "2026-12-26", "--hosts", "vps-hub",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(nested_state), "--no-notify", "--json", "--", "work",
    ]
    # Run 1 creates nested-r8/sub/state/retry-anc, hits EIO on HOME parent_fd, exits 1 with zero workload SSH dispatch
    assert mod.main(args) == 1 and ran == []
    assert json.loads(capsys.readouterr().out)["status"] == "pre_dispatch_durability_failed"
    assert (nested_state / "retry-anc").is_dir()

    # Run 2 opens the NOW-VISIBLE directory hierarchy, STILL hits EIO on HOME parent_fd, exits 1 with zero workload SSH dispatch!
    assert mod.main(args) == 1 and ran == []
    assert json.loads(capsys.readouterr().out)["status"] == "pre_dispatch_durability_failed"
    monkeypatch.setattr(mod.os, "fsync", real_fsync)

    # Real generated remote wrapper across TWO invocations with persistent EIO on one specific ancestor
    w_anchor = tmp_path / "w_anc_parent"
    w_anchor.mkdir(mode=0o700)
    os.chmod(w_anchor, 0o700)
    w_anc_st = w_anchor.stat()
    w_state = w_anchor / "sub-r8" / "state"
    marker = tmp_path / "w-r8-child.txt"

    def run_wrap_with_anc_eio(attempt_id: str):
        wcfg = {
            "state_dir": str(w_state), "job": "w-retry-anc", "window_key": "2026-12-26", "is_daily": True,
            "command_digest": "f" * 64, "attempt_id": attempt_id, "initiator_host": "mac",
            "target_host": "vps-hub", "mode": "exec", "allow_exit": [0],
            "allow_overlap_on_ambiguous": False, "allow_legacy": True, "valid_non_excluded_hosts": ["vps-hub", "mac"],
            "argv": [sys.executable, "-c", f"open({str(marker)!r}, 'w').write('ran')"],
            "exec_path_list": ["/usr/bin"], "timeout_s": 5, "grace_s": 1, "claim_ttl_s": 120,
            "max_capture_bytes": 65536, "max_marker_bytes": 65536,
            "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
            "lock_name": ".exec.2026-12-26.lock",
        }
        wscript = mod._build_remote_exec_wrapper_script(wcfg)
        inject = (
            "import os as _os, errno as _er\n"
            f"_TARGET = ({w_anc_st.st_dev!r}, {w_anc_st.st_ino!r})\n"
            "_orig_fsync = _os.fsync\n"
            "def _fail_anc(fd):\n"
            "    st = _os.fstat(fd)\n"
            "    if (st.st_dev, st.st_ino) == _TARGET: raise OSError(_er.EIO, 'anc eio')\n"
            "    return _orig_fsync(fd)\n"
            "_os.fsync = _fail_anc\n"
        )
        p = subprocess.run([sys.executable, "-c", inject + wscript], capture_output=True, timeout=15)
        assert p.returncode == 0
        return mod._parse_and_validate_wrapper_sentinel(p.stdout, expected_attempt_id=attempt_id)

    s1 = run_wrap_with_anc_eio("att-w1")
    assert s1 is not None and s1["status"] == "pre_dispatch_durability_failed"
    assert (w_anchor / "sub-r8").is_dir() and not marker.exists()

    s2 = run_wrap_with_anc_eio("att-w2")
    assert s2 is not None and s2["status"] == "pre_dispatch_durability_failed"
    assert not marker.exists()


def test_r8_atomic_in_lock_journal_retirement_and_pruner_skips_pending_journal(tmp_path: Path, monkeypatch, capsys):
    """Pruner skips any window with a pending .journal.json; external closeout retires .journal.json INSIDE .exec lock."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    digest = mod.compute_command_digest(mode="exec", job="prune-race", raw_cmd=["true"], allow_exit={0})
    jdir = state / "prune-race"
    jdir.mkdir(parents=True, mode=0o700)
    for anc in (state.parent.parent.parent, state.parent.parent, state.parent, state, jdir):
        if anc.exists():
            os.chmod(anc, 0o700)

    old_ts = time.time() - 60 * 86400
    st_path = jdir / "2026-01-01.state.json"
    st_path.write_text(json.dumps({
        "schema_version": 1, "state": "succeeded", "job": "prune-race", "window_key": "2026-01-01",
        "command_digest": digest, "executor_host": "vps-hub", "host": "vps-hub", "exit_code": 0,
        "attempt_id": "att-old", "started_epoch": old_ts,
    }), encoding="utf-8")
    os.chmod(st_path, 0o600)
    os.utime(st_path, (old_ts, old_ts))

    now = time.time()
    jp = jdir / "2026-01-01.journal.json"
    jp.write_text(json.dumps({
        "schema_version": 1, "job": "prune-race", "window_key": "2026-01-01", "command_digest": digest,
        "unresolved": {"att-old": {"attempt_id": "att-old", "target_host": "vps-hub", "initiator_host": "mac", "started_at": mod._utc_now_iso(now - 30), "started_epoch": now - 30}},
    }), encoding="utf-8")
    os.chmod(jp, 0o600)

    # 1. Pruner MUST skip 2026-01-01 while .journal.json exists!
    mod.prune_old_markers(state, "prune-race", retention_days=30)
    assert st_path.exists() and jp.exists()

    # 2. External reconciliation via _publish_state_monotonic_locked retires .journal.json INSIDE .exec lock!
    peer_ok = {
        "schema_version": 1, "state": "succeeded", "job": "prune-race", "window_key": "2026-01-01",
        "command_digest": digest, "executor_host": "vps-hub", "exit_code": 0, "attempt_id": "att-old",
    }
    monkeypatch.setattr(
        mod, "_run_subprocess_bounded",
        lambda argv, **kw: _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": peer_ok, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8")),
    )
    lock_held_at_unlink = {"held": False}
    orig_clear = mod._journal_clear_all

    def spy_clear(dirfd: int, wkey: str):
        # Probe .exec.<wkey>.lock non-blocking: MUST be held by caller right now!
        probe_fd = os.open(mod._exec_lock_filename(wkey), os.O_RDWR, dir_fd=dirfd)
        try:
            try:
                fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(probe_fd, fcntl.LOCK_UN)
                lock_held_at_unlink["held"] = False
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EAGAIN):
                    lock_held_at_unlink["held"] = True
        finally:
            os.close(probe_fd)
        return orig_clear(dirfd, wkey)

    monkeypatch.setattr(mod, "_journal_clear_all", spy_clear)
    # Remove local state first so peer reconciliation goes through _commit_external_success -> _publish_state_monotonic_locked
    st_path.unlink()
    rc = mod.main([
        "--job", "prune-race", "--window-key", "2026-01-01", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["status"] == "reconciled_succeeded"
    assert lock_held_at_unlink["held"] is True
    assert st_path.exists() and not jp.exists()


def test_r8_peer_ambiguity_blocks_legacy_v1_even_under_allow_overlap(tmp_path: Path, monkeypatch, capsys):
    """Clean local snapshot + peer A ambiguous + peer B daily legacy_v1 + --allow-overlap-on-ambiguous MUST NOT accept/cache legacy_v1."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    now = time.time()
    digest = mod.compute_command_digest(mode="exec", job="amb-vs-leg", raw_cmd=["true"], allow_exit={0})

    amb_rec = {
        "schema_version": 1, "state": "ambiguous", "job": "amb-vs-leg", "window_key": "2026-12-26",
        "command_digest": digest, "executor_host": "bigmac", "attempt_id": "att-amb-1",
        "started_epoch": now - 60.0, "reason_code": "timeout_paseo",
    }
    leg_done = {
        "schema_version": 1, "status": "succeeded", "job": "amb-vs-leg",
        "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0,
    }
    exec_calls: list[list[str]] = []

    def fake_peers(argv, **kw):
        if _is_reader_cmd(argv):
            if "bigmac" in argv:
                return _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": amb_rec, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8"))
            return _bproc(0, json.dumps({"status": "ok", "state_exists": False, "state": None, "legacy_done": leg_done, "journal_exists": False, "journal": None}).encode("utf-8"))
        if _is_writer_cmd(argv):
            return _bproc(0, _make_bound_writer_ack(argv, "ok"))
        exec_calls.append(argv)
        return _bproc(0, b"fresh-ok")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_peers)

    # 1. Direct check_peer_state unit assertion
    _, hosts = mod.load_fleet_overlay(fleet)
    pk, prec = mod.check_peer_state(
        hosts, "mac", mod._resolve_remote_state_template(state, None),
        "amb-vs-leg", "2026-12-26", command_digest=digest, now_ts=now,
        valid_non_excluded_hosts={"bigmac", "mac", "vps-hub"},
        allow_overlap_on_ambiguous=True, allow_legacy=True,
    )
    assert pk is None and prec is None

    # 2. End-to-end main() with --allow-overlap-on-ambiguous launches fresh execution on mac instead of caching legacy_v1!
    rc = mod.main([
        "--job", "amb-vs-leg", "--window-key", "2026-12-26", "--hosts", "mac",
        "--allow-overlap-on-ambiguous", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc == 0 and len(exec_calls) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "succeeded" and out.get("legacy_v1") is not True


def test_r8_dry_run_distinguishes_enoent_from_inaccessible_or_untrusted_local_dir(tmp_path: Path, monkeypatch, capsys):
    """--dry-run returns dry_run (0) on ENOENT, but fails closed (exit 1, local_state_inaccessible) on symlink, 0777, or PermissionError."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    def run_dry(job_name: str):
        rc = mod.main([
            "--job", job_name, "--window-key", "2026-12-26", "--dry-run",
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--json", "--", "true",
        ])
        return rc, json.loads(capsys.readouterr().out)

    # 1. Truly absent (ENOENT) -> dry_run exit 0
    rc_abs, out_abs = run_dry("dry-absent")
    assert rc_abs == 0 and out_abs["status"] == "dry_run"

    # Prepare trusted state parent
    state.mkdir(parents=True, mode=0o700)
    for anc in (state.parent.parent.parent, state.parent.parent, state.parent, state):
        if anc.exists():
            os.chmod(anc, 0o700)

    # 2. Untrusted symlinked job dir -> local_state_inaccessible exit 1!
    real_target = tmp_path / "sym_target"
    real_target.mkdir(mode=0o700)
    (state / "dry-sym").symlink_to(real_target)
    rc_sym, out_sym = run_dry("dry-sym")
    assert rc_sym == 1 and out_sym["status"] == "local_state_inaccessible"

    # 3. World-writable (0o777) job dir -> local_state_inaccessible exit 1!
    ww_dir = state / "dry-ww"
    ww_dir.mkdir(mode=0o700)
    os.chmod(ww_dir, 0o777)
    rc_ww, out_ww = run_dry("dry-ww")
    assert rc_ww == 1 and out_ww["status"] == "local_state_inaccessible"

    # 4. Inaccessible job dir (PermissionError, root-safe via monkeypatch) -> local_state_inaccessible exit 1!
    orig_chain = mod._open_trusted_dir_chain

    def fail_only_job_dir(target, *a, **kw):
        if Path(target) == state / "dry-perm":
            raise PermissionError("EACCES")
        return orig_chain(target, *a, **kw)

    monkeypatch.setattr(mod, "_open_trusted_dir_chain", fail_only_job_dir)
    rc_perm, out_perm = run_dry("dry-perm")
    assert rc_perm == 1 and out_perm["status"] == "local_state_inaccessible"
    monkeypatch.setattr(mod, "_open_trusted_dir_chain", orig_chain)


# --- 15. Round 9 regressions (HIGH II.1, MEDIUM II.2, LOW II.3) ---


def test_r9_outside_home_root_owned_parent_fsync_retry_and_same_inode_check(tmp_path: Path, monkeypatch, capsys):
    """Outside-HOME path under root-owned sticky /tmp syncs /tmp on BOTH Run 1 and Run 2 (local & remote wrapper); inode mismatch fails closed."""
    _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    tmp_real = Path(os.path.realpath("/tmp"))
    tmp_st = tmp_real.stat()
    assert tmp_st.st_uid == 0 and (tmp_st.st_mode & stat.S_ISVTX)
    tmp_key = (tmp_st.st_dev, tmp_st.st_ino)

    uniq = mod.secrets.token_hex(6)
    loc_outside_base = tmp_real / f"ade-r9-loc-{uniq}"
    loc_outside_state = loc_outside_base / "state"
    wrap_outside_base = tmp_real / f"ade-r9-wrap-{uniq}"
    wrap_outside_state = wrap_outside_base / "state"

    real_fsync = os.fsync
    ran: list[list[str]] = []

    def fail_only_root_tmp(fd):
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) == tmp_key:
            raise OSError(errno.EIO, "persistent root-owned sticky /tmp EIO")
        return real_fsync(fd)

    try:
        # 1. Local outside-HOME path under root-owned sticky /tmp across TWO invocations (zero workload SSH dispatch!)
        monkeypatch.setattr(mod.os, "fsync", fail_only_root_tmp)
        monkeypatch.setattr(
            mod, "_run_subprocess_bounded",
            lambda argv, **kw: _empty_reader() if _is_reader_cmd(argv) else (ran.append(argv) or _bproc(0, b"ok")),
        )
        loc_args = [
            "--job", "r9-loc", "--window-key", "2026-12-26", "--hosts", "vps-hub",
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(loc_outside_state), "--remote-state-dir", str(loc_outside_state),
            "--no-notify", "--json", "--", "work",
        ]
        assert mod.main(loc_args) == 1 and ran == []
        assert json.loads(capsys.readouterr().out)["status"] == "pre_dispatch_durability_failed"
        assert loc_outside_base.is_dir()

        # Run 2 opens now-visible ade-r9-loc-<uniq> directly below root-owned /tmp -> STILL fails closed on /tmp EIO!
        assert mod.main(loc_args) == 1 and ran == []
        assert json.loads(capsys.readouterr().out)["status"] == "pre_dispatch_durability_failed"
        monkeypatch.setattr(mod.os, "fsync", real_fsync)

        # 2. Real generated remote wrapper outside-HOME under root-owned sticky /tmp across TWO invocations
        marker = tmp_path / "r9-wrap-child.txt"

        def run_wrap_outside(attempt_id: str):
            wcfg = {
                "state_dir": str(wrap_outside_state), "job": "r9-wrap", "window_key": "2026-12-26", "is_daily": True,
                "command_digest": "a" * 64, "attempt_id": attempt_id, "initiator_host": "mac",
                "target_host": "vps-hub", "mode": "exec", "allow_exit": [0],
                "allow_overlap_on_ambiguous": False, "allow_legacy": True,
                "valid_non_excluded_hosts": ["vps-hub", "mac"],
                "argv": [sys.executable, "-c", f"open({str(marker)!r}, 'w').write('ran')"],
                "exec_path_list": ["/usr/bin"], "timeout_s": 5, "grace_s": 1, "claim_ttl_s": 120,
                "max_capture_bytes": 65536, "max_marker_bytes": 65536,
                "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
                "lock_name": ".exec.2026-12-26.lock",
            }
            wscript = mod._build_remote_exec_wrapper_script(wcfg)
            inject = (
                "import os as _os, errno as _er\n"
                f"_TMP_KEY = ({tmp_key[0]!r}, {tmp_key[1]!r})\n"
                "_orig_fsync = _os.fsync\n"
                "def _fail_tmp(fd):\n"
                "    st = _os.fstat(fd)\n"
                "    if (st.st_dev, st.st_ino) == _TMP_KEY: raise OSError(_er.EIO, 'tmp eio')\n"
                "    return _orig_fsync(fd)\n"
                "_os.fsync = _fail_tmp\n"
            )
            p = subprocess.run([sys.executable, "-c", inject + wscript], capture_output=True, timeout=15)
            assert p.returncode == 0
            return mod._parse_and_validate_wrapper_sentinel(p.stdout, expected_attempt_id=attempt_id)

        sw1 = run_wrap_outside("att-rw1")
        assert sw1 is not None and sw1["status"] == "pre_dispatch_durability_failed"
        assert wrap_outside_base.is_dir() and not marker.exists()

        sw2 = run_wrap_outside("att-rw2")
        assert sw2 is not None and sw2["status"] == "pre_dispatch_durability_failed"
        assert not marker.exists()

        # 3. Same-inode verification on BOTH local target running write AND remote journal write
        orig_same = mod._same_dir_inode
        monkeypatch.setattr(mod, "_same_dir_inode", lambda a, b: False)
        home_state = Path(os.environ["HOME"]) / ".local" / "state" / "djbclark-ade" / "fleet-schedule"
        for target_host in ("mac", "vps-hub"):
            rc_ino = mod.main([
                "--job", f"ino-{target_host}", "--window-key", "2026-12-26", "--hosts", target_host,
                "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
                "--state-dir", str(home_state), "--no-notify", "--json", "--", "work",
            ])
            assert rc_ino == 1 and ran == []
            assert json.loads(capsys.readouterr().out)["status"] == "pre_dispatch_durability_failed"
        monkeypatch.setattr(mod, "_same_dir_inode", orig_same)
    finally:
        for base in (loc_outside_base, wrap_outside_base):
            if base.exists():
                for root, dirs, files in os.walk(base, topdown=False):
                    for fn in files:
                        os.unlink(Path(root) / fn)
                    for dn in dirs:
                        os.rmdir(Path(root) / dn)
                os.rmdir(base)


def test_r9_peer_ambiguity_propagates_allow_legacy_false_to_wrapper_and_acceptance(tmp_path: Path, monkeypatch, capsys):
    """Clean local + peer A ambiguous + peer B legacy_v1 + --allow-overlap-on-ambiguous + B first: wrapper ignores legacy_v1 & initiator rejects mocked legacy_v1."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    now = time.time()

    # Case A: REAL generated wrapper running on candidate B (vps-hub) holding a daily legacy_v1 .done.json
    b_state_root = tmp_path / "peer_b_state"
    b_job_dir = b_state_root / "prop-leg"
    b_job_dir.mkdir(parents=True, mode=0o700)
    os.chmod(b_state_root, 0o700)
    os.chmod(b_job_dir, 0o700)
    (b_job_dir / "2026-12-26.done.json").write_text(json.dumps({
        "schema_version": 1, "status": "succeeded", "job": "prop-leg",
        "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0,
    }), encoding="utf-8")
    os.chmod(b_job_dir / "2026-12-26.done.json", 0o600)

    marker_b = tmp_path / "b-fresh-ran.txt"
    cmd_b = [sys.executable, "-c", f"open({str(marker_b)!r}, 'w').write('fresh')"]
    dig_a = mod.compute_command_digest(mode="exec", job="prop-leg", raw_cmd=cmd_b, allow_exit={0})
    amb_bigmac = {
        "schema_version": 1, "state": "ambiguous", "job": "prop-leg", "window_key": "2026-12-26",
        "command_digest": dig_a, "executor_host": "bigmac", "attempt_id": "att-bigmac-amb",
        "started_epoch": now - 60.0, "reason_code": "timeout_paseo",
    }
    leg_b = {
        "schema_version": 1, "status": "succeeded", "job": "prop-leg",
        "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0,
    }
    observed_allow_legacy: list[bool] = []

    def fake_real_b_wrapper(argv, **kw):
        if _is_reader_cmd(argv):
            if "bigmac" in argv:
                return _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": amb_bigmac, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8"))
            return _bproc(0, json.dumps({"status": "ok", "state_exists": False, "state": None, "legacy_done": leg_b, "journal_exists": False, "journal": None}).encode("utf-8"))
        if _is_writer_cmd(argv):
            return _bproc(0, _make_bound_writer_ack(argv, "ok"))
        cfg = _extract_embedded_cfg(argv)
        observed_allow_legacy.append(cfg["allow_legacy"])
        cfg["state_dir"] = str(b_state_root)
        real_script = mod._build_remote_exec_wrapper_script(cfg)
        p = subprocess.run([sys.executable, "-c", real_script], capture_output=True, timeout=15)
        return _bproc(p.returncode, p.stdout, p.stderr)

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_real_b_wrapper)
    rc_a = mod.main([
        "--job", "prop-leg", "--window-key", "2026-12-26", "--hosts", "vps-hub", "--strict-order",
        "--allow-overlap-on-ambiguous", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", *cmd_b,
    ])
    assert rc_a == 0
    assert observed_allow_legacy == [False]
    assert marker_b.exists()  # Wrapper ignored legacy_v1 and executed the fresh idempotent attempt!
    out_a = json.loads(capsys.readouterr().out)
    assert out_a["status"] == "succeeded" and out_a.get("legacy_v1") is not True
    assert out_a["command_digest"] == dig_a

    # Case B: Mocked/older wrapper on B still returns legacy_v1 already_succeeded -> initiator MUST reject & NOT cache it,
    # and a subsequent default invocation (no --allow-overlap-on-ambiguous) MUST still see peer A's ambiguity!
    dig_b = mod.compute_command_digest(mode="exec", job="prop-leg-mock", raw_cmd=["true"], allow_exit={0})
    amb_bigmac_b = {**amb_bigmac, "job": "prop-leg-mock", "command_digest": dig_b}
    leg_b_mock = {**leg_b, "job": "prop-leg-mock"}

    def fake_mock_legacy_frame(argv, **kw):
        if _is_reader_cmd(argv):
            if "bigmac" in argv:
                return _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": amb_bigmac_b, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8"))
            return _bproc(0, json.dumps({"status": "ok", "state_exists": False, "state": None, "legacy_done": leg_b_mock, "journal_exists": False, "journal": None}).encode("utf-8"))
        cfg = _extract_embedded_cfg(argv)
        return _bproc(0, _make_wrapper_sentinel({
            "version": 1, "attempt_id": cfg["attempt_id"], "status": "already_succeeded",
            "state_record": {
                "schema_version": 1, "state": "succeeded", "job": "prop-leg-mock",
                "window_key": "2026-12-26", "legacy_v1": True, "executor_host": "vps-hub", "exit_code": 0,
            },
        }))

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_mock_legacy_frame)
    rc_b1 = mod.main([
        "--job", "prop-leg-mock", "--window-key", "2026-12-26", "--hosts", "vps-hub", "--strict-order",
        "--allow-overlap-on-ambiguous", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc_b1 == 1
    assert json.loads(capsys.readouterr().out)["status"] == "ambiguous_fail_closed"
    assert not (state / "prop-leg-mock" / "2026-12-26.state.json").exists()

    # Subsequent default invocation (NO --allow-overlap-on-ambiguous) MUST still fail closed on peer A's ambiguity!
    rc_b2 = mod.main([
        "--job", "prop-leg-mock", "--window-key", "2026-12-26", "--hosts", "vps-hub", "--strict-order",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc_b2 == 1
    out_b2 = json.loads(capsys.readouterr().out)
    assert out_b2["status"] == "ambiguous_fail_closed"
    assert out_b2["state_record"]["executor_host"] == "bigmac"


# --- 16. Round 10 regressions (MEDIUM II.1, MEDIUM II.2, explicit allow_legacy policy, real two-FD inode check) ---


def test_r10_local_legacy_receipt_between_candidates_cannot_bypass_peer_ambiguity(tmp_path: Path, monkeypatch, capsys):
    """Local legacy receipt (raw .done.json OR cached legacy_v1 .state.json) appearing between candidates cannot bypass recorded peer ambiguity."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    now = time.time()

    def run_two_candidate_case(job_name: str, inject_fn):
        dig = mod.compute_command_digest(mode="exec", job=job_name, raw_cmd=["true"], allow_exit={0})
        amb_bigmac = {
            "schema_version": 1, "state": "ambiguous", "job": job_name, "window_key": "2026-12-26",
            "command_digest": dig, "executor_host": "bigmac", "attempt_id": "att-amb-bigmac",
            "started_epoch": now - 60.0, "reason_code": "timeout_paseo",
        }
        cand2_calls: list[list[str]] = []

        def fake_sub(argv, **kw):
            if _is_reader_cmd(argv):
                if "bigmac" in argv:
                    return _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": amb_bigmac, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8"))
                return _empty_reader()
            if _is_writer_cmd(argv):
                return _bproc(0, _make_bound_writer_ack(argv, "ok"))
            if "vps-hub" in argv:
                # Candidate 1 fails definitively pre-connect (retires its own journal entry), then inject local file before Candidate 2 recheck!
                inject_fn(state / job_name, dig)
                return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused\n")
            cand2_calls.append(argv)
            return _bproc(0, b"cand2-ok")

        monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_sub)
        rc = mod.main([
            "--job", job_name, "--window-key", "2026-12-26",
            "--hosts", "vps-hub,mac", "--strict-order", "--allow-overlap-on-ambiguous",
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--no-notify", "--json", "--", "true",
        ])
        out = json.loads(capsys.readouterr().out)
        return rc, out, cand2_calls, dig

    # (a) Raw daily .done.json appearing locally before Candidate 2 -> MUST NOT exit 0 early; runs Candidate 2 to digest-verified succeeded!
    def inject_raw_done(jdir: Path, _dig: str):
        p = jdir / "2026-12-26.done.json"
        p.write_text(json.dumps({
            "schema_version": 1, "status": "succeeded", "job": jdir.name,
            "window_key": "2026-12-26", "host": "mac", "exit_code": 0,
        }), encoding="utf-8")
        os.chmod(p, 0o600)

    rc_a, out_a, calls_a, dig_a = run_two_candidate_case("r10-raw-done", inject_raw_done)
    assert rc_a == 0 and len(calls_a) == 1
    assert out_a["status"] == "succeeded" and out_a.get("legacy_v1") is not True and out_a["command_digest"] == dig_a

    # (b) Cached legacy_v1: true .state.json appearing locally before Candidate 2 -> MUST NOT exit 0 early; runs Candidate 2!
    def inject_cached_legacy(jdir: Path, _dig: str):
        p = jdir / "2026-12-26.state.json"
        p.write_text(json.dumps({
            "schema_version": 1, "state": "succeeded", "job": jdir.name,
            "window_key": "2026-12-26", "legacy_v1": True, "executor_host": "mac", "host": "mac", "exit_code": 0,
        }), encoding="utf-8")
        os.chmod(p, 0o600)

    rc_b, out_b, calls_b, dig_b = run_two_candidate_case("r10-cached-leg", inject_cached_legacy)
    assert rc_b == 0 and len(calls_b) == 1
    assert out_b["status"] == "succeeded" and out_b.get("legacy_v1") is not True and out_b["command_digest"] == dig_b

    # (c) Genuine digest-verified .state.json appearing locally before Candidate 2 -> STILL fast-returns already_succeeded without running Candidate 2!
    def inject_verified(jdir: Path, dig: str):
        p = jdir / "2026-12-26.state.json"
        p.write_text(json.dumps({
            "schema_version": 1, "state": "succeeded", "job": jdir.name,
            "window_key": "2026-12-26", "command_digest": dig, "executor_host": "mac", "host": "mac",
            "exit_code": 0, "attempt_id": "att-verified",
        }), encoding="utf-8")
        os.chmod(p, 0o600)

    rc_c, out_c, calls_c, _ = run_two_candidate_case("r10-verified", inject_verified)
    assert rc_c == 0 and calls_c == [] and out_c["status"] == "already_succeeded"

    # (d) Corrupt legacy_v1 .state.json (non-null command_digest) appearing locally before Candidate 2 -> STILL fails closed exit 1!
    def inject_corrupt_legacy(jdir: Path, dig: str):
        p = jdir / "2026-12-26.state.json"
        p.write_text(json.dumps({
            "schema_version": 1, "state": "succeeded", "job": jdir.name,
            "window_key": "2026-12-26", "legacy_v1": True, "command_digest": dig,
            "executor_host": "mac", "host": "mac", "exit_code": 0,
        }), encoding="utf-8")
        os.chmod(p, 0o600)

    rc_d, out_d, calls_d, _ = run_two_candidate_case("r10-corrupt-leg", inject_corrupt_legacy)
    assert rc_d == 1 and calls_d == [] and out_d["status"] == "ambiguous_fail_closed"
    assert out_d["state_record"]["reason_code"] == "corrupt_state_file"


def test_r10_cached_legacy_state_json_blocked_in_remote_wrapper_local_target_and_explicit_policy(tmp_path: Path, monkeypatch, capsys):
    """Cached legacy_v1 .state.json is ignored under allow_legacy=False (remote wrapper & local target); wrapper fails closed on missing/bad allow_legacy; writer preserves legacy; real two-FD _same_dir_inode."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    now = time.time()

    # (a) Real generated remote wrapper on Candidate B holding cached legacy_v1: true .state.json with allow_legacy=False
    b_root = tmp_path / "b_cached_root"
    b_jdir = b_root / "r10-wrap-leg"
    b_jdir.mkdir(parents=True, mode=0o700)
    os.chmod(b_root, 0o700)
    os.chmod(b_jdir, 0o700)
    b_st = b_jdir / "2026-12-26.state.json"
    b_st.write_text(json.dumps({
        "schema_version": 1, "state": "succeeded", "job": "r10-wrap-leg",
        "window_key": "2026-12-26", "legacy_v1": True, "executor_host": "vps-hub", "host": "vps-hub", "exit_code": 0,
    }), encoding="utf-8")
    os.chmod(b_st, 0o600)

    marker_a = tmp_path / "r10-wrap-ran.txt"
    cmd_a = [sys.executable, "-c", f"open({str(marker_a)!r}, 'w').write('ok')"]
    dig_a = mod.compute_command_digest(mode="exec", job="r10-wrap-leg", raw_cmd=cmd_a, allow_exit={0})
    amb_bigmac = {
        "schema_version": 1, "state": "ambiguous", "job": "r10-wrap-leg", "window_key": "2026-12-26",
        "command_digest": dig_a, "executor_host": "bigmac", "attempt_id": "att-bm-1",
        "started_epoch": now - 60.0, "reason_code": "timeout_paseo",
    }
    cached_leg_b = json.loads(b_st.read_text(encoding="utf-8"))

    def fake_real_wrap_cached(argv, **kw):
        if _is_reader_cmd(argv):
            if "bigmac" in argv:
                return _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": amb_bigmac, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8"))
            return _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": cached_leg_b, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8"))
        if _is_writer_cmd(argv):
            return _bproc(0, _make_bound_writer_ack(argv, "ok"))
        cfg = _extract_embedded_cfg(argv)
        assert cfg["allow_legacy"] is False
        cfg["state_dir"] = str(b_root)
        p = subprocess.run([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg)], capture_output=True, timeout=15)
        return _bproc(p.returncode, p.stdout, p.stderr)

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_real_wrap_cached)
    rc_a = mod.main([
        "--job", "r10-wrap-leg", "--window-key", "2026-12-26", "--hosts", "vps-hub", "--strict-order",
        "--allow-overlap-on-ambiguous", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", *cmd_a,
    ])
    assert rc_a == 0 and marker_a.exists()
    out_a = json.loads(capsys.readouterr().out)
    assert out_a["status"] == "succeeded" and out_a.get("legacy_v1") is not True and out_a["command_digest"] == dig_a
    assert json.loads(b_st.read_text(encoding="utf-8"))["command_digest"] == dig_a

    # Also verify directly on the wrapper: corrupt legacy_v1 .state.json -> corrupt_state even with allow_legacy=False;
    # genuine digest-verified succeeded .state.json -> already_succeeded even with allow_legacy=False!
    base_wcfg = {
        "state_dir": str(b_root), "job": "r10-wrap-leg", "window_key": "2026-12-26", "is_daily": True,
        "command_digest": dig_a, "attempt_id": "att-chk", "initiator_host": "mac", "target_host": "vps-hub",
        "mode": "exec", "allow_exit": [0], "allow_overlap_on_ambiguous": True, "allow_legacy": False,
        "valid_non_excluded_hosts": ["bigmac", "mac", "vps-hub"],
        "argv": [sys.executable, "-c", "print('should-not-run')"],
        "exec_path_list": ["/usr/bin"], "timeout_s": 5, "grace_s": 1, "claim_ttl_s": 120,
        "max_capture_bytes": 65536, "max_marker_bytes": 65536,
        "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }
    # Digest-verified .state.json (just written above!) -> already_succeeded even with allow_legacy=False
    p_ver = subprocess.run([sys.executable, "-c", mod._build_remote_exec_wrapper_script(base_wcfg)], capture_output=True, timeout=15)
    s_ver = mod._parse_and_validate_wrapper_sentinel(
        p_ver.stdout, expected_attempt_id="att-chk", job="r10-wrap-leg", window_key="2026-12-26",
        command_digest=dig_a, valid_non_excluded_hosts={"bigmac", "mac", "vps-hub"}, queried_peer_host="vps-hub",
    )
    assert s_ver is not None and s_ver["status"] == "already_succeeded"

    # Corrupt legacy_v1 .state.json (carries command_digest) -> corrupt_state even with allow_legacy=False
    b_st.write_text(json.dumps({
        "schema_version": 1, "state": "succeeded", "job": "r10-wrap-leg", "window_key": "2026-12-26",
        "legacy_v1": True, "command_digest": dig_a, "executor_host": "vps-hub", "host": "vps-hub", "exit_code": 0,
    }), encoding="utf-8")
    os.chmod(b_st, 0o600)
    p_cor = subprocess.run([sys.executable, "-c", mod._build_remote_exec_wrapper_script(base_wcfg)], capture_output=True, timeout=15)
    s_cor = mod._parse_and_validate_wrapper_sentinel(p_cor.stdout, expected_attempt_id="att-chk")
    assert s_cor is not None and s_cor["status"] == "corrupt_state"

    # (b) Local target holding BOTH live .journal.json AND cached legacy_v1: true .state.json with --allow-overlap-on-ambiguous
    dig_loc = mod.compute_command_digest(mode="exec", job="r10-loc-leg", raw_cmd=["true"], allow_exit={0})
    jdir_l = state / "r10-loc-leg"
    jdir_l.mkdir(parents=True, mode=0o700)
    for anc in (state.parent.parent.parent, state.parent.parent, state.parent, state, jdir_l):
        if anc.exists():
            os.chmod(anc, 0o700)
    (jdir_l / "2026-12-26.state.json").write_text(json.dumps({
        "schema_version": 1, "state": "succeeded", "job": "r10-loc-leg", "window_key": "2026-12-26",
        "legacy_v1": True, "executor_host": "mac", "host": "mac", "exit_code": 0,
    }), encoding="utf-8")
    os.chmod(jdir_l / "2026-12-26.state.json", 0o600)
    jp_l = jdir_l / "2026-12-26.journal.json"
    jp_l.write_text(json.dumps({
        "schema_version": 1, "job": "r10-loc-leg", "window_key": "2026-12-26", "command_digest": dig_loc,
        "unresolved": {"att-old": {"attempt_id": "att-old", "target_host": "vps-hub", "initiator_host": "mac", "started_at": mod._utc_now_iso(now - 30), "started_epoch": now - 30}},
    }), encoding="utf-8")
    os.chmod(jp_l, 0o600)

    loc_ran: list[list[str]] = []

    def fake_loc_exec(argv, **kw):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_writer_cmd(argv):
            return _bproc(0, _make_bound_writer_ack(argv, "ok"))
        loc_ran.append(argv)
        return _bproc(0, b"local-ran")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_loc_exec)
    rc_b = mod.main([
        "--job", "r10-loc-leg", "--window-key", "2026-12-26", "--hosts", "mac",
        "--allow-overlap-on-ambiguous", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc_b == 0 and len(loc_ran) == 1
    out_b = json.loads(capsys.readouterr().out)
    assert out_b["status"] == "succeeded" and out_b["command_digest"] == dig_loc and out_b.get("legacy_v1") is not True
    assert not jp_l.exists()
    assert json.loads((jdir_l / "2026-12-26.state.json").read_text(encoding="utf-8"))["command_digest"] == dig_loc

    # (c) Direct wrapper strict boolean allow_legacy fail-closed + replica writer explicit allow_legacy=True
    never_dir = tmp_path / "never_created_dir"
    never_marker = tmp_path / "never_child.txt"
    for bad_cfg in (
        {k: v for k, v in base_wcfg.items() if k != "allow_legacy"},
        {**base_wcfg, "allow_legacy": "false"},
    ):
        bad_cfg = {**bad_cfg, "state_dir": str(never_dir), "argv": [sys.executable, "-c", f"open({str(never_marker)!r}, 'w').write('x')"]}
        p_bad = subprocess.run([sys.executable, "-c", mod._build_remote_exec_wrapper_script(bad_cfg)], capture_output=True, timeout=15)
        assert p_bad.returncode == 0
        s_bad = mod._parse_and_validate_wrapper_sentinel(p_bad.stdout, expected_attempt_id="att-chk")
        assert s_bad is not None and s_bad["status"] == "corrupt_state"
        assert s_bad["reason_code"] == "invalid_allow_legacy_config"
        assert not never_dir.exists() and not never_marker.exists()

    # Replica writer explicitly sets allow_legacy=True, preserves valid daily legacy .state.json (already_succeeded), rejects corrupt (corrupt_existing)
    rep_root = tmp_path / "rep_leg_root"
    rep_jdir = rep_root / "rep-leg-job"
    rep_jdir.mkdir(parents=True, mode=0o700)
    os.chmod(rep_root, 0o700)
    os.chmod(rep_jdir, 0o700)
    rep_st = rep_jdir / "2026-12-26.state.json"
    rep_st.write_text(json.dumps({
        "schema_version": 1, "state": "succeeded", "job": "rep-leg-job", "window_key": "2026-12-26",
        "legacy_v1": True, "executor_host": "vps-hub", "host": "vps-hub", "exit_code": 0,
    }), encoding="utf-8")
    os.chmod(rep_st, 0o600)
    rep_rec = mod._validate_and_sanitize_state_record({
        "schema_version": 1, "state": "succeeded", "job": "rep-leg-job", "window_key": "2026-12-26",
        "command_digest": dig_a, "executor_host": "mac", "exit_code": 0, "attempt_id": "att-rep-10",
    })
    assert rep_rec is not None
    w_script = mod._build_remote_writer_script(
        str(rep_root), "rep-leg-job", "2026-12-26", dig_a, "att-rep-10", {"mac", "vps-hub"},
        mod._encode_bounded_state_json(rep_rec),
    )
    assert '"allow_legacy":true' in base64.b64decode(w_script.split("base64.b64decode('", 1)[1].split("'", 1)[0]).decode("utf-8")
    p_rep_ok = subprocess.run([sys.executable, "-c", w_script], capture_output=True, timeout=15)
    ack_ok, _ = mod._parse_writer_ack(p_rep_ok.stdout, expected_attempt_id="att-rep-10", expected_command_digest=dig_a)
    assert ack_ok == "already_succeeded"

    rep_st.write_text(json.dumps({
        "schema_version": 1, "state": "succeeded", "job": "rep-leg-job", "window_key": "2026-12-26",
        "legacy_v1": True, "command_digest": dig_a, "executor_host": "vps-hub", "host": "vps-hub", "exit_code": 0,
    }), encoding="utf-8")
    os.chmod(rep_st, 0o600)
    p_rep_cor = subprocess.run([sys.executable, "-c", w_script], capture_output=True, timeout=15)
    ack_cor, _ = mod._parse_writer_ack(p_rep_cor.stdout, expected_attempt_id="att-rep-10", expected_command_digest=dig_a)
    assert ack_cor == "corrupt_existing"

    # (d) Real two-directory-FD test of mod._same_dir_inode (same dir -> True; renamed-and-replaced dir -> False)
    d_orig = tmp_path / "inode_dir"
    d_orig.mkdir(mode=0o700)
    d_moved = tmp_path / "inode_dir_moved"
    dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd1 = os.open(d_orig, dflags)
    fd2 = os.open(d_orig, dflags)
    fd3 = -1
    try:
        assert mod._same_dir_inode(fd1, fd2) is True
        d_orig.rename(d_moved)
        d_orig.mkdir(mode=0o700)
        fd3 = os.open(d_orig, dflags)
        assert mod._same_dir_inode(fd1, fd3) is False
    finally:
        os.close(fd1)
        os.close(fd2)
        if fd3 >= 0:
            os.close(fd3)


# --- 17. Round 11 regressions (MEDIUM II.1 peer/wrapper journal, LOW II.2 reason preservation, monotonic rescan, ambiguous-over-legacy) ---


def test_r11_peer_and_wrapper_journal_suppress_legacy_v1_and_surface_uncertainty(tmp_path: Path, monkeypatch, capsys):
    """Remote peer reader & remote execution wrapper both inspect bounded journal on receipt host, suppressing legacy_v1 and surfacing uncertainty/corruption/conflict."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    now = time.time()

    b_root = tmp_path / "peer_b_r11"
    b_root.mkdir(mode=0o700)
    os.chmod(b_root, 0o700)

    def seed_b(job: str, dig: str, *, state_obj: dict | None = None, done_obj: dict | None = None, journal_raw: str | dict | None = None) -> Path:
        jdir = b_root / job
        jdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(jdir, 0o700)
        for fn in ("2026-12-26.state.json", "2026-12-26.done.json", "2026-12-26.journal.json"):
            p = jdir / fn
            if p.exists():
                p.unlink()
        if state_obj is not None:
            p = jdir / "2026-12-26.state.json"
            p.write_text(json.dumps(state_obj), encoding="utf-8")
            os.chmod(p, 0o600)
        if done_obj is not None:
            p = jdir / "2026-12-26.done.json"
            p.write_text(json.dumps(done_obj), encoding="utf-8")
            os.chmod(p, 0o600)
        if journal_raw is not None:
            p = jdir / "2026-12-26.journal.json"
            p.write_text(journal_raw if isinstance(journal_raw, str) else json.dumps(journal_raw), encoding="utf-8")
            os.chmod(p, 0o600)
        return jdir

    def mk_journal(job: str, dig: str, aid: str = "att-peer-b-1") -> dict:
        return {
            "schema_version": 1, "job": job, "window_key": "2026-12-26", "command_digest": dig,
            "unresolved": {
                aid: {
                    "attempt_id": aid, "target_host": "mac", "initiator_host": "vps-hub",
                    "started_at": mod._utc_now_iso(now - 45), "started_epoch": now - 45,
                },
            },
        }

    # --- (a) Peer discovery using REAL generated _build_remote_reader_script against B's filesystem ---
    def run_real_peer_discovery(job: str, *, extra_args: list[str] | None = None):
        exec_calls: list[list[str]] = []

        def fake_sub(argv, **kw):
            if _is_reader_cmd(argv):
                if "vps-hub" in argv:
                    rscript = mod._build_remote_reader_script(str(b_root), job, "2026-12-26")
                    p = subprocess.run([sys.executable, "-c", rscript], capture_output=True, timeout=10)
                    return _bproc(p.returncode, p.stdout, p.stderr)
                return _empty_reader()
            if _is_writer_cmd(argv):
                return _bproc(0, _make_bound_writer_ack(argv, "ok"))
            exec_calls.append(argv)
            return _bproc(0, b"fresh-mac-ok")

        monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_sub)
        rc = mod.main([
            "--job", job, "--window-key", "2026-12-26", "--hosts", "mac",
            *(extra_args or []),
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--no-notify", "--json", "--", "true",
        ])
        return rc, json.loads(capsys.readouterr().out), exec_calls

    for job_n, kw_seed in [
        ("r11-p-done", lambda d: {"done_obj": {"schema_version": 1, "status": "succeeded", "job": "r11-p-done", "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0}}),
        ("r11-p-state", lambda d: {"state_obj": {"schema_version": 1, "state": "succeeded", "job": "r11-p-state", "window_key": "2026-12-26", "legacy_v1": True, "executor_host": "vps-hub", "host": "vps-hub", "exit_code": 0}}),
    ]:
        dig = mod.compute_command_digest(mode="exec", job=job_n, raw_cmd=["true"], allow_exit={0})
        seed_b(job_n, dig, journal_raw=mk_journal(job_n, dig), **kw_seed(dig))
        # Default fails closed exit 1, zero launch, zero legacy cached locally
        rc_def, out_def, calls_def = run_real_peer_discovery(job_n)
        assert rc_def == 1 and calls_def == [] and out_def["status"] == "ambiguous_fail_closed"
        assert out_def["state_record"]["reason_code"] == "unresolved_dispatch_journal"
        # Clean local state file before override check (precheck published B's ambiguous record locally)
        loc_st = state / job_n / "2026-12-26.state.json"
        if loc_st.exists():
            assert json.loads(loc_st.read_text(encoding="utf-8"))["state"] == "ambiguous"
            loc_st.unlink()
        # With --allow-overlap-on-ambiguous: suppresses legacy_v1 and executes fresh!
        rc_ov, out_ov, calls_ov = run_real_peer_discovery(job_n, extra_args=["--allow-overlap-on-ambiguous"])
        assert rc_ov == 0 and len(calls_ov) == 1
        assert out_ov["status"] == "succeeded" and out_ov.get("legacy_v1") is not True and out_ov["command_digest"] == dig

    # Peer B journal + digest-verified succeeded -> reconciles cleanly exit 0!
    dig_v = mod.compute_command_digest(mode="exec", job="r11-p-ver", raw_cmd=["true"], allow_exit={0})
    seed_b(
        "r11-p-ver", dig_v,
        state_obj={"schema_version": 1, "state": "succeeded", "job": "r11-p-ver", "window_key": "2026-12-26", "command_digest": dig_v, "executor_host": "vps-hub", "host": "vps-hub", "exit_code": 0, "attempt_id": "att-v"},
        journal_raw=mk_journal("r11-p-ver", dig_v),
    )
    rc_v, out_v, calls_v = run_real_peer_discovery("r11-p-ver")
    assert rc_v == 0 and calls_v == [] and out_v["status"] == "already_succeeded_peer"

    # Peer B corrupt journal + daily legacy -> fails closed corrupt_journal_file exit 1!
    dig_cj = mod.compute_command_digest(mode="exec", job="r11-p-corj", raw_cmd=["true"], allow_exit={0})
    seed_b(
        "r11-p-corj", dig_cj,
        done_obj={"schema_version": 1, "status": "succeeded", "job": "r11-p-corj", "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0},
        journal_raw="{corrupt",
    )
    rc_cj, out_cj, calls_cj = run_real_peer_discovery("r11-p-corj")
    assert rc_cj == 1 and calls_cj == [] and out_cj["status"] == "ambiguous_fail_closed"
    assert out_cj["reason_code"] == "corrupt_journal_file"

    # Peer B mismatched-digest journal + daily legacy -> config_conflict exit 2!
    dig_cf = mod.compute_command_digest(mode="exec", job="r11-p-conf", raw_cmd=["true"], allow_exit={0})
    seed_b(
        "r11-p-conf", dig_cf,
        done_obj={"schema_version": 1, "status": "succeeded", "job": "r11-p-conf", "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0},
        journal_raw=mk_journal("r11-p-conf", "9" * 64),
    )
    rc_cf, out_cf, calls_cf = run_real_peer_discovery("r11-p-conf")
    assert rc_cf == 2 and calls_cf == [] and out_cf["status"] == "config_conflict"

    # --- (b) Late REAL generated remote wrapper on B (peer discovery returns empty; wrapper sees B's journal + receipt) ---
    def run_late_real_wrapper(job: str, cmd_argv: list[str], *, extra_args: list[str] | None = None):
        def fake_late(argv, **kw):
            if _is_reader_cmd(argv):
                return _empty_reader()
            if _is_writer_cmd(argv):
                return _bproc(0, _make_bound_writer_ack(argv, "ok"))
            cfg = _extract_embedded_cfg(argv)
            cfg["state_dir"] = str(b_root)
            p = subprocess.run([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg)], capture_output=True, timeout=15)
            return _bproc(p.returncode, p.stdout, p.stderr)

        monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_late)
        rc = mod.main([
            "--job", job, "--window-key", "2026-12-26", "--hosts", "vps-hub", "--strict-order",
            *(extra_args or []),
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--no-notify", "--json", "--", *cmd_argv,
        ])
        return rc, json.loads(capsys.readouterr().out)

    for job_w, kw_seed in [
        ("r11-w-done", lambda: {"done_obj": {"schema_version": 1, "status": "succeeded", "job": "r11-w-done", "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0}}),
        ("r11-w-state", lambda: {"state_obj": {"schema_version": 1, "state": "succeeded", "job": "r11-w-state", "window_key": "2026-12-26", "legacy_v1": True, "executor_host": "vps-hub", "host": "vps-hub", "exit_code": 0}}),
    ]:
        mk = tmp_path / f"{job_w}.ran"
        cmd_w = [sys.executable, "-c", f"open({str(mk)!r}, 'w').write('ok')"]
        dig_w = mod.compute_command_digest(mode="exec", job=job_w, raw_cmd=cmd_w, allow_exit={0})
        b_jdir = seed_b(job_w, dig_w, journal_raw=mk_journal(job_w, dig_w, aid="att-b-other"), **kw_seed())
        rc_w1, out_w1 = run_late_real_wrapper(job_w, cmd_w)
        assert rc_w1 == 1 and not mk.exists() and out_w1["status"] == "ambiguous_fail_closed"
        assert (b_jdir / "2026-12-26.journal.json").exists()
        # With --allow-overlap-on-ambiguous: executes fresh on B, commits digest-verified succeeded, preserves B's journal!
        rc_w2, out_w2 = run_late_real_wrapper(job_w, cmd_w, extra_args=["--allow-overlap-on-ambiguous"])
        assert rc_w2 == 0 and mk.exists()
        assert out_w2["status"] == "succeeded" and out_w2.get("legacy_v1") is not True and out_w2["command_digest"] == dig_w
        assert (b_jdir / "2026-12-26.journal.json").exists()

    # Late wrapper: corrupt journal -> corrupt_journal_file exit 1
    dig_wc = mod.compute_command_digest(mode="exec", job="r11-w-corj", raw_cmd=["true"], allow_exit={0})
    seed_b("r11-w-corj", dig_wc, done_obj={"schema_version": 1, "status": "succeeded", "job": "r11-w-corj", "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0}, journal_raw="not-json")
    rc_wc, out_wc = run_late_real_wrapper("r11-w-corj", ["true"])
    assert rc_wc == 1 and out_wc["status"] == "ambiguous_fail_closed" and out_wc["reason_code"] == "corrupt_journal_file"

    # Late wrapper: mismatched-digest journal -> config_conflict exit 2
    dig_wcf = mod.compute_command_digest(mode="exec", job="r11-w-conf", raw_cmd=["true"], allow_exit={0})
    seed_b("r11-w-conf", dig_wcf, done_obj={"schema_version": 1, "status": "succeeded", "job": "r11-w-conf", "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0}, journal_raw=mk_journal("r11-w-conf", "8" * 64))
    rc_wcf, out_wcf = run_late_real_wrapper("r11-w-conf", ["true"])
    assert rc_wcf == 2 and out_wcf["status"] == "config_conflict"

    # Late wrapper: journal + digest-verified succeeded -> already_succeeded_peer exit 0!
    dig_wv = mod.compute_command_digest(mode="exec", job="r11-w-ver", raw_cmd=["true"], allow_exit={0})
    seed_b(
        "r11-w-ver", dig_wv,
        state_obj={"schema_version": 1, "state": "succeeded", "job": "r11-w-ver", "window_key": "2026-12-26", "command_digest": dig_wv, "executor_host": "vps-hub", "host": "vps-hub", "exit_code": 0, "attempt_id": "att-wv"},
        journal_raw=mk_journal("r11-w-ver", dig_wv),
    )
    rc_wv, out_wv = run_late_real_wrapper("r11-w-ver", ["true"])
    assert rc_wv == 0 and out_wv["status"] == "already_succeeded_peer"

    # Replica writer still preserves valid daily legacy .state.json separately even when .journal.json exists!
    dig_rep = mod.compute_command_digest(mode="exec", job="r11-rep-sep", raw_cmd=["true"], allow_exit={0})
    seed_b(
        "r11-rep-sep", dig_rep,
        state_obj={"schema_version": 1, "state": "succeeded", "job": "r11-rep-sep", "window_key": "2026-12-26", "legacy_v1": True, "executor_host": "vps-hub", "host": "vps-hub", "exit_code": 0},
        journal_raw=mk_journal("r11-rep-sep", dig_rep),
    )
    rep_rec = mod._validate_and_sanitize_state_record({
        "schema_version": 1, "state": "succeeded", "job": "r11-rep-sep", "window_key": "2026-12-26",
        "command_digest": dig_rep, "executor_host": "mac", "exit_code": 0, "attempt_id": "att-rep-11",
    })
    assert rep_rec is not None
    ws = mod._build_remote_writer_script(
        str(b_root), "r11-rep-sep", "2026-12-26", dig_rep, "att-rep-11", {"mac", "vps-hub"},
        mod._encode_bounded_state_json(rep_rec),
    )
    p_rw = subprocess.run([sys.executable, "-c", ws], capture_output=True, timeout=15)
    ack_rw, _ = mod._parse_writer_ack(p_rw.stdout, expected_attempt_id="att-rep-11", expected_command_digest=dig_rep)
    assert ack_rw == "already_succeeded"


def test_r11_strict_policy_reason_preserved_and_rescan_disappearance_and_ambiguous_over_legacy(tmp_path: Path, monkeypatch, capsys):
    """Allowlisted remote corrupt_state reasons surface in JSON & text output; allow_legacy stays False when peer ambiguity disappears; ambiguous supersedes legacy_v1 without clearing journal."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    now = time.time()

    # (a) JSON & normal text output preserve invalid_allow_legacy_config and corrupt_journal_file; unknown reason falls back to corrupt_state_file
    for remote_rc, expected_rc in [
        ("invalid_allow_legacy_config", "invalid_allow_legacy_config"),
        ("corrupt_journal_file", "corrupt_journal_file"),
        ("totally_unlisted_reason", "corrupt_state_file"),
    ]:
        def fake_corrupt(argv, _r=remote_rc, **kw):
            if _is_reader_cmd(argv):
                return _empty_reader()
            cfg = _extract_embedded_cfg(argv)
            return _bproc(0, _make_wrapper_sentinel({
                "version": 1, "attempt_id": cfg["attempt_id"], "status": "corrupt_state",
                "state_record": {"reason_code": _r}, "reason_code": _r,
            }))

        monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_corrupt)
        # JSON mode
        rc_j = mod.main([
            "--job", f"rc-j-{remote_rc[:8]}", "--window-key", "2026-12-26", "--hosts", "vps-hub",
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--no-notify", "--json", "--", "true",
        ])
        assert rc_j == 1
        out_j = json.loads(capsys.readouterr().out)
        assert out_j["reason_code"] == expected_rc

        # Normal text mode
        rc_t = mod.main([
            "--job", f"rc-t-{remote_rc[:8]}", "--window-key", "2026-12-26", "--hosts", "vps-hub",
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--no-notify", "--", "true",
        ])
        assert rc_t == 1
        txt = capsys.readouterr().out
        assert f"reason={expected_rc}" in txt

    # (b) Monotonic allow_legacy=False when Peer A's ambiguity DISAPPEARS on Candidate 2's rescan while Peer B still holds legacy_v1!
    dig_m = mod.compute_command_digest(mode="exec", job="r11-disappear", raw_cmd=["true"], allow_exit={0})
    amb_bm = {
        "schema_version": 1, "state": "ambiguous", "job": "r11-disappear", "window_key": "2026-12-26",
        "command_digest": dig_m, "executor_host": "bigmac", "attempt_id": "att-bm-dis",
        "started_epoch": now - 60.0, "reason_code": "timeout_paseo",
    }
    leg_vh = {
        "schema_version": 1, "status": "succeeded", "job": "r11-disappear",
        "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0,
    }
    bigmac_reads = {"n": 0}
    cand2_runs: list[list[str]] = []

    def fake_disappear(argv, **kw):
        if _is_reader_cmd(argv):
            if "bigmac" in argv:
                bigmac_reads["n"] += 1
                if bigmac_reads["n"] == 1:
                    return _bproc(0, json.dumps({"status": "ok", "state_exists": True, "state": amb_bm, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8"))
                # On Candidate 2's rescan, bigmac's ambiguity has disappeared!
                return _empty_reader()
            return _bproc(0, json.dumps({"status": "ok", "state_exists": False, "state": None, "legacy_done": leg_vh, "journal_exists": False, "journal": None}).encode("utf-8"))
        if _is_writer_cmd(argv):
            return _bproc(0, _make_bound_writer_ack(argv, "ok"))
        if "vps-hub" in argv:
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused\n")
        cand2_runs.append(argv)
        return _bproc(0, b"mac-fresh-ok")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_disappear)
    rc_dis = mod.main([
        "--job", "r11-disappear", "--window-key", "2026-12-26",
        "--hosts", "vps-hub,mac", "--strict-order", "--allow-overlap-on-ambiguous",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc_dis == 0 and bigmac_reads["n"] >= 2 and len(cand2_runs) == 1
    out_dis = json.loads(capsys.readouterr().out)
    assert out_dis["status"] == "succeeded" and out_dis.get("legacy_v1") is not True and out_dis["command_digest"] == dig_m

    # (c) Direct _publish_state_monotonic_locked() overwriting cached legacy_v1: true .state.json with matching-digest ambiguous, leaving .journal.json untouched!
    dig_pub = mod.compute_command_digest(mode="exec", job="r11-amb-over-leg", raw_cmd=["true"], allow_exit={0})
    pdir = state / "r11-amb-over-leg"
    pdir.mkdir(parents=True, mode=0o700)
    for anc in (state.parent.parent.parent, state.parent.parent, state.parent, state, pdir):
        if anc.exists():
            os.chmod(anc, 0o700)
    (pdir / "2026-12-26.state.json").write_text(json.dumps({
        "schema_version": 1, "state": "succeeded", "job": "r11-amb-over-leg", "window_key": "2026-12-26",
        "legacy_v1": True, "executor_host": "mac", "host": "mac", "exit_code": 0,
    }), encoding="utf-8")
    os.chmod(pdir / "2026-12-26.state.json", 0o600)
    jp_p = pdir / "2026-12-26.journal.json"
    jp_p.write_text(json.dumps({
        "schema_version": 1, "job": "r11-amb-over-leg", "window_key": "2026-12-26", "command_digest": dig_pub,
        "unresolved": {"att-x": {"attempt_id": "att-x", "target_host": "vps-hub", "initiator_host": "mac", "started_at": mod._utc_now_iso(now - 20), "started_epoch": now - 20}},
    }), encoding="utf-8")
    os.chmod(jp_p, 0o600)

    amb_new = mod._make_ambiguous_state(
        attempt_id="att-x", job="r11-amb-over-leg", window_key="2026-12-26", command_digest=dig_pub,
        initiator_host="mac", executor_host="vps-hub", started_ts=now - 15.0, reason_code="timeout_paseo",
    )
    dfd = os.open(pdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        pub_out, pub_rec, _ = mod._publish_state_monotonic_locked(
            dfd, job="r11-amb-over-leg", window_key="2026-12-26", command_digest=dig_pub,
            new_record=amb_new, valid_non_excluded_hosts={"mac", "vps-hub"}, clear_journal=True,
        )
        assert pub_out == "ok" and pub_rec is not None and pub_rec["state"] == "ambiguous"
        assert json.loads((pdir / "2026-12-26.state.json").read_text(encoding="utf-8"))["state"] == "ambiguous"
        assert jp_p.exists()  # Journal MUST remain untouched when upgrading legacy_v1 -> ambiguous!
    finally:
        os.close(dfd)


def test_r12_held_lock_legacy_plus_journal_returns_valid_claimed_busy_exit_4(tmp_path: Path, monkeypatch, capsys):
    """Held target .exec lock with legacy_v1 + unresolved journal emits schema-valid claimed_busy (state_record=None), exits 4, retires new initiator attempt, and preserves older target/initiator journals."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    now = time.time()

    b_root = Path(os.environ["HOME"]) / "r12-target-state"
    b_root.mkdir(mode=0o700)

    def _prep_target(job_name: str, *, cached_legacy_state: bool, dig: str) -> tuple[Path, Path]:
        jdir = b_root / job_name
        jdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(jdir, 0o700)
        if cached_legacy_state:
            sf = jdir / "2026-12-26.state.json"
            sf.write_text(json.dumps({
                "schema_version": 1, "state": "succeeded", "job": job_name, "window_key": "2026-12-26",
                "legacy_v1": True, "executor_host": "vps-hub", "host": "vps-hub", "exit_code": 0,
            }), encoding="utf-8")
            os.chmod(sf, 0o600)
        else:
            df = jdir / "2026-12-26.done.json"
            df.write_text(json.dumps({
                "schema_version": 1, "status": "succeeded", "job": job_name, "window_key": "2026-12-26",
                "host": "vps-hub", "exit_code": 0,
            }), encoding="utf-8")
            os.chmod(df, 0o600)
        jf = jdir / "2026-12-26.journal.json"
        jf.write_text(json.dumps({
            "schema_version": 1, "job": job_name, "window_key": "2026-12-26", "command_digest": dig,
            "unresolved": {
                "att-old-target": {
                    "attempt_id": "att-old-target", "target_host": "vps-hub", "initiator_host": "vps-hub",
                    "started_at": mod._utc_now_iso(now - 90), "started_epoch": now - 90,
                },
            },
        }), encoding="utf-8")
        os.chmod(jf, 0o600)
        return jdir, jf

    # (a) Direct real generated wrapper + production _parse_and_validate_wrapper_sentinel arguments for both legacy formats
    for idx, use_cached in enumerate((False, True)):
        job_d = f"r12-direct-{idx}"
        dig_d = mod.compute_command_digest(mode="exec", job=job_d, raw_cmd=["true"], allow_exit={0})
        jdir_d, jf_d = _prep_target(job_d, cached_legacy_state=use_cached, dig=dig_d)
        lock_path = jdir_d / ".exec.2026-12-26.lock"
        lfd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            wcfg = {
                "state_dir": str(b_root), "job": job_d, "window_key": "2026-12-26",
                "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
                "journal_name": "2026-12-26.journal.json", "max_journal_entries": mod.MAX_JOURNAL_ENTRIES,
                "lock_name": ".exec.2026-12-26.lock", "attempt_id": f"att-new-{idx}",
                "command_digest": dig_d, "initiator_host": "mac", "target_host": "vps-hub",
                "mode": "exec", "argv": ["true"], "allow_exit": [0], "timeout_s": 10,
                "is_daily": True, "allow_legacy": True, "allow_overlap_on_ambiguous": False,
                "exec_path": "", "max_bytes": mod.MAX_MARKER_BYTES, "valid_non_excluded_hosts": ["mac", "vps-hub"],
            }
            script = mod._build_remote_exec_wrapper_script(wcfg)
            proc = subprocess.run([sys.executable, "-c", script], capture_output=True, timeout=15)
            assert proc.returncode == 0
            parsed = mod._parse_and_validate_wrapper_sentinel(
                proc.stdout,
                expected_attempt_id=f"att-new-{idx}",
                job=job_d,
                window_key="2026-12-26",
                command_digest=dig_d,
                valid_non_excluded_hosts={"mac", "vps-hub"},
                queried_peer_host="vps-hub",
            )
            assert parsed is not None
            assert parsed["status"] == "claimed_busy"
            assert parsed["state_record"] is None
            assert parsed["reason_code"] == "claimed_busy"
            assert set(json.loads(jf_d.read_text(encoding="utf-8"))["unresolved"].keys()) == {"att-old-target"}
        finally:
            fcntl.flock(lfd, fcntl.LOCK_UN)
            os.close(lfd)

    # (b) End-to-end main(): clean initiator -> race where target has held lock + legacy_v1 + older journal -> exit 4, new attempt retired, target journal intact
    for overlap_flag, suffix in ((False, "def"), (True, "ovl")):
        job_m = f"r12-e2e-{suffix}"
        dig_m = mod.compute_command_digest(mode="exec", job=job_m, raw_cmd=["true"], allow_exit={0})
        jdir_m, jf_m = _prep_target(job_m, cached_legacy_state=(suffix == "ovl"), dig=dig_m)
        fallback_ran: list[list[str]] = []

        # When testing overlap mode, also seed an older initiator journal entry to verify ONLY the new dispatch is retired
        init_jpath = state / job_m / "2026-12-26.journal.json"
        if overlap_flag:
            init_jpath.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            for anc in (state.parent.parent.parent, state.parent.parent, state.parent, state, init_jpath.parent):
                if anc.exists():
                    os.chmod(anc, 0o700)
            init_jpath.write_text(json.dumps({
                "schema_version": 1, "job": job_m, "window_key": "2026-12-26", "command_digest": dig_m,
                "unresolved": {
                    "att-old-init": {
                        "attempt_id": "att-old-init", "target_host": "bigmac", "initiator_host": "mac",
                        "started_at": mod._utc_now_iso(now - 120), "started_epoch": now - 120,
                    },
                },
            }), encoding="utf-8")
            os.chmod(init_jpath, 0o600)

        lock_m = jdir_m / ".exec.2026-12-26.lock"
        lfd_m = os.open(lock_m, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lfd_m, fcntl.LOCK_EX | fcntl.LOCK_NB)

            def fake_sub(argv, _j=job_m, _fb=fallback_ran, **kw):
                if _is_reader_cmd(argv):
                    return _empty_reader()
                if _is_wrapper_cmd(argv):
                    cfg = _extract_embedded_cfg(argv)
                    cfg["state_dir"] = str(b_root)
                    script = mod._build_remote_exec_wrapper_script(cfg)
                    p = subprocess.run([sys.executable, "-c", script], capture_output=True, timeout=15)
                    return _bproc(p.returncode, p.stdout, p.stderr)
                _fb.append(argv)
                return _bproc(0, b"fallback-should-not-run")

            monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_sub)
            cli = [
                "--job", job_m, "--window-key", "2026-12-26",
                "--hosts", "vps-hub,mac", "--strict-order",
                "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
                "--state-dir", str(state), "--no-notify", "--json",
            ]
            if overlap_flag:
                cli.append("--allow-overlap-on-ambiguous")
            cli.extend(["--", "true"])
            rc = mod.main(cli)
            assert rc == 4
            out = json.loads(capsys.readouterr().out)
            assert out["status"] == "in_progress"
            assert out["state_record"] is None
            assert fallback_ran == []
            # Target journal untouched
            assert set(json.loads(jf_m.read_text(encoding="utf-8"))["unresolved"].keys()) == {"att-old-target"}
            # Initiator journal: new dispatch attempt retired cleanly; older entry preserved if present
            if overlap_flag:
                assert set(json.loads(init_jpath.read_text(encoding="utf-8"))["unresolved"].keys()) == {"att-old-init"}
            else:
                assert not init_jpath.exists()
        finally:
            fcntl.flock(lfd_m, fcntl.LOCK_UN)
            os.close(lfd_m)


def test_r12_deeply_nested_journal_and_malformed_reader_envelope_fail_closed_over_peer_legacy(tmp_path: Path, monkeypatch, capsys):
    """Deeply nested (RecursionError) journals and zero-exit malformed/oversized/non-object/corrupt_envelope peer reader responses fail closed over another peer's legacy_v1, while nonzero SSH failure stays unreachable."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    deep_json = ("[" * 5000 + "]" * 5000).encode("utf-8")
    assert len(deep_json) < mod.MAX_MARKER_BYTES

    # Direct local RecursionError resilience
    loc_dir = state / "r12-local-deep"
    loc_dir.mkdir(parents=True, mode=0o700)
    for anc in (state.parent.parent.parent, state.parent.parent, state.parent, state, loc_dir):
        if anc.exists():
            os.chmod(anc, 0o700)
    deep_file = loc_dir / "2026-12-26.journal.json"
    deep_file.write_bytes(deep_json)
    os.chmod(deep_file, 0o600)
    dfd_loc = os.open(loc_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        assert mod._load_json_from_dirfd(dfd_loc, "2026-12-26.journal.json") is None
    finally:
        os.close(dfd_loc)
    assert mod._load_json_safe(deep_file) is None

    # (a) Real generated peer reader on peer B (bigmac) with deeply nested size-bounded .journal.json vs reachable peer C (vps-hub) offering daily legacy_v1
    b_root = Path(os.environ["HOME"]) / "r12-peer-b"
    b_job = b_root / "r12-deep-peer"
    b_job.mkdir(parents=True, mode=0o700)
    os.chmod(b_root, 0o700)
    os.chmod(b_job, 0o700)
    (b_job / "2026-12-26.journal.json").write_bytes(deep_json)
    os.chmod(b_job / "2026-12-26.journal.json", 0o600)

    leg_c = {
        "schema_version": 1, "status": "succeeded", "job": "r12-deep-peer",
        "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0,
    }

    def fake_deep_peer(argv, **kw):
        if _is_reader_cmd(argv):
            if _ssh_target_alias(argv) == "bigmac":
                rscript = mod._build_remote_reader_script(str(b_root), "r12-deep-peer", "2026-12-26")
                p = subprocess.run([sys.executable, "-c", rscript], capture_output=True, timeout=15)
                assert p.returncode == 0
                return _bproc(p.returncode, p.stdout, p.stderr)
            return _bproc(0, json.dumps({"status": "ok", "state_exists": False, "state": None, "legacy_done": leg_c, "journal_exists": False, "journal": None}).encode("utf-8"))
        raise AssertionError(f"unexpected workload exec: {argv}")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_deep_peer)
    rc_a = mod.main([
        "--job", "r12-deep-peer", "--window-key", "2026-12-26", "--hosts", "vps-hub,mac",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc_a == 1
    out_a = json.loads(capsys.readouterr().out)
    assert out_a["status"] == "ambiguous_fail_closed"
    assert out_a["reason_code"] == "corrupt_journal_file"
    assert not (state / "r12-deep-peer" / "2026-12-26.state.json").exists()

    # Also verify real generated reader script emits valid compact UTF-8 without ASCII-escape inflation
    utf8_job = b_root / "r12-utf8-ok"
    utf8_job.mkdir(parents=True, mode=0o700)
    os.chmod(utf8_job, 0o700)
    pad = "\u00e9" * 20000  # 40 KiB UTF-8 (< 64 KiB), would inflate to 120 KiB under ensure_ascii=True!
    (utf8_job / "2026-12-26.state.json").write_text(json.dumps({"note": pad}, ensure_ascii=False), encoding="utf-8")
    os.chmod(utf8_job / "2026-12-26.state.json", 0o600)
    (utf8_job / "2026-12-26.journal.json").write_text(json.dumps({"note": pad}, ensure_ascii=False), encoding="utf-8")
    os.chmod(utf8_job / "2026-12-26.journal.json", 0o600)
    p_u = subprocess.run(
        [sys.executable, "-c", mod._build_remote_reader_script(str(b_root), "r12-utf8-ok", "2026-12-26")],
        capture_output=True, timeout=15,
    )
    assert p_u.returncode == 0
    assert len(p_u.stdout) <= 2 * mod.MAX_MARKER_BYTES + 4096
    assert json.loads(p_u.stdout.decode("utf-8"))["status"] == "ok"

    # (b) Zero-exit malformed, deeply-nested, oversized, non-object, and corrupt_envelope responses from peer B vs peer C legacy_v1
    cases = [
        ("badjson", b"not-valid-json{", "corrupt_state_file"),
        ("deepout", deep_json, "corrupt_state_file"),
        ("oversize", b" " * (2 * mod.MAX_MARKER_BYTES + 9000), "corrupt_state_file"),
        ("nonobj", b"[1, 2, 3]\n", "corrupt_state_file"),
        ("envj", json.dumps({"status": "corrupt_envelope", "state_exists": False, "state": None, "legacy_done": None, "journal_exists": True, "journal": None}).encode("utf-8"), "corrupt_journal_file"),
        ("envs", json.dumps({"status": "corrupt_envelope", "state_exists": True, "state": None, "legacy_done": None, "journal_exists": False, "journal": None}).encode("utf-8"), "corrupt_state_file"),
    ]
    for tag, raw_b, expected_rc in cases:
        job_b = f"r12-mal-{tag}"
        leg_cb = {
            "schema_version": 1, "status": "succeeded", "job": job_b,
            "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0,
        }

        def fake_mal(argv, _rb=raw_b, _lc=leg_cb, **kw):
            if _is_reader_cmd(argv):
                if _ssh_target_alias(argv) == "bigmac":
                    return _bproc(0, _rb)
                return _bproc(0, json.dumps({"status": "ok", "state_exists": False, "state": None, "legacy_done": _lc, "journal_exists": False, "journal": None}).encode("utf-8"))
            raise AssertionError(f"unexpected workload exec: {argv}")

        monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_mal)
        rc_b = mod.main([
            "--job", job_b, "--window-key", "2026-12-26", "--hosts", "vps-hub,mac",
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--no-notify", "--json", "--", "true",
        ])
        assert rc_b == 1, f"case {tag} should fail closed"
        out_b = json.loads(capsys.readouterr().out)
        assert out_b["status"] == "ambiguous_fail_closed"
        assert out_b["reason_code"] == expected_rc
        assert not (state / job_b / "2026-12-26.state.json").exists()

    # (c) Genuine nonzero SSH transport failure on peer B preserves unreachable behavior (does NOT trigger false corruption)
    job_c = "r12-ssh-down"
    leg_cc = {
        "schema_version": 1, "status": "succeeded", "job": job_c,
        "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0,
    }

    def fake_down(argv, **kw):
        if _is_reader_cmd(argv):
            if _ssh_target_alias(argv) == "bigmac":
                return _bproc(255, b"", b"ssh: connect to host bigmac port 22: Connection refused\n")
            return _bproc(0, json.dumps({"status": "ok", "state_exists": False, "state": None, "legacy_done": leg_cc, "journal_exists": False, "journal": None}).encode("utf-8"))
        raise AssertionError(f"unexpected workload exec: {argv}")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_down)
    rc_c = mod.main([
        "--job", job_c, "--window-key", "2026-12-26", "--hosts", "vps-hub,mac",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc_c == 0
    out_c = json.loads(capsys.readouterr().out)
    assert out_c["status"] == "already_succeeded_peer"


def test_r13_malformed_reader_json_objects_fail_closed_over_legacy_and_verified_success(tmp_path: Path, monkeypatch, capsys):
    """Malformed zero-exit JSON objects fail closed over both peer legacy_v1 and digest-verified succeeded; valid absent stays clean."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    def run_pair(job_name: str, peer_b_obj: dict, *, peer_c_verified: bool) -> tuple[int, dict]:
        dig = mod.compute_command_digest(mode="exec", job=job_name, raw_cmd=["true"], allow_exit={0})
        if peer_c_verified:
            peer_c_env = {
                "status": "ok", "state_exists": True, "legacy_done": None,
                "state": {
                    "schema_version": 1, "state": "succeeded", "job": job_name, "window_key": "2026-12-26",
                    "command_digest": dig, "executor_host": "vps-hub", "exit_code": 0, "attempt_id": "att-c-ver",
                },
                "journal_exists": False, "journal": None,
            }
        else:
            peer_c_env = {
                "status": "ok", "state_exists": False, "state": None,
                "legacy_done": {
                    "schema_version": 1, "status": "succeeded", "job": job_name,
                    "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0,
                },
                "journal_exists": False, "journal": None,
            }

        def fake_sub(argv, **kw):
            if _is_reader_cmd(argv):
                if _ssh_target_alias(argv) == "bigmac":
                    return _bproc(0, json.dumps(peer_b_obj).encode("utf-8"))
                return _bproc(0, json.dumps(peer_c_env).encode("utf-8"))
            raise AssertionError(f"unexpected workload exec: {argv}")

        monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_sub)
        rc = mod.main([
            "--job", job_name, "--window-key", "2026-12-26", "--hosts", "vps-hub,mac",
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--no-notify", "--json", "--", "true",
        ])
        out = json.loads(capsys.readouterr().out)
        return rc, out

    sample_dig = "c" * 64
    sample_succ = {
        "schema_version": 1, "state": "succeeded", "job": "x", "window_key": "2026-12-26",
        "command_digest": sample_dig, "executor_host": "bigmac", "exit_code": 0,
    }
    sample_leg = {
        "schema_version": 1, "status": "succeeded", "job": "x", "window_key": "2026-12-26",
        "host": "bigmac", "exit_code": 0,
    }
    bad_objects = [
        ("empty", {}, "corrupt_state_file"),
        ("nullst", {"status": None, "state_exists": False, "state": None, "legacy_done": None, "journal_exists": False, "journal": None}, "corrupt_state_file"),
        ("nost", {"state_exists": False, "state": None, "legacy_done": None, "journal_exists": False, "journal": None}, "corrupt_state_file"),
        ("badjbool", {"status": "ok", "state_exists": False, "state": None, "legacy_done": None, "journal_exists": "false", "journal": None}, "corrupt_journal_file"),
        ("badsbool", {"status": "ok", "state_exists": 0, "state": None, "legacy_done": None, "journal_exists": False, "journal": None}, "corrupt_state_file"),
        ("absleg", {"status": "absent", "state_exists": False, "state": None, "legacy_done": sample_leg, "journal_exists": False, "journal": None}, "corrupt_state_file"),
        ("absst", {"status": "absent", "state_exists": True, "state": sample_succ, "legacy_done": None, "journal_exists": False, "journal": None}, "corrupt_state_file"),
        ("okfnon", {"status": "ok", "state_exists": False, "state": sample_succ, "legacy_done": None, "journal_exists": False, "journal": None}, "corrupt_state_file"),
        ("okjfnon", {"status": "ok", "state_exists": False, "state": None, "legacy_done": None, "journal_exists": False, "journal": {"x": 1}}, "corrupt_journal_file"),
        ("extrakey", {"status": "ok", "state_exists": False, "state": None, "legacy_done": None, "journal_exists": False, "journal": None, "extra": 1}, "corrupt_state_file"),
        ("envnon", {"status": "corrupt_envelope", "state_exists": False, "state": sample_succ, "legacy_done": None, "journal_exists": False, "journal": None}, "corrupt_state_file"),
    ]
    for peer_c_verified, mode_tag in ((False, "leg"), (True, "ver")):
        for tag, obj_b, exp_rc in bad_objects:
            jname = f"r13-{mode_tag}-{tag}"
            rc, out = run_pair(jname, obj_b, peer_c_verified=peer_c_verified)
            assert rc == 1, f"{jname} must fail closed"
            assert out["status"] == "ambiguous_fail_closed"
            assert out["reason_code"] == exp_rc
            assert not (state / jname / "2026-12-26.state.json").exists()

    # Positive control: valid closed "absent" envelope on peer B allows peer C legacy_v1 AND verified succeeded!
    valid_absent = {
        "status": "absent", "state_exists": False, "state": None,
        "legacy_done": None, "journal_exists": False, "journal": None,
    }
    for peer_c_verified, mode_tag in ((False, "okleg"), (True, "okver")):
        rc_ok, out_ok = run_pair(f"r13-abs-{mode_tag}", valid_absent, peer_c_verified=peer_c_verified)
        assert rc_ok == 0 and out_ok["status"] == "already_succeeded_peer"


def test_r13_claimed_busy_lease_crossing_in_transit_stays_exit_4_and_retires_current_attempt(tmp_path: Path, monkeypatch, capsys):
    """claimed_busy stays exit 4 even when running lease crosses expiry in transit, retiring only the current dispatch attempt."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    real_time = time.time
    now = real_time()

    b_root = Path(os.environ["HOME"]) / "r13-target-state"
    b_root.mkdir(mode=0o700)

    # (a) Real generated wrapper under held .exec lock (and unheld lock with live running) whose lease expires before initiator parsing
    for overlap_flag, hold_lock, suffix in ((False, True, "held-def"), (True, True, "held-ovl"), (False, False, "live-def")):
        job_n = f"r13-busy-{suffix}"
        dig_n = mod.compute_command_digest(mode="exec", job=job_n, raw_cmd=["true"], allow_exit={0})
        jdir_b = b_root / job_n
        jdir_b.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(jdir_b, 0o700)
        # Running receipt valid RIGHT NOW (expires in 15s), will be expired after initiator clock advances +30s post-wrapper!
        run_rec = {
            "schema_version": 1, "state": "running", "job": job_n, "window_key": "2026-12-26",
            "command_digest": dig_n, "attempt_id": "att-active-peer", "executor_host": "vps-hub",
            "initiator_host": "vps-hub", "started_at": mod._utc_now_iso(now - 105.0),
            "started_epoch": now - 105.0, "ttl_s": 120.0, "expires_epoch": now + 15.0,
            "expires_at": mod._utc_now_iso(now + 15.0),
        }
        sf_b = jdir_b / "2026-12-26.state.json"
        sf_b.write_text(json.dumps(run_rec), encoding="utf-8")
        os.chmod(sf_b, 0o600)

        init_jpath = state / job_n / "2026-12-26.journal.json"
        if overlap_flag:
            init_jpath.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            for anc in (state.parent.parent.parent, state.parent.parent, state.parent, state, init_jpath.parent):
                if anc.exists():
                    os.chmod(anc, 0o700)
            init_jpath.write_text(json.dumps({
                "schema_version": 1, "job": job_n, "window_key": "2026-12-26", "command_digest": dig_n,
                "unresolved": {
                    "att-old-init": {
                        "attempt_id": "att-old-init", "target_host": "bigmac", "initiator_host": "mac",
                        "started_at": mod._utc_now_iso(now - 200), "started_epoch": now - 200,
                    },
                },
            }), encoding="utf-8")
            os.chmod(init_jpath, 0o600)

        clock_offset = {"dt": 0.0}
        monkeypatch.setattr(mod.time, "time", lambda _o=clock_offset: real_time() + _o["dt"])
        fallback_ran: list[list[str]] = []

        lfd_b = -1
        if hold_lock:
            lfd_b = os.open(jdir_b / ".exec.2026-12-26.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            fcntl.flock(lfd_b, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            def fake_transit(argv, _off=clock_offset, _fb=fallback_ran, **kw):
                if _is_reader_cmd(argv):
                    return _empty_reader()
                if _is_wrapper_cmd(argv):
                    cfg = _extract_embedded_cfg(argv)
                    cfg["state_dir"] = str(b_root)
                    p = subprocess.run([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg)], capture_output=True, timeout=15)
                    # Simulate lease crossing expiry in transit BEFORE initiator parses sentinel!
                    _off["dt"] = 30.0
                    return _bproc(p.returncode, p.stdout, p.stderr)
                _fb.append(argv)
                return _bproc(0, b"fallback-should-not-run")

            monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_transit)
            cli = [
                "--job", job_n, "--window-key", "2026-12-26", "--hosts", "vps-hub,mac", "--strict-order",
                "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
                "--state-dir", str(state), "--no-notify", "--json",
            ]
            if overlap_flag:
                cli.append("--allow-overlap-on-ambiguous")
            cli.extend(["--", "true"])
            rc = mod.main(cli)
            assert rc == 4
            out = json.loads(capsys.readouterr().out)
            assert out["status"] == "in_progress"
            assert out["state_record"] is None
            assert fallback_ran == []
            if overlap_flag:
                assert set(json.loads(init_jpath.read_text(encoding="utf-8"))["unresolved"].keys()) == {"att-old-init"}
            else:
                assert not init_jpath.exists()
        finally:
            monkeypatch.setattr(mod.time, "time", real_time)
            if lfd_b >= 0:
                fcntl.flock(lfd_b, fcntl.LOCK_UN)
                os.close(lfd_b)

    # (b) Direct defense-in-depth production parser check: mocked claimed_busy carrying a just-expired running snapshot
    dig_p = "d" * 64
    expired_running = {
        "schema_version": 1, "state": "running", "job": "parse-busy", "window_key": "2026-12-26",
        "command_digest": dig_p, "attempt_id": "att-exp-in-transit", "executor_host": "vps-hub",
        "initiator_host": "vps-hub", "started_at": mod._utc_now_iso(now - 125.0),
        "started_epoch": now - 125.0, "ttl_s": 120.0, "expires_epoch": now - 5.0,
        "expires_at": mod._utc_now_iso(now - 5.0),
    }
    ok_frame = _make_wrapper_sentinel({
        "version": 1, "attempt_id": "att-caller", "status": "claimed_busy",
        "state_record": expired_running, "reason_code": "claimed_busy",
    })
    parsed_ok = mod._parse_and_validate_wrapper_sentinel(
        ok_frame, expected_attempt_id="att-caller", job="parse-busy", window_key="2026-12-26",
        command_digest=dig_p, valid_non_excluded_hosts={"mac", "vps-hub"}, queried_peer_host="vps-hub",
    )
    assert parsed_ok is not None and parsed_ok["status"] == "claimed_busy"
    assert parsed_ok["state_record"]["attempt_id"] == "att-exp-in-transit"

    # Invalid snapshots MUST still be rejected by _parse_and_validate_wrapper_sentinel
    bad_snapshots = [
        {**expired_running, "command_digest": "e" * 64},  # wrong digest
        {**expired_running, "state": "ambiguous", "reason_code": "timeout_exec"},  # wrong state
        {**expired_running, "executor_host": "dann", "host": "dann"},  # excluded host
        {**expired_running, "executor_host": "mac", "host": "mac"},  # wrong queried_peer_host
        {**expired_running, "started_epoch": now + 300.0},  # future clock skew
    ]
    for bad_sr in bad_snapshots:
        bad_frame = _make_wrapper_sentinel({
            "version": 1, "attempt_id": "att-caller", "status": "claimed_busy",
            "state_record": bad_sr, "reason_code": "claimed_busy",
        })
        assert mod._parse_and_validate_wrapper_sentinel(
            bad_frame, expected_attempt_id="att-caller", job="parse-busy", window_key="2026-12-26",
            command_digest=dig_p, valid_non_excluded_hosts={"mac", "vps-hub"}, queried_peer_host="vps-hub",
        ) is None


def test_r14_reader_wire_non_dict_legacy_duplicate_keys_and_journal_only_reason(tmp_path: Path, monkeypatch, capsys):
    """Peer wire reader rejects non-dict daily legacy_done & duplicate JSON keys over both legacy and verified peers, and reports corrupt_journal_file for journal-only envelope contradictions."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    def run_raw_peer_b(job_name: str, peer_b_bytes: bytes, *, peer_c_verified: bool) -> tuple[int, dict]:
        dig = mod.compute_command_digest(mode="exec", job=job_name, raw_cmd=["true"], allow_exit={0})
        if peer_c_verified:
            peer_c_env = {
                "status": "ok", "state_exists": True, "legacy_done": None,
                "state": {
                    "schema_version": 1, "state": "succeeded", "job": job_name, "window_key": "2026-12-26",
                    "command_digest": dig, "executor_host": "vps-hub", "exit_code": 0, "attempt_id": "att-c-14",
                },
                "journal_exists": False, "journal": None,
            }
        else:
            peer_c_env = {
                "status": "ok", "state_exists": False, "state": None,
                "legacy_done": {
                    "schema_version": 1, "status": "succeeded", "job": job_name,
                    "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0,
                },
                "journal_exists": False, "journal": None,
            }

        def fake_sub(argv, **kw):
            if _is_reader_cmd(argv):
                if _ssh_target_alias(argv) == "bigmac":
                    return _bproc(0, peer_b_bytes)
                return _bproc(0, json.dumps(peer_c_env).encode("utf-8"))
            raise AssertionError(f"unexpected workload exec: {argv}")

        monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_sub)
        rc = mod.main([
            "--job", job_name, "--window-key", "2026-12-26", "--hosts", "vps-hub,mac",
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--no-notify", "--json", "--", "true",
        ])
        out = json.loads(capsys.readouterr().out)
        return rc, out

    # (a) Non-dict daily legacy_done ([], "bad", 1, True) fails closed over BOTH peer C legacy_v1 AND peer C verified succeeded
    non_dict_legacies = [("list", []), ("str", "bad"), ("int", 1), ("bool", True)]
    for peer_c_verified, mode_tag in ((False, "leg"), (True, "ver")):
        for tag, bad_leg in non_dict_legacies:
            jname = f"r14-nd-{mode_tag}-{tag}"
            raw_b = json.dumps({
                "status": "ok", "state_exists": False, "state": None,
                "legacy_done": bad_leg, "journal_exists": False, "journal": None,
            }).encode("utf-8")
            rc, out = run_raw_peer_b(jname, raw_b, peer_c_verified=peer_c_verified)
            assert rc == 1
            assert out["status"] == "ambiguous_fail_closed"
            assert out["reason_code"] == "corrupt_state_file"
            assert out["state_record"]["source_host"] == "bigmac"
            assert not (state / jname / "2026-12-26.state.json").exists()

    # (b) Duplicate JSON wire keys (top-level journal_exists -> corrupt_journal_file; top-level state_exists & nested duplicate -> corrupt_state_file)
    dup_cases = [
        (
            "dupj",
            b'{"status":"ok","state_exists":false,"state":null,"legacy_done":null,"journal_exists":true,"journal_exists":false,"journal":null}',
            "corrupt_journal_file",
        ),
        (
            "dups",
            b'{"status":"ok","state_exists":true,"state_exists":false,"state":null,"legacy_done":null,"journal_exists":false,"journal":null}',
            "corrupt_state_file",
        ),
        (
            "dupnest",
            b'{"status":"ok","state_exists":true,"state":{"journal":1,"journal":2},"legacy_done":null,"journal_exists":false,"journal":null}',
            "corrupt_state_file",
        ),
    ]
    for peer_c_verified, mode_tag in ((False, "leg"), (True, "ver")):
        for tag, raw_b, exp_rc in dup_cases:
            jname = f"r14-{mode_tag}-{tag}"
            rc, out = run_raw_peer_b(jname, raw_b, peer_c_verified=peer_c_verified)
            assert rc == 1
            assert out["status"] == "ambiguous_fail_closed"
            assert out["reason_code"] == exp_rc
            assert out["state_record"]["source_host"] == "bigmac"
            assert not (state / jname / "2026-12-26.state.json").exists()

    # (c) Journal-only contradictions on absent, inaccessible, and corrupt_envelope -> corrupt_journal_file; combined state+journal -> corrupt_state_file
    _, hosts = mod.load_fleet_overlay(fleet)
    dig_c = "b" * 64
    contradiction_cases = [
        ("absent_jonly", {"status": "absent", "state_exists": False, "state": None, "legacy_done": None, "journal_exists": True, "journal": None}, "corrupt_journal_file"),
        ("inacc_jonly", {"status": "inaccessible", "state_exists": False, "state": None, "legacy_done": None, "journal_exists": False, "journal": {"x": 1}}, "corrupt_journal_file"),
        ("cenv_jonly", {"status": "corrupt_envelope", "state_exists": False, "state": None, "legacy_done": None, "journal_exists": False, "journal": {"x": 1}}, "corrupt_journal_file"),
        ("absent_both", {"status": "absent", "state_exists": True, "state": None, "legacy_done": None, "journal_exists": True, "journal": None}, "corrupt_state_file"),
        ("inacc_both", {"status": "inaccessible", "state_exists": True, "state": None, "legacy_done": None, "journal_exists": True, "journal": None}, "corrupt_state_file"),
        ("cenv_both", {"status": "corrupt_envelope", "state_exists": False, "state": {"x": 1}, "legacy_done": None, "journal_exists": False, "journal": {"y": 2}}, "corrupt_state_file"),
    ]
    for _tag, env_b, exp_rc in contradiction_cases:
        def fake_peer_chk(argv, _eb=env_b, **kw):
            if _ssh_target_alias(argv) == "bigmac":
                return _bproc(0, json.dumps(_eb).encode("utf-8"))
            return _empty_reader()

        monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_peer_chk)
        pk, prec = mod.check_peer_state(
            hosts, "mac", "__HOME__/.local/state/djbclark-ade/fleet-schedules",
            "r14-chk", "2026-12-26", command_digest=dig_c, now_ts=time.time(),
            valid_non_excluded_hosts={"mac", "bigmac", "vps-hub"},
        )
        assert pk == "corrupt_state"
        assert prec is not None
        assert prec["reason_code"] == exp_rc
        assert prec["source_host"] == "bigmac"



