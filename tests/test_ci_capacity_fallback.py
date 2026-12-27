"""Fixture tests for shared CI runner capacity fallback (bin/ci_capacity_fallback.py & load-watch ci fallback)."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "bin"))

import ci_capacity_fallback as ccf  # noqa: E402

HEAD_A = "3a37b5ad0123456789abcdef0123456789abcdef"
HEAD_B = "999999990123456789abcdef0123456789abcdef"


def _make_pressure(**overrides) -> ccf.HostPressure:
    base = dict(
        cores=10,
        load1_per_core=1.2,
        compressor_churn_pages_s=5000.0,
        pageins_s=10.0,
        available_mb=12000.0,
        swapins_s=0.0,
        foreground_stall_ms=20.0,
        ui_responsive=True,
        tart_running=False,
        container_running=False,
    )
    base.update(overrides)
    return ccf.HostPressure(**base)


def _make_spec(**overrides) -> ccf.JobSpec:
    base = dict(
        repo="frdminc/sudo-secretspec",
        head_sha=HEAD_A,
        job="macos-install-purge",
        runner_label="macos-26",
        peak_ram_mb=4096.0,
        peak_cores=2.0,
        duration_min=9.2,  # rounds up to 10 billable minutes
        isolated_vm_kind="tart",
        isolated_vm_available=True,
        uses_secrets=False,
        has_environment=False,
        has_write_permissions=False,
        from_fork=False,
        event="pull_request",
        branch="feat/test",
    )
    base.update(overrides)
    return ccf.JobSpec(**base)


def _write_fake_approval_gate(tmp_path: Path, script_body: str) -> Path:
    p = tmp_path / "approval-gate"
    p.write_text(f"#!{sys.executable}\n" + script_body, encoding="utf-8")
    p.chmod(0o755)
    return p


# ------------------------------------------------------------------ 1. classification & config


def test_shipped_policy_loads_and_validates():
    pol = ccf.load_policy()
    assert pol.initial_hosted_attempts == 2
    assert pol.cooldown_seconds == 300
    assert pol.post_cooldown_hosted_attempts == 1
    assert pol.approval_gate_name == "load-watch-ci-warpbuild-fallback"
    assert "frdminc" in pol.allowed_orgs
    assert any(s.sku == "warp-macos-26-arm64-6x" for s in pol.skus)
    assert any(s.sku == "warp-ubuntu-2404-x64-4x" for s in pol.skus)


def test_classify_capacity_vs_test_failure_vs_running_success():
    """Evidence fixture mirroring frdminc/sudo-secretspec PR 19 run 46606736210 attempts 1-7 vs attempt 8."""
    # Attempts 1-7: zero steps + no-hosted-runner annotation -> capacity (even when conclusion is cancelled or failure).
    cap_cancelled = ccf.classify_ci_attempt({
        "status": "completed",
        "conclusion": "cancelled",
        "steps": [],
        "annotations": [{"message": "The job was not acquired by runner; no hosted runner available for macos-26."}],
    })
    assert cap_cancelled.classification == "capacity"
    assert cap_cancelled.steps_executed == 0
    assert cap_cancelled.capacity_signal is True

    cap_failure = ccf.classify_ci_attempt({
        "status": "completed",
        "conclusion": "failure",
        "steps_count": 0,
        "annotation": "Unable to acquire a runner due to runner capacity exhaustion.",
    })
    assert cap_failure.classification == "capacity"

    # Real test failure (steps executed > 0): NEVER classified as capacity even if logs mention "capacity".
    real_fail = ccf.classify_ci_attempt({
        "status": "completed",
        "conclusion": "failure",
        "steps": [{"name": "Run pytest", "status": "completed", "started_at": "2026-12-01T10:00:00Z"}],
        "annotation": "test_runner_capacity failed with AssertionError",
    })
    assert real_fail.classification == "test_failure"
    assert real_fail.steps_executed == 1

    # Failure with 0 steps but NO capacity annotation fails closed to test_failure.
    zero_step_non_cap = ccf.classify_ci_attempt({
        "status": "completed",
        "conclusion": "failure",
        "steps": [],
        "annotation": "Invalid workflow YAML syntax",
    })
    assert zero_step_non_cap.classification == "test_failure"

    # Attempt 8 acquiring/running -> running (never replayed).
    running = ccf.classify_ci_attempt({"status": "in_progress", "conclusion": None, "steps": []})
    assert running.classification == "running"

    # Completed success -> success (never replayed).
    ok = ccf.classify_ci_attempt({
        "status": "completed",
        "conclusion": "success",
        "steps": [{"name": "Test", "status": "completed", "started_at": "2026-12-01T10:01:00Z"}],
    })
    assert ok.classification == "success"

    # Ordinary cancellation without capacity signal -> cancelled (not capacity).
    plain_cancel = ccf.classify_ci_attempt({
        "status": "completed",
        "conclusion": "cancelled",
        "steps": [],
        "annotation": "Superseded by newer commit push",
    })
    assert plain_cancel.classification == "cancelled"


# ------------------------------------------------------------------ 2. exact-head provenance & no replay


def test_exact_head_isolation_and_never_replay_running_or_success(tmp_path):
    pol = ccf.load_policy()
    store = ccf.CapacityStore(tmp_path / "state")
    spec = _make_spec(head_sha=HEAD_A)

    # Attempts on an OLDER head (HEAD_B) must never affect HEAD_A.
    for i in range(1, 4):
        store.record_attempt(
            repo=spec.repo, head_sha=HEAD_B, job=spec.job,
            attempt_id=f"old-{i}", source="github_hosted", classification="capacity", observed_at=1000.0 + i,
        )
    d0 = ccf.decide_capacity_fallback(spec, policy=pol, store=store, pressure=_make_pressure(), now=2000.0)
    assert d0["action"] == "retry_hosted"
    assert d0["attempt_number"] == 1
    assert d0["hosted_capacity_attempts"] == 0

    # Running attempt on exact HEAD_A -> noop_running (never replay).
    store.record_attempt(
        repo=spec.repo, head_sha=HEAD_A, job=spec.job,
        attempt_id="att-running", source="github_hosted", classification="running", observed_at=2010.0,
    )
    d_run = ccf.decide_capacity_fallback(spec, policy=pol, store=store, pressure=_make_pressure(), now=2020.0)
    assert d_run["action"] == "noop_running"
    assert d_run["running_attempt_id"] == "att-running"

    # Transition same attempt_id to success -> noop_already_passed (never replay).
    store.record_attempt(
        repo=spec.repo, head_sha=HEAD_A, job=spec.job,
        attempt_id="att-running", source="github_hosted", classification="success", observed_at=2050.0,
    )
    d_ok = ccf.decide_capacity_fallback(spec, policy=pol, store=store, pressure=_make_pressure(), now=2060.0)
    assert d_ok["action"] == "noop_already_passed"

    # Real test failure on HEAD_B -> report_test_failure (never triggers capacity fallback).
    store.record_attempt(
        repo=spec.repo, head_sha=HEAD_B, job=spec.job,
        attempt_id="att-fail", source="github_hosted", classification="test_failure", observed_at=2100.0,
    )
    d_tf = ccf.decide_capacity_fallback(_make_spec(head_sha=HEAD_B), policy=pol, store=store, now=2110.0)
    assert d_tf["action"] == "report_test_failure"

    # Short/invalid SHA rejected fail-closed.
    with pytest.raises(ValueError, match="40-hex"):
        ccf.decide_capacity_fallback(_make_spec(head_sha="3a37b5ad"), policy=pol, store=store, now=2110.0)


# ------------------------------------------------------------------ 3. 2 initial attempts -> local VM vs cooldown + final hosted


def test_two_initial_attempts_then_admitted_local_isolated_vm(tmp_path):
    pol = ccf.load_policy()
    store = ccf.CapacityStore(tmp_path / "state")
    spec = _make_spec(isolated_vm_kind="tart", isolated_vm_available=True)

    # Attempt 1 -> retry_hosted (2 of 2).
    store.record_attempt(
        repo=spec.repo, head_sha=HEAD_A, job=spec.job,
        attempt_id="a1", source="github_hosted", classification="capacity", observed_at=1000.0,
    )
    d1 = ccf.decide_capacity_fallback(spec, policy=pol, store=store, pressure=_make_pressure(), now=1010.0)
    assert d1["action"] == "retry_hosted"
    assert d1["attempt_number"] == 2

    # Attempt 2 -> local isolated VM admitted with low UI impact & labeled local evidence.
    store.record_attempt(
        repo=spec.repo, head_sha=HEAD_A, job=spec.job,
        attempt_id="a2", source="github_hosted", classification="capacity", observed_at=1050.0,
    )
    d2 = ccf.decide_capacity_fallback(spec, policy=pol, store=store, pressure=_make_pressure(), now=1060.0)
    assert d2["action"] == "run_local_isolated_vm"
    assert d2["vm_kind"] == "tart"
    assert d2["evidence_label"] == "local-isolated-vm"
    assert d2["local_ui_prediction"]["admitted"] is True
    assert d2["local_ui_prediction"]["ui_impact"] == "low"
    assert d2["auto_quit"] is False


def test_local_ui_refusal_reasons_and_5min_cooldown_to_final_hosted(tmp_path):
    pol = ccf.load_policy()
    store = ccf.CapacityStore(tmp_path / "state")
    spec = _make_spec(isolated_vm_kind="tart", isolated_vm_available=True, peak_ram_mb=6000.0)

    for i, ts in enumerate((1000.0, 1060.0), 1):
        store.record_attempt(
            repo=spec.repo, head_sha=HEAD_A, job=spec.job,
            attempt_id=f"a{i}", source="github_hosted", classification="capacity", observed_at=ts,
        )

    # Case A: foreground unresponsive + tight RAM + container conflict -> NOT admitted -> cooldown_wait.
    hot = _make_pressure(available_mb=5000.0, foreground_stall_ms=420.0, container_running=True)
    d_wait = ccf.decide_capacity_fallback(spec, policy=pol, store=store, pressure=hot, now=1180.0)
    assert d_wait["action"] == "cooldown_wait"
    assert d_wait["wait_seconds"] == 180  # 300 - (1180 - 1060)
    assert d_wait["next_action"] == "retry_hosted_final"
    reasons = d_wait["local_ui_prediction"]["reasons"]
    assert any(r.startswith("vm-conflict:container-running") for r in reasons)
    assert any(r.startswith("foreground-unresponsive:") for r in reasons)
    assert any(r.startswith("predicted-ram:") for r in reasons)

    # Case B: after 5-minute cooldown (1060 + 300 = 1360) -> one last hosted attempt (attempt 3).
    d_final = ccf.decide_capacity_fallback(spec, policy=pol, store=store, pressure=hot, now=1360.0)
    assert d_final["action"] == "retry_hosted_final"
    assert d_final["attempt_number"] == 3


# ------------------------------------------------------------------ 4. post-cooldown WarpBuild options & token auto-dispatch


def test_post_cooldown_present_options_with_optional_closures_and_no_auto_quit(tmp_path):
    pol = ccf.load_policy()
    store = ccf.CapacityStore(tmp_path / "state")
    spec = _make_spec(peak_ram_mb=6000.0, duration_min=9.2)

    for i, ts in enumerate((1000.0, 1060.0, 1400.0), 1):
        store.record_attempt(
            repo=spec.repo, head_sha=HEAD_A, job=spec.job,
            attempt_id=f"a{i}", source="github_hosted", classification="capacity", observed_at=ts,
        )

    tight = _make_pressure(available_mb=5500.0)  # predicted_avail = -500 MB (deficit 1500 MB)
    apps = [
        ccf.AppClosureCandidate(app="Paseo", bundle_id="sh.paseo.app", rss_mb=3200.0, protected=True),
        ccf.AppClosureCandidate(app="Orion", bundle_id="com.kagi.kagimacOS", rss_mb=2400.0, cpu_pct=12.5, protected=False),
        ccf.AppClosureCandidate(app="Slack", bundle_id="com.tinyspeck.slackmacgap", rss_mb=900.0, cpu_pct=3.0, protected=False),
    ]
    closed_token = lambda gate, now: ccf.TokenCheck(False, gate, "token-closed-or-denied")

    dec = ccf.decide_capacity_fallback(
        spec, policy=pol, store=store, pressure=tight, app_candidates=apps,
        token_checker=closed_token, now=1500.0,
    )
    assert dec["action"] == "present_options"
    assert dec["auto_dispatch_blocked_by"] == "token-closed-or-denied"
    assert dec["auto_quit"] is False
    by_opt = {o["id"]: o for o in dec["options"]}
    assert set(by_opt) == {"warpbuild", "local_isolated_vm", "defer"}

    wb = by_opt["warpbuild"]
    assert wb["eligible"] is True
    assert wb["sku"] == "warp-macos-26-arm64-6x"
    assert wb["billed_minutes"] == 10  # ceil(9.2)
    assert wb["estimated_cost_usd"] == 0.8

    loc = by_opt["local_isolated_vm"]
    assert loc["admitted"] is False
    assert loc["auto_quit"] is False
    assert loc["evidence_label"] == "local-isolated-vm"
    # Protected app (Paseo) excluded; Orion clears 1500 MB RAM deficit; auto_quit strictly False.
    closures = loc["optional_app_closures"]
    assert [c["app"] for c in closures] == ["Orion", "Slack"]
    assert closures[0]["would_clear_ram_deficit"] is True
    assert closures[1]["would_clear_ram_deficit"] is False
    assert all(c["auto_quit"] is False for c in closures)


def test_active_token_defaults_to_warpbuild_with_scope_expiry_budget_and_dedup(tmp_path):
    pol = ccf.load_policy()
    store = ccf.CapacityStore(tmp_path / "state")
    spec = _make_spec(duration_min=10.0)  # 10 min * $0.08 = $0.80

    for i, ts in enumerate((1000.0, 1060.0, 1400.0), 1):
        store.record_attempt(
            repo=spec.repo, head_sha=HEAD_A, job=spec.job,
            attempt_id=f"a{i}", source="github_hosted", classification="capacity", observed_at=ts,
        )

    # Real subprocess check against a fixture approval-gate binary (no live root grant touched!).
    # Deliberately emits an extra secret-looking noise field to prove it is never logged or echoed.
    fake_gate = _write_fake_approval_gate(
        tmp_path,
        """
import sys
assert sys.argv[1:] == ["check", "--gate", "load-watch-ci-warpbuild-fallback"]
print("ttl=1800")
print("expires_epoch=5000")
print("nonce=deadbeef0123456789abcdef01234567")
""",
    )
    checker = lambda g, t: ccf.check_approval_gate_token(g, now=t, gate_bin=fake_gate, home=tmp_path)

    # First dispatch -> auto-dispatches to compatible WarpBuild SKU.
    d_auto = ccf.decide_capacity_fallback(
        spec, policy=pol, store=store, pressure=_make_pressure(available_mb=2000.0),
        token_checker=checker, now=1500.0,
    )
    assert d_auto["action"] == "dispatch_warpbuild_auto"
    assert d_auto["sku"] == "warp-macos-26-arm64-6x"
    assert d_auto["estimated_cost_usd"] == 0.8
    assert d_auto["dispatch_detail"]["budget_remaining_after_usd"] == 9.2
    # Token hygiene: raw nonce must NEVER appear in output or persisted dispatch ledger!
    assert "deadbeef0123456789abcdef01234567" not in json.dumps(d_auto)
    assert "deadbeef0123456789abcdef01234567" not in store.dispatches_path.read_text(encoding="utf-8")

    # Second call on the exact same (repo, head_sha, job) -> dedup hit, never double-dispatches!
    d_dup = ccf.decide_capacity_fallback(
        spec, policy=pol, store=store, pressure=_make_pressure(available_mb=2000.0),
        token_checker=checker, now=1510.0,
    )
    assert d_dup["action"] == "noop_already_dispatched"

    # Expired token fails closed to present_options (even on a fresh head_sha).
    spec_b = _make_spec(head_sha=HEAD_B, duration_min=10.0)
    for i, ts in enumerate((1000.0, 1060.0, 1400.0), 1):
        store.record_attempt(
            repo=spec_b.repo, head_sha=HEAD_B, job=spec_b.job,
            attempt_id=f"b{i}", source="github_hosted", classification="capacity", observed_at=ts,
        )
    d_exp = ccf.decide_capacity_fallback(
        spec_b, policy=pol, store=store, pressure=_make_pressure(available_mb=2000.0),
        token_checker=checker, now=5000.0,  # expires_epoch == now -> expired
    )
    assert d_exp["action"] == "present_options"
    assert d_exp["auto_dispatch_blocked_by"] == "token-expired"


@pytest.mark.parametrize(("overrides", "expected_block"), [
    ({"repo": "djbclark/djbclark-ade"}, "ineligible:owner-not-allowed-org:djbclark"),
    ({"uses_secrets": True}, "ineligible:job-uses-secrets"),
    ({"uses_secrets": None}, "ineligible:secrets-unattested"),
    ({"has_environment": True}, "ineligible:job-uses-environment"),
    ({"has_environment": None}, "ineligible:environment-unattested"),
    ({"has_write_permissions": True}, "ineligible:job-has-write-permissions"),
    ({"has_write_permissions": None}, "ineligible:write-permissions-unattested"),
    ({"from_fork": True}, "ineligible:fork-pull-request"),
    ({"from_fork": None}, "ineligible:fork-origin-unattested"),
    ({"event": "pull_request_target"}, "ineligible:event-not-allowed:pull_request_target"),
    ({"event": "pull_request_review_comment"}, "ineligible:event-not-allowed:pull_request_review_comment"),
    ({"event": ""}, "ineligible:event-not-allowed:empty"),
    ({"runner_label": "windows-latest"}, "ineligible:no-compatible-sku:windows-latest"),
    ({"duration_min": 30.0}, "over-single-job-budget"),  # 30 * 0.08 = $2.40 > $2.00 cap
])
def test_scope_and_budget_guards_block_auto_dispatch(tmp_path, overrides, expected_block):
    pol = ccf.load_policy()
    store = ccf.CapacityStore(tmp_path / "state")
    spec = _make_spec(**overrides)
    for i, ts in enumerate((1000.0, 1060.0, 1400.0), 1):
        store.record_attempt(
            repo=spec.repo, head_sha=spec.head_sha, job=spec.job,
            attempt_id=f"c{i}", source="github_hosted", classification="capacity", observed_at=ts,
        )
    open_token = lambda g, t: ccf.TokenCheck(True, g, "token-active", ttl_s=600, expires_epoch=int(t) + 600)
    dec = ccf.decide_capacity_fallback(
        spec, policy=pol, store=store, pressure=_make_pressure(available_mb=2000.0),
        token_checker=open_token, now=1500.0,
    )
    assert dec["action"] == "present_options"
    assert dec["auto_dispatch_blocked_by"] == expected_block


def test_monthly_budget_cap_blocks_when_exhausted(tmp_path):
    pol = ccf.CapacityPolicy(**{**ccf.load_policy().__dict__, "monthly_budget_usd": 1.0, "max_single_job_usd": 1.0})
    store = ccf.CapacityStore(tmp_path / "state")
    open_token = lambda g, t: ccf.TokenCheck(True, g, "token-active", ttl_s=600, expires_epoch=int(t) + 600)

    # First job spends $0.80 (within $1.00 monthly cap).
    spec1 = _make_spec(head_sha=HEAD_A, duration_min=10.0)
    for i, ts in enumerate((1000.0, 1060.0, 1400.0), 1):
        store.record_attempt(repo=spec1.repo, head_sha=HEAD_A, job=spec1.job, attempt_id=f"m1-{i}",
                             source="github_hosted", classification="capacity", observed_at=ts)
    d1 = ccf.decide_capacity_fallback(spec1, policy=pol, store=store, pressure=_make_pressure(available_mb=2000.0),
                                      token_checker=open_token, now=1500.0)
    assert d1["action"] == "dispatch_warpbuild_auto"

    # Second job ($0.80) would push monthly total to $1.60 > $1.00 -> blocked!
    spec2 = _make_spec(head_sha=HEAD_B, duration_min=10.0)
    for i, ts in enumerate((1000.0, 1060.0, 1400.0), 1):
        store.record_attempt(repo=spec2.repo, head_sha=HEAD_B, job=spec2.job, attempt_id=f"m2-{i}",
                             source="github_hosted", classification="capacity", observed_at=ts)
    d2 = ccf.decide_capacity_fallback(spec2, policy=pol, store=store, pressure=_make_pressure(available_mb=2000.0),
                                      token_checker=open_token, now=1510.0)
    assert d2["action"] == "present_options"
    assert d2["auto_dispatch_blocked_by"] == "over-monthly-budget"


# ------------------------------------------------------------------ 5. CLI & load-watch integration


def test_load_watch_ci_record_and_fallback_cli_end_to_end(tmp_path):
    state_dir = tmp_path / "lw-state"
    pressure_file = tmp_path / "pressure.json"
    pressure_file.write_text(json.dumps({
        "pressure": {
            "cores": 10,
            "load1_per_core": 1.0,
            "compressor_churn_pages_s": 1000.0,
            "pageins_s": 2.0,
            "available_mb": 14000.0,
            "swapins_s": 0.0,
            "foreground_stall_ms": 15.0,
            "ui_responsive": True,
        }
    }), encoding="utf-8")

    env = {
        **os.environ,
        "LW_STATE_DIR": str(state_dir),
        "ADE_APPROVAL_GATE_BIN": str(tmp_path / "nonexistent-gate"),
    }
    lw = str(REPO / "bin" / "load-watch")
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()

    # Record 2 hosted capacity attempts through `load-watch ci record --result capacity --head ...`.
    for idx, ts in enumerate((1000.0, 1060.0), 1):
        r = subprocess.run(
            [lw, "ci", "record", str(repo_dir), "--platform", "macos", "--job", "macos-install-purge",
             "--attempt", f"run-{idx}", "--result", "capacity",
             "--repo", "frdminc/sudo-secretspec", "--head", HEAD_A, "--now", str(ts)],
            capture_output=True, text=True, env=env, timeout=20,
        )
        assert r.returncode == 0, r.stderr

    # Legacy `load-watch ci route` does NOT treat `capacity` as a test failure count!
    r_route = subprocess.run(
        [lw, "ci", "route", str(repo_dir), "--platform", "macos", "--job", "macos-install-purge"],
        capture_output=True, text=True, env=env, timeout=20,
    )
    assert r_route.returncode == 0
    assert r_route.stdout.strip() == "ci\t-\t0"

    # Without positive attestations + branch + event, fail-closed trust policy refuses local admission (#1179).
    r_unatt = subprocess.run(
        [lw, "ci", "fallback", "--repo", "frdminc/sudo-secretspec", "--head", HEAD_A,
         "--job", "macos-install-purge", "--runner-label", "macos-26",
         "--vm-kind", "tart", "--vm-available", "--pressure-json", str(pressure_file),
         "--dry-run", "--now", "1070.0"],
        capture_output=True, text=True, env=env, timeout=20, check=False,
    )
    assert r_unatt.returncode == 0, r_unatt.stderr
    unatt_reasons = json.loads(r_unatt.stdout)["local_ui_prediction"]["reasons"]
    for want_reason in (
        "unattested-fork-status",
        "unattested-secrets",
        "unattested-environment",
        "unattested-write-permissions",
        "missing-event",
        "missing-branch",
    ):
        assert want_reason in unatt_reasons

    # With full positive attestations + allowed event + non-hosted-only branch, `load-watch ci fallback` admits isolated local VM!
    # (`--now` requires `--dry-run` on CLI; tested separately for M3.)
    r_fb = subprocess.run(
        [lw, "ci", "fallback", "--repo", "frdminc/sudo-secretspec", "--head", HEAD_A,
         "--job", "macos-install-purge", "--runner-label", "macos-26",
         "--vm-kind", "tart", "--vm-available",
         "--attested-not-fork", "--attested-no-secrets", "--attested-no-environment", "--attested-read-only",
         "--event", "pull_request", "--branch", "feat/test",
         "--pressure-json", str(pressure_file),
         "--dry-run", "--now", "1070.0"],
        capture_output=True, text=True, env=env, timeout=20, check=False,
    )
    assert r_fb.returncode == 0, r_fb.stderr
    out = json.loads(r_fb.stdout)
    assert out["action"] == "run_local_isolated_vm"
    assert out["evidence_label"] == "local-isolated-vm"
    assert out["hosted_capacity_attempts"] == 2
    assert stat.S_IMODE((state_dir / "ci-capacity-attempts.json").stat().st_mode) == 0o600


# ------------------------------------------------------------------ 6. PR #1140 Round-2 adversary regressions (M1-M4, L1-L7, N1-N3)


def test_m1_corrupted_dispatch_ledger_fails_closed_and_is_not_overwritten(tmp_path):
    pol = ccf.load_policy()
    store = ccf.CapacityStore(tmp_path / "state")
    spec = _make_spec(duration_min=5.0)
    for i, ts in enumerate((1000.0, 1060.0, 1400.0), 1):
        store.record_attempt(repo=spec.repo, head_sha=HEAD_A, job=spec.job, attempt_id=f"c{i}",
                             source="github_hosted", classification="capacity", observed_at=ts)
    open_token = lambda g, t: ccf.TokenCheck(True, g, "token-active", ttl_s=600, expires_epoch=int(t) + 600)

    # Non-UTF-8 garbage over dispatch ledger must block auto-dispatch and remain intact.
    raw_corrupt = b"\xff\xfe garbage"
    store.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
    store.dispatches_path.write_bytes(raw_corrupt)
    dec = ccf.decide_capacity_fallback(spec, policy=pol, store=store, pressure=_make_pressure(available_mb=2000.0),
                                       token_checker=open_token, now=1500.0)
    assert dec["action"] == "present_options"
    assert dec["auto_dispatch_blocked_by"] == "dispatch-ledger-unreadable"
    assert store.dispatches_path.read_bytes() == raw_corrupt

    # Non-dict JSON list also fails closed and is preserved.
    store.dispatches_path.write_text("[1, 2, 3]\n", encoding="utf-8")
    dec2 = ccf.decide_capacity_fallback(spec, policy=pol, store=store, pressure=_make_pressure(available_mb=2000.0),
                                        token_checker=open_token, now=1500.0)
    assert dec2["action"] == "present_options"
    assert dec2["auto_dispatch_blocked_by"] == "dispatch-ledger-unreadable"
    assert store.dispatches_path.read_text(encoding="utf-8") == "[1, 2, 3]\n"


@pytest.mark.parametrize("bad_field", [
    {"load1_per_core": -1.0},
    {"compressor_churn_pages_s": -1.0},
    {"pageins_s": -0.5},
    {"available_mb": -100.0},
    {"swapins_s": -1.0},
    {"foreground_stall_ms": -1.0},
])
def test_m2_negative_host_pressure_metrics_fail_closed(bad_field):
    pol = ccf.load_policy()
    pred = ccf.predict_local_ui_impact(_make_pressure(**bad_field), _make_spec(), pol)
    assert pred.admitted is False
    assert "invalid-pressure-or-peak-metric" in pred.reasons


def test_m3_cli_rejects_now_without_dry_run_and_l1_dry_run_action(tmp_path):
    state_dir = tmp_path / "state"
    store = ccf.CapacityStore(state_dir)
    for i, ts in enumerate((1000.0, 1060.0, 1400.0), 1):
        store.record_attempt(repo="frdminc/sudo-secretspec", head_sha=HEAD_A, job="macos-install-purge",
                             attempt_id=f"a{i}", source="github_hosted", classification="capacity", observed_at=ts)

    # M3: `--now` without `--dry-run` exits 2.
    rc = ccf.main([
        "--state-dir", str(state_dir), "decide",
        "--repo", "frdminc/sudo-secretspec", "--head", HEAD_A, "--job", "macos-install-purge",
        "--runner-label", "macos-26", "--now", "9999999999",
    ])
    assert rc == 2

    # L1 + L2: dry-run returns distinct action `would_dispatch_warpbuild_auto`, `dry_run=True`,
    # `recommended_timeout_minutes`, and writes NO dispatch ledger record.
    pol = ccf.load_policy()
    open_token = lambda g, t: ccf.TokenCheck(True, g, "token-active", ttl_s=600, expires_epoch=int(t) + 600)
    dec = ccf.decide_capacity_fallback(
        _make_spec(duration_min=4.2), policy=pol, store=store, pressure=_make_pressure(available_mb=2000.0),
        token_checker=open_token, now=1500.0, record_dispatch=False,
    )
    assert dec["action"] == "would_dispatch_warpbuild_auto"
    assert dec["dry_run"] is True
    assert dec["recommended_timeout_minutes"] == 5
    assert not store.dispatches_path.exists()


def test_l4_l5_l6_l7_and_n1_n2_n3_regressions(tmp_path, monkeypatch):
    # L6: "No matching runner" label typo is NOT classified as hosted capacity exhaustion.
    typo = ccf.classify_ci_attempt({
        "status": "completed",
        "conclusion": "failure",
        "steps": [],
        "annotation": "No matching runner for label macos-2",
    })
    assert typo.classification == "test_failure"

    # N3: `steps` list overrides contradicting synthetic `steps_count: 0`.
    contradict = ccf.classify_ci_attempt({
        "status": "completed",
        "conclusion": "failure",
        "steps_count": 0,
        "steps": [{"name": "Run tests", "status": "completed", "started_at": "2026-12-01T10:00:00Z"}],
        "annotation": "No hosted runner available",
    })
    assert contradict.classification == "test_failure" and contradict.steps_executed == 1

    # L5a: stale `running` row older than running_stale_seconds no longer blocks forever.
    pol = ccf.load_policy()
    store = ccf.CapacityStore(tmp_path / "st")
    store.record_attempt(repo="frdminc/sudo-secretspec", head_sha=HEAD_A, job="j",
                         attempt_id="r-old", source="github_hosted", classification="running", observed_at=1000.0)
    dec_stale = ccf.decide_capacity_fallback(
        _make_spec(job="j"), policy=pol, store=store, pressure=_make_pressure(), now=1000.0 + pol.running_stale_seconds + 10.0,
    )
    assert dec_stale["action"] == "retry_hosted"
    assert dec_stale["provenance"]["stale_running_ignored"] == 1

    # L5b: failed local_vm attempt stops looping back into run_local_isolated_vm and moves to cooldown.
    store2 = ccf.CapacityStore(tmp_path / "st2")
    store2.record_attempt(repo="frdminc/sudo-secretspec", head_sha=HEAD_A, job="j",
                          attempt_id="h1", source="github_hosted", classification="capacity", observed_at=1000.0)
    store2.record_attempt(repo="frdminc/sudo-secretspec", head_sha=HEAD_A, job="j",
                          attempt_id="h2", source="github_hosted", classification="capacity", observed_at=1050.0)
    store2.record_attempt(repo="frdminc/sudo-secretspec", head_sha=HEAD_A, job="j",
                          attempt_id="vm1", source="local_vm", classification="cancelled", observed_at=1060.0)
    dec_vm = ccf.decide_capacity_fallback(_make_spec(job="j"), policy=pol, store=store2, pressure=_make_pressure(), now=1100.0)
    assert dec_vm["action"] == "cooldown_wait"
    assert dec_vm["local_vm_failed_attempts"] == 1

    # N1: `observed_at: null` in attempts file does not crash decide.
    store3 = ccf.CapacityStore(tmp_path / "st3")
    dec_null = ccf.decide_capacity_fallback(
        _make_spec(job="j"), policy=pol, store=store3,
        attempts=[{"repo": "frdminc/sudo-secretspec", "head_sha": HEAD_A, "job": "j",
                   "attempt_id": "x1", "source": "github_hosted", "classification": "capacity", "observed_at": None}],
        now=2000.0,
    )
    assert dec_null["action"] == "retry_hosted"

    # N2: string `"false"` for boolean field in pressure JSON fails closed (ValueError).
    bad_p = tmp_path / "bad_pressure.json"
    bad_p.write_text(json.dumps({
        "cores": 10, "load1_per_core": 1.0, "compressor_churn_pages_s": 0.0,
        "pageins_s": 0.0, "available_mb": 10000.0, "ui_responsive": "false",
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="JSON boolean"):
        ccf._parse_pressure_json(str(bad_p))

    # L7: ADE_APPROVAL_GATE_BIN is ignored unless ADE_APPROVAL_GATE_ALLOW_OVERRIDE=1 is also set.
    fake_gate = _write_fake_approval_gate(tmp_path, 'print("ttl=600\\nexpires_epoch=9999999999")\n')
    monkeypatch.setenv("ADE_APPROVAL_GATE_BIN", str(fake_gate))
    monkeypatch.delenv("ADE_APPROVAL_GATE_ALLOW_OVERRIDE", raising=False)
    tok_ignored = ccf.check_approval_gate_token(pol.approval_gate_name, now=1000.0, home=tmp_path)
    assert tok_ignored.active is False
    monkeypatch.setenv("ADE_APPROVAL_GATE_ALLOW_OVERRIDE", "1")
    tok_allowed = ccf.check_approval_gate_token(pol.approval_gate_name, now=1000.0, home=tmp_path)
    assert tok_allowed.active is True and tok_allowed.gate_override_used is True

    # L4: `load-watch ci record` rejects unpaired `--head` and validates bad `--head` BEFORE mutating legacy ledger.
    lw = str(REPO / "bin" / "load-watch")
    lw_state = tmp_path / "lw-l4"
    repo_dir = tmp_path / "repo-l4"
    repo_dir.mkdir()
    env_lw = {**os.environ, "LW_STATE_DIR": str(lw_state)}
    r_unpaired = subprocess.run(
        [lw, "ci", "record", str(repo_dir), "--platform", "macos", "--job", "j",
         "--attempt", "a1", "--result", "capacity", "--head", HEAD_A],
        capture_output=True, text=True, env=env_lw, timeout=20,
    )
    assert r_unpaired.returncode == 2
    r_bad_head = subprocess.run(
        [lw, "ci", "record", str(repo_dir), "--platform", "macos", "--job", "j",
         "--attempt", "a2", "--result", "failure", "--repo", "frdminc/sudo-secretspec", "--head", "deadbeef"],
        capture_output=True, text=True, env=env_lw, timeout=20,
    )
    assert r_bad_head.returncode == 2
    assert not (lw_state / "ci-attempts.json").exists()


def test_cooldown_starts_when_capacity_failure_is_observed_not_when_queued(tmp_path):
    """Codex P2 (#4753500456): an attempt first recorded as running and updated to capacity
    >300s later must wait the full cooldown from the capacity transition timestamp."""
    pol = ccf.load_policy()
    store = ccf.CapacityStore(tmp_path / "st")
    store.record_attempt(
        repo="frdminc/sudo-secretspec", head_sha=HEAD_A, job="macos",
        attempt_id="a1", source="github_hosted", classification="capacity", observed_at=1000.0,
    )
    # Attempt 2 starts running at t=1000 and fails with capacity 400s later at t=1400.
    store.record_attempt(
        repo="frdminc/sudo-secretspec", head_sha=HEAD_A, job="macos",
        attempt_id="a2", source="github_hosted", classification="running", observed_at=1000.0,
    )
    rec = store.record_attempt(
        repo="frdminc/sudo-secretspec", head_sha=HEAD_A, job="macos",
        attempt_id="a2", source="github_hosted", classification="capacity", observed_at=1400.0,
    )
    assert rec["observed_at"] == 1000.0
    assert rec["capacity_observed_at"] == 1400.0
    # At t=1500 (100s after capacity failure, 500s after queue start), 200s of cooldown must remain.
    dec_wait = ccf.decide_capacity_fallback(
        _make_spec(job="macos"), policy=pol, store=store,
        pressure=_make_pressure(available_mb=2000.0), now=1500.0,
    )
    assert dec_wait["action"] == "cooldown_wait"
    assert dec_wait["wait_seconds"] == 200
    # At t=1700 (300s after capacity failure), final hosted retry is allowed.
    dec_ready = ccf.decide_capacity_fallback(
        _make_spec(job="macos"), policy=pol, store=store,
        pressure=_make_pressure(available_mb=2000.0), now=1700.0,
    )
    assert dec_ready["action"] == "retry_hosted_final"


@pytest.mark.parametrize(
    "bad_ledger",
    [
        {"frdminc/sudo-secretspec@" + HEAD_A + "#macos": "not-a-dict"},
        {
            "frdminc/sudo-secretspec@" + HEAD_A + "#macos": {
                "repo": "frdminc/sudo-secretspec",
                "head_sha": HEAD_A,
                "job": "macos",
                "month": "invalid-month",
                "estimated_cost_usd": 1.0,
            }
        },
        {
            "frdminc/sudo-secretspec@" + HEAD_A + "#macos": {
                "repo": "frdminc/sudo-secretspec",
                "head_sha": HEAD_A,
                "job": "macos",
                "month": "2026-12",
                "estimated_cost_usd": "free",
            }
        },
        {
            "wrong-key": {
                "repo": "frdminc/sudo-secretspec",
                "head_sha": HEAD_A,
                "job": "macos",
                "month": "2026-12",
                "estimated_cost_usd": 1.0,
            }
        },
    ],
)
def test_malformed_dispatch_ledger_record_fails_closed_and_is_preserved(tmp_path, bad_ledger):
    """Codex P2 (#4753500466): valid JSON containing a malformed dispatch record must fail closed
    as dispatch-ledger-unreadable, refuse auto-dispatch, and leave the file untouched."""
    pol = ccf.load_policy()
    store = ccf.CapacityStore(tmp_path / "st")
    for idx in range(3):
        store.record_attempt(
            repo="frdminc/sudo-secretspec", head_sha=HEAD_B, job="macos",
            attempt_id=f"a{idx}", source="github_hosted", classification="capacity",
            observed_at=1000.0 + idx * 400.0,
        )
    raw = json.dumps(bad_ledger) + "\n"
    store.dispatches_path.write_text(raw, encoding="utf-8")
    assert store.monthly_warpbuild_spend(now=2000.0) is None
    open_token = lambda g, t: ccf.TokenCheck(True, g, "token-active", ttl_s=600, expires_epoch=int(t) + 600)
    dec = ccf.decide_capacity_fallback(
        _make_spec(head_sha=HEAD_B, job="macos"), policy=pol, store=store,
        pressure=_make_pressure(available_mb=2000.0), token_checker=open_token, now=2500.0,
    )
    assert dec["action"] == "present_options"
    assert dec["auto_dispatch_blocked_by"] == "dispatch-ledger-unreadable"
    assert store.dispatches_path.read_text(encoding="utf-8") == raw




PRIVATE_ATTESTATIONS = (
    "--attested-no-secrets", "--attested-no-environment",
    "--attested-read-only", "--attested-not-fork",
)


def test_private_cloud_policy_loads():
    policy = ccf.load_policy()
    cloud = policy.private_free_cloud
    assert cloud.fallback_order == ("groundbox", "ubicloud", "blacksmith", "self-hosted", "block")
    assert cloud.allowed_orgs == ("frdminc",)
    assert cloud.runner_variable == "CI_RUNNER"
    assert cloud.owned_overflow_label == "ade-linux-x64"
    assert cloud.no_card_policy is True
    groundbox, ubicloud, blacksmith = cloud.providers
    assert [p.free_minutes_per_month for p in cloud.providers] == [3000, 1250, 3000]
    assert [p.rate_per_min_usd for p in cloud.providers] == [0.0035, 0.00125, 0.004]
    assert groundbox.enabled and groundbox.no_card_advertised
    assert groundbox.flex_default_label == "groundbox-flex-2vcpu"
    assert {label for label in groundbox.labels if "-flex-" in label} == {
        f"groundbox-flex-{size}vcpu" for size in (2, 4, 8, 16)
    }
    assert not any(label.endswith("-ubuntu-2204") for label in groundbox.labels)
    assert ubicloud.enabled and not ubicloud.no_card_advertised
    assert ubicloud.card_required and ubicloud.invoice_credit_unverified
    assert ubicloud.billing_credit_usd_per_month == 2.50
    assert set(ubicloud.labels) == {
        f"ubicloud-standard-{size}{arch}-ubuntu-{version}"
        for arch, sizes in [("", (2, 4, 8, 16, 30, 60)), ("-arm", (2, 4, 8, 16, 30))]
        for size in sizes for version in (2204, 2404)
    }
    assert blacksmith.enabled
    assert (policy.max_single_job_usd, policy.monthly_budget_usd) == (2, 10)


def test_private_cloud_billing_and_free_limits():
    with ccf.DEFAULT_CONFIG_PATH.open("rb") as config:
        rows = tomllib.load(config)["private_free_cloud"]["providers"]
    providers = {row["name"]: row for row in rows}
    groundbox = providers["groundbox"]
    ubicloud = providers["ubicloud"]
    assert groundbox["min_billable_seconds"] == 1
    assert ubicloud["min_billable_seconds"] == 60
    assert groundbox["max_job_minutes"] == 60
    assert groundbox["default_runner_group_required"] is True
    assert groundbox["public_stars_for_separate_open_source_pool"] == 50
    assert groundbox["free_trial_sandbox"] == {
        "max_concurrent": 2, "max_vcpus": 2, "max_ram_gb": 4, "max_minutes": 60,
    }
    assert ubicloud["new_account_vcpu_slider_max"] == 8
    assert ubicloud["recommended_public_vcpus"] == 0


@pytest.mark.parametrize(("old", "new", "error"), [
    ("free_minutes_per_month = 3000", "free_minutes_per_month = -1", "free_minutes_per_month"),
    ("free_minutes_per_month = 3000", "free_minutes_per_month = 3.5", "free_minutes_per_month"),
    ("free_minutes_per_month = 3000", "free_minutes_per_month = true", "free_minutes_per_month"),
    ('name = "groundbox"', 'name = ""', "provider name"),
    ('name = "ubicloud"', 'name = "groundbox"', "provider name"),
    ("enabled = true", 'enabled = "true"', "enabled"),
    ('flex_default_label = "groundbox-flex-2vcpu"',
     'flex_default_label = "groundbox-typo"', "flex_default_label"),
    ('default_label = "groundbox-2vcpu-ubuntu-2404"', "", "default_label"),
    ('default_label = "groundbox-2vcpu-ubuntu-2404"', 'default_label = "groundbox-8vcpu"', "default_label"),
    ('"groundbox", "ubicloud"', '"groundbox", "typo"', "fallback_order"),
    ('"groundbox", "ubicloud"', '"groundbox", "groundbox"', "fallback_order"),
    ('runner_variable = "CI_RUNNER"', 'runner_variable = "CI-RUNNER"', "runner_variable"),
    ('runner_variable = "CI_RUNNER"', 'runner_variable = "1RUNNER"', "runner_variable"),
    ('runner_variable = "CI_RUNNER"', 'runner_variable = "GITHUB_RUNNER"', "runner_variable"),
    ('owned_overflow_label = "ade-linux-x64"', "", "owned_overflow_label"),
    ('owned_overflow_label = "ade-linux-x64"', 'owned_overflow_label = ""', "owned_overflow_label"),
    ('owned_overflow_label = "ade-linux-x64"', 'owned_overflow_label = "SELF-HOSTED"', "owned_overflow_label"),
    ('owned_overflow_label = "ade-linux-x64"', 'owned_overflow_label = "ubuntu-latest"', "owned_overflow_label"),
    ("no_card_policy = true", "no_card_policy = false", "no_card_policy"),
])
def test_private_cloud_policy_rejects_malformed_config(tmp_path, old, new, error):
    config = tmp_path / "policy.toml"
    original = ccf.DEFAULT_CONFIG_PATH.read_text()
    assert old in original
    config.write_text(original.replace(old, new, 1))
    with pytest.raises(ValueError, match=error):
        ccf.load_policy(config)


def test_legacy_config_still_loads(tmp_path, capsys):
    config = tmp_path / "policy.toml"
    config.write_text(ccf.DEFAULT_CONFIG_PATH.read_text().split("[private_free_cloud]")[0])
    assert ccf.load_policy(config).private_free_cloud is None
    assert ccf.main(["--config", str(config), "private-fallback", "--repo", "frdminc/example"]) == 2
    assert "private_free_cloud policy is missing" in capsys.readouterr().err


@pytest.fixture
def verified_private(monkeypatch):
    monkeypatch.setattr(ccf, "_repo_is_private", lambda repo: True)


@pytest.mark.parametrize(("excluded", "action", "label"), [
    ((), "use_runner", "groundbox-2vcpu-ubuntu-2404"),
    (("groundbox",), "use_runner", "ubicloud-standard-2-ubuntu-2404"),
    (("groundbox", "ubicloud"), "use_runner", "blacksmith-2vcpu-ubuntu-2404"),
    (("groundbox", "ubicloud", "blacksmith"), "use_self_hosted_overflow", "ade-linux-x64"),
    (("groundbox", "ubicloud", "blacksmith", "self-hosted"), "block", None),
])
def test_private_fallback_walk(tmp_path, capsys, verified_private, excluded, action, label):
    state = tmp_path / "no-state"
    argv = ["--state-dir", str(state), "private-fallback", "--repo", "FRDMINC/example", "--json"]
    skipped = []
    for i, provider in enumerate(excluded):
        reason = "unavailable" if i % 2 else "exhausted"
        argv.extend(("--" + reason, provider))
        skipped.append({"provider": provider, "reason": reason})
    assert ccf.main([*argv, *PRIVATE_ATTESTATIONS]) == 0
    decision = json.loads(capsys.readouterr().out)
    assert (decision["action"], decision["runner_label"]) == (action, label)
    assert decision["no_card_policy"] is True
    assert decision["skipped_providers"] == skipped
    if label:
        assert decision["ci_runner_var"] == "CI_RUNNER"
        assert decision["ci_runner_value"] == label
    else:
        assert "do not auto-bill" in decision["reason"]
    if action == "use_runner":
        assert decision["provider"] == label.split("-", 1)[0]
        chain = ["ubicloud", "blacksmith", "self-hosted", "block"]
        assert decision["remaining_chain"] == chain[len(excluded):]
    if label == "ubicloud-standard-2-ubuntu-2404":
        assert decision["invoice_credit_unverified"] is True
        assert decision["card_required"] is True
        assert decision["billing_credit_usd_per_month"] == 2.50
    assert not state.exists()


def test_private_fallback_skips_disabled_ubicloud(tmp_path, capsys, verified_private):
    config = tmp_path / "policy.toml"
    original = ccf.DEFAULT_CONFIG_PATH.read_text()
    config.write_text(original.replace(
        'name = "ubicloud"\nenabled = true',
        'name = "ubicloud"\nenabled = false\ndisabled_reason = "requires_payment_method_and_repo_connect"',
    ))
    assert ccf.main(["--config", str(config), "private-fallback", "--repo", "frdminc/example",
                     "--unavailable", "groundbox", "--flex", "--json", *PRIVATE_ATTESTATIONS]) == 0
    decision = json.loads(capsys.readouterr().out)
    assert decision["provider"] == "blacksmith"
    assert decision["runner_label"] == "blacksmith-2vcpu-ubuntu-2404"
    assert decision["skipped_providers"] == [
        {"provider": "groundbox", "reason": "unavailable"},
        {"provider": "ubicloud", "reason": "requires_payment_method_and_repo_connect"},
    ]


@pytest.mark.parametrize(("preferred", "expected"), [
    ("groundbox-4vcpu-ubuntu-2404", "groundbox-4vcpu-ubuntu-2404"),
    ("ubicloud-standard-4-ubuntu-2404", "groundbox-flex-2vcpu"),
    ("ubuntu-latest", "groundbox-flex-2vcpu"),
])
def test_private_fallback_uses_compatible_label_only(capsys, verified_private, preferred, expected):
    assert ccf.main(["private-fallback", "--repo", "frdminc/example", "--preferred-label", preferred,
                     "--flex", "--json", *PRIVATE_ATTESTATIONS]) == 0
    assert json.loads(capsys.readouterr().out)["runner_label"] == expected


@pytest.mark.parametrize(("visibility", "reason"), [(None, "could not be verified"), (False, "is public")])
def test_private_fallback_refuses_public_or_unknown_repo(capsys, monkeypatch, visibility, reason):
    monkeypatch.setattr(ccf, "_repo_is_private", lambda repo: visibility)
    assert ccf.main(["private-fallback", "--repo", "frdminc/example", "--json", *PRIVATE_ATTESTATIONS]) == 0
    decision = json.loads(capsys.readouterr().out)
    assert decision["action"] == "refuse_third_party"
    assert decision["safe_target"] == "github-hosted"
    assert reason in decision["reason"]


@pytest.mark.parametrize(("index", "negative"), tuple(enumerate((
    "--uses-secrets", "--has-environment", "--has-write-permissions", "--from-fork",
))))
@pytest.mark.parametrize("unattested", [True, False])
def test_private_fallback_refuses_unsafe_job(capsys, verified_private, index, negative, unattested):
    flags = list(PRIVATE_ATTESTATIONS)
    if unattested:
        flags.pop(index)
    else:
        flags.append(negative)
    assert ccf.main(["private-fallback", "--repo", "frdminc/example", "--json", *flags]) == 0
    decision = json.loads(capsys.readouterr().out)
    assert decision["action"] == "refuse_third_party"
    assert decision["safe_target"] == "github-hosted"
    assert "ci_runner_value" not in decision
    assert ("trusted_private_same_repo_target" in decision) is (index != 3)


def test_private_fallback_rejects_unknown_org_and_bad_repo(capsys, verified_private):
    assert ccf.main(["private-fallback", "--repo", "elsewhere/example", "--json", *PRIVATE_ATTESTATIONS]) == 0
    assert json.loads(capsys.readouterr().out)["safe_target"] == "github-hosted"
    assert ccf.main(["private-fallback", "--repo", "not-a-slug", "--json", *PRIVATE_ATTESTATIONS]) == 2
    assert "invalid repository" in capsys.readouterr().err
    assert ccf.main(["private-fallback", "--repo", "frdminc/example", "--exhausted", "typo",
                     "--json", *PRIVATE_ATTESTATIONS]) == 2
    assert "unknown private fallback capacity exclusions" in capsys.readouterr().err
