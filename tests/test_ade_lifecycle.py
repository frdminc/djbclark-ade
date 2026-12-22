"""Tests for Issue #1143: automatic /loose & LEAD lifecycle decisions, per-handoff route/floor
evaluation, Astra step-down, and canonical YAML `goal:` serialization/validation alignment."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "bin"))
sys.path.insert(0, str(REPO / "claude" / "hooks" / "handoff-tools"))

import ade_handoff_verify as ahv  # noqa: E402
import ade_lifecycle as alc  # noqa: E402
import ade_self_session as ass  # noqa: E402
import session_log  # noqa: E402


def _planner_from_map(mapping):
    """Build a deterministic fake route_planner `(kind, excluded) -> plan_json`."""
    def _plan(kind, excluded):
        for candidate in mapping.get(kind, []):
            svc = candidate.get("service")
            if svc is None or svc not in excluded:
                return {
                    "stale": candidate.get("stale", False),
                    "slices": [candidate],
                }
        return {"stale": False, "slices": [{
            "service": None, "agent": None, "model": None, "dispatch": None, "why": "no eligible pool",
        }]}
    return _plan


# ------------------------------------------------------------------ 1. Core lifecycle scenarios


@pytest.mark.parametrize(
    ("payload", "reason", "detail"),
    [
        ({"stale": False, "slices": [
            {"dispatch": None, "service": None, "agent": None, "model": None, "why": "pool unavailable"},
        ]},
         "no-eligible-successor-route", "pool unavailable"),
        ({"stale": True, "slices": []}, "quota-snapshot-stale", None),
        ({"stale": "true", "slices": []}, "router-invalid-plan", None),
        ({"stale": False, "slices": [{}]}, "router-invalid-plan", None),
        ({"stale": False, "slices": [{"dispatch": None, "service": None}]}, "router-invalid-plan", None),
        (None, "router-invalid-plan", None),
    ],
)
def test_coordination_route_refusals(payload, reason, detail):
    result = alc.evaluate_handoff_route(
        "coordination",
        cwd=REPO,
        lead_id="716ecf0f-8dc1-41a4-aa1b-51c013a58a77",
        role="LEAD djbclark-ade",
        runner=lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout=json.dumps(payload) if payload is not None else "not JSON",
        ),
        quota_snapshot={"claude": {"remaining": 82.0}},
    )
    assert result["eligible"] is False
    assert result["selected"] is None
    assert result["reason"] == reason
    assert result["candidates_evaluated"][0].get("detail") == detail


def test_81pct_external_waits_astra_lead_auto_hands_off_to_cheaper_qualified_lead():
    """Representative case 1: ~81% context, mostly external waits on Astra high -> auto handoff
    to cheaper qualified lead (never Astra), with observable cost/route/floor telemetry."""
    planner = _planner_from_map({
        "bulk": [
            {
                "service": "antigravity-carbon",
                "agent": "antigravity",
                "model": "gemini-4-carbon --effort medium",
                "remaining": 82.0,
                "why": "cheaper qualified watch/coordination pool",
            }
        ],
    })
    dec = alc.evaluate_lifecycle(
        work_profile="external_waits",
        context_pct=81.0,
        context_tokens=216_000,
        context_ceiling=267_000,
        open_items_count=2,
        active_claims_count=1,
        current_provider="codex",
        current_model="gpt-6.2-astra",
        current_thinking="high",
        cwd=REPO,
        lead_id="716ecf0f-8dc1-41a4-aa1b-51c013a58a77",
        route_planner=planner,
        quota_snapshot={"antigravity-carbon": {"remaining": 82.0}},
    )
    assert dec["decision"] == "handoff"
    assert dec["safety_invariants"]["operator_prompt_required"] is False
    assert dec["safety_invariants"]["never_auto_astra"] is True
    assert dec["safety_invariants"]["require_ack_before_archive"] is True
    assert dec["safety_invariants"]["no_force_archive"] is True
    assert dec["cost_comparison"]["transfer_cheaper_than_compaction"] is True
    sel = dec["recommended_route"]
    assert sel["provider"] == "antigravity"
    assert sel["model"] == "gemini-4-carbon"
    assert sel["thinking"] == "low"  # capped from medium -> low for external_waits
    assert sel["cost_tier"] == "economy"
    assert sel["effective_floor_pct"] >= 15.0
    assert sel["floor_source"]
    assert dec["recommended_handoff_args"] == ["--work-profile", "external_waits", "--quiesced"]


def test_fresh_successor_keeps_working_without_redundant_handoff():
    """Representative case 2: fresh successor with healthy context keeps working."""
    dec = alc.evaluate_lifecycle(
        work_profile="external_waits",
        context_pct=18.0,
        fresh_successor=True,
        open_items_count=3,
        current_provider="claude",
        current_model="claude-sonnet-5-5",
        cwd=REPO,
    )
    assert dec["decision"] == "keep_working"
    assert dec["reason_code"] == "fresh-successor-healthy-context"
    assert dec["recommended_route"] is None


def test_fresh_successor_with_unmeasured_context_is_never_reported_healthy():
    """2026-12-20: a claude-mit successor with no readable transcript (pct None) was reported as
    `fresh-successor-healthy-context`; unmeasured context must surface as keep_working_context_unknown."""
    dec = alc.evaluate_lifecycle(
        work_profile="external_waits",
        context_pct=None,
        fresh_successor=True,
        open_items_count=1,
        current_provider="claude-mit",
        current_model="claude-opus-5-5",
        cwd=REPO,
    )
    assert dec["decision"] == "keep_working_context_unknown"
    assert dec["reason_code"] == "fresh-successor-context-unknown"
    assert "healthy" not in dec["reason"]
    assert dec["recommended_route"] is None


def test_complex_inflight_work_at_81pct_keeps_working_not_blind_cutoff():
    """Representative case 3: ~81% is NOT an unconditional trigger; complex in-flight work
    preserves working knowledge below the compaction wall, and active transactions never transfer mid-flight."""
    dec_complex = alc.evaluate_lifecycle(
        work_profile="complex_code",
        context_pct=81.0,
        open_items_count=1,
        current_provider="claude",
        current_model="claude-opus-5-5",
        current_thinking="high",
        cwd=REPO,
    )
    assert dec_complex["decision"] == "keep_working"
    assert dec_complex["reason_code"] == "preserve-complex-working-knowledge"
    assert dec_complex["cost_comparison"]["transfer_cheaper_than_compaction"] is False

    dec_tx = alc.evaluate_lifecycle(
        work_profile="routine_code",
        context_pct=81.0,
        active_transactions=True,
        open_items_count=1,
        cwd=REPO,
    )
    assert dec_tx["decision"] == "keep_working"
    assert dec_tx["reason_code"] == "active-transactions-in-flight"

    dec_tx_wall = alc.evaluate_lifecycle(
        work_profile="routine_code",
        context_pct=90.0,
        active_transactions=True,
        open_items_count=1,
        cwd=REPO,
    )
    assert dec_tx_wall["decision"] == "compact"
    assert dec_tx_wall["reason_code"] == "active-transactions-at-compaction-wall"


def test_effective_router_floor_codex_20pct_below_25pct_judgment_floor_and_stale_fail_closed():
    """Representative case 4 + SecretSpec finding #1: aiuse display floor (5%) vs actual router
    floor (25% for codex:judgment) is computed and surfaced; unavailable/below-floor/stale pools fail closed."""
    fl = alc.effective_pool_floor(
        "codex",
        "judgment",
        cwd=REPO,
        quota_info={"remaining": 20.0, "display_floor": 5.0},
    )
    assert fl["effective_floor_pct"] == 25.0
    assert "estimate_floor" in fl["floor_source"]
    assert fl["display_floor_pct"] == 5.0
    assert fl["below_floor"] is True
    assert fl["eligible"] is False

    # Router only returns codex at 20% on judgment -> rejected for below-effective-router-floor!
    planner_below = _planner_from_map({
        "judgment": [
            {
                "service": "codex",
                "agent": "codex",
                "model": "gpt-6.1-sol --effort high",
                "remaining": 20.0,
            }
        ],
    })
    dec_below = alc.evaluate_lifecycle(
        work_profile="security_review",
        context_pct=89.0,  # at wall, but no eligible successor -> compact instead of bad launch
        current_provider="claude",
        current_model="claude-opus-5-5",
        cwd=REPO,
        route_planner=planner_below,
        quota_snapshot={"codex": {"remaining": 20.0, "display_floor": 5.0}},
    )
    assert dec_below["decision"] == "compact"
    evals = dec_below["route_evaluation"]["candidates_evaluated"]
    assert any(
        c.get("service") == "codex"
        and c.get("effective_floor_pct") == 25.0
        and "below-effective-router-floor" in (c.get("reject_reason") or "")
        for c in evals
    )

    # At 81% with stale snapshot -> fails closed to keep_working (`quota-snapshot-stale`).
    planner_stale = _planner_from_map({
        "bulk": [{"stale": True, "service": "antigravity-carbon", "agent": "antigravity", "model": "gemini-4-carbon"}],
        "code": [{"stale": True, "service": "claude", "agent": "claude", "model": "claude-sonnet-5-5"}],
        "judgment": [{"stale": True, "service": "claude", "agent": "claude", "model": "claude-opus-5-5"}],
    })
    dec_stale = alc.evaluate_lifecycle(
        work_profile="external_waits",
        context_pct=81.0,
        cwd=REPO,
        route_planner=planner_stale,
    )
    assert dec_stale["decision"] == "keep_working"
    assert dec_stale["reason_code"] == "quota-snapshot-stale"


def test_auto_route_rejects_frontier_astra_and_falls_back_to_next_eligible_pool():
    """Automatic handoff routing MUST NEVER select `astra` or `fable`, skipping them cleanly."""
    planner = _planner_from_map({
        "judgment": [
            {
                "service": "codex",
                "agent": "codex",
                "model": "gpt-6.2-astra --effort high",
                "remaining": 90.0,
            },
            {
                "service": "claude",
                "agent": "claude",
                "model": "claude-opus-5-5 --effort high",
                "remaining": 60.0,
            },
        ],
    })
    route_eval = alc.evaluate_handoff_route(
        "security_review",
        cwd=REPO,
        lead_id="da998a19-1776-433d-8ac2-eaefdfa5d6da",
        route_planner=planner,
        quota_snapshot={"codex": {"remaining": 90.0}, "claude": {"remaining": 60.0}},
    )
    assert route_eval["eligible"] is True
    assert route_eval["selected"]["service"] == "claude"
    assert route_eval["selected"]["model"] == "claude-opus-5-5"
    rejected = [c for c in route_eval["candidates_evaluated"] if not c["accepted"]]
    assert any(c["reject_reason"] == "frontier-model-disallowed-on-auto-handoff" for c in rejected)


def test_standing_watcher_never_finishes_while_clean_non_standing_session_finishes():
    """Standing roles (`WATCH all`, `load-watcher`) never get `finish_archive`; clean completed sessions do."""
    dec_watch = alc.evaluate_lifecycle(
        work_profile="done",
        context_pct=30.0,
        open_items_count=0,
        active_claims_count=0,
        standing_role="WATCH all",
        cwd=REPO,
    )
    assert dec_watch["decision"] == "keep_working"
    assert dec_watch["safety_invariants"]["standing_role_preserved"] is True

    dec_done = alc.evaluate_lifecycle(
        work_profile="done",
        context_pct=30.0,
        open_items_count=0,
        active_claims_count=0,
        standing_role=None,
        cwd=REPO,
    )
    assert dec_done["decision"] == "finish_archive"
    assert dec_done["reason_code"] == "work-complete-clean-finish"

    dec_sub = alc.evaluate_lifecycle(
        work_profile="done",
        context_pct=92.0,
        open_items_count=0,
        active_claims_count=0,
        is_top_level=False,
        cwd=REPO,
    )
    assert dec_sub["decision"] == "keep_working"
    assert dec_sub["reason_code"] == "non-top-level-session"


# ------------------------------------------------------------------ 2. Actual CLI & Service.handoff entry points


def test_cli_ade_self_session_lifecycle_records_0600_jsonl(tmp_path):
    """Exercise the actual `bin/ade-self-session lifecycle --record-decision` CLI entry point."""
    state_dir = tmp_path / "self-session-state"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
    }
    proc = subprocess.run(
        [
            str(REPO / "bin" / "ade-self-session"),
            "--state-dir",
            str(state_dir),
            "--paseo-home",
            str(tmp_path / "paseo"),
            "lifecycle",
            "--work-profile",
            "done",
            "--context-pct",
            "25",
            "--open-items",
            "0",
            "--active-claims",
            "0",
            "--record-decision",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert out["decision"] == "finish_archive"
    log_path = Path(out["decision_log"])
    assert log_path.exists()
    assert stat.S_IMODE(log_path.stat().st_mode) == 0o600
    lines = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 1 and lines[0]["decision"] == "finish_archive"


def test_handoff_work_profile_and_astra_stepdown_preserve_unattended_mode_and_require_ack(tmp_path):
    """End-to-end `Service.handoff` test:
    (a) `--work-profile external_waits` steps down Astra high -> cheaper qualified lead with unattended mode,
        records observable `lifecycle_routing`, and stays `awaiting-ack` (no archive before ack).
    (b) Plain `handoff()` without `--work-profile` on an Astra predecessor also refuses to inherit Astra
        automatically and steps down cleanly."""
    pred_id = "716ecf0f-8dc1-41a4-aa1b-51c013a58a77"
    succ_id = "691a0507-48ef-4307-aacf-bbbe02257086"
    ws_id = "wks_303bcdb2c0de6f2c"
    paseo_home = tmp_path / "paseo"
    (paseo_home / "agents").mkdir(parents=True)
    work_dir = tmp_path / "repo"
    work_dir.mkdir()
    chk = tmp_path / "HANDOFF_test_2026-12-01_a1b2.md"
    chk.write_text("---\nschema_version: 1\nhandoff_id: a1b2\n---\n\n## The Goal\nKeep CI green.\n", encoding="utf-8")

    created_args = []

    def fake_runner(argv, **kwargs):
        if len(argv) >= 2 and Path(argv[1]).name == "route_agent.py":
            plan = {
                "stale": False,
                "slices": [
                    {
                        "service": "claude",
                        "agent": "claude",
                        "model": "claude-sonnet-5-5 --effort high",
                        "remaining": 75.0,
                        "why": "cheaper qualified lead for external waits",
                    }
                ],
            }
            return SimpleNamespace(returncode=0, stdout=json.dumps(plan), stderr="")
        if argv[0] == "paseo":
            # Strip leading `--home DIR` and `--json` inserted by Service.native().
            rest = list(argv[1:])
            if len(rest) >= 2 and rest[0] == "--home":
                rest = rest[2:]
            if rest and rest[0] == "--json":
                rest = rest[1:]
            sub = rest[:2]
            if sub == ["agent", "inspect"]:
                target = rest[2]
                if target == pred_id:
                    return SimpleNamespace(
                        returncode=0,
                        stdout=json.dumps({
                            "Id": pred_id,
                            "Provider": "codex",
                            "Model": "gpt-6.2-astra",
                            "Thinking": "high",
                            "Cwd": str(work_dir),
                            "Title": "LEAD SecretSpec",
                            "Status": "running",
                            "Archived": False,
                            "PendingPermissions": [],
                            "CurrentModeId": "full-access",
                            "AvailableModes": [{"id": "full-access"}],
                            "WorkspaceId": ws_id,
                            "Labels": {},
                        }),
                        stderr="",
                    )
                if target == succ_id:
                    return SimpleNamespace(
                        returncode=0,
                        stdout=json.dumps({
                            "Id": succ_id,
                            "Provider": "claude",
                            "Model": "claude-sonnet-5-5",
                            "Thinking": "low",
                            "Cwd": str(work_dir),
                            "Title": "LEAD SecretSpec",
                            "Status": "idle",
                            "Archived": False,
                            "PendingPermissions": [],
                            "CurrentModeId": "bypassPermissions",
                            "AvailableModes": [{"id": "bypassPermissions"}],
                            "WorkspaceId": ws_id,
                            "ParentAgentId": None,
                        }),
                        stderr="",
                    )
            if sub == ["workspace", "ls"]:
                return SimpleNamespace(returncode=0, stdout=json.dumps([{"id": ws_id}]), stderr="")
            if sub == ["provider", "ls"]:
                return SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps([
                        {"provider": "claude", "status": "available", "enabled": True, "modes": [{"id": "bypassPermissions"}]},
                        {"provider": "codex", "status": "available", "enabled": True, "modes": [{"id": "full-access"}]},
                    ]),
                    stderr="",
                )
            if sub == ["agent", "update"]:
                return SimpleNamespace(returncode=0, stdout=json.dumps({"ok": True}), stderr="")
            if sub == ["agent", "run"]:
                created_args.append(list(argv))
                return SimpleNamespace(returncode=0, stdout=json.dumps({"agentId": succ_id}), stderr="")
        if argv[0] == "git" and "rev-parse" in argv:
            return SimpleNamespace(returncode=128, stdout="", stderr="fatal: not a git repository (or any of the parent directories): .git")
        return SimpleNamespace(returncode=0, stdout="{}", stderr="")

    env = {
        "PASEO_AGENT_ID": pred_id,
        "PASEO_WORKSPACE_ID": ws_id,
        "PASEO_HOME": str(paseo_home),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
    }
    svc = ass.Service(
        tmp_path / "state1",
        paseo_home,
        env=env,
        runner=fake_runner,
        planner=lambda provider, _cat, requested=None: {
            "status": "ready",
            "provider": provider,
            "mode_id": "bypassPermissions" if provider == "claude" else "full-access",
            "mechanism": "mode-id",
            "evidence": "catalog",
            "provider_options": {},
        },
        verifier=lambda _plan, _row: {"ok": True},
        quota_checker=lambda p, m, c: {"pool": "codex", "remaining": 80.0, "floor": 25.0, "scarce": False, "window": None},
    )
    rec = svc.handoff(chk, quiesced=True, work_profile="external_waits")
    assert rec["status"] == "awaiting-ack"  # never archived before successor accept
    assert rec["provider"] == "claude"
    assert rec["model"] == "claude-sonnet-5-5"
    assert rec["thinking"] == "low"
    assert rec["predecessor_provider"] == "codex"
    assert rec["predecessor_model"] == "gpt-6.2-astra"
    assert rec["lifecycle_routing"]["work_profile"] == "external_waits"
    assert rec["lifecycle_routing"]["stepped_down_cost"] is True
    assert rec["mode_plan"]["mode_id"] == "bypassPermissions"

    # Plain handoff() without --work-profile on Astra predecessor also steps down (never inherits Astra).
    svc2 = ass.Service(
        tmp_path / "state2",
        paseo_home,
        env=env,
        runner=fake_runner,
        planner=lambda provider, _cat, requested=None: {
            "status": "ready",
            "provider": provider,
            "mode_id": "bypassPermissions" if provider == "claude" else "full-access",
            "mechanism": "mode-id",
            "evidence": "catalog",
            "provider_options": {},
        },
        verifier=lambda _plan, _row: {"ok": True},
        quota_checker=lambda p, m, c: {"pool": "codex", "remaining": 80.0, "floor": 25.0, "scarce": False, "window": None},
    )
    # Use medium thinking on coordination step-down (fake inspect checks Thinking when set).
    orig_runner = fake_runner
    def fake_runner_coord(argv, **kwargs):
        res = orig_runner(argv, **kwargs)
        rest = list(argv[1:])
        if len(rest) >= 2 and rest[0] == "--home":
            rest = rest[2:]
        if rest and rest[0] == "--json":
            rest = rest[1:]
        if argv[0] == "paseo" and rest[:2] == ["agent", "inspect"] and rest[2] == succ_id:
            d = json.loads(res.stdout)
            d["Thinking"] = "medium"
            return SimpleNamespace(returncode=0, stdout=json.dumps(d), stderr="")
        return res

    svc2.runner = fake_runner_coord
    rec2 = svc2.handoff(chk, quiesced=True)
    assert rec2["provider"] == "claude"
    assert rec2["model"] == "claude-sonnet-5-5"
    assert "frontier-model-stepdown" in rec2["lifecycle_routing"]["reason"]


# ------------------------------------------------------------------ 3. Canonical YAML goal round-trip (finding #2)


def test_canonical_yaml_long_goal_roundtrip_across_session_log_verify_and_self_session(tmp_path):
    """SecretSpec finding #2 (checkpoint f312): long (>120 char) single-line goal rendered by
    `session_log.render_frontmatter` must stay single-line and pass BOTH `ade-handoff-verify`
    and `ade_self_session.checkpoint_frontmatter_goal` verbatim."""
    long_goal = (
        "Finish upstream SecretSpec PR 19 CI verification, coordinate shared ADE CI runner capacity "
        "fallback contract on issue 20, and keep all host security gates fail-closed without regressions."
    )
    assert len(long_goal) > 120
    fm = {
        "schema_version": 1,
        "handoff_id": "f312",
        "lineage": "root",
        "repo": "sudo-secretspec",
        "branch": "main",
        "head_sha": "3a37b5ad0123456789abcdef0123456789abcdef",
        "created_at": "2026-12-01T11:50:00Z",
        "goal": long_goal,
    }
    rendered_fm = session_log.render_frontmatter(fm)
    # Must NOT wrap `goal:` across multiple lines.
    goal_lines = [ln for ln in rendered_fm.splitlines() if ln.startswith("goal:")]
    assert len(goal_lines) == 1
    assert long_goal in goal_lines[0]

    body = (
        "\n## The Goal\nKeep SecretSpec green.\n"
        "\n## Where We Are\nPR 19 green.\n"
        "\n## What We Tried\nChecked hosted capacity.\n"
        "\n## Key Decisions\nUse shared ADE fallback.\n"
        "\n## Where We're Going\nLink issue 20.\n"
        "\n## Quick Start\nCheck PR 19.\n"
    )
    doc_path = tmp_path / "HANDOFF_f312.md"
    doc_path.write_text(rendered_fm + body, encoding="utf-8")

    # 1. ade-handoff-verify passes with 0 errors.
    report = ahv.verify_handoff(doc_path, repo_root=tmp_path)
    errors = [f for f in report["findings"] if f["severity"] == "error"]
    assert errors == [], errors

    # 2. ade_self_session.checkpoint_frontmatter_goal extracts verbatim.
    assert ass.checkpoint_frontmatter_goal(str(doc_path)) == long_goal


def test_multiline_unquoted_goal_scalar_refused_by_both_verify_and_self_session(tmp_path):
    """Both `ade-handoff-verify` and `ade_self_session.checkpoint_frontmatter_goal` reject
    a multiline unquoted plain scalar on `goal:` while accepting a valid YAML `>` block scalar."""
    bad_doc = tmp_path / "HANDOFF_bad_goal.md"
    bad_doc.write_text(
        "---\n"
        "schema_version: 1\n"
        "handoff_id: f312\n"
        "lineage: root\n"
        "repo: sudo-secretspec\n"
        "branch: main\n"
        "head_sha: 3a37b5ad0123456789abcdef0123456789abcdef\n"
        "created_at: 2026-12-01T11:50:00Z\n"
        "goal: line one of a wrapped plain scalar\n"
        "  line two wrapped by default 80-col yaml dump\n"
        "---\n"
        "\n## The Goal\nX\n\n## Where We Are\nX\n\n## What We Tried\nX\n"
        "\n## Key Decisions\nX\n\n## Where We're Going\nX\n\n## Quick Start\nX\n",
        encoding="utf-8",
    )
    bad_report = ahv.verify_handoff(bad_doc, repo_root=tmp_path)
    assert any(
        f["code"] == "MALFORMED_FRONTMATTER_VALUE" and "plain scalar" in f["message"]
        for f in bad_report["findings"]
    )
    with pytest.raises(ass.SessionError, match="multi-line unquoted plain scalar"):
        ass.checkpoint_frontmatter_goal(str(bad_doc))

    # Valid YAML folded block scalar `>` passes BOTH!
    good_block = tmp_path / "HANDOFF_block_goal.md"
    good_block.write_text(
        "---\n"
        "schema_version: 1\n"
        "handoff_id: f312\n"
        "lineage: root\n"
        "repo: sudo-secretspec\n"
        "branch: main\n"
        "head_sha: 3a37b5ad0123456789abcdef0123456789abcdef\n"
        "created_at: 2026-12-01T11:50:00Z\n"
        "goal: >-\n"
        "  line one of a folded scalar\n"
        "  line two preserved cleanly\n"
        "---\n"
        "\n## The Goal\nX\n\n## Where We Are\nX\n\n## What We Tried\nX\n"
        "\n## Key Decisions\nX\n\n## Where We're Going\nX\n\n## Quick Start\nX\n",
        encoding="utf-8",
    )
    good_report = ahv.verify_handoff(good_block, repo_root=tmp_path)
    findings_ok = [f for f in good_report["findings"] if f["severity"] == "error"]
    assert findings_ok == [], findings_ok
    assert ass.checkpoint_frontmatter_goal(str(good_block)) == "line one of a folded scalar line two preserved cleanly"


# ------------------------------------------------------------------ 4. /loose and /self-handoff entry points


def test_loose_and_self_handoff_skills_wire_automatic_lifecycle_and_route_evaluation():
    loose_text = (REPO / "skills" / "loose" / "SKILL.md").read_text(encoding="utf-8")
    assert "ade-self-session lifecycle" in loose_text
    assert "--work-profile" in loose_text
    assert "--record-decision" in loose_text
    assert "effective router floor" in loose_text
    assert "close by asking: handoff and continue" not in loose_text

    handoff_text = (REPO / "skills" / "self-handoff" / "SKILL.md").read_text(encoding="utf-8")
    assert "--work-profile" in handoff_text
    assert "effective router floor" in handoff_text
    assert "lifecycle_routing" in handoff_text


# ------------------------------------------------------------------ 5. R2 Adversary Hardening Tests


def test_standing_watcher_real_schema_blocks_finish_and_maps_done_to_external_waits(tmp_path):
    """H1 + H4: `load-watch watcher show --json` uses `{"channel":"paseo","target":...,"paseo_home":...}`
    (not `holder`); standing watcher at 85% with `work_profile='done'` must hand off via `external_waits`,
    never `finish_archive` and never emit invalid `--work-profile done`."""
    actor = "11111111-1111-4111-8111-111111111111"
    state_dir = tmp_path / "state"
    paseo_home = tmp_path / "paseo"
    lw_state = tmp_path / "lw"
    state_dir.mkdir()
    paseo_home.mkdir()
    lw_state.mkdir()

    def runner(argv, env=None, capture_output=True, text=True, timeout=60):
        cmd = " ".join(str(x) for x in argv)
        if "agent" in argv and "inspect" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({
                    "Id": actor, "Provider": "claude", "Model": "opus",
                    "Mode": "bypassPermissions", "Cwd": str(tmp_path), "Status": "running",
                }),
                stderr="",
            )
        if "provider" in argv and "ls" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps([
                    {"provider": "claude", "status": "available", "enabled": True, "modes": [{"id": "bypassPermissions"}]},
                    {"provider": "antigravity", "status": "available", "enabled": True, "modes": [{"id": "full-access"}]},
                ]),
                stderr="",
            )
        if "load-watch" in cmd and "watcher" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({
                    "channel": "paseo",
                    "target": actor,
                    "paseo_home": str(paseo_home),
                }),
                stderr="",
            )
        if "context-watch" in cmd:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps([{
                    "id": actor, "status": "ok",
                    "pct": 85.0, "tokens": 170000, "ceiling": 200000,
                    "headroom": 30000, "nudge_growth": 40000,
                }]),
                stderr="",
            )
        raise AssertionError(f"unexpected command: {argv}")

    env = {
        "PASEO_AGENT_ID": actor,
        "PASEO_HOME": str(paseo_home),
        "LW_STATE_DIR": str(lw_state),
    }
    svc = ass.Service(state_dir, paseo_home, runner=runner, env=env)
    planner = _planner_from_map({
        "bulk": [{"service": "antigravity", "agent": "antigravity", "model": "gemini-4-carbon", "remaining": 80.0}],
        "coordination": [{"service": "antigravity", "agent": "antigravity", "model": "gemini-4-neon", "remaining": 80.0}],
    })
    snap = {"antigravity": {"remaining": 80.0, "window": "5h"}}
    dec = svc.lifecycle(
        work_profile="done",
        open_items_count=0,
        active_claims_count=0,
        route_planner=planner,
        quota_snapshot=snap,
    )
    assert dec["state"]["standing_role"] == "load-watcher"
    assert dec["decision"] == "handoff"
    assert dec["context"]["pct"] == 85.0
    assert dec["recommended_handoff_args"] == ["--work-profile", "external_waits", "--quiesced"]
    assert dec["recommended_route"]["provider"] == "antigravity"
    assert dec["recommended_route"]["model"] == "gemini-4-carbon"


def test_standing_watcher_corrupt_disk_state_fails_closed_against_finish_archive(tmp_path):
    """H1: when `load-watch watcher show` exits 1 and disk `watcher.json` is corrupt, fail closed."""
    actor = "22222222-2222-4222-8222-222222222222"
    state_dir = tmp_path / "state"
    paseo_home = tmp_path / "paseo"
    lw_state = tmp_path / "lw"
    state_dir.mkdir()
    paseo_home.mkdir()
    lw_state.mkdir()
    (lw_state / "watcher.json").write_text("{corrupt json", encoding="utf-8")

    def runner(argv, env=None, capture_output=True, text=True, timeout=60):
        cmd = " ".join(str(x) for x in argv)
        if "agent" in argv and "inspect" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({
                    "Id": actor, "Provider": "claude", "Model": "opus",
                    "Mode": "bypassPermissions", "Cwd": str(tmp_path), "Status": "running",
                }),
                stderr="",
            )
        if "load-watch" in cmd:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="corrupt watcher")
        raise AssertionError(f"unexpected command: {argv}")

    svc = ass.Service(
        state_dir, paseo_home, runner=runner,
        env={"PASEO_AGENT_ID": actor, "PASEO_HOME": str(paseo_home), "LW_STATE_DIR": str(lw_state)},
    )
    dec = svc.lifecycle(
        work_profile="done",
        context_pct=30.0,
        open_items_count=0,
        active_claims_count=0,
    )
    assert dec["state"]["standing_role"] == "watcher-state-unverified"
    assert dec["decision"] == "keep_working"


def test_disk_agent_state_ade_role_blocks_finish_archive(tmp_path):
    """H1: `ade.role: WATCH all` stored in Paseo's disk JSON (not returned by `agent inspect`)
    blocks `finish_archive` even when caller passes explicit `--provider` and `--cwd`."""
    actor = "33333333-3333-4333-8333-333333333333"
    state_dir = tmp_path / "state"
    paseo_home = tmp_path / "paseo"
    lw_state = tmp_path / "lw"
    agent_dir = paseo_home / "agents" / "wks_test"
    state_dir.mkdir()
    agent_dir.mkdir(parents=True)
    lw_state.mkdir()
    (agent_dir / f"{actor}.json").write_text(
        json.dumps({"id": actor, "labels": {"ade.role": "WATCH all"}}),
        encoding="utf-8",
    )

    def runner(argv, env=None, capture_output=True, text=True, timeout=60):
        cmd = " ".join(str(x) for x in argv)
        if "agent" in argv and "inspect" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({
                    "Id": actor, "Provider": "claude", "Model": "opus",
                    "Mode": "bypassPermissions", "Cwd": str(tmp_path),
                }),
                stderr="",
            )
        if "load-watch" in cmd:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
        raise AssertionError(f"unexpected command: {argv}")

    svc = ass.Service(
        state_dir, paseo_home, runner=runner,
        env={"PASEO_AGENT_ID": actor, "PASEO_HOME": str(paseo_home), "LW_STATE_DIR": str(lw_state)},
    )
    dec = svc.lifecycle(
        work_profile="done",
        context_pct=40.0,
        open_items_count=0,
        active_claims_count=0,
        current_provider="claude",
        current_model="opus",
        cwd=str(tmp_path),
    )
    assert dec["state"]["standing_role"] == "WATCH all"
    assert dec["decision"] == "keep_working"


def test_claims_unreadable_blocks_finish_archive():
    """H1 + M2: unreadable `ade_claims` must never fail open to `finish_archive`."""
    dec = alc.evaluate_lifecycle(
        work_profile="done",
        context_pct=30.0,
        open_items_count=0,
        active_claims_count=0,
        claims_unreadable=True,
    )
    assert dec["decision"] == "keep_working"
    assert "claims" in dec["reason"].lower()


def test_automatic_lifecycle_routing_rejects_non_pi_to_pi_modeless_handoff(tmp_path):
    """H2: automatic routing must omit `explicit_pi_model` so non-Pi -> Pi cross-provider handoffs stay blocked."""
    actor = "44444444-4444-4444-8444-444444444444"
    state_dir = tmp_path / "state"
    paseo_home = tmp_path / "paseo"
    lw_state = tmp_path / "lw"
    state_dir.mkdir()
    paseo_home.mkdir()
    lw_state.mkdir()

    def runner(argv, env=None, capture_output=True, text=True, timeout=60):
        cmd = " ".join(str(x) for x in argv)
        if "agent" in argv and "inspect" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({
                    "Id": actor, "Provider": "claude", "Model": "opus",
                    "Mode": "bypassPermissions", "Cwd": str(tmp_path),
                }),
                stderr="",
            )
        if "provider" in argv and "ls" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps([
                    {"provider": "claude", "status": "available", "enabled": True, "modes": [{"id": "bypassPermissions"}]},
                    {"provider": "pi", "status": "available", "enabled": True, "modes": []},
                    {"provider": "antigravity", "status": "available", "enabled": True, "modes": [{"id": "full-access"}]},
                ]),
                stderr="",
            )
        if "load-watch" in cmd:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
        raise AssertionError(f"unexpected command: {argv}")

    svc = ass.Service(
        state_dir, paseo_home, runner=runner,
        env={"PASEO_AGENT_ID": actor, "PASEO_HOME": str(paseo_home), "LW_STATE_DIR": str(lw_state)},
    )
    # Planner first proposes Pi (must be rejected by mode_verifier!), then falls back to Antigravity.
    def planner(kind, excluded):
        if "pi-openrouter" not in excluded:
            return {
                "stale": False,
                "slices": [{"service": "pi-openrouter", "agent": "pi", "model": "openrouter/kimi-k2.5", "remaining": 90.0}],
            }
        if "antigravity" not in excluded:
            return {
                "stale": False,
                "slices": [{"service": "antigravity", "agent": "antigravity", "model": "gemini-4-neon", "remaining": 80.0}],
            }
        return {"stale": False, "slices": []}

    snap = {"pi-openrouter": {"remaining": 90.0, "window": "5h"}, "antigravity": {"remaining": 80.0, "window": "5h"}}
    dec = svc.lifecycle(
        work_profile="external_waits",
        context_pct=83.0,
        open_items_count=1,
        active_claims_count=0,
        route_planner=planner,
        quota_snapshot=snap,
    )
    assert dec["decision"] == "handoff"
    assert dec["recommended_route"]["provider"] == "antigravity"
    pi_rejected = [c for c in dec["route_evaluation"]["candidates_evaluated"] if c.get("service") == "pi-openrouter"]
    assert pi_rejected and (pi_rejected[0].get("reject_reason") or "").startswith("mode-verification-failed:")


def test_cap_thinking_none_stays_none_and_auto_route_does_not_leak_predecessor_thinking():
    """M1 + L4: `cap_thinking_for_profile(None, ...)` returns `None`, never fabricates effort."""
    for prof in alc.VALID_WORK_PROFILES:
        assert alc.cap_thinking_for_profile(None, prof) is None
    assert alc.cap_thinking_for_profile("high", "external_waits") == "low"
    assert alc.cap_thinking_for_profile("low", "complex_code") == "low"


def test_parse_routed_model_spec_rejects_default_wildcards_and_retired():
    """M1: `_parse_routed_model_spec` enforces concrete provider/model/thinking validation."""
    assert alc._parse_routed_model_spec("cursor-auto", "default") is None
    assert alc._parse_routed_model_spec("xai", "grok-*") is None
    assert alc._parse_routed_model_spec("Claude", "sonnet") is None
    assert alc._parse_routed_model_spec("opencode", "sonnet") is None
    assert alc._parse_routed_model_spec("omp", "sonnet") is None
    assert alc._parse_routed_model_spec("claude", "sonnet --effort " + "a" * 33) is None
    assert alc._parse_routed_model_spec("claude", "sonnet --effort medium") == ("claude", "sonnet", "medium")
    assert alc._parse_routed_model_spec("pi", "openrouter/kimi-k2.5") == ("pi", "openrouter/kimi-k2.5", None)


def test_evaluate_lifecycle_rejects_bool_negative_and_non_finite_inputs():
    """M2: reject `bool`, negative, and non-finite numeric inputs cleanly with `ValueError`."""
    with pytest.raises(ValueError):
        alc.evaluate_lifecycle(work_profile="coordination", context_tokens=True, context_ceiling=True)
    with pytest.raises(ValueError):
        alc.evaluate_lifecycle(work_profile="coordination", headroom_tokens=False)
    with pytest.raises(ValueError):
        alc.evaluate_lifecycle(work_profile="coordination", context_pct=-5.0)
    with pytest.raises(ValueError):
        alc.evaluate_lifecycle(work_profile="coordination", context_pct=float("nan"))
    with pytest.raises(ValueError):
        alc.evaluate_lifecycle(work_profile="coordination", context_pct=float("inf"))
    with pytest.raises(ValueError):
        alc.evaluate_lifecycle(work_profile="coordination", open_items_count=-1)
    with pytest.raises(ValueError):
        alc.evaluate_lifecycle(work_profile="coordination", active_claims_count=-1)
    with pytest.raises(ValueError):
        alc.evaluate_lifecycle(work_profile="coordination", context_pct=50.0, auto_compact_wall_pct=float("nan"))


def test_record_lifecycle_decision_refuses_symlinks(tmp_path):
    """M3: `record_lifecycle_decision` refuses symlinks on log and lock paths."""
    target = tmp_path / "sensitive.txt"
    target.write_text("do-not-touch", encoding="utf-8")
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "lifecycle-decisions.jsonl").symlink_to(target)
    with pytest.raises(OSError):
        alc.record_lifecycle_decision(state_dir, {"decision": "keep_working"})
    assert target.read_text(encoding="utf-8") == "do-not-touch"


def test_yaml_goal_alignment_indent_before_chomp_quotes_and_multiline(tmp_path):
    """M4: `ade-handoff-verify`, `session_log.render_frontmatter`, and `checkpoint_frontmatter_goal`
    agree on indent-before-chomp (`>2-`), internal quotes (`Fix the bug in "ade_lifecycle.py"`),
    and multiline `/goal` values."""
    body = (
        "\n## The Goal\nX\n\n## Where We Are\nX\n\n## What We Tried\nX\n"
        "\n## Key Decisions\nX\n\n## Where We're Going\nX\n\n## Quick Start\nX\n"
    )
    # 1. Indent-before-chomp header `>2-`
    doc_chomp = tmp_path / "HANDOFF_chomp.md"
    doc_chomp.write_text(
        "---\n"
        "schema_version: 1\n"
        "handoff_id: c101\n"
        "lineage: root\n"
        "repo: djbclark-ade\n"
        "branch: main\n"
        "head_sha: 3a37b5ad0123456789abcdef0123456789abcdef\n"
        "created_at: 2026-12-01T11:50:00Z\n"
        "goal: >2-\n"
        "  folded indent\n"
        "  before chomp\n"
        "---\n" + body,
        encoding="utf-8",
    )
    rep1 = ahv.verify_handoff(doc_chomp, repo_root=tmp_path)
    assert [f for f in rep1["findings"] if f["severity"] == "error"] == []
    assert ass.checkpoint_frontmatter_goal(str(doc_chomp)) == "folded indent before chomp"

    # 2. Quote-terminated plain scalar emitted by session_log
    quoted_goal = 'Fix the bug in "ade_lifecycle.py"'
    fm_q = session_log.render_frontmatter({
        "schema_version": 1, "handoff_id": "c102", "lineage": "root",
        "repo": "djbclark-ade", "branch": "main",
        "head_sha": "3a37b5ad0123456789abcdef0123456789abcdef",
        "created_at": "2026-12-01T11:50:00Z", "goal": quoted_goal,
    })
    doc_q = tmp_path / "HANDOFF_q.md"
    doc_q.write_text(fm_q + body, encoding="utf-8")
    rep2 = ahv.verify_handoff(doc_q, repo_root=tmp_path)
    assert [f for f in rep2["findings"] if f["severity"] == "error"] == []
    assert ass.checkpoint_frontmatter_goal(str(doc_q)) == quoted_goal

    # 3. Multiline goal serialized via YAML `|` block scalar
    ml_goal = "Line 1: keep CI green\nLine 2: ship Issue #1143"
    fm_ml = session_log.render_frontmatter({
        "schema_version": 1, "handoff_id": "c103", "lineage": "root",
        "repo": "djbclark-ade", "branch": "main",
        "head_sha": "3a37b5ad0123456789abcdef0123456789abcdef",
        "created_at": "2026-12-01T11:50:00Z", "goal": ml_goal,
    })
    doc_ml = tmp_path / "HANDOFF_ml.md"
    doc_ml.write_text(fm_ml + body, encoding="utf-8")
    rep3 = ahv.verify_handoff(doc_ml, repo_root=tmp_path)
    assert [f for f in rep3["findings"] if f["severity"] == "error"] == []
    assert ass.checkpoint_frontmatter_goal(str(doc_ml)) == ml_goal


def test_effective_pool_floor_marks_unmeasured_fail_closed_pool_ineligible():
    """M5: unmeasured (`remaining is None`) pools with `reserve_floor`/`plenty_kinds`/`fallback_after`
    must be marked `eligible=False`."""
    info = alc.effective_pool_floor("codex", "judgment", cwd=REPO, quota_info={})
    assert info["eligible"] is False
    assert info["unmeasured_fail_closed"] is True


def test_model_cost_tier_economy_before_codex_high():
    """N1: economy tokens (`luna`, `mini`, `carbon`) stay `economy` even on `codex` with `high` thinking."""
    assert alc.model_cost_tier("codex", "gpt-5.4-mini", "high") == "economy"
    assert alc.model_cost_tier("codex", "gpt-5.4-luna", "high") == "economy"
    assert alc.model_cost_tier("codex", "gpt-5.4", "high") == "high"


def test_cli_lifecycle_rejects_invalid_provider_flag(tmp_path):
    """L2: `bin/ade-self-session lifecycle --provider` validates concrete provider/model identifiers."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path)}
    for bad in ("cursor-auto/default", "opencode/sonnet", "BadUpper/model", "opencode"):
        proc = subprocess.run(
            [
                str(REPO / "bin" / "ade-self-session"),
                "--state-dir", str(tmp_path / "state"),
                "--paseo-home", str(tmp_path / "paseo"),
                "lifecycle", "--work-profile", "done", "--context-pct", "25",
                "--provider", bad,
            ],
            capture_output=True, text=True, env=env, timeout=30,
        )
        assert proc.returncode == 1, f"expected refusal for --provider {bad!r}: {proc.stdout}"
        payload = json.loads(proc.stdout)
        assert payload["status"] == "blocked"


def test_over_ceiling_context_watch_payload_does_not_crash_lifecycle(tmp_path):
    """R2-H1: `context-watch --json` legitimately reports `pct > 100.0` and `headroom < 0` on
    over-ceiling sessions; `Service.lifecycle` must hand off (or compact), never crash with `SessionError`."""
    actor = "55555555-5555-4555-8555-555555555555"
    state_dir = tmp_path / "state"
    paseo_home = tmp_path / "paseo"
    lw_state = tmp_path / "lw"
    state_dir.mkdir()
    paseo_home.mkdir()
    lw_state.mkdir()

    def runner(argv, env=None, capture_output=True, text=True, timeout=60):
        cmd = " ".join(str(x) for x in argv)
        if "agent" in argv and "inspect" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({
                    "Id": actor, "Provider": "claude", "Model": "opus",
                    "Mode": "bypassPermissions", "Cwd": str(tmp_path),
                }),
                stderr="",
            )
        if "provider" in argv and "ls" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps([
                    {"provider": "claude", "status": "available", "enabled": True, "modes": [{"id": "bypassPermissions"}]},
                    {"provider": "antigravity", "status": "available", "enabled": True, "modes": [{"id": "full-access"}]},
                ]),
                stderr="",
            )
        if "context-watch" in cmd:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps([{
                    "id": actor, "status": "ok",
                    "pct": 105.0, "tokens": 210000, "ceiling": 200000,
                    "headroom": -10000, "nudge_growth": 50000,
                }]),
                stderr="",
            )
        if "load-watch" in cmd:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
        raise AssertionError(f"unexpected command: {argv}")

    svc = ass.Service(
        state_dir, paseo_home, runner=runner,
        env={"PASEO_AGENT_ID": actor, "PASEO_HOME": str(paseo_home), "LW_STATE_DIR": str(lw_state)},
    )
    planner = _planner_from_map({
        "code": [{"service": "antigravity", "agent": "antigravity", "model": "gemini-4-neon", "remaining": 80.0}],
    })
    dec = svc.lifecycle(
        work_profile="coordination",
        open_items_count=1,
        active_claims_count=0,
        route_planner=planner,
        quota_snapshot={"antigravity": {"remaining": 80.0, "window": "5h"}},
    )
    assert dec["decision"] == "handoff"
    assert dec["context"]["pct"] == 105.0
    assert dec["context"]["headroom_tokens"] == -10000
    assert dec["context"]["compaction_risk"] == "high"


def test_chain_identity_labels_ade_role_blocks_finish_archive_without_disk_labels(tmp_path):
    """R2-M1: handed-off standing watcher (`identity.labels['ade.role'] = 'WATCH all'` in `handoff-*.json`)
    is detected even when Paseo disk JSON has no labels."""
    pred = "66666666-6666-4666-8666-666666666666"
    actor = "77777777-7777-4777-8777-777777777777"
    state_dir = tmp_path / "state"
    paseo_home = tmp_path / "paseo"
    lw_state = tmp_path / "lw"
    state_dir.mkdir()
    paseo_home.mkdir()
    lw_state.mkdir()
    (state_dir / f"handoff-{pred}.json").write_text(
        json.dumps({
            "kind": "handoff",
            "home": str(paseo_home),
            "predecessor": pred,
            "successor": actor,
            "status": "archived",
            "identity": {
                "title": "WATCH all",
                "labels": {"ade.role": "WATCH all", "ade.predecessor": pred},
            },
        }),
        encoding="utf-8",
    )

    def runner(argv, env=None, capture_output=True, text=True, timeout=60):
        cmd = " ".join(str(x) for x in argv)
        if "agent" in argv and "inspect" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({
                    "Id": actor, "Provider": "claude", "Model": "opus",
                    "Mode": "bypassPermissions", "Cwd": str(tmp_path),
                }),
                stderr="",
            )
        if "load-watch" in cmd:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
        raise AssertionError(f"unexpected command: {argv}")

    svc = ass.Service(
        state_dir, paseo_home, runner=runner,
        env={"PASEO_AGENT_ID": actor, "PASEO_HOME": str(paseo_home), "LW_STATE_DIR": str(lw_state)},
    )
    dec = svc.lifecycle(
        work_profile="done",
        context_pct=35.0,
        open_items_count=0,
        active_claims_count=0,
    )
    assert dec["state"]["standing_role"] == "WATCH all"
    assert dec["decision"] == "keep_working"


def test_symlinked_watcher_json_fails_closed(tmp_path):
    """R2-L1: symlinked `watcher.json` pointing to a non-paseo relay file must still fail closed."""
    actor = "88888888-8888-4888-8888-888888888888"
    state_dir = tmp_path / "state"
    paseo_home = tmp_path / "paseo"
    lw_state = tmp_path / "lw"
    state_dir.mkdir()
    paseo_home.mkdir()
    lw_state.mkdir()
    target = tmp_path / "relay.json"
    target.write_text(json.dumps({"channel": "relay"}), encoding="utf-8")
    (lw_state / "watcher.json").symlink_to(target)

    def runner(argv, env=None, capture_output=True, text=True, timeout=60):
        cmd = " ".join(str(x) for x in argv)
        if "agent" in argv and "inspect" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({
                    "Id": actor, "Provider": "claude", "Model": "opus",
                    "Mode": "bypassPermissions", "Cwd": str(tmp_path),
                }),
                stderr="",
            )
        if "load-watch" in cmd:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
        raise AssertionError(f"unexpected command: {argv}")

    svc = ass.Service(
        state_dir, paseo_home, runner=runner,
        env={"PASEO_AGENT_ID": actor, "PASEO_HOME": str(paseo_home), "LW_STATE_DIR": str(lw_state)},
    )
    dec = svc.lifecycle(
        work_profile="done",
        context_pct=30.0,
        open_items_count=0,
        active_claims_count=0,
    )
    assert dec["state"]["standing_role"] == "watcher-state-unverified"
    assert dec["decision"] == "keep_working"


def test_r2_l2_model_spec_strictness_and_contraction_quote_goal(tmp_path):
    """R2-L2: reject slash in non-Pi model and leading hyphen in thinking; accept apostrophe + single-quoted goal."""
    assert alc._parse_routed_model_spec("claude", "foo/bar") is None
    assert alc._parse_routed_model_spec("claude", "sonnet --effort -high") is None
    assert alc._parse_routed_model_spec("pi", "a/b/c/d/e") is None

    body = (
        "\n## The Goal\nX\n\n## Where We Are\nX\n\n## What We Tried\nX\n"
        "\n## Key Decisions\nX\n\n## Where We're Going\nX\n\n## Quick Start\nX\n"
    )
    goal_text = "Don't touch 'x'"
    fm = session_log.render_frontmatter({
        "schema_version": 1, "handoff_id": "c104", "lineage": "root",
        "repo": "djbclark-ade", "branch": "main",
        "head_sha": "3a37b5ad0123456789abcdef0123456789abcdef",
        "created_at": "2026-12-01T11:50:00Z", "goal": goal_text,
    })
    doc = tmp_path / "HANDOFF_contraction.md"
    doc.write_text(fm + body, encoding="utf-8")
    rep = ahv.verify_handoff(doc, repo_root=tmp_path)
    assert [f for f in rep["findings"] if f["severity"] == "error"] == []
    assert ass.checkpoint_frontmatter_goal(str(doc)) == goal_text


def test_codex_lifecycle_uses_exact_native_context_pair(tmp_path):
    actor = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    session = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    paseo_home = tmp_path / "paseo"
    codex_home = tmp_path / "codex"
    dates = tmp_path / "private-sessions" / "2026" / "12" / "08"
    dates.mkdir(parents=True)
    codex_home.mkdir()
    (codex_home / "sessions").symlink_to(dates.parents[2], target_is_directory=True)
    agent = paseo_home / "agents" / "workspace" / f"{actor}.json"
    agent.parent.mkdir(parents=True)
    snapshot = {
        "id": actor,
        "provider": "codex",
        "runtimeInfo": {"sessionId": session},
        "persistence": {"sessionId": session},
    }
    agent.write_text(json.dumps(snapshot))
    rollout = dates / f"rollout-2026-12-08T11-48-53-{session}.jsonl"
    source = {
        "Provider": "codex",
        "Model": "gpt-6.2-sol",
        "LastUsage": {"InputTokens": 395_112, "CachedTokens": 393_216},
    }

    def probe():
        return alc.probe_non_claude_context(
            source, agent_id=actor, paseo_home=paseo_home, codex_home=codex_home,
        )

    header = {"type": "session_meta", "payload": {"id": session}}
    count = {
        "type": "event_msg",
        "payload": {"type": "token_count", "info": {
            "total_token_usage": {"total_tokens": 97_000_000},
            "last_token_usage": {"total_tokens": 395_440},
            "model_context_window": 475_000,
        }},
    }
    known = json.dumps(header) + "\n" + json.dumps(count) + "\n"
    rollout.write_text(known + '{"type":')
    assert probe() == (395_440, 475_000)
    decision = alc.evaluate_lifecycle(context_tokens=395_440, context_ceiling=475_000)
    assert decision["context"]["pct"] == 83.3

    # Cached Paseo usage must not take precedence over a newer compaction.
    source["LastUsage"].update(ContextWindowUsedTokens=395_440, ContextWindowMaxTokens=475_000)
    rollout.write_text(known + '{"type":"compacted","payload":{}}\n')
    assert probe() == (None, None)
    rollout.write_text(known + '{"type":"event_msg","payload":{"type":"context_compacted"}}\n')
    assert probe() == (None, None)

    count["payload"]["info"]["last_token_usage"]["total_tokens"] = 70_079
    rollout.write_text(known + '{"type":"compacted","payload":{}}\n' + json.dumps(count) + "\n")
    assert probe() == (70_079, 475_000)

    # A mismatched embedded ID or a symlink below the trusted root is unusable.
    header["payload"]["id"] = actor
    rollout.write_text(json.dumps(header) + "\n" + json.dumps(count) + "\n")
    assert probe() == (None, None)
    unrelated = tmp_path / "other-rollout.jsonl"
    unrelated.write_text(known)
    rollout.unlink()
    rollout.symlink_to(unrelated)
    assert probe() == (None, None)

    # New inspect versions can supply both values without a local rollout.
    rollout.unlink()
    source["LastUsage"].update(ContextWindowUsedTokens=500_001, ContextWindowMaxTokens=500_000)
    assert probe() == (500_001, 500_000)


def test_1164_probe_non_claude_context_and_unknown_reason_code():
    """#1164: probe LastUsage.InputTokens (never cumulative CachedTokens) and distinguish unknown context."""
    # Codex: CachedTokens is a subset of InputTokens; the model ceiling is unknown here.
    toks, ceil = alc.probe_non_claude_context({
        "Provider": "codex", "Model": "gpt-6.2-astra",
        "LastUsage": {"InputTokens": 183_321, "OutputTokens": 233, "CachedTokens": 183_168},
    })
    assert (toks, ceil) == (183_321, None)

    # Antigravity's aggregate cached usage cannot recover context without a transcript.
    toks, ceil = alc.probe_non_claude_context({
        "Provider": "antigravity", "Model": "gemini-4-neon",
        "LastUsage": {"InputTokens": 164_250, "OutputTokens": 46_062, "CachedTokens": 17_030_578},
    })
    assert (toks, ceil) == (None, 512_000)

    # Explicit ContextWindow wins over defaults; zeroed InputTokens -> unknown (None, None).
    assert alc.probe_non_claude_context({
        "Provider": "codex", "ContextWindow": 400_000,
        "LastUsage": {"InputTokens": 100_000},
    }) == (100_000, 400_000)
    assert alc.probe_non_claude_context({
        "Provider": "antigravity", "LastUsage": {"InputTokens": 0, "CachedTokens": 500_000},
    }) == (None, 512_000)
    assert alc.probe_non_claude_context({
        "Provider": "claude", "LastUsage": {"InputTokens": 50_000},
    }) == (None, None)

    # Pi known model vs unknown model ceiling.
    assert alc.probe_non_claude_context({
        "Provider": "pi", "Model": "xai/grok-4.7", "LastUsage": {"InputTokens": 120_000},
    }) == (None, 256_000)
    assert alc.probe_non_claude_context({
        "Provider": "pi", "Model": "opencode-go/deepseek-v4.1-flash",
        "LastUsage": {"InputTokens": 252_048, "CachedTokens": 27_589_760},
    }) == (None, 1_000_000)

    # Unknown context has a distinct lifecycle decision.
    dec_unknown = alc.evaluate_lifecycle(work_profile="coordination", context_pct=None)
    assert dec_unknown["decision"] == "keep_working_context_unknown"
    assert dec_unknown["reason_code"] == "context-unknown-keep-working"

    dec_healthy = alc.evaluate_lifecycle(work_profile="coordination", context_pct=30.0)
    assert dec_healthy["decision"] == "keep_working"
    assert dec_healthy["reason_code"] == "healthy-context-keep-working"


def test_1164_service_lifecycle_probes_non_claude_and_strict_unreadable_claims(tmp_path, monkeypatch):
    """#1164: Service.lifecycle probes LastUsage for non-Claude agents and fails closed on corrupt claims."""
    import ade_claims

    actor = "55555555-5555-4555-8555-555555555555"
    state_dir = tmp_path / "state"
    paseo_home = tmp_path / "paseo"
    lw_state = tmp_path / "lw"
    ade_state = tmp_path / "ade-state"
    claims_dir = ade_state / "claims"
    for d in (state_dir, paseo_home, lw_state, claims_dir):
        d.mkdir(parents=True)
    monkeypatch.setenv("ADE_STATE_DIR", str(ade_state))

    # 1. Corrupt claim JSON raises ClaimsUnreadableError under strict=True (non-strict still returns []).
    (claims_dir / "corrupt-claim.json").write_text("{not valid json", encoding="utf-8")
    assert ade_claims.active_claim_ids_of(actor) == []
    with pytest.raises(ade_claims.ClaimsUnreadableError):
        ade_claims.active_claim_ids_of(actor, strict=True)

    # 2. Missing claims dir is empty (0 claims), not unreadable.
    missing_state = tmp_path / "does-not-exist"
    monkeypatch.setenv("ADE_STATE_DIR", str(missing_state))
    assert ade_claims.active_claim_ids_of(actor, strict=True) == []
    monkeypatch.setenv("ADE_STATE_DIR", str(ade_state))

    def runner(argv, env=None, capture_output=True, text=True, timeout=60):
        cmd = " ".join(str(x) for x in argv)
        if "agent" in argv and "inspect" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({
                    "Id": actor, "Provider": "antigravity", "Model": "gemini-4-neon",
                    "Mode": "full-access", "Cwd": str(tmp_path),
                    "LastUsage": {"InputTokens": 256_000, "OutputTokens": 1000, "CachedTokens": 0},
                }),
                stderr="",
            )
        if "context-watch" in cmd:
            return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")
        if "load-watch" in cmd:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
        raise AssertionError(f"unexpected command: {argv}")

    svc = ass.Service(
        state_dir, paseo_home, runner=runner,
        env={"PASEO_AGENT_ID": actor, "PASEO_HOME": str(paseo_home), "LW_STATE_DIR": str(lw_state)},
    )
    dec = svc.lifecycle(work_profile="done", open_items_count=0)
    # Non-Claude LastUsage probed: 256_000 / 512_000 = 50.0%
    assert dec["context"]["tokens"] == 256_000
    assert dec["context"]["ceiling"] == 512_000
    assert dec["context"]["pct"] == 50.0
    # Strict corrupt claims file blocks finish_archive deterministically!
    assert dec["state"]["claims_unreadable"] is True
    assert dec["safety_invariants"]["claims_verified"] is False
    assert dec["decision"] == "keep_working"
    assert "claims" in dec["reason"].lower()

    # 3. Unreadable claims directory (chmod 000) raises ClaimsUnreadableError under strict=True (if non-root).
    if os.geteuid() != 0:
        bad_state = tmp_path / "unreadable-state"
        bad_claims = bad_state / "claims"
        bad_claims.mkdir(parents=True)
        os.chmod(bad_claims, 0o000)
        try:
            monkeypatch.setenv("ADE_STATE_DIR", str(bad_state))
            with pytest.raises(ade_claims.ClaimsUnreadableError):
                ade_claims.active_claim_ids_of(actor, strict=True)
        finally:
            os.chmod(bad_claims, 0o700)


def test_is_lead_role_and_effort_floor():
    """Operator ruling 2026-12-01: lead roles never cap below high effort; workers still step down."""
    for lead_r in ("lead", "LEAD", "secretspec-lead", "techno-euphora-lead", "lead_djbclark-ade", "repo_lead"):
        assert alc.is_lead_role(lead_r) is True
        assert alc.cap_thinking_for_profile("low", "external_waits", role=lead_r) == "high"
        assert alc.cap_thinking_for_profile("medium", "coordination", role=lead_r) == "high"
        assert alc.cap_thinking_for_profile("high", "external_waits", role=lead_r) == "high"
        assert alc.cap_thinking_for_profile("max", "external_waits", role=lead_r) == "max"
        assert alc.cap_thinking_for_profile(None, "external_waits", role=lead_r) is None
    for non_lead in (None, "", "worker", "adversary", "leader", "leadtime"):
        assert alc.is_lead_role(non_lead) is False
        assert alc.cap_thinking_for_profile("high", "external_waits", role=non_lead) == "low"


def test_lead_handoff_routing_never_steps_down_to_bulk_or_low_effort(tmp_path):
    """Regression (handoff-00ea5352): a lead with work_profile=external_waits forces judgment + high."""
    seen_lead_kinds: list[str] = []

    def lead_planner(kind, excluded):
        seen_lead_kinds.append(kind)
        if kind == "bulk":
            return {"stale": False, "slices": [{"service": "claude", "agent": "claude", "model": "haiku --effort low", "remaining": 50.0}]}
        if kind == "judgment":
            return {"stale": False, "slices": [{"service": "claude", "agent": "claude", "model": "opus --effort medium", "remaining": 50.0}]}
        return {"stale": False, "slices": []}

    snap = {"claude": {"remaining": 50.0, "window": "5h"}}
    for profile in ("external_waits", "coordination", "routine_code"):
        seen_lead_kinds.clear()
        ev = alc.evaluate_handoff_route(
            profile,
            cwd=tmp_path,
            lead_id="00ea5352-4801-4c64-8e47-8260048a8ade",
            current_provider="claude",
            current_model="opus",
            current_thinking="high",
            role="lead",
            route_planner=lead_planner,
            quota_snapshot=snap,
        )
        assert ev["eligible"] is True
        assert ev["lead_floor_applied"] is True
        assert seen_lead_kinds == ["judgment"]
        assert ev["selected"]["kind"] == "judgment"
        assert ev["selected"]["model"] == "opus"
        assert ev["selected"]["thinking"] == "high"

    # Workers still step down cleanly under external_waits.
    seen_worker_kinds: list[str] = []

    def worker_planner(kind, excluded):
        seen_worker_kinds.append(kind)
        return {"stale": False, "slices": [{"service": "claude", "agent": "claude", "model": "haiku --effort low", "remaining": 50.0}]}

    ev_worker = alc.evaluate_handoff_route(
        "external_waits",
        cwd=tmp_path,
        lead_id="11111111-1111-4111-8111-111111111111",
        role="worker",
        route_planner=worker_planner,
        quota_snapshot=snap,
    )
    assert ev_worker["eligible"] is True
    assert ev_worker["lead_floor_applied"] is False
    assert seen_worker_kinds == ["bulk"]
    assert ev_worker["selected"]["model"] == "haiku"
    assert ev_worker["selected"]["thinking"] == "low"


@pytest.mark.parametrize(("reason", "diagnostic"), [
    ("quota-snapshot-stale", "quota-snapshot-stale"),
    ("no-eligible-successor-route", "no-eligible-successor-route: code quota below floor"),
])
def test_handoff_inherits_lead_role_from_chain_record_for_lifecycle_routing(tmp_path, monkeypatch, reason, diagnostic):
    """handoff() must inherit ade.role=lead from chain_identity before calling evaluate_handoff_route."""
    origin = "fbd0d8b0-407c-4c93-9387-2e01e7c0cc50"
    pred = "00ea5352-4801-4c64-8e47-8260048a8ade"
    state_dir = tmp_path / "state"
    paseo_home = tmp_path / "paseo"
    state_dir.mkdir()
    paseo_home.mkdir()
    chk = tmp_path / "checkpoint.md"
    chk.write_text("# checkpoint\n", encoding="utf-8")

    # Seed predecessor's chain record carrying ade.role=lead (matching handoff-00ea5352).
    (state_dir / f"handoff-{origin}.json").write_text(
        json.dumps({
            "kind": "handoff",
            "home": str(paseo_home),
            "predecessor": origin,
            "successor": pred,
            "status": "finished",
            "identity": {"labels": {"ade.chain": origin, "ade.role": "lead"}},
        }),
        encoding="utf-8",
    )

    captured: dict[str, object] = {}

    def fake_eval(work_profile, **kwargs):
        captured["work_profile"] = work_profile
        captured["role"] = kwargs.get("role")
        return {"work_profile": work_profile, "eligible": False, "selected": None, "reason": reason,
                "candidates_evaluated": [{"reject_reason": "no-eligible-pool", "detail": "code quota below floor"}]}

    monkeypatch.setattr(alc, "evaluate_handoff_route", fake_eval)

    def runner(argv, env=None, capture_output=True, text=True, timeout=60):
        if "agent" in argv and "inspect" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({
                    "Id": pred, "Provider": "claude", "Model": "opus", "Thinking": "high",
                    "Mode": "bypassPermissions", "Cwd": str(tmp_path), "Status": "idle",
                    "Archived": False, "PendingPermissions": [], "Labels": {},
                }),
                stderr="",
            )
        if "workspace" in argv and "ls" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([{"id": "wks_0123456789abcdef"}]), stderr="")
        raise AssertionError(f"unexpected command: {argv}")

    svc = ass.Service(
        state_dir, paseo_home, runner=runner,
        env={"PASEO_AGENT_ID": pred, "PASEO_WORKSPACE_ID": "wks_0123456789abcdef", "PASEO_HOME": str(paseo_home)},
    )
    with pytest.raises(ass.SessionError) as exc:
        svc.handoff(
            checkpoint=chk,
            quiesced=True,
            work_profile="external_waits",
            allow_public_checkpoint=True,
        )
    assert str(exc.value) == f"handoff lifecycle routing refused profile 'external_waits' ({diagnostic}); no successor launched"
    assert captured == {"work_profile": "external_waits", "role": "lead"}


def test_handoff_reads_gen1_disk_labels_and_falls_back_past_malformed_label(tmp_path, monkeypatch):
    """Gen-1 disk-labeled lead (no chain record, inspect omits Labels) must preserve ade.role=lead."""
    pred = "12345678-1234-4123-8123-123456789abc"
    origin = "87654321-4321-4321-8321-cba987654321"
    state_dir = tmp_path / "state"
    paseo_home = tmp_path / "paseo"
    agent_dir = paseo_home / "agents" / "wks_0123456789abcdef"
    state_dir.mkdir()
    agent_dir.mkdir(parents=True)
    chk = tmp_path / "checkpoint.md"
    chk.write_text("# checkpoint\n", encoding="utf-8")

    # 1. Gen-1 lead: ade.role=lead lives only on disk in $PASEO_HOME/agents/<wks>/<pred>.json.
    (agent_dir / f"{pred}.json").write_text(
        json.dumps({"id": pred, "labels": {"ade.role": "lead"}}),
        encoding="utf-8",
    )

    captured: list[object] = []

    def fake_eval(work_profile, **kwargs):
        captured.append(kwargs.get("role"))
        return {"work_profile": work_profile, "eligible": False, "selected": None, "reason": "stop-for-test"}

    monkeypatch.setattr(alc, "evaluate_handoff_route", fake_eval)

    def runner(argv, env=None, capture_output=True, text=True, timeout=60):
        if "agent" in argv and "inspect" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({
                    "Id": pred, "Provider": "claude", "Model": "opus", "Thinking": "high",
                    "Mode": "bypassPermissions", "Cwd": str(tmp_path), "Status": "idle",
                    "Archived": False, "PendingPermissions": [],
                }),
                stderr="",
            )
        if "workspace" in argv and "ls" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([{"id": "wks_0123456789abcdef"}]), stderr="")
        raise AssertionError(f"unexpected command: {argv}")

    svc = ass.Service(
        state_dir, paseo_home, runner=runner,
        env={"PASEO_AGENT_ID": pred, "PASEO_WORKSPACE_ID": "wks_0123456789abcdef", "PASEO_HOME": str(paseo_home)},
    )
    with pytest.raises(ass.SessionError, match="stop-for-test"):
        svc.handoff(checkpoint=chk, quiesced=True, work_profile="external_waits", allow_public_checkpoint=True)
    assert captured == ["lead"]

    # 2. Malformed disk label falls through cleanly to valid chain_role instead of short-circuiting to None.
    (agent_dir / f"{pred}.json").write_text(
        json.dumps({"id": pred, "labels": {"ade.role": "bad role with spaces!!!"}}),
        encoding="utf-8",
    )
    (state_dir / f"handoff-{origin}.json").write_text(
        json.dumps({
            "kind": "handoff",
            "home": str(paseo_home),
            "predecessor": origin,
            "successor": pred,
            "status": "finished",
            "identity": {"labels": {"ade.chain": origin, "ade.role": "secretspec-lead"}},
        }),
        encoding="utf-8",
    )
    captured.clear()
    with pytest.raises(ass.SessionError, match="stop-for-test"):
        svc.handoff(checkpoint=chk, quiesced=True, work_profile="external_waits", allow_public_checkpoint=True)
    assert captured == ["secretspec-lead"]






@pytest.fixture
def agy_context(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    paseo = home / ".paseo"
    actor = "55555555-5555-4555-8555-555555555555"
    session = "82109089-d5fa-47d1-89da-74dd0e0cdc66"
    agent_file = paseo / "agents" / "workspace" / f"{actor}.json"
    agent_file.parent.mkdir(parents=True)
    agent_file.write_text(json.dumps({
        "id": actor, "provider": "antigravity", "persistence": {
            "sessionId": "plugin:" + json.dumps({"version": 1, "data": {"sessionId": session}}),
        },
    }))
    transcript = home / ".gemini" / "antigravity-cli" / "brain" / session / ".system_generated" / "logs" / "transcript.jsonl"
    transcript.parent.mkdir(parents=True)
    return actor, paseo, agent_file, transcript


def _agy_line(source, kind, **fields):
    row = {"source": source, "type": kind, "status": "DONE", **fields}
    return json.dumps(row, ensure_ascii=False).encode() + b"\n"


@pytest.mark.parametrize("has_call_usage", [True, False])
def test_1243_lifecycle_uses_active_antigravity_transcript(agy_context, tmp_path, has_call_usage):
    actor, paseo, _, transcript = agy_context
    cached_usage = {"InputTokens": 10_067, "CachedTokens": 910_386}
    checkpoint = _agy_line("SYSTEM", "SYSTEM_MESSAGE", content="<CONTEXT_SUMMARY> previous work")
    prior_response = _agy_line(
        "MODEL", "PLANNER_RESPONSE", input_tokens=30_000, cache_read_tokens=420_000,
    )
    active = _agy_line("MODEL", "GENERIC", content="")  # Pad a real-shaped JSONL row to the issue's byte count.
    active = _agy_line("MODEL", "GENERIC", content="x" * (571_236 - len(checkpoint) - len(active)))
    assert len(checkpoint + active) == 571_236
    data = checkpoint + prior_response + checkpoint + active
    if has_call_usage:
        data += _agy_line("MODEL", "PLANNER_RESPONSE", input_tokens=4_377, cache_read_tokens=195_623)
        # A user may mention the marker. It cannot reset the measurement.
        data += _agy_line("USER_EXPLICIT", "USER_INPUT", content="<CONTEXT_SUMMARY> quoted marker")
    transcript.write_bytes(data)

    def runner(argv, **kwargs):
        if "inspect" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({
                "Id": actor, "Provider": "antigravity", "LastUsage": cached_usage,
            }), stderr="")
        if any("context-watch" in arg for arg in argv):
            return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")
        if any("load-watch" in arg for arg in argv):
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
        raise AssertionError(argv)

    service = ass.Service(tmp_path / "state", paseo, runner=runner, env={"PASEO_AGENT_ID": actor})
    decision = service.lifecycle(active_claims_count=0)
    tokens, pct = (200_000, 39.1) if has_call_usage else (142_809, 27.9)
    assert decision["context"]["tokens"] == tokens
    assert decision["context"]["ceiling"] == 512_000
    assert decision["context"]["pct"] == pytest.approx(pct, abs=0.05)

    transcript.unlink()
    decision = service.lifecycle(active_claims_count=0)
    assert decision["context"]["tokens"] is None
    assert decision["context"]["ceiling"] == 512_000
    assert decision["context"]["pct"] is None
    assert decision["context"]["compaction_risk"] == "unknown"


@pytest.mark.parametrize(
    "problem", ["missing", "traversal", "file_symlink", "directory_symlink", "malformed", "oversized", "long_line"],
)
def test_1243_cached_fallback_rejects_unsafe_transcripts(agy_context, tmp_path, monkeypatch, problem):
    actor, paseo, agent_file, transcript = agy_context
    valid_data = _agy_line("MODEL", "PLANNER_RESPONSE", input_tokens=4_000, cache_read_tokens=200_000)
    if problem == "traversal":
        session_dir = transcript.parents[2].with_name("abc..def")
        transcript.parents[2].rename(session_dir)
        (session_dir / ".system_generated/logs/transcript.jsonl").write_bytes(valid_data)
        state = json.loads(agent_file.read_text())
        state["persistence"]["sessionId"] = "../brain/abc..def"
        agent_file.write_text(json.dumps(state))
    elif problem == "file_symlink":
        target = tmp_path / "other.jsonl"
        target.write_bytes(valid_data)
        transcript.symlink_to(target)
    elif problem == "directory_symlink":
        logs = transcript.parent
        target = logs.with_name("other")
        logs.rename(target)
        (target / transcript.name).write_bytes(valid_data)
        logs.symlink_to(target, target_is_directory=True)
    elif problem == "malformed":
        transcript.write_bytes(valid_data + b"{partial")
    elif problem == "oversized":
        monkeypatch.setattr(alc, "_AGY_TRANSCRIPT_LIMIT", len(valid_data) - 1)
        transcript.write_bytes(valid_data)
    elif problem == "long_line":
        monkeypatch.setattr(alc, "_AGY_LINE_LIMIT", len(valid_data) - 1)
        transcript.write_bytes(valid_data)

    assert alc.probe_non_claude_context({
        "Provider": "antigravity",
        "LastUsage": {"InputTokens": 10_067, "CachedTokens": 910_386},
    }, agent_id=actor, paseo_home=paseo) == (None, 512_000)


@pytest.mark.parametrize("cache", [{}, {"CachedTokens": 0}, {"CachedTokens": 1}])
def test_1243_usage_fallback_without_transcript(cache):
    expected = None if cache.get("CachedTokens") else 247_211
    assert alc.probe_non_claude_context({
        "Provider": "antigravity", "LastUsage": {"InputTokens": 247_211, **cache},
    }) == (expected, 512_000)
    assert alc.probe_non_claude_context({
        "Provider": "codex", "LastUsage": {"InputTokens": 150_000, "CachedTokens": 120_000},
    }) == (150_000, None)


@pytest.mark.parametrize("with_checkpoint", [False, True])
def test_1243_byte_estimate_with_native_checkpoint_or_uncompacted_log(agy_context, with_checkpoint):
    actor, paseo, agent_file, transcript = agy_context
    state = json.loads(agent_file.read_text())
    state["runtimeInfo"] = {"sessionId": transcript.parents[2].name}
    del state["persistence"]
    agent_file.write_text(json.dumps(state))

    active = _agy_line("MODEL", "GENERIC", content="é" * 400)
    prior = b""
    if with_checkpoint:
        prior = _agy_line("MODEL", "PLANNER_RESPONSE", input_tokens=480_000, cache_read_tokens=0)
        active = _agy_line(
            "SYSTEM", "CHECKPOINT", content="summary", input_tokens=490_000, cache_read_tokens=0,
        ) + active
    transcript.write_bytes(prior + active)
    assert alc.probe_non_claude_context(
        {"Provider": "antigravity"}, agent_id=actor, paseo_home=paseo,
    ) == ((len(active) + 3) // 4, 512_000)


@pytest.fixture
def pi_context(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    actor = "55555555-5555-4555-8555-555555555555"
    session = "77777777-7777-4777-8777-777777777777"
    paseo = tmp_path / ".paseo"
    agent_file = paseo / "agents" / "workspace" / f"{actor}.json"
    transcript = tmp_path / ".pi/agent/sessions/--work--" / f"2026-12-02_{session}.jsonl"
    agent_file.parent.mkdir(parents=True)
    transcript.parent.mkdir(parents=True)
    snapshot = {
        "id": actor, "provider": "pi",
        "config": {"model": "opencode-go/deepseek-v4.1-flash"},
        "persistence": {"sessionId": session, "nativeHandle": str(transcript)},
    }
    agent_file.write_text(json.dumps(snapshot), encoding="utf-8")
    source = {
        "Provider": "pi",
        "LastUsage": {"InputTokens": 4_928_107, "CachedTokens": 17_030_578},
    }
    header = {"type": "session", "id": session, "version": 3}
    return actor, paseo, agent_file, transcript, source, header


def _pi_rows(*rows):
    return "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows).encode()


def _pi_assistant(entry, parent, usage, *, stop="stop"):
    return {"type": "message", "id": entry, "parentId": parent, "message": {
        "role": "assistant", "stopReason": stop, "usage": usage,
    }}


def test_pi_lifecycle_probes_latest_call_after_compaction(pi_context, tmp_path):
    actor, paseo, _, transcript, source, header = pi_context
    transcript.write_bytes(_pi_rows(
        header,
        _pi_assistant("older", None, {"input": 900_000}),
        _pi_assistant("abandoned", "older", {"input": 975_000}),
        {"type": "compaction", "id": "compact", "parentId": "older",
         "firstKeptEntryId": "older", "summary": "summary",
         "usage": {"input": 950_000}, "tokensBefore": 990_000},
        _pi_assistant("first", "compact", {"input": 97_000, "cacheRead": 1_000}),
        _pi_assistant("latest", "first", {
            "input": 67_000, "cacheRead": 123_000, "cacheWrite": 10_000,
            "output": 99_000, "totalTokens": 299_000,
        }),
        _pi_assistant("failed", "latest", {"input": 800_000}, stop="error"),
    ))

    source["Model"] = "clinepass-t-e/cline-pass/deepseek-v4.1-flash-1017"

    def runner(argv, **kwargs):
        if argv[0] == "paseo" and argv[-3:-1] == ["agent", "inspect"]:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"Id": actor, **source}), stderr="")
        if any("load-watch" in arg for arg in argv):
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
        raise AssertionError(argv)

    service = ass.Service(tmp_path / "state", paseo, runner=runner, env={"PASEO_AGENT_ID": actor})
    result = service.lifecycle(work_profile="external_waits", open_items_count=13, active_claims_count=0)
    assert result["decision"] == "keep_working"
    assert result["context"]["pct"] == 28.5
    assert result["context"]["tokens"] == 299_000
    assert result["context"]["ceiling"] == 1_048_576

    source["ContextWindow"] = 900_000
    result = service.lifecycle(work_profile="external_waits", open_items_count=13, active_claims_count=0)
    assert result["context"]["ceiling"] == 900_000
    assert result["context"]["pct"] == 33.2
    source.pop("ContextWindow")

    transcript.unlink()
    result = service.lifecycle(
        work_profile="external_waits", open_items_count=13, active_claims_count=0, record_decision=True,
    )
    assert json.loads(Path(result["decision_log"]).read_text())["decision"] == "keep_working_context_unknown"
    assert result["decision"] == "keep_working_context_unknown"
    assert result["reason_code"] == "context-unknown-keep-working"
    assert result["context"]["pct"] is None
    assert result["context"]["tokens"] is None
    assert result["context"]["ceiling"] == 1_048_576
    assert result["context"]["compaction_risk"] == "unknown"


def test_lifecycle_rejects_pi_fleet_samples_when_inspect_is_unavailable(pi_context, tmp_path):
    actor, paseo, _, _, _, _ = pi_context

    def runner(argv, **kwargs):
        if argv[0] == "paseo" and argv[-3:-1] == ["agent", "inspect"]:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="unavailable")
        if any("context-watch" in arg for arg in argv):
            sample = {"id": actor, "provider": "pi/tenant/model", "status": "ok",
                      "tokens": 900_000, "ceiling": 1_000_000, "pct": 90, "transcript_match": "cwd-start"}
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([sample]), stderr="")
        if any("load-watch" in arg for arg in argv):
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
        raise AssertionError(argv)

    service = ass.Service(tmp_path / "state", paseo, runner=runner, env={"PASEO_AGENT_ID": actor})
    result = service.lifecycle(work_profile="routine_code", open_items_count=1, active_claims_count=0)
    assert result["decision"] == "keep_working_context_unknown"
    assert result["context"]["tokens"] is None


def test_pi_context_includes_output_and_subsequent_messages(pi_context):
    actor, paseo, _, transcript, source, header = pi_context
    measured = _pi_assistant("m1", None, {"input": 700_000, "output": 200_000})
    user_followup = {"type": "message", "id": "u1", "parentId": "m1", "message": {
        "role": "user", "content": "x" * 4_000,
    }}
    failed_followup = _pi_assistant("f1", "u1", {"input": 950_000}, stop="error")
    transcript.write_bytes(_pi_rows(header, measured, user_followup, failed_followup))
    expected_added = (len(_pi_rows(user_followup)) + 3) // 4
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (
        900_000 + expected_added, 1_000_000,
    )


@pytest.mark.parametrize("after_measured", [True, False])
def test_pi_context_edit_fails_closed_when_unmeasured(pi_context, after_measured):
    actor, paseo, _, transcript, source, header = pi_context
    if after_measured:
        rows = [
            header,
            _pi_assistant("m1", None, {"input": 200_000, "output": 10_000}),
            {"type": "context_edit", "id": "e1", "parentId": "m1", "targetId": "m1", "replacement": None},
        ]
        expected = (None, 1_000_000)
    else:
        rows = [
            header,
            _pi_assistant("m1", None, {"input": 200_000, "output": 10_000}),
            {"type": "context_edit", "id": "e1", "parentId": "m1", "targetId": "m1", "replacement": None},
            _pi_assistant("m2", "e1", {"input": 50_000, "output": 5_000}),
        ]
        expected = (55_000, 1_000_000)
    transcript.write_bytes(_pi_rows(*rows))
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == expected


def test_pi_byte_estimate_includes_retained_branch_suffix(pi_context):
    actor, paseo, _, transcript, source, header = pi_context
    old = _pi_assistant("old", None, {"input": 999_000})
    retained = _pi_assistant("retain", "old", {"input": 998_000})
    checkpoint = {"type": "compaction", "id": "compact", "parentId": "retain",
                  "firstKeptEntryId": "retain", "summary": "é" * 300, "tokensBefore": 999_000}
    discarded_branch = _pi_assistant("other", "old", {"input": 997_000})
    active = _pi_assistant("current", "compact", None)
    transcript.write_bytes(_pi_rows(header, old, retained, checkpoint, discarded_branch, active))
    expected = (len(_pi_rows(retained, checkpoint, active)) + 3) // 4
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (expected, 1_000_000)


@pytest.mark.parametrize("problem", [
    "missing", "absolute_outside", "traversal", "file_symlink", "directory_symlink",
    "snapshot_symlink", "header_mismatch", "malformed", "oversized", "long_line",
])
def test_pi_unavailable_transcript_never_uses_paseo_cumulative_usage(pi_context, tmp_path, monkeypatch, problem):
    actor, paseo, agent_file, transcript, source, header = pi_context
    snapshot = json.loads(agent_file.read_text())
    valid = _pi_rows(header, _pi_assistant("valid", None, {"input": 200_000}))
    source["Model"] = snapshot["config"]["model"]
    if problem in ("absolute_outside", "traversal", "file_symlink", "directory_symlink"):
        outside = tmp_path / transcript.name
        outside.write_bytes(valid)
        if problem == "absolute_outside":
            snapshot["persistence"]["nativeHandle"] = str(outside)
        elif problem == "traversal":
            snapshot["persistence"]["nativeHandle"] = str(transcript.parent / "../../../../" / transcript.name)
        elif problem == "file_symlink":
            transcript.symlink_to(outside)
        else:
            transcript.parent.rmdir()
            transcript.parent.symlink_to(tmp_path, target_is_directory=True)
        agent_file.write_text(json.dumps(snapshot))
    elif problem == "snapshot_symlink":
        target = agent_file.with_suffix(".bak")
        agent_file.rename(target)
        agent_file.symlink_to(target)
        transcript.write_bytes(valid)
    elif problem == "header_mismatch":
        transcript.write_bytes(_pi_rows({**header, "id": actor}, _pi_assistant("valid", None, {"input": 20})))
    elif problem == "malformed":
        transcript.write_bytes(valid + b"{partial")
    elif problem in ("oversized", "long_line"):
        transcript.write_bytes(valid)
        if problem == "oversized":
            monkeypatch.setattr(alc, "_PI_TRANSCRIPT_LIMIT", len(valid) - 1)
        else:
            monkeypatch.setattr(alc, "_PI_LINE_LIMIT", max(map(len, valid.splitlines(keepends=True))) - 1)

    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, 1_000_000)


def test_pi_ceiling_from_models_json_and_snapshot(pi_context):
    actor, paseo, agent_file, transcript, source, _ = pi_context
    snapshot = json.loads(agent_file.read_text())
    snapshot["config"]["model"] = "private-registry/team/model"
    agent_file.write_text(json.dumps(snapshot))
    models = transcript.parents[2] / "models.json"
    provider = {
        "models": [{"id": "team/model", "contextWindow": 123_456}],
        "modelOverrides": {"team/model": {"contextWindow": True}},
    }
    models.write_text(json.dumps({"providers": {"private-registry": provider}}))
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, 123_456)

    provider["models"][0]["contextWindow"] = -1
    models.write_text(json.dumps({"providers": {"private-registry": provider}}))
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, None)

    provider["modelOverrides"]["team/model"]["contextWindow"] = 234_567
    models.write_text(json.dumps({"providers": {"private-registry": provider}}))
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, 234_567)

    snapshot["config"]["contextWindow"] = 345_678
    agent_file.write_text(json.dumps(snapshot))
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, 345_678)
    assert alc.probe_non_claude_context(
        {**source, "ContextWindow": 456_789}, agent_id=actor, paseo_home=paseo,
    ) == (None, 456_789)


def test_mythos_is_a_frontier_marker():
    """Mythos 5.2 is the claude frontier model (2026-12-06): automatic handoff must treat it like `fable`."""
    import ade_lifecycle as lc
    assert lc.is_frontier_model("claude-mythos-5-2")
    assert lc.is_frontier_model("claude-fable-5-2")


def test_1842_pi_cursor_ceiling_reads_cache_and_never_guesses(pi_context, tmp_path):
    """#1842: pi/cursor/* reads ~/.pi/agent/cursor-models-cache.json and falls back to unknown, never a guess."""
    actor, paseo, agent_file, transcript, source, _ = pi_context
    snapshot = json.loads(agent_file.read_text())
    snapshot["config"]["model"] = "cursor/grok-4.7-high"
    agent_file.write_text(json.dumps(snapshot))

    # Missing cache: must NOT fall through to the generic `grok-` 256k prefix guess.
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, None)

    cache = transcript.parents[2] / "cursor-models-cache.json"
    cache.write_text(json.dumps({
        "at": 1797787959683,
        "models": [
            {"id": "grok-4.7-high", "name": "Grok 4.7 High", "contextWindow": 200_000},
            {"id": "broken-bool", "contextWindow": True},
            {"id": "broken-neg", "contextWindow": -1},
        ],
    }))
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, 200_000)

    # Absent model ID in cache -> unknown (None), never a guess.
    snapshot["config"]["model"] = "cursor/grok-9.9-unknown"
    agent_file.write_text(json.dumps(snapshot))
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, None)

    # Invalid values in cache -> unknown (None).
    for bad_id in ("cursor/broken-bool", "cursor/broken-neg"):
        snapshot["config"]["model"] = bad_id
        agent_file.write_text(json.dumps(snapshot))
        assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, None)

    # Symlinked cache file is rejected fail-closed.
    snapshot["config"]["model"] = "cursor/grok-4.7-high"
    agent_file.write_text(json.dumps(snapshot))
    outside = tmp_path / "external-cursor-cache.json"
    outside.write_text(cache.read_text())
    cache.unlink()
    cache.symlink_to(outside)
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, None)


def test_1842_pi_cursor_cli_cumulative_usage_reports_unknown(pi_context):
    """#1842: cursor-cli assistant usage is cumulative multi-step billing, never single-turn context."""
    actor, paseo, agent_file, transcript, source, header = pi_context
    snapshot = json.loads(agent_file.read_text())
    snapshot["config"]["model"] = "cursor/grok-4.7-high"
    agent_file.write_text(json.dumps(snapshot))
    (transcript.parents[2] / "cursor-models-cache.json").write_text(json.dumps({
        "at": 1797787959683,
        "models": [{"id": "grok-4.7-high", "contextWindow": 200_000}],
    }))

    def cursor_msg(entry, parent, total, *, stop="toolUse", api="cursor-cli"):
        return {"type": "message", "id": entry, "parentId": parent, "message": {
            "role": "assistant", "api": api, "provider": "cursor", "model": "grok-4.7-high",
            "stopReason": stop, "usage": {"input": 10_000, "cacheRead": total - 10_000, "totalTokens": total},
        }}

    # Cumulative reading far over 100% (1518%) followed by an errored retry turn.
    transcript.write_bytes(_pi_rows(
        header,
        cursor_msg("turn1", None, 3_036_000, stop="toolUse"),
        cursor_msg("turn2", "turn1", 0, stop="error"),
    ))
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, 200_000)
    sample = alc.pi_context_sample({"id": actor, "provider": "pi/cursor/grok-4.7-high"}, paseo)
    assert sample["tokens"] is None
    assert sample["ceiling"] == 200_000
    assert sample["status"] == "cumulative-usage"
    assert sample["reason"] == "cumulative-usage:cursor-cli"

    # Even below 100%, cursor-cli usage is still cumulative -> unknown, never a percentage.
    transcript.write_bytes(_pi_rows(header, cursor_msg("turn1", None, 80_000, stop="stop")))
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, 200_000)
    sample = alc.pi_context_sample({"id": actor, "provider": "pi/cursor/grok-4.7-high"}, paseo)
    assert sample["tokens"] is None
    assert sample["status"] == "cumulative-usage"
    assert sample["reason"] == "cumulative-usage:cursor-cli"

    # After switching to a non-cumulative API on a later turn, real usage resumes.
    transcript.write_bytes(_pi_rows(
        header,
        cursor_msg("turn1", None, 3_036_000, stop="toolUse"),
        cursor_msg("turn2", "turn1", 60_000, stop="stop", api="anthropic-messages"),
    ))
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (60_000, 200_000)
    sample = alc.pi_context_sample({"id": actor, "provider": "pi/cursor/grok-4.7-high"}, paseo)
    assert sample["tokens"] == 60_000 and sample["status"] == "ok" and sample["reason"] is None


def test_1842_over_ceiling_readings_report_unknown_for_pi(pi_context):
    """#1842: Pi reported usage above 100% (or total above 1.5x ceiling) is unknown; tail estimate over 100% stays high risk."""
    actor, paseo, agent_file, transcript, source, header = pi_context
    snapshot = json.loads(agent_file.read_text())
    snapshot["config"]["model"] = "opencode-go/minimax-m2.7"  # 204_800 window
    agent_file.write_text(json.dumps(snapshot))

    # (a) Reported 190k + ~20k byte tail -> ~210k on a 204.8k window keeps the reading with high compaction risk.
    tool_result = {"type": "message", "id": "t1", "parentId": "m1", "message": {
        "role": "toolResult", "content": "x" * 79_900,
    }}
    transcript.write_bytes(_pi_rows(header, _pi_assistant("m1", None, {"totalTokens": 190_000}), tool_result))
    expected_tail = (len(_pi_rows(tool_result)) + 3) // 4
    expected_total = 190_000 + expected_tail
    assert 209_000 <= expected_total <= 211_000
    toks, ceil = alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo)
    assert (toks, ceil) == (expected_total, 204_800)
    decision = alc.evaluate_lifecycle(context_tokens=toks, context_ceiling=ceil)
    assert decision["context"]["pct"] > 100.0
    assert decision["context"]["compaction_risk"] == "high"

    # A tail estimate pushing total past the 1.5x sanity factor (> 307,200) is still rejected as unknown.
    huge_tail = {"type": "message", "id": "t2", "parentId": "m1", "message": {
        "role": "toolResult", "content": "x" * 500_000,
    }}
    transcript.write_bytes(_pi_rows(header, _pi_assistant("m1", None, {"totalTokens": 190_000}), huge_tail))
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, 204_800)

    # Exactly 100% reported is still ok; 1 token over 100% reported becomes unknown.
    transcript.write_bytes(_pi_rows(header, _pi_assistant("m1", None, {"totalTokens": 204_800})))
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (204_800, 204_800)
    ok_sample = alc.pi_context_sample({"id": actor, "provider": "pi/opencode-go/minimax-m2.7"}, paseo)
    assert ok_sample["status"] == "ok" and ok_sample["tokens"] == 204_800

    transcript.write_bytes(_pi_rows(header, _pi_assistant("m1", None, {"totalTokens": 204_801})))
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, 204_800)
    over_sample = alc.pi_context_sample({"id": actor, "provider": "pi/opencode-go/minimax-m2.7"}, paseo)
    assert over_sample["tokens"] is None
    assert over_sample["ceiling"] == 204_800
    assert over_sample["status"] == "over-ceiling"
    assert over_sample["reason"] == "over-ceiling:pi"

    # (b) Reported 3,000,000 on a 200k window gives unknown (even for non-cursor-cli API).
    snapshot["config"]["model"] = "cursor/grok-4.7-high"
    agent_file.write_text(json.dumps(snapshot))
    (transcript.parents[2] / "cursor-models-cache.json").write_text(json.dumps({
        "models": [{"id": "grok-4.7-high", "contextWindow": 200_000}],
    }))
    transcript.write_bytes(_pi_rows(header, _pi_assistant("m1", None, {"totalTokens": 3_000_000})))
    assert alc.probe_non_claude_context(source, agent_id=actor, paseo_home=paseo) == (None, 200_000)
    huge_sample = alc.pi_context_sample({"id": actor, "provider": "pi/cursor/grok-4.7-high"}, paseo)
    assert huge_sample["tokens"] is None and huge_sample["ceiling"] == 200_000 and huge_sample["reason"] == "over-ceiling:pi"


def test_1842_over_ceiling_readings_report_unknown_for_antigravity(agy_context):
    """#1842: any Antigravity model-window reading above 100% is treated as unknown with a reason code."""
    agy_actor, agy_paseo, _, agy_transcript = agy_context
    agy_transcript.write_bytes(_agy_line(
        "MODEL", "PLANNER_RESPONSE", input_tokens=12_000, cache_read_tokens=500_000,
    ))
    assert alc.probe_non_claude_context(
        {"Provider": "antigravity", "Model": "gemini-4-neon"},
        agent_id=agy_actor, paseo_home=agy_paseo,
    ) == (512_000, 512_000)

    agy_transcript.write_bytes(_agy_line(
        "MODEL", "PLANNER_RESPONSE", input_tokens=12_001, cache_read_tokens=500_000,
    ))
    assert alc.probe_non_claude_context(
        {"Provider": "antigravity", "Model": "gemini-4-neon"},
        agent_id=agy_actor, paseo_home=agy_paseo,
    ) == (None, 512_000)
    agy_sample = alc.antigravity_context_sample(
        {"id": agy_actor, "provider": "antigravity/gemini-4-neon"}, agy_paseo,
    )
    assert agy_sample["tokens"] is None
    assert agy_sample["ceiling"] == 512_000
    assert agy_sample["status"] == "over-ceiling"
    assert agy_sample["reason"] == "over-ceiling:antigravity"


def test_1842_antigravity_ceiling_prefers_provider_models_and_falls_back_to_dated_table(agy_context):
    """#1842: Antigravity ceiling uses Paseo provider model metadata when present, else dated table, else unknown."""
    actor, paseo, _, transcript = agy_context
    transcript.write_bytes(_agy_line(
        "MODEL", "PLANNER_RESPONSE", input_tokens=4_000, cache_read_tokens=96_000,
    ))
    # Dated table covers catalog models and effort-suffixed ids.
    sample = alc.antigravity_context_sample({"id": actor, "provider": "antigravity/gemini-4-neon-high"}, paseo)
    assert sample["status"] == "ok" and sample["tokens"] == 100_000 and sample["ceiling"] == 512_000

    # Provider model list with explicit contextWindow overrides the dated table.
    custom = alc.antigravity_context_sample(
        {"id": actor, "provider": "antigravity/gemini-4-neon"},
        paseo,
        provider_models=[{"id": "gemini-4-neon", "contextWindow": 1_048_576}],
    )
    assert custom["ceiling"] == 1_048_576 and custom["tokens"] == 100_000

    # Provider model entry without contextWindow falls back to the dated table.
    no_win = alc.antigravity_context_sample(
        {"id": actor, "provider": "antigravity/gemini-4-carbon"},
        paseo,
        provider_models=[{"id": "gemini-4-carbon", "thinkingOptionIds": ["low", "medium", "high"]}],
    )
    assert no_win["ceiling"] == 512_000

    # Unknown explicit Antigravity model ID is unknown (None), never guessed.
    unknown = alc.antigravity_context_sample(
        {"id": actor, "provider": "antigravity/future-unlisted-model"}, paseo,
    )
    assert unknown["status"] == "ok" and unknown["tokens"] == 100_000 and unknown["ceiling"] is None
