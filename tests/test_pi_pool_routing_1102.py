"""Regression tests for Issue #1102: Pi pool prefix resolution, explicit --provider pi handoffs,
per-role open-weights Pi pool routing (`techno-euphora-lead`), and --role space error."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
sys.path.insert(0, str(ROOT / "tests"))

import ade_self_session as ss  # noqa: E402
import pi_defaults as defaults  # noqa: E402
import route_agent as r  # noqa: E402
from test_self_session import (  # noqa: E402
    PRED,
    run_args,
    setup as self_session_setup,  # noqa: F401
)


@pytest.fixture
def shipped_policy(tmp_path):
    """Exercise current policy even after another test module reloads the legacy fixture."""
    previous = r.POLICY
    shipped, _ = r.load_effective_policy(root=ROOT, home=tmp_path, environ={})
    r.apply_policy(shipped)
    try:
        yield
    finally:
        r.apply_policy(previous)


def _reading(left: float) -> dict:
    return {"remaining": left, "age_s": 0, "windows": {"weekly": left}}


def _account_quota(provider, *rows):
    return r._providers_from_available([
        {"provider": provider, "account": account, "headroom_percent": left,
         "floor_percent": floor[0] if floor else 20, "usable_now": True,
         "binding_window": "weekly", "age_seconds": 0}
        for account, left, *floor in rows
    ], 0)


@pytest.fixture
def bound_routing(shipped_policy, monkeypatch, tmp_path):
    monkeypatch.delenv("PI_POOL_ACCEPTANCE", raising=False)
    monkeypatch.setattr(r, "AIUSE_CONFIG", tmp_path / "no-config.toml")
    monkeypatch.setenv("ADE_PI_DEFAULTS_BLOCKS", str(tmp_path / "blocks.json"))
    monkeypatch.setattr(r, "paseo_providers", lambda: {"pi"})
    monkeypatch.setattr(r, "kind_rows", lambda *_: [])
    return {"scope_repo": "techno-euphora", "role": "techno-euphora-lead"}


@pytest.mark.parametrize(("rows", "provider", "left"), [
    ((("dclark-us", 80), ("t-e", 84)), "clinepass-t-e", 84),
    ((("dclark-us", 39), ("t-e", 84)), "clinepass-t-e", 84),
    ((("dclark-us", 90, 95), ("t-e", 84)), "clinepass-t-e", 84),
    ((("unmapped", 99), ("dclark-us", 80)), "clinepass-dclark-us", 80),
    ((("primary", 90), ("t-e", 84)), "clinepass", 90),
])
def test_clinepass_plan_binds_the_best_account_above_its_floors(bound_routing, rows, provider, left):
    quota = _account_quota("clinepass", *rows)
    [(_, choice)] = r.plan(["judgment"], quota=quota, account_pool="clinepass", **bound_routing)
    assert choice is not None
    assert choice.model == f"{provider}/cline-pass/kimi-k3.1-pro"
    assert choice.remaining == left


@pytest.mark.parametrize("quota", [
    {"clinepass": _reading(99)},
    _account_quota("clinepass", ("unmapped", 99)),
    _account_quota("clinepass", ("t-e", 39)),
])
def test_clinepass_plan_reports_missing_account_binding(bound_routing, quota):
    assert r.plan(["judgment"], quota=quota, account_pool="clinepass", **bound_routing) == [("judgment", None)]
    assert any(note.startswith("clinepass: no bindable Pi account")
               for note in r.barred_notes("judgment", quota, **bound_routing))


def test_configured_clinepass_model_has_no_unbound_fallback(bound_routing):
    assert r.suggest_model(r.BY_NAME["clinepass"], "judgment", _reading(95)) == ""


def test_non_primary_label_cannot_bind_the_generic_provider(bound_routing, monkeypatch):
    providers = r.POLICY["routing"]["account_providers"]["clinepass"]
    monkeypatch.setitem(providers, "t-e", "clinepass")
    quota = _account_quota("clinepass", ("t-e", 95))
    assert r.route("judgment", quota=quota, account_pool="clinepass", **bound_routing) is None


def test_account_requiring_operator_approval_cannot_bind(bound_routing):
    quota = r._providers_from_available([
        {"provider": "clinepass", "account": "t-e", "headroom_percent": 99,
         "usable_now": True, "requires_operator_approval": True, "age_seconds": 0}
    ], 0)
    assert r.route("judgment", quota=quota, account_pool="clinepass", **bound_routing) is None


def test_account_labeled_exclusion_closes_the_entire_go_pool(bound_routing):
    quota = {}
    r._apply_excluded(quota, [
        {"provider": "opencode-go", "account": account, "reason": "operator: hold"}
        for account in ("dclark", "djbclark")
    ])
    assert quota["opencode-go"]["excluded"] is True
    assert quota["opencode-go"]["remaining"] == 0
    chain = r.substrate_chain(quota, accounts=[{
        "provider": "opencode-go", "windows": [{"remaining_percent": 85, "window_minutes": 43200}],
    }], file_age=0, disabled=set())
    go = next(entry for entry in chain if entry["pool"] == "opencode-go")
    assert (go["role"], go["usable"], go["remaining"]) == ("exhausted", False, 0)


@pytest.mark.parametrize(("cap", "expected"), [(5, None), (60, 60)])
def test_paseo_cap_tightens_go_even_when_another_aiuse_account_is_lower(bound_routing, cap, expected):
    quota = _account_quota("opencode-go", ("dclark", 85), ("djbclark", 41))
    r._fold_paseo(quota, {"opencode-go": _reading(cap)})
    choice = r.route("code", quota=quota, account_pool="go", **bound_routing)
    assert (choice.remaining if choice else None) == expected
    if choice is not None:
        assert choice.model == "opencode-go-dclark/glm-5.3-flash"


def test_unattributed_usage_cap_and_unknown_window_are_applied_to_pi_accounts(bound_routing, monkeypatch):
    monkeypatch.setattr(r, "_providers_from_accounts", lambda *_: {"opencode-go": _reading(5)})
    rows = [
        {"provider": "opencode-go", "account": "dclark", "headroom_percent": 85, "age_seconds": 0},
        {"provider": "other", "headroom_percent": 85, "windows": [{}], "age_seconds": 0},
    ]
    assert r.route("code", quota=r._providers_from_available(rows, 0), account_pool="go", **bound_routing) is None
    rows[1] = {"provider": "opencode-go", "error": "collector unavailable"}
    assert r.route("code", quota=r._providers_from_available(rows, 0), account_pool="go", **bound_routing) is None


def test_reservations_debit_go_and_its_alias_once(bound_routing):
    quota = _account_quota("opencode-go", ("dclark", 65), ("djbclark", 45))
    quota["go"] = dict(quota["opencode-go"])
    debited = r.subtract_reservations(quota, [{"pool": "opencode-go", "estimate_pct": 20}])
    for key in ("go", "opencode-go"):
        reading = debited[key]["pi_account_readings"]["dclark"]
        assert reading["remaining"] == reading["windows"]["weekly"] == 45
        assert quota[key]["pi_account_readings"]["dclark"]["remaining"] == 65
    choice = r.route("code", quota=debited, account_pool="go", **bound_routing)
    assert choice is not None and choice.remaining == 45


def test_clinepass_wave_debit_blocks_the_next_slice_below_the_floor(bound_routing, monkeypatch):
    monkeypatch.setattr(r, "configured_everyday_estimate", lambda *_: 30)
    quota = _account_quota("clinepass", ("t-e", 45))
    args = {"quota": quota, "account_pool": "clinepass", **bound_routing}
    (_, first), (_, second) = r.plan(["judgment", "judgment"], **args)
    assert first is not None and first.remaining == 45
    assert second is None


def test_pi_auto_checks_the_bound_account_in_the_catalog(bound_routing):
    quota = _account_quota("clinepass", ("dclark-us", 80), ("t-e", 84))
    primary = "clinepass/cline-pass/kimi-k3.1-pro"
    named = "clinepass-dclark-us/cline-pass/kimi-k3.1-pro"
    assert defaults.choose("judgment", [primary], quota=quota, **bound_routing)["service"] is None
    assert defaults.choose("judgment", [primary, named], quota=quota, **bound_routing)["model_id"] == named


# --- Bug 1: Pi provider prefix resolution & unmeasured Pi models never hit generic `pi` (0.0%) ---

@pytest.mark.parametrize(
    "model, expected_map, expected_service",
    [
        ("clinepass-t-e/cline-pass/deepseek-v4.1-flash-1017", ("clinepass", None), "clinepass"),
        ("clinepass/cline-pass/deepseek-v4.1-flash", ("clinepass", None), "clinepass"),
        ("opencode-go-djbclark/deepseek-v4.1-flash", ("opencode-go", None), "opencode-go"),
        ("opencode-go-dclark/deepseek-v4.1-flash", ("opencode-go", None), "opencode-go"),
        ("opencode-go-t-e/deepseek-v4.1-flash", ("opencode-go", None), "opencode-go"),
        ("opencode-go/deepseek-v4.1-flash", ("opencode-go", None), "opencode-go"),
        ("xai-oauth/grok-4.7", ("grok", None), "grok"),
        ("venice/aion-labs-aion-3-0", ("venice", None), "venice"),
        ("cursor/composer-2.5", ("cursor", "third_party"), "cursor"),
        ("zai/glm-5.3-flash", ("zai", None), "zai"),
        ("ade/auto", None, ""),
        ("unknown-ext/some-model", None, ""),
    ],
)
def test_bug1_pi_model_prefix_resolves_real_pool_never_generic_pi(model, expected_map, expected_service):
    assert r.map_agent_to_provider("pi", model) == expected_map
    assert r.dispatch_service_name("pi", model) == expected_service


def test_bug1_check_pool_headroom_reads_real_clinepass_and_treats_unmeasured_pi_as_non_scarce(
    self_session_setup, monkeypatch
):
    service, _native, checkpoint = self_session_setup
    service.quota_checker = None
    fake_quota = {
        "pi": {"remaining": 0.0, "billing_kind": "payg_api", "absent_from_available": True},
        "clinepass": {"remaining": 47.0},
        "opencode-go": {"remaining": 62.0},
    }
    monkeypatch.setattr(r, "load_snapshot", lambda **_: (fake_quota, 5.0))

    cp_q = service.check_pool_headroom("pi", "clinepass-t-e/cline-pass/deepseek-v4.1-flash-1017", str(checkpoint.parent))
    assert cp_q is not None
    assert cp_q["pool"] == "clinepass"
    assert cp_q["remaining"] == 47.0
    assert cp_q["scarce"] is False

    go_q = service.check_pool_headroom("pi", "opencode-go-djbclark/deepseek-v4.1-flash", str(checkpoint.parent))
    assert go_q is not None
    assert go_q["pool"] == "opencode-go"
    assert go_q["remaining"] == 62.0
    assert go_q["scarce"] is False

    auto_q = service.check_pool_headroom("pi", "ade/auto", str(checkpoint.parent))
    assert auto_q is not None
    assert auto_q["remaining"] is None
    assert auto_q["scarce"] is False


# --- Bug 2: Explicit `--provider pi/<model>` cross-provider handoff takes first-real-turn plan ---

def test_bug2_explicit_pi_provider_handoff_from_claude_uses_first_real_turn(self_session_setup):
    service, native, checkpoint = self_session_setup
    service.planner = None
    # Predecessor is claude/opus; Pi in provider ls is available and modeless.
    native.providers = [
        {"provider": "claude", "status": "available", "enabled": True, "modes": "default, bypassPermissions"},
        {"provider": "pi", "status": "available", "enabled": True, "modes": ""},
    ]
    native.rows[PRED]["Provider"] = "claude"
    native.rows[PRED]["Model"] = "claude-opus-5-5"

    rec = service.handoff(
        checkpoint,
        quiesced=True,
        requested_provider="pi/opencode-go-djbclark/deepseek-v4.1-flash",
        requested_title="Dann 11",
    )
    assert rec["status"] == "awaiting-ack"
    assert rec["provider"] == "pi"
    assert rec["model"] == "opencode-go-djbclark/deepseek-v4.1-flash"
    assert rec["mode_plan"]["mechanism"] == "first-real-turn"
    assert rec["mode_plan"]["mode_id"] is None
    assert rec["requires_first_turn"] is True
    assert "pi/opencode-go-djbclark/deepseek-v4.1-flash" in run_args(native)

    # Restrictive explicit --mode on modeless Pi is still refused.
    with pytest.raises(ss.SessionError, match="supported unattended successor mode unavailable"):
        service.mode_plan(
            native.rows[PRED],
            requested="read-only",
            target_provider="pi",
            explicit_pi_model="opencode-go-djbclark/deepseek-v4.1-flash",
        )


def test_bug2_bare_pi_model_from_non_pi_predecessor_is_refused(self_session_setup):
    """Kills M4a: bare (non-namespaced) `--provider pi/<model>` from a non-Pi predecessor stays refused."""
    service, native, checkpoint = self_session_setup
    service.planner = None
    native.providers = [
        {"provider": "claude", "status": "available", "enabled": True, "modes": "default, bypassPermissions"},
        {"provider": "pi", "status": "available", "enabled": True, "modes": ""},
    ]
    native.rows[PRED]["Provider"] = "claude"
    native.rows[PRED]["Model"] = "claude-opus-5-5"
    with pytest.raises(ss.SessionError, match="supported unattended successor mode unavailable"):
        service.handoff(
            checkpoint,
            quiesced=True,
            requested_provider="pi/deepseek-flash",
        )


def test_bug1_check_pool_headroom_treats_generic_pi_service_as_unmeasured(self_session_setup, monkeypatch):
    """Kills M5: even if dispatch_service_name returns generic 'pi', headroom guard stays non-scarce."""
    service, _native, checkpoint = self_session_setup
    service.quota_checker = None
    fake_quota = {"pi": {"remaining": 0.0, "billing_kind": "payg_api", "absent_from_available": True}}
    monkeypatch.setattr(r, "load_snapshot", lambda **_: (fake_quota, 5.0))
    monkeypatch.setattr(r, "dispatch_service_name", lambda *_: "pi")
    res = service.check_pool_headroom("pi", "custom/model", str(checkpoint.parent))
    assert res is not None
    assert res["remaining"] is None
    assert res["scarce"] is False


def test_bug2_explicit_pi_ade_auto_from_claude_uses_first_real_turn(self_session_setup):
    service, native, checkpoint = self_session_setup
    native.providers = [
        {"provider": "claude", "status": "available", "enabled": True, "modes": "default, bypassPermissions"},
        {"provider": "pi", "status": "available", "enabled": True, "modes": []},
    ]
    native.rows[PRED]["Provider"] = "claude"
    native.rows[PRED]["Model"] = "claude-opus-5-5"

    rec = service.handoff(
        checkpoint,
        quiesced=True,
        requested_provider="pi/ade/auto",
    )
    assert rec["provider"] == "pi"
    assert rec["model"] == "ade/auto"
    assert rec["requires_first_turn"] is True


# --- Bug 3 & per-role policy: `go` and `clinepass` scoped strictly to `techno-euphora-lead` ---

def test_bug3_per_role_acceptance_and_open_weights_constraint(shipped_policy, monkeypatch, tmp_path):
    monkeypatch.delenv("PI_POOL_ACCEPTANCE", raising=False)
    monkeypatch.setattr(r, "AIUSE_CONFIG", tmp_path / "no-config.toml")
    monkeypatch.setenv("ADE_PI_DEFAULTS_BLOCKS", str(tmp_path / "blocks.json"))
    monkeypatch.setattr(r, "paseo_providers", lambda: {"pi", "claude", "codex", "cursor"})
    monkeypatch.setattr(r, "kind_rows", lambda *_: [])

    quota = {
        "claude": _reading(95),
        "codex": _reading(95),
        "cursor": _reading(95),
        "zai": _reading(95),
        **_account_quota("opencode-go", ("dclark", 85)),
        **_account_quota("clinepass", ("dclark-us", 75)),
    }

    # Default (non-Dann) caller: go and clinepass are BOTH unaccepted, even inside techno-euphora!
    assert "go" in r.pi_unaccepted_services()
    assert "clinepass" in r.pi_unaccepted_services()
    c_default = r.route("code", quota=quota, scope_repo="techno-euphora")
    assert c_default is not None and c_default.service.name not in ("go", "clinepass")

    # Non-techno-euphora repo: even techno-euphora-lead cannot use repo-scoped go/clinepass outside techno-euphora.
    assert r.route("code", quota=quota, scope_repo="djbclark-ade", role="techno-euphora-lead") is None

    # techno-euphora-lead inside techno-euphora: go and clinepass ARE accepted, AND all closed-weights pools are barred!
    assert "go" not in r.pi_unaccepted_services(role="techno-euphora-lead")
    assert "clinepass" not in r.pi_unaccepted_services(role="techno-euphora-lead")
    c_role = r.route("code", quota=quota, scope_repo="techno-euphora", role="techno-euphora-lead")
    assert c_role is not None and c_role.service.name == "go"
    assert c_role.service.acp_agent == "pi"
    assert c_role.model == "opencode-go-dclark/glm-5.3-flash"
    assert any("claude: outside role techno-euphora-lead" in b for b in c_role.barred)

    # Operator ruling 2026-11-30 (/steps 2/4), refreshed 2026-12-06: judgment routes to go (r38) -> clinepass (r40)
    # for techno-euphora-lead, while non-role judgment callers remain barred and outside quality_max_rank_gap.
    c_judg = r.route("judgment", quota=quota, scope_repo="techno-euphora", role="techno-euphora-lead")
    assert c_judg is not None and c_judg.service.name == "go"
    assert c_judg.model == "opencode-go-dclark/kimi-k3.1-pro"
    c_judg_fb = r.route("judgment", quota=quota, exclude={"go"}, scope_repo="techno-euphora", role="techno-euphora-lead")
    assert c_judg_fb is not None and c_judg_fb.service.name == "clinepass"
    assert c_judg_fb.model == "clinepass-dclark-us/cline-pass/kimi-k3.1-pro"
    only_open_quota = {**quota, "claude": _reading(0), "codex": _reading(0), "antigravity-neon": _reading(0), "antigravity-carbon": _reading(0)}
    assert r.route("judgment", quota=only_open_quota, scope_repo="techno-euphora") is None
    # Non-vacuous check (PR #1107 LOW-1, kills M1): even if go/clinepass are globally accepted AND every
    # judgment_tier anchor is excluded, a non-role judgment caller still cannot reach go/clinepass.
    open_acc = tmp_path / "open-acc.toml"
    open_acc.write_text('[pools.go]\naccepted = true\n[pools.clinepass]\naccepted = true\n', encoding="utf-8")
    monkeypatch.setenv("PI_POOL_ACCEPTANCE", str(open_acc))
    judg_anchors = {s.name for s in r.SERVICES if s.judgment_tier}
    assert r.route("bulk", quota=quota, scope_repo="techno-euphora") is not None  # control: acceptance is open
    assert r.route("judgment", quota=quota, exclude=judg_anchors, scope_repo="techno-euphora") is None
    monkeypatch.delenv("PI_POOL_ACCEPTANCE", raising=False)
    # frontier still strictly requires judgment_tier (never bypassed by role_allowed).
    assert r.route("frontier", quota=quota, scope_repo="techno-euphora", role="techno-euphora-lead") is None

    # Excluding `go` fails over cleanly to `clinepass`, never to `claude` or `codex`!
    c_fallback = r.route("bulk", quota=quota, exclude={"go"}, scope_repo="techno-euphora", role="techno-euphora-lead")
    assert c_fallback is not None and c_fallback.service.name == "clinepass"

    # When both open-weights pools are below their 40% floor, techno-euphora-lead gets None (NEVER closed weights!).
    low_open = {**quota, **_account_quota("opencode-go", ("dclark", 20)),
                **_account_quota("clinepass", ("dclark-us", 20))}
    assert r.route("code", quota=low_open, scope_repo="techno-euphora", role="techno-euphora-lead") is None

    # pi_defaults.choose honours --role too!
    models = ["opencode-go-dclark/hy4-flash", "clinepass-dclark-us/cline-pass/mimo-v2.6-flash", "cursor/composer-2.5", "zai/glm-5.3-flash"]
    pick_default = defaults.choose("bulk", models, quota=quota, scope_repo="techno-euphora")
    assert pick_default["service"] not in ("go", "clinepass")
    pick_dann = defaults.choose("bulk", models, quota=quota, scope_repo="techno-euphora", role="techno-euphora-lead")
    assert pick_dann["service"] == "go" and pick_dann["model_id"] == "opencode-go-dclark/hy4-flash"


def test_bug3_auto_route_scarce_never_moves_techno_euphora_lead_to_closed_weights(self_session_setup, monkeypatch):
    service, native, checkpoint = self_session_setup
    service.planner = None
    monkeypatch.delenv("PI_POOL_ACCEPTANCE", raising=False)
    native.providers = [
        {"provider": "claude", "status": "available", "enabled": True, "modes": "default, bypassPermissions"},
        {"provider": "pi", "status": "available", "enabled": True, "modes": ""},
    ]
    native.rows[PRED]["Provider"] = "pi"
    native.rows[PRED]["Model"] = "opencode-go-djbclark/deepseek-v4.1-flash"
    native.rows[PRED]["AvailableModes"] = []
    native.rows[PRED]["Labels"] = {"ade.role": "techno-euphora-lead"}
    service.quota_checker = lambda *_: {"pool": "opencode-go", "remaining": 5.0, "floor": 40.0, "scarce": True, "window": None}

    # Even if a mocked router returns claude/opus, auto_route_scarce rejects closed weights and refuses loudly!
    seen_argv: list[list[str]] = []

    def fake_plan(argv, kwargs):
        seen_argv.append(list(argv))
        payload = {
            "stale": False,
            "slices": [{"kind": "judgment", "service": "claude", "agent": "claude", "model": "claude-opus-5-5", "remaining": 90.0}],
        }
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(payload), stderr="")

    native.route_plan_fn = fake_plan
    with pytest.raises(ss.SessionError, match="role techno-euphora-lead pool policy enforced"):
        service.handoff(checkpoint, quiesced=True)
    # Verify --role techno-euphora-lead AND both --exclude go and --exclude opencode-go were passed!
    assert any("--role" in a and "techno-euphora-lead" in a for a in seen_argv)
    assert any("--exclude" in a and "go" in a and "opencode-go" in a for a in seen_argv)


def test_codex_p2_retry_and_creation_refused_preserve_requested_role(self_session_setup, monkeypatch):
    """Codex P2: retry() and creation-refused replacement preserve --role when predecessor lacks ade.role."""
    service, native, checkpoint = self_session_setup
    service.planner = None
    native.providers = [
        {"provider": "claude", "status": "available", "enabled": True, "modes": "default, bypassPermissions"},
        {"provider": "pi", "status": "available", "enabled": True, "modes": ""},
    ]
    native.rows[PRED]["Provider"] = "pi"
    native.rows[PRED]["Model"] = "opencode-go-djbclark/deepseek-v4.1-flash"
    native.rows[PRED]["AvailableModes"] = []
    native.rows[PRED]["Labels"] = {}  # predecessor does NOT carry ade.role

    routed_calls: list[tuple[str, list[str], str | None]] = []

    def fake_route_successor(route_kind, excluded, cwd, *, role=None):
        routed_calls.append((route_kind, list(excluded), role))
        if "go" in excluded:
            return {"service": "clinepass", "model": "clinepass/cline-pass/deepseek-v4.1-flash"}
        return {"service": "go", "model": "opencode-go/deepseek-v4.1-flash"}

    monkeypatch.setattr(service, "route_successor", fake_route_successor)

    # 1. Routed handoff -> first-turn-failed -> retry() without requested_role must preserve role.
    rec1 = service.handoff(
        checkpoint,
        quiesced=True,
        route_kind="code",
        requested_role="techno-euphora-lead",
    )
    assert routed_calls[-1] == ("code", [], "techno-euphora-lead")
    rec_path = Path(rec1["record"])
    rec1["status"] = "first-turn-failed"
    rec1["first_turn_failure"] = "provider error"
    service.save(rec_path, rec1)
    native.rows[rec1["successor"]]["Status"] = "idle"
    native.rows[rec1["successor"]]["PendingPermissions"] = []

    rec2 = service.retry(rec_path)
    assert routed_calls[-1] == ("code", ["go"], "techno-euphora-lead")
    assert rec2["identity"]["labels"]["ade.role"] == "techno-euphora-lead"


def test_codex_p2_creation_refused_replacement_preserves_requested_role(self_session_setup, monkeypatch):
    """Codex P2: replacing a creation-refused routed handoff preserves requested_role."""
    service, native, checkpoint = self_session_setup
    service.planner = None
    native.providers = [
        {"provider": "claude", "status": "available", "enabled": True, "modes": "default, bypassPermissions"},
        {"provider": "pi", "status": "available", "enabled": True, "modes": ""},
    ]
    native.rows[PRED]["Provider"] = "pi"
    native.rows[PRED]["Model"] = "opencode-go-djbclark/deepseek-v4.1-flash"
    native.rows[PRED]["AvailableModes"] = []
    native.rows[PRED]["Labels"] = {}  # predecessor does NOT carry ade.role

    routed_calls: list[tuple[str, list[str], str | None]] = []

    def fake_route_successor(route_kind, excluded, cwd, *, role=None):
        routed_calls.append((route_kind, list(excluded), role))
        return {"service": "go", "model": "opencode-go/deepseek-v4.1-flash"}

    monkeypatch.setattr(service, "route_successor", fake_route_successor)
    native.run_result = (1, "", json.dumps({"error": {"code": "INVALID_THINKING_OPTION", "message": "bad"}}))
    refused = service.handoff(
        checkpoint,
        quiesced=True,
        route_kind="code",
        requested_role="techno-euphora-lead",
    )
    assert refused["status"] == "creation-refused"
    assert routed_calls[-1] == ("code", [], "techno-euphora-lead")

    native.run_result = None
    native.labelled = []
    routed_calls.clear()
    replaced = service.handoff(checkpoint, quiesced=True, route_kind="code")
    assert replaced["status"] == "awaiting-ack"
    assert routed_calls[-1] == ("code", [], "techno-euphora-lead")
    assert replaced["identity"]["labels"]["ade.role"] == "techno-euphora-lead"


def test_malformed_role_policy_and_accepted_for_roles_fail_closed(tmp_path):
    bad_roles = tmp_path / "bad_roles.toml"
    bad_roles.write_text('[pools.go]\naccepted = false\naccepted_for_roles = "techno-euphora-lead"\n')
    with pytest.raises(ValueError, match="accepted_for_roles"):
        r.load_pi_acceptance(bad_roles)
    assert "go" in r.pi_unaccepted_services(bad_roles, role="techno-euphora-lead")

    bad_policy = tmp_path / "bad_policy.toml"
    bad_policy.write_text('[roles.techno-euphora-lead]\nallowed_pools = []\n')
    with pytest.raises(ValueError, match="allowed_pools"):
        r.load_pi_role_policies(bad_policy)
    assert r.role_allowed_pools("techno-euphora-lead", bad_policy) == set()

    # N1: open_weights_only = true rejects closed-weights pools and fails closed to set().
    closed_in_open = tmp_path / "closed_in_open.toml"
    closed_in_open.write_text('[roles.techno-euphora-lead]\nallowed_pools = ["go", "claude"]\nopen_weights_only = true\n')
    with pytest.raises(ValueError, match="non-open-weights"):
        r.load_pi_role_policies(closed_in_open)
    assert r.role_allowed_pools("techno-euphora-lead", closed_in_open) == set()

    # N2: role granted in accepted_for_roles without a matching [roles.<role>] table fails closed (set()).
    missing_role_row = tmp_path / "missing_role_row.toml"
    missing_role_row.write_text('[pools.go]\naccepted = false\naccepted_for_roles = ["techno-euphora-lead"]\n')
    assert r.role_allowed_pools("techno-euphora-lead", missing_role_row) == set()
    # Unrelated role with no grant and no policy row remains unconstrained (None).
    assert r.role_allowed_pools("unconfigured-role", missing_role_row) is None


def test_role_ident_names_spaces_and_docs_pi_defaults_documents_mapping():
    with pytest.raises(ss.SessionError, match="spaces are not allowed"):
        ss.role_ident("techno-euphora lead")
    assert ss.role_ident("techno-euphora-lead") == "techno-euphora-lead"

    doc = (ROOT / "docs" / "pi-defaults.md").read_text(encoding="utf-8")
    assert "Section E" in doc or "## E." in doc
    assert "--no-extensions" in doc
    assert "xai-oauth/grok-4.7" in doc
    assert "accepted_for_roles" in doc
    assert "techno-euphora-lead" in doc
