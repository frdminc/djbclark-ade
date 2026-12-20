"""Pi defaults use existing quality/quota policy, not a second ranking engine."""
import io
import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import pi_defaults as defaults
import route_agent as router


MODELS = ["zai/glm-5.3-flash", "cursor/composer-2.5"]


def reading(left):
    return {"remaining": left, "age_s": 0, "windows": {"weekly": left}}


@pytest.fixture(autouse=True)
def isolate(monkeypatch, tmp_path):
    monkeypatch.setenv("ADE_PI_DEFAULTS_BLOCKS", str(tmp_path / "blocks.json"))
    monkeypatch.setattr(router, "AIUSE_CONFIG", tmp_path / "no-config.toml")
    monkeypatch.setattr(router, "paseo_providers", lambda: {"pi", "claude", "codex", "cursor"})
    monkeypatch.setattr(router, "kind_rows", lambda *_: [])


def select(quota, **kwargs):
    return defaults.choose("research", MODELS, quota=quota, age=0, **kwargs)


def test_capacity_changes_the_choice_without_changing_profiles():
    assert select({"cursor": reading(81), "zai": reading(19)})["model_id"] == "cursor/composer-2.5"
    result = select({"cursor": reading(2), "zai": reading(80)})
    assert (result["provider"], result["model"], result["thinking"]) == ("zai", "glm-5.3-flash", "high")


def test_native_tool_requirement_excludes_the_cursor_inner_loop():
    result = select({"cursor": reading(90), "zai": reading(80)}, native_tools=True)
    assert result["service"] == "zai"


def test_disabled_pi_transport_is_not_a_qualified_default(monkeypatch):
    monkeypatch.setattr(router, "paseo_providers", lambda: {"claude", "cursor"})
    assert select({"cursor": reading(90), "zai": reading(80)})["service"] is None


def test_missing_or_explicitly_excluded_model_cannot_be_selected():
    quota = {"cursor": reading(95), "zai": reading(80)}
    assert defaults.choose("research", [MODELS[0]], quota=quota)["service"] == "zai"
    assert select(quota, excluded={"cursor"})["service"] == "zai"
    assert defaults.choose("research", [], quota=quota)["service"] is None


@pytest.mark.parametrize("info", [
    {"remaining": 80},
    {"remaining": 80, "age_s": router.STALE_SOFT + 1},
    {"remaining": None, "age_s": 0},
    {"remaining": True, "age_s": 0},
    {"remaining": 80, "age_s": 0, "requires_operator_approval": True},
    {"remaining": 80, "age_s": 0, "windows": {"weekly": None}},
    reading(0), reading(5),
])
def test_unmeasured_stale_reserved_or_exhausted_capacity_fails_closed(info):
    assert defaults.choose("research", MODELS, quota={"cursor": info, "zai": info})["service"] is None


def test_quality_and_judgment_gates_are_not_bypassed_for_pi():
    quota = {"cursor": reading(100), "zai": reading(100), "claude": reading(100)}
    assert defaults.choose("judgment", MODELS, quota=quota)["service"] is None
    assert router.route("judgment", quota=quota, role="keeper").service.name == "claude"
    # Non-keeper judgment stays blocked from bidding Opus on the keeper-reserved Claude pool (#1209).
    assert router.route("judgment", quota=quota) is None
    # clinepass is a Pi routing service for manual use; the retired transports are not.
    assert all(s.name not in {"omp", "opencode-go", "opencode-zen-free"}
               for s in router.SERVICES if s.acp_agent == "pi")


def test_mechanical_effort_differs_from_substantive_native_work():
    out = defaults.choose("mechanical", MODELS, quota={"zai": reading(90)}, native_tools=True)
    assert out["thinking"] == "low"


def test_physical_pools_remain_distinct():
    assert router.map_agent_to_provider("pi", "openai/gpt-6.1-sol") == ("pi", "codex_api")
    assert router.map_agent_to_provider("codex", "gpt-6.1-sol") == ("codex", "default")
    assert router.map_agent_to_provider("codex", "gpt-6-luna") == ("codex", "default")
    assert router.map_agent_to_provider("pi", MODELS[0]) == ("zai", None)
    # Composer uses the explicit included family retained in routing policy;
    # provider-only or Grok Bot quota must never stand in for this family.
    assert router.map_agent_to_provider("pi", MODELS[1]) == ("cursor", "third_party")
    assert router.pool_service(*router.map_agent_to_provider("pi", MODELS[1])) == "cursor"
    assert router.map_agent_to_provider("pi", "anthropic/claude-sonnet-5-5") == ("omp", "claude")
    assert router.pool_service(*router.map_agent_to_provider("pi", "anthropic/claude-sonnet-5-5")) == "anthropic"
    assert router.dispatch_service_name("pi", "anthropic/claude-sonnet-5-5") == "anthropic"
    assert router.shared_pool_peers({"anthropic:claude_api"}, strict=True) == {"anthropic"}
    assert router.pool_service("omp", None) is None
    assert router.pool_service("anthropic", None) is None
    assert router.pool_service("cursor", "grok_bot") is None
    assert router.map_agent_to_provider("pi", "ade/auto") is None


def test_pi_anthropic_pool_routes_accepted_kinds_with_native_tools_and_never_frontier():
    anth_models = [
        *MODELS,
        "anthropic/claude-opus-5-5",
        "anthropic/claude-sonnet-5-5",
        "anthropic/claude-haiku-5-5",
    ]
    quota = {"anthropic": reading(99), "cursor": reading(50), "zai": reading(50)}
    api = defaults.choose("api-only", anth_models, quota=quota, native_tools=True)
    assert (api["service"], api["model_id"], api["thinking"]) == ("anthropic", "anthropic/claude-sonnet-5-5", "high")
    judg = defaults.choose("judgment", anth_models, quota=quota, native_tools=True)
    assert (judg["service"], judg["model_id"], judg["thinking"]) == ("anthropic", "anthropic/claude-opus-5-5", "high")
    code = defaults.choose("code", anth_models, quota=quota, native_tools=True)
    assert (code["service"], code["model_id"], code["thinking"]) == ("anthropic", "anthropic/claude-sonnet-5-5", "high")
    bulk = defaults.choose("bulk", anth_models, quota={"anthropic": reading(99)}, native_tools=True)
    assert (bulk["service"], bulk["model_id"], bulk["thinking"]) == ("anthropic", "anthropic/claude-haiku-5-5", "low")
    assert defaults.choose("frontier", anth_models, quota=quota)["service"] is None


def test_confirmed_failure_latch_survives_fresh_positive_quota_until_cleared():
    quota = {"cursor": reading(90), "zai": reading(80)}
    defaults.update_block("cursor", "quota")
    assert select(quota)["service"] == "zai"
    assert "cursor-cloud" in router.operator_disabled()
    defaults.update_block("zai", "billing")
    assert select(quota)["service"] is None
    defaults.update_block("cursor", None)
    assert select(quota)["service"] == "cursor"
    assert router.pi_blocked_services() == {"zai"}
    p = router.pi_block_state_path()
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    data = json.loads(p.read_text())
    assert set(data["blocked"]["zai"]) == {"reason", "at"}


def test_damaged_block_state_holds_pi_and_is_not_overwritten():
    p = router.pi_block_state_path()
    p.write_text("damaged")
    assert select({"cursor": reading(90), "zai": reading(80)})["service"] is None
    with pytest.raises(ValueError):
        defaults.update_block("cursor", "quota")
    assert p.read_text() == "damaged"


def test_failure_mode_accepts_only_declared_pi_pools():
    with pytest.raises(ValueError):
        defaults.update_block("codex", "quota")
    assert not router.pi_block_state_path().exists()


def test_cli_selection_and_failure_operations_are_separate(monkeypatch, capsys):
    monkeypatch.setattr(router, "load_snapshot", lambda **_: ({"zai": reading(80)}, 0))
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(MODELS)))
    assert defaults.main(["--models-json", "-", "--native-tools", "--kind", "research"]) == 0
    assert json.loads(capsys.readouterr().out)["model_id"] == MODELS[0]
    assert defaults.main(["--block-service", "zai", "--reason", "billing"]) == 0
    assert json.loads(capsys.readouterr().out)["blocked"] is True
    assert defaults.main(["--clear-block", "zai"]) == 0
    assert json.loads(capsys.readouterr().out)["blocked"] is False


def test_latched_choice_can_check_another_sessions_failure_without_quota_probe(monkeypatch, capsys):
    def unexpected(**kwargs):
        raise AssertionError("latch checks must not refresh quotas")
    monkeypatch.setattr(router, "load_snapshot", unexpected)
    assert defaults.main(["--check-service", "cursor"]) == 0
    assert json.loads(capsys.readouterr().out)["blocked"] is False
    assert not router.pi_block_state_path().exists()
    defaults.update_block("cursor", "quota")
    assert defaults.main(["--check-service", "cursor"]) == 0
    assert json.loads(capsys.readouterr().out)["blocked"] is True


def test_invalid_model_input_has_fixed_nonsecret_diagnostic(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO('"DO_NOT_ECHO_THIS"'))
    assert defaults.main(["--models-json", "-"]) == 2
    out = capsys.readouterr().out
    assert "DO_NOT_ECHO_THIS" not in out
    assert json.loads(out)["service"] is None


def test_new_profile_does_not_change_hermes_models():
    assert not any(x["provider"] == "zai" for x in router.hermes_chain({"zai": reading(95)}))

@pytest.mark.parametrize("service,model,thinking", [
    ("zai", "zai/glm-5.3-flash --effort high", "high"),
    ("cursor", "cursor/composer-2.5", None),
])
def test_pi_dispatch_is_a_native_paseo_launch(service, model, thinking):
    import shlex
    choice = router.Choice(router.BY_NAME[service], 80, 1, model=model, kind="code")
    expected = ["paseo", "run", "--provider", "pi/" + model.split()[0]]
    if thinking:
        expected += ["--thinking", thinking]
    expected += ["--label", "ade.kind=code", "--no-wait"]
    assert shlex.split(choice.dispatch) == expected


def test_no_pi_pool_resolves_to_an_antigravity_model():
    """Operator 2026-11-21: antigravity work goes only through Paseo's native `antigravity` provider, never Pi."""
    models = [*MODELS, "antigravity/gemini-4-neon", "antigravity/gemini-4-carbon"]
    quota = {"cursor": reading(90), "zai": reading(80), "antigravity-neon": reading(99), "antigravity-carbon": reading(99)}
    for kind in router.KINDS:
        out = defaults.choose(kind, models, quota=quota, age=0)
        assert not str(out.get("model_id") or "").startswith("antigravity/"), (kind, out)
        assert out.get("service") not in {"antigravity-neon", "antigravity-carbon"}, (kind, out)
    for svc in router.SERVICES:
        if svc.acp_agent == "pi" and not router.is_never_routed(svc.name):
            for model in svc.models.values():
                assert not router.pi_excluded(model.split()[0]), (svc.name, model)      # the one case-insensitive check
    # the native provider rows are the antigravity pools
    assert {s.name for s in router.SERVICES if s.acp_agent == "antigravity"} == {"antigravity-neon", "antigravity-carbon"}


def test_pi_defaults_skips_a_pool_whose_model_is_antigravity_even_when_pi_lists_it(monkeypatch):
    """PR 881 r3 LOW-1: the defensive skip in choose() is exercised, not only the config side. Case does not matter (LOW-2)."""
    zai = next(s for s in router.SERVICES if s.name == "zai")
    for spelled in ("antigravity/gemini-4-neon", "Antigravity/gemini-4-neon"):
        monkeypatch.setitem(zai.models, "research", spelled)
        quota = {"cursor": reading(10), "zai": reading(90)}
        out = defaults.choose("research", [*MODELS, spelled], quota=quota, age=0)
        assert out.get("service") != "zai", out
        assert not str(out.get("model_id") or "").lower().startswith("antigravity/"), out


def test_excluded_namespaces_match_case_insensitively():
    assert router.pi_excluded("antigravity/gemini-4-neon")
    assert router.pi_excluded("Antigravity/x") and router.pi_excluded("ANTIGRAVITY/x --effort high")
    assert not router.pi_excluded("cursor/composer-2.5") and not router.pi_excluded("antigravity-like/x")
    assert router._routable_pi_models(["Antigravity/x", "zai/glm-5.3-flash"]) == ["zai/glm-5.3-flash"]


def test_virtual_model_extension():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required for the Pi extension tests")
    script = Path(__file__).with_name("pi_dynamic_extension.mjs")
    result = subprocess.run([node, "--test", str(script)], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr


ANTHROPIC_MODEL = "anthropic/claude-opus-5-5"
SPEND_CAP = (
    '400 {"type":"error","error":{"type":"invalid_request_error","message":'
    '"You have reached your specified API usage limits. You will regain access on 2027-01-01 at 00:00 UTC."},'
    '"request_id":"redacted"} (stopReason=error, model=anthropic/claude-opus-5-5)'
)


@pytest.mark.parametrize(("raw", "reason"), [
    (SPEND_CAP, "billing"),
    ('402 {"error":{"type":"billing_error","message":"Out of credits"}}', "billing"),
    ('429 {"error":{"type":"insufficient_quota","message":"Your weekly limit has been reached"}}', "quota"),
    ({"status": 402, "error": {"type": "billing_error", "message": "Out of credits"}}, None),
    ('400 {"error":{"type":"invalid_request_error","message":"Invalid tool name: out of credits"}}', None),
    ('400 {"error":{"type":"invalid_request_error","message":"Invalid schema key: daily limit exceeded"}}', None),
    ('429 {"error":{"type":"insufficient_quota","message":"You exceeded your current quota"}}', "quota"),
    ("429", None),
    ("quota exhausted", None),
    ('429 {"error":{"type":"rate_limit_error","message":"Too many requests, try again"}}', None),
    ('401 {"error":{"type":"authentication_error","message":"quota exhausted"}}', None),
    ('400 {"error":{"type":"authentication_error","message":"quota exhausted"}}', None),
    ('504 {"error":{"type":"billing_error","message":"out of credits"}}', None),
    ("transport timed out", None),
    ("Tool result: " + SPEND_CAP, None),
    (SPEND_CAP.replace("model=anthropic/", "model=other/"), None),
])
def test_classify_worker_cap(raw, reason):
    assert defaults.classify_cap(raw, ANTHROPIC_MODEL) == reason


@pytest.mark.parametrize(("overrides", "rc", "outcome"), [
    ({}, 0, "would_latch"),
    ({"provider": "claude"}, 0, "not_pi"),
    ({"model": "unmapped/example"}, 3, "unknown"),
    ({"model": "ade/auto"}, 3, "unknown"),
    ({"model": "clinepass-t-e/example",
      "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}'}, 3, "unknown"),
    ({"model": "opencode-go-dclark/example",
      "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}'}, 3, "unknown"),
    ({"lastError": None, "tool_output": SPEND_CAP}, 3, "unknown"),
    ({"lastError": "429", "prompt": SPEND_CAP}, 0, "no_cap"),
    ({"id": "different"}, 3, "unknown"),
    ({"status": "idle"}, 0, "no_cap"),
])
def test_latch_cli(monkeypatch, capsys, tmp_path, overrides, rc, outcome):
    snapshot = {"id": "worker", "provider": "pi", "status": "error",
                "model": ANTHROPIC_MODEL, "lastError": SPEND_CAP, **overrides}

    class Client:
        def __init__(self, *, timeout):
            assert timeout > 0

        def inspect_agent(self, agent_id, *, cli_shape):
            assert agent_id == "worker"
            assert cli_shape is False
            return snapshot

    monkeypatch.setattr(defaults, "PaseoClient", Client)
    flags = ["--dry-run"] if not overrides else []
    assert defaults.main(["--latch-from-agent", "worker", *flags]) == rc
    result = json.loads(capsys.readouterr().out)
    assert result["outcome"] == outcome
    if outcome == "would_latch":
        assert (result["service"], result["reason"]) == ("anthropic", "billing")
    assert not list(tmp_path.iterdir())


def test_latch_preserves_first_record_and_timestamp():
    defaults.update_block("anthropic", "billing")
    path = router.pi_block_state_path()
    before = path.read_bytes()
    defaults.update_block("anthropic", "quota")
    assert path.read_bytes() == before
    assert router.pi_blocked_services() == {"anthropic"}


def _cap_snapshot(model):
    return {"id": "worker", "provider": "pi", "status": "error", "model": model,
            "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}'
                         f' (stopReason=error, model={model})'}


def test_bare_pi_account_maps_only_when_configured_as_primary():
    # config/ade.toml binds clinepass's primary to "clinepass" and gives go no primary.
    cline = defaults.latch_from_snapshot(_cap_snapshot("clinepass/example"), "worker", dry_run=True)
    assert (cline["outcome"], cline["service"]) == ("would_latch", "clinepass")

    bare_go = defaults.latch_from_snapshot(_cap_snapshot("opencode-go/example"), "worker", dry_run=True)
    assert bare_go == {"schema_version": 1, "outcome": "unknown"}
    assert not router.pi_block_state_path().exists()

    # Non-dry-run must also leave the block state untouched when no primary is configured.
    assert defaults.latch_from_snapshot(_cap_snapshot("opencode-go/example"), "worker", dry_run=False) == {
        "schema_version": 1, "outcome": "unknown",
    }
    assert not router.pi_block_state_path().exists()


@pytest.mark.parametrize(("service", "namespace", "providers", "expected"), [
    ("go", "opencode-go", {"primary": "opencode-go"}, ("would_latch", "go")),
    ("go", "OpenCode-Go", {"primary": "opencode-go"}, ("would_latch", "go")),
    ("go", "opencode-go", {"primary": "opencode-go-djbclark"}, ("unknown", None)),
    ("go", "opencode-go", {"djbclark": "opencode-go-djbclark"}, ("unknown", None)),
    ("clinepass", "clinepass", {"t-e": "clinepass-t-e"}, ("unknown", None)),
    ("clinepass", "clinepass", {"primary": "clinepass-alt"}, ("unknown", None)),
    ("clinepass", "clinepass", None, ("unknown", None)),
])
def test_bare_pi_account_primary_config_matrix(monkeypatch, service, namespace, providers, expected):
    routing = dict(router.POLICY.get("routing") or {})
    account_providers = dict(routing.get("account_providers") or {})
    if providers is None:
        account_providers.pop(service, None)
    else:
        account_providers[service] = providers
    routing["account_providers"] = account_providers
    monkeypatch.setitem(router.POLICY, "routing", routing)

    result = defaults.latch_from_snapshot(_cap_snapshot(f"{namespace}/example"), "worker", dry_run=True)
    assert (result["outcome"], result.get("service")) == expected
