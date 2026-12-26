"""Pi defaults use existing quality/quota policy, not a second ranking engine."""
from datetime import datetime, timedelta, timezone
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
    def offline(*_args, **_kwargs):
        raise defaults.ade_coord.CoordinationError("BROKER_UNAVAILABLE")

    monkeypatch.setattr(defaults.ade_coord, "call", offline)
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
        "anthropic/claude-sonnet-5-6",
        "anthropic/claude-haiku-5-5",
    ]
    quota = {"anthropic": reading(99), "cursor": reading(50), "zai": reading(50)}
    api = defaults.choose("api-only", anth_models, quota=quota, native_tools=True)
    assert (api["service"], api["model_id"], api["thinking"]) == ("anthropic", "anthropic/claude-sonnet-5-6", "high")
    judg = defaults.choose("judgment", anth_models, quota=quota, native_tools=True)
    assert (judg["service"], judg["model_id"], judg["thinking"]) == ("anthropic", "anthropic/claude-opus-5-5", "high")
    code = defaults.choose("code", anth_models, quota=quota, native_tools=True)
    assert (code["service"], code["model_id"], code["thinking"]) == ("anthropic", "anthropic/claude-sonnet-5-6", "high")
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

@pytest.mark.parametrize("service,model,thinking,dispatch_agent,expected_provider", [
    ("zai", "zai/glm-5.3-flash --effort high", "high", "", "pi/zai/glm-5.3-flash"),
    ("cursor", "cursor/composer-2.5", None, "pi", "pi/cursor/composer-2.5"),
    ("cursor", "composer-2.5", None, "", "cursor/composer-2.5"),
])
def test_pi_dispatch_is_a_native_paseo_launch(service, model, thinking, dispatch_agent, expected_provider):
    import shlex
    choice = router.Choice(router.BY_NAME[service], 80, 1, model=model, kind="code",
                           dispatch_agent=dispatch_agent)
    expected = ["paseo", "run", "--provider", expected_provider]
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
      "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}'}, 0, "latched"),
    ({"model": "opencode-go-dclark/example",
      "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}'}, 0, "latched"),
    ({"updatedAt": None, "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}'},
     0, "latched"),
    ({"lastError": SPEND_CAP.replace("2027-01-01", "2000-01-01")}, 0, "expired_cap"),
    ({"lastError": None, "tool_output": SPEND_CAP}, 3, "unknown"),
    ({"lastError": "429", "prompt": SPEND_CAP}, 0, "no_cap"),
    ({"id": "different"}, 3, "unknown"),
    ({"status": "idle"}, 0, "no_cap"),
])
def test_latch_cli(monkeypatch, capsys, tmp_path, overrides, rc, outcome):
    reset = datetime.now(timezone.utc) + timedelta(days=1)
    spend_cap = SPEND_CAP.replace("2027-01-01 at 00:00", f"{reset:%Y-%m-%d at %H:%M}")
    snapshot = {"id": "worker", "provider": "pi", "status": "error",
                "model": ANTHROPIC_MODEL, "lastError": spend_cap,
                "updatedAt": datetime.now(timezone.utc).isoformat(), **overrides}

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
    if outcome == "latched":
        assert defaults.router.pi_blocked_services() == {snapshot["model"].partition("/")[0]}
    else:
        assert not list(tmp_path.iterdir())


def test_latch_preserves_first_record_and_timestamp():
    defaults.update_block("anthropic", "billing")
    path = router.pi_block_state_path()
    before = path.read_bytes()
    defaults.update_block("anthropic", "quota")
    assert path.read_bytes() == before
    assert router.pi_blocked_services() == {"anthropic"}


@pytest.mark.parametrize(("namespace", "service"), [("clinepass", "clinepass"), ("opencode-go-dclark", "opencode-go-dclark")])
def test_primary_pi_account_maps_to_its_service(namespace, service):
    model = f"{namespace}/example"
    snapshot = {"id": "worker", "provider": "pi", "status": "error", "model": model,
                "updatedAt": datetime.now(timezone.utc).isoformat(),
                "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}'
                             f' (stopReason=error, model={model})'}
    result = defaults.latch_from_snapshot(snapshot, "worker", dry_run=True)
    assert (result["outcome"], result["service"]) == ("would_latch", service)


def test_snapshot_cap_expires_without_relatched_timestamp(monkeypatch, tmp_path):
    start = datetime.now(timezone.utc)
    policy = dict(router.POLICY["routing"], pi_last_error={"latch_ttl_seconds": 37})
    monkeypatch.setitem(router.POLICY, "routing", policy)

    class Clock(datetime):
        current = start

        @classmethod
        def now(cls, tz=None):
            return cls.current

    monkeypatch.setattr(defaults, "datetime", Clock)
    path = tmp_path / "blocks.json"
    monkeypatch.setenv("ADE_PI_DEFAULTS_BLOCKS", str(path))
    snapshot = {"id": "worker", "provider": "pi", "status": "idle", "model": "cursor/example",
                "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}',
                "updatedAt": start.isoformat()}
    call = defaults.latch_from_snapshot
    assert call(snapshot, "worker", dry_run=False, allow_idle=True)["outcome"] == "latched"
    saved = path.read_text()
    assert json.loads(saved)["blocked"]["cursor"]["until"] == (start + timedelta(seconds=37)).isoformat()

    Clock.current = start + timedelta(seconds=37)
    assert call(snapshot, "worker", dry_run=False, allow_idle=True)["outcome"] == "expired_cap"
    assert path.read_text() == saved
    path.unlink()
    assert call(snapshot, "worker", dry_run=False, allow_idle=True)["outcome"] == "expired_cap"
    assert not path.exists()
    snapshot["updatedAt"] = Clock.current.isoformat()
    assert call(snapshot, "worker", dry_run=False, allow_idle=True)["outcome"] == "latched"



def test_idle_cap_without_timestamp_has_no_inspection_time_fallback():
    snapshot = {"id": "worker", "provider": "pi", "status": "idle", "model": "cursor/example",
                "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}'}
    assert defaults.latch_from_snapshot(snapshot, "worker", dry_run=True, allow_idle=True)["outcome"] == "no_cap"


def test_invalid_cap_ttl_warns_without_activating_latch(monkeypatch, caplog):
    policy = dict(router.POLICY["routing"], pi_last_error={"latch_ttl_seconds": -1})
    monkeypatch.setitem(router.POLICY, "routing", policy)
    assert defaults.agent_cap('402 {"error":{"type":"billing_error","message":"Out of credits"}}',
                              "cursor/example", None, use_observation_time=True) == (None, None)
    assert "routing.pi_last_error.latch_ttl_seconds must be an integer" in caplog.text


def test_confirmed_cap_publishes_exact_account_and_expiry_with_cas_retry(monkeypatch):
    namespace = "opencode-go-dclark"
    model = f"{namespace}/example"
    another = {"reason": "quota", "at": "2026-12-20T14:00:00+00:00"}
    state = {"key": defaults.FLEET_LATCH_KEY, "seq": 0, "record": None}
    conflict = True

    def fake_coord(command, request):
        nonlocal conflict
        assert request["key"] == defaults.FLEET_LATCH_KEY
        if command == "fleet state get":
            return state.copy()
        assert command == "fleet state cas"
        assert request["expected_seq"] == state["seq"]
        if conflict:
            conflict = False
            state.update(seq=1, record={"schema_version": 1, "blocked": {namespace: another}})
            raise defaults.ade_coord.FleetConflict(state.copy())
        state.update(seq=2, record=request["record"])
        return state.copy()

    monkeypatch.setattr(defaults.ade_coord, "call", fake_coord)
    observed = datetime.now(timezone.utc).replace(microsecond=0)
    reset = observed + timedelta(days=1)
    raw = SPEND_CAP.replace("2027-01-01 at 00:00", f"{reset:%Y-%m-%d at %H:%M}")
    snapshot = {"id": "worker", "provider": "pi", "status": "error", "updatedAt": observed.isoformat(),
                "model": ANTHROPIC_MODEL, "lastError": raw}
    assert defaults.latch_from_snapshot(snapshot, "worker", dry_run=False)["fleet_published"]
    seq, records = defaults.fleet_latch_records()
    assert seq == 2
    assert records[namespace] == another
    assert records["anthropic"]["at"] == observed.isoformat()
    assert records["anthropic"]["until"] == reset.replace(second=0).isoformat()
    assert defaults.latch_from_snapshot(snapshot | {
        "model": model, "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}',
    }, "worker", dry_run=False)["service"] == namespace
    assert defaults.fleet_latch_records() == (seq, records)


def test_mixed_latches_preserve_good_rows_and_isolate_invalid_keys(monkeypatch):
    valid = {"reason": "quota", "at": datetime.now(timezone.utc).isoformat()}
    initial = {"anthropic": valid | {"extra": "drop"}, "cursor": {"reason": ["invalid"]},
               "another-host-pool": valid}
    records, uncertain, unknown = defaults.parse_latches(initial)
    assert records == {"anthropic": valid}
    assert uncertain == {"cursor"}
    assert unknown == 1

    def fake_coord(command, request):
        if command == "fleet state get":
            return {"key": defaults.FLEET_LATCH_KEY, "seq": 5,
                    "record": {"schema_version": 1, "blocked": initial}}
        assert command == "fleet state cas"
        assert request["expected_seq"] == 5
        saved = request["record"]["blocked"]
        assert saved == initial | {"zai": valid}
        assert saved["anthropic"]["extra"] == "drop"
        return {"key": defaults.FLEET_LATCH_KEY, "seq": 6}

    monkeypatch.setattr(defaults.ade_coord, "call", fake_coord)
    assert defaults.publish_latch_records({"zai": valid | {"extra": "drop"}})
    assert not defaults.publish_latch_records({"another-host-pool": valid})


def test_missing_timestamp_is_for_current_error_only_and_cannot_cross_clear():
    snapshot = {"id": "worker", "provider": "pi", "status": "error", "model": "cursor/example",
                "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}'}
    start = datetime.now(timezone.utc)
    assert defaults.latch_from_snapshot(snapshot, "worker", dry_run=False,
                                        allow_observation_time=False)["outcome"] == "no_cap"
    assert defaults.latch_from_snapshot(snapshot, "worker", dry_run=False)["outcome"] == "latched"
    record = defaults.local_latch_records()["cursor"]
    assert start <= defaults.latch_time(record["at"]) <= datetime.now(timezone.utc)
    assert defaults.latch_time(record["until"]) > defaults.latch_time(record["at"])
    defaults.update_block("cursor", None)
    assert defaults.latch_from_snapshot(snapshot, "worker", dry_run=False)["outcome"] == "no_cap"
    assert defaults.local_latch_records() == {}


def test_active_latch_publishes_the_stored_expiry_not_a_later_observation(monkeypatch):
    observed = datetime.now(timezone.utc).replace(microsecond=0)
    local_until = observed + timedelta(hours=1)
    defaults.update_block("anthropic", "billing", until=local_until, observed_at=observed)
    state = {"key": defaults.FLEET_LATCH_KEY, "seq": 3, "record": {"schema_version": 1, "blocked": {}}}

    def fake_coord(command, request):
        assert request["key"] == defaults.FLEET_LATCH_KEY
        if command == "fleet state get":
            return state.copy()
        assert command == "fleet state cas"
        state.update(seq=4, record=request["record"])
        return state.copy()

    monkeypatch.setattr(defaults.ade_coord, "call", fake_coord)
    snapshot = {"id": "worker", "provider": "pi", "status": "error", "model": ANTHROPIC_MODEL,
                "updatedAt": observed.isoformat(), "lastError": SPEND_CAP}
    result = defaults.latch_from_snapshot(snapshot, "worker", dry_run=False)
    assert result["outcome"] == "latched"
    assert result["fleet_published"] is True
    published = defaults.fleet_latch_records()[1]["anthropic"]
    assert published["until"] == local_until.isoformat()
    assert published["until"] != "2027-01-01T00:00:00+00:00"
    assert defaults.local_latch_records()["anthropic"] == published


def test_inferred_observation_relatches_after_ttl_while_cutoff_remains(monkeypatch):
    start = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
    policy = dict(router.POLICY["routing"], pi_last_error={"latch_ttl_seconds": 60})
    monkeypatch.setitem(router.POLICY, "routing", policy)

    class Clock(datetime):
        current = start

        @classmethod
        def now(cls, tz=None):
            return cls.current

    monkeypatch.setattr(defaults, "datetime", Clock)
    defaults.update_block("cursor", "quota")
    defaults.update_block("cursor", None)
    path = router.pi_block_state_path()
    snapshot = {"id": "worker", "provider": "pi", "status": "error", "model": "cursor/example",
                "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}'}
    Clock.current = start + timedelta(seconds=60)
    assert defaults.latch_from_snapshot(snapshot, "worker", dry_run=False)["outcome"] == "no_cap"
    assert "cursor" in json.loads(path.read_text())["cleared"]
    Clock.current = start + timedelta(seconds=61)
    assert defaults.latch_from_snapshot(snapshot, "worker", dry_run=False)["outcome"] == "latched"
    saved = json.loads(path.read_text())
    assert saved["cleared"]["cursor"] == start.isoformat()
    assert saved["blocked"]["cursor"]["reason"] == "billing"


def test_pre_clear_stated_reset_cannot_relatch_after_the_ttl(monkeypatch):
    start = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
    policy = dict(router.POLICY["routing"], pi_last_error={"latch_ttl_seconds": 60})
    monkeypatch.setitem(router.POLICY, "routing", policy)

    class Clock(datetime):
        current = start

        @classmethod
        def now(cls, tz=None):
            return cls.current

    monkeypatch.setattr(defaults, "datetime", Clock)
    defaults.update_block("anthropic", None)
    path = router.pi_block_state_path()
    before = path.read_bytes()
    snapshot = {"id": "worker", "provider": "pi", "status": "idle", "model": ANTHROPIC_MODEL,
                "updatedAt": (start - timedelta(seconds=1)).isoformat(), "lastError": SPEND_CAP}
    Clock.current = start + timedelta(minutes=61)
    result = defaults.latch_from_snapshot(snapshot, "worker", dry_run=False, allow_idle=True)
    assert result["outcome"] == "no_cap"
    assert path.read_bytes() == before
    assert "anthropic" not in defaults.local_latch_records()


def test_stated_reset_is_clamped_to_the_horizon():
    observed = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
    raw = SPEND_CAP.replace("2027-01-01", "2028-06-01")
    reason, until = defaults.agent_cap(raw, ANTHROPIC_MODEL, observed.isoformat())
    assert reason == "billing"
    assert until == observed + defaults.STATED_RESET_HORIZON


def test_cutoff_is_pruned_only_after_the_stated_reset_horizon(monkeypatch):
    start = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
    policy = dict(router.POLICY["routing"], pi_last_error={"latch_ttl_seconds": 60})
    monkeypatch.setitem(router.POLICY, "routing", policy)

    class Clock(datetime):
        current = start

        @classmethod
        def now(cls, tz=None):
            return cls.current

    monkeypatch.setattr(defaults, "datetime", Clock)
    defaults.update_block("cursor", None)
    path = router.pi_block_state_path()
    snapshot = {"id": "worker", "provider": "pi", "status": "error", "model": "cursor/example",
                "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}'}
    Clock.current = start + defaults.STATED_RESET_HORIZON
    assert defaults.latch_from_snapshot(snapshot, "worker", dry_run=False)["outcome"] == "latched"
    assert "cursor" in json.loads(path.read_text())["cleared"]
    Clock.current = start + defaults.STATED_RESET_HORIZON + timedelta(seconds=1)
    assert defaults.latch_from_snapshot(snapshot, "worker", dry_run=False)["outcome"] == "latched"
    assert "cursor" not in json.loads(path.read_text()).get("cleared", {})


def test_non_object_block_state_raises_value_error():
    path = router.pi_block_state_path()
    path.write_text("[]\n")
    with pytest.raises(ValueError, match="invalid Pi latch state"):
        defaults.read_block_state(path)
    assert path.read_text() == "[]\n"


def test_corrupt_clear_is_not_a_missing_cutoff():
    path = router.pi_block_state_path()
    payload = {"schema_version": 1, "blocked": {}, "cleared": {"cursor": 1}}
    path.write_text(json.dumps(payload) + "\n")
    snapshot = {"id": "worker", "provider": "pi", "status": "error", "model": "cursor/example",
                "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}'}
    with pytest.raises(ValueError, match="invalid Pi latch state"):
        defaults.latch_from_snapshot(snapshot, "worker", dry_run=False)
    with pytest.raises(ValueError, match="invalid Pi latch state"):
        defaults.update_block("cursor", "quota")
    assert path.read_text() == json.dumps(payload) + "\n"
