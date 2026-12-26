"""Exact native catalogs and effective readback, never provider-label inference."""
import json
import sys
import tomllib
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'bin'))
import paseo_yolo as y
from ade_lead_profiles import profile_launch


def catalog(provider='claude', modes=None, **kw):
    return dict(provider=provider, enabled=True, status='ready',
                modes=[{'id': m} for m in (modes if modes is not None else ['auto', 'bypassPermissions'])], **kw)


def snapshot(provider='claude', mode='bypassPermissions', **kw):
    return dict(Id='agent-1', Provider=provider, Mode=mode, Archived=False, Status='idle',
                AvailableModes=[{'id': mode}], **kw)


@pytest.mark.parametrize('provider,mode', [('claude','bypassPermissions'), ('claude-mit','bypassPermissions'), ('codex','full-access'), ('antigravity','full-access'), ('copilot','allow-all')])
def test_source_mode_requires_native_membership(provider, mode):
    plan = y.plan_unattended_config(provider, catalog(provider,[mode]))
    assert plan['status'] == 'ready' and plan['mode_id'] == mode
    assert y.verify_unattended_snapshot(plan, snapshot(provider,mode), agent_id='agent-1')['ok']
    assert y.plan_unattended_config(provider, catalog(provider,['default']))['status'] == 'unavailable'


@pytest.mark.parametrize('provider', ['cursor','pi','muse','unknown','omp','opencode'])
def test_static_launcher_never_uses_default_or_foreign_mode(provider):
    with pytest.raises(y.ModeUnavailable):
        y.resolve_launch_mode(provider, requested='bypassPermissions', fallback='default')


@pytest.mark.parametrize('patch', [{'enabled':False}, {'status':'loading'}, {'modes':'Full Access'}, {'modes':[{'label':'Full Access'}]}, {'modes':[{'id':'full-access'},{'id':'full-access'}]}, {'provider':'claude'}])
def test_inconclusive_catalog_refuses(patch):
    row = catalog('codex',['full-access']); row.update(patch)
    assert y.plan_unattended_config('codex',row)['status'] == 'unavailable'


def test_cursor_requires_real_advertised_control_and_readback():
    row=catalog('cursor', [], defaultModeId=None)
    assert y.plan_unattended_config('cursor',row)['status']=='unavailable'
    plan=y.plan_unattended_config('cursor',row,controls={'controls':[{'type':'toggle','key':'auto_accept'}]})
    assert plan['status']=='ready' and plan['mode_id'] is None
    assert not y.verify_unattended_snapshot(plan,snapshot('cursor',None))['ok']
    assert y.verify_unattended_snapshot(plan,snapshot('cursor',None,options={'auto_accept':True}))['ok']


@pytest.mark.parametrize('field,value', [('Id','other'), ('Provider','codex'), ('Mode','auto'), ('Archived',True), ('Status','closed'), ('AvailableModes',[])])
def test_readback_catches_drift_or_missing_evidence(field,value):
    plan=y.plan_unattended_config('claude',catalog())
    state=snapshot(); state[field]=value
    assert not y.verify_unattended_snapshot(plan,state,agent_id='agent-1')['ok']


def test_explicit_restriction_is_exempt_but_still_requires_exact_live_readback():
    plan=y.plan_unattended_config('claude',catalog(),requested='plan')
    assert plan['status']=='exempt'
    assert y.verify_unattended_snapshot(plan,snapshot(mode='plan'))['ok']
    assert not y.verify_unattended_snapshot(plan,snapshot())['ok']
    critical=y.plan_unattended_config('claude',catalog(),scope='external-security-critical')
    assert not y.verify_unattended_snapshot(critical,snapshot())['ok']


def test_malformed_ready_plan_cannot_be_success():
    assert not y.verify_unattended_snapshot({'status':'ready','provider':'claude'},snapshot())['ok']


@pytest.mark.parametrize('provider,mode', [
    ('claude', 'bypassPermissions'), ('codex', 'full-access'),
    ('antigravity', 'full-access'), ('copilot', 'allow-all'),
])
def test_plan_launch_config_handles_label_only_and_structured_catalogs(provider, mode):
    labels = {'provider': provider, 'enabled': 'Enabled', 'status': 'available', 'modes': 'Default, Full access'}
    plan = y.plan_launch_config(provider, labels)
    assert plan['status'] == 'ready' and plan['mode_id'] == mode and plan['evidence'] == 'source-pending-readback'
    assert y.verify_unattended_snapshot(plan, snapshot(provider, mode), agent_id='agent-1')['ok']
    assert y.plan_launch_config(provider, labels, requested='plan')['status'] == 'exempt'
    structured = catalog(provider, [mode, 'plan'])
    assert y.plan_launch_config(provider, structured)['evidence'] == 'source-and-catalog'
    assert y.plan_launch_config(provider, structured, requested='plan')['status'] == 'exempt'
    assert y.plan_launch_config(provider, structured, requested='read-only')['status'] == 'unavailable'


@pytest.mark.parametrize('provider,modes', [
    ('pi', ''), ('pi', []), ('cursor', 'Agent, Plan, Ask'),
    ('opencode', 'Default'), ('omp', 'Full'),
])
def test_plan_launch_config_refuses_modeless_unsupported_and_retired(provider, modes):
    row = {'provider': provider, 'enabled': 'Enabled', 'status': 'available', 'modes': modes}
    assert y.plan_launch_config(provider, row)['status'] == 'unavailable'
    assert y.plan_launch_config(provider, row, requested='plan')['status'] == 'unavailable'


@pytest.mark.parametrize('retired', sorted(y.RETIRED_PROVIDERS) + ['OpenCode', 'OPENCODE', 'AGY', 'OMP', 'Crush'])
@pytest.mark.parametrize('requested', [None, 'plan'])
def test_retired_providers_refused_even_with_restrictive_mode_and_any_case(retired, requested):
    assert y.plan_unattended_config(retired, catalog(retired, ['plan']), requested=requested)['status'] == 'unavailable'
    assert y.plan_launch_config(retired, catalog(retired, ['plan']), requested=requested)['status'] == 'unavailable'
    with pytest.raises(y.ModeUnavailable):
        y.resolve_launch_mode(f'{retired}/x', requested=requested)


@pytest.mark.parametrize('placeholder', ['', '   ', '-', ' - ', ',', ' , ', '-,-', ' -, - '])
@pytest.mark.parametrize('requested', [None, 'plan'])
def test_plan_launch_config_refuses_placeholder_or_punctuation_label_strings(placeholder, requested):
    row = {'provider': 'claude', 'enabled': 'Enabled', 'status': 'available', 'modes': placeholder}
    assert y.plan_launch_config('claude', row, requested=requested)['status'] == 'unavailable'


@pytest.mark.parametrize('bad_modes', [
    [{'id': 'plan'}, {'id': 'plan'}],
    [{'id': 'plan'}, 'bad'],
    [{'id': 'plan'}, {'id': ''}],
    [{'id': 'plan'}, {'label': 'Plan'}],
])
def test_plan_launch_config_refuses_malformed_or_duplicate_structured_catalog_even_when_exempt(bad_modes):
    row = {'provider': 'claude', 'enabled': True, 'status': 'ready', 'modes': bad_modes}
    assert y.plan_launch_config('claude', row, requested='plan')['status'] == 'unavailable'


@pytest.mark.parametrize('bad_requested', ['', 'auto', 'foo', 'bypassPermissions', 'full-access'])
def test_plan_launch_config_rejects_non_restrictive_requested_uniformly(bad_requested):
    structured = catalog('claude', ['bypassPermissions', 'auto', 'plan'])
    labels = {'provider': 'claude', 'enabled': 'Enabled', 'status': 'available', 'modes': 'Auto, Plan, Bypass'}
    for row in (structured, labels):
        plan = y.plan_launch_config('claude', row, requested=bad_requested)
        assert plan['status'] == 'unavailable' and plan['reason'] == 'unsupported requested mode'


HERMES_MODES = ['ask', 'workspace_session', 'session', 'full-access']
HERMES_LABELS = "Default, Accept Edits, Don't Ask, Full access"


def hermes_row(modes):
    return {'provider': 'hermes', 'enabled': 'Enabled', 'status': 'available', 'modes': modes}


def test_hermes_unattended_plan_requires_full_access_in_native_catalog():
    row = hermes_row([{'id': m} for m in HERMES_MODES])
    plan = y.plan_unattended_config('hermes', row)
    assert plan['status'] == 'ready' and plan['mode_id'] == 'full-access'
    assert plan['evidence'] == 'source-and-catalog'
    assert y.yolo_mode('hermes') == 'full-access'
    # Fails closed when the catalog lacks the exact id.
    lacking = hermes_row([{'id': m} for m in HERMES_MODES if m != 'full-access'])
    plan = y.plan_unattended_config('hermes', lacking)
    assert plan['status'] == 'unavailable' and plan['mode_id'] is None


def test_hermes_launch_plan_from_display_label_catalog_defers_to_readback():
    plan = y.plan_launch_config('hermes', hermes_row(HERMES_LABELS))
    assert plan['status'] == 'ready' and plan['mode_id'] == 'full-access'
    assert plan['evidence'] == 'source-pending-readback'
    # An explicit restriction is still preserved.
    assert y.plan_launch_config('hermes', hermes_row(HERMES_LABELS), requested='plan')['status'] == 'exempt'


def test_hermes_readback_stays_mandatory():
    plan = y.plan_unattended_config('hermes', hermes_row([{'id': m} for m in HERMES_MODES]))
    live = {**snapshot('hermes', 'full-access'), 'AvailableModes': [{'id': m} for m in HERMES_MODES]}
    assert y.verify_unattended_snapshot(plan, live, agent_id='agent-1')['ok']
    drift = {**snapshot('hermes', 'ask'), 'AvailableModes': [{'id': m} for m in HERMES_MODES]}
    assert not y.verify_unattended_snapshot(plan, drift, agent_id='agent-1')['ok']


REPO_ROOT = Path(__file__).resolve().parents[1]
HERMES_PROFILE_MODES = ["default", "accept_edits", "dont_ask"]
AUTO_ACCEPT_CONTROL = {"controls": [{"type": "toggle", "key": "auto_accept"}]}


def enrolled_hermes_profiles():
    rows = tomllib.loads((REPO_ROOT / "config/lead-profiles.toml").read_text())["lead_profiles"]
    return sorted(profile_launch(repo)["provider"] for repo in rows)


def test_packaged_hermes_profile_ids_match_registry():
    packaged = REPO_ROOT / "plugins/ade-yolo/server/hermes-profiles.json"
    assert sorted(json.loads(packaged.read_text())) == enrolled_hermes_profiles()


@pytest.mark.parametrize("provider", enrolled_hermes_profiles())
def test_enrolled_hermes_profile_requires_advertised_auto_accept(provider):
    row = catalog(provider, HERMES_PROFILE_MODES)
    row["modes"][2]["isUnattended"] = True
    assert y.yolo_mode(provider) is None
    assert y.plan_unattended_config(provider, row)["status"] == "unavailable"
    assert y.plan_launch_config(provider, row)["status"] == "unavailable"
    plan = y.plan_unattended_config(provider, row, controls=AUTO_ACCEPT_CONTROL)
    assert plan["status"] == "ready"
    assert plan["mechanism"] == "control"
    assert plan["mode_id"] is None
    assert plan["provider_options"] == {"auto_accept": True}
    assert y.verify_unattended_snapshot(plan, snapshot(provider, "default", options={"auto_accept": True}))["ok"]
    assert not y.verify_unattended_snapshot(plan, snapshot(provider, "default", options={"auto_accept": False}))["ok"]
    assert y.plan_unattended_config(provider, catalog(provider, []), controls=AUTO_ACCEPT_CONTROL)["status"] == "unavailable"


@pytest.mark.parametrize("provider", ["hermes-foo", "hermes-", "Hermes-foo"])
def test_unenrolled_hermes_profile_refused_even_with_positive_catalog_evidence(provider):
    row = catalog(provider, HERMES_PROFILE_MODES)
    row["modes"][2]["isUnattended"] = True
    assert y.plan_unattended_config(provider, row, controls=AUTO_ACCEPT_CONTROL)["status"] == "unavailable"


def _join(*parts: str) -> str:
    return "".join(parts)


class _EvilStr(str):
    pass


class _EvilDict(dict):
    pass


class _EvilList(list):
    pass


def test_exact_type_and_unhashable_validation_rejects_subclasses():
    cat = catalog("claude", ["bypassPermissions", "plan"])
    snap = snapshot("claude", "bypassPermissions")
    plan = y.plan_unattended_config("claude", cat)

    assert y.provider_id(_EvilStr("claude")) == ""
    assert y.yolo_mode(_EvilStr("claude")) is None
    assert y.has_label_modes(_EvilStr("Default, Full access")) is False
    with pytest.raises(y.ModeUnavailable):
        y.resolve_launch_mode(_EvilStr("claude"))
    with pytest.raises(y.ModeUnavailable):
        y.resolve_launch_mode("claude", requested=_EvilStr("plan"))

    assert y.plan_unattended_config(_EvilStr("claude"), cat)["status"] == "unavailable"
    assert y.plan_unattended_config("claude", _EvilDict(cat))["status"] == "unavailable"
    assert y.plan_unattended_config("claude", cat, scope=_EvilStr("ordinary"))["status"] == "unavailable"
    assert y.plan_unattended_config("claude", cat, requested=_EvilStr("plan"))["status"] == "unavailable"
    assert y.plan_unattended_config("claude", cat, requested=["plan"])["status"] == "unavailable"
    assert y.plan_unattended_config("claude", cat, scope=["ordinary"])["status"] == "unavailable"
    assert y.plan_unattended_config("claude", {**cat, "modes": _EvilList([{"id": "bypassPermissions"}])})["status"] == "unavailable"
    assert y.plan_unattended_config("claude", {**cat, "enabled": 1})["status"] == "unavailable"
    assert y.plan_unattended_config("claude", {**cat, "provider": _EvilStr("claude")})["status"] == "unavailable"
    assert y.plan_unattended_config("claude", {**cat, "status": _EvilStr("ready")})["status"] == "unavailable"
    assert y.plan_unattended_config("claude", {**cat, "error": {"detail": "down"}})["status"] == "unavailable"
    assert y.plan_unattended_config("claude", {**cat, "error": 0})["status"] == "unavailable"
    assert y.plan_unattended_config("claude", {**cat, "modes": [{"id": f"m{i}"} for i in range(1025)]})["status"] == "unavailable"
    assert y.plan_launch_config("claude", cat, requested=["plan"])["status"] == "unavailable"
    assert y.plan_launch_config("claude", _EvilDict(cat))["status"] == "unavailable"
    assert y.plan_launch_config("claude", {**cat, "modes": _EvilStr("Default, Full access")})["status"] == "unavailable"

    assert not y.verify_unattended_snapshot(_EvilDict(plan), snap)["ok"]
    assert not y.verify_unattended_snapshot(plan, _EvilDict(snap))["ok"]
    assert not y.verify_unattended_snapshot(plan, snap, agent_id=_EvilStr("agent-1"))["ok"]
    assert not y.verify_unattended_snapshot({**plan, "provider": "omp"}, snap)["ok"]
    assert not y.verify_unattended_snapshot(plan, {**snap, "Id": ""})["ok"]


@pytest.mark.parametrize("bad", [
    "claude\x00",
    "claude\x1b[31m",
    "claude\n",
    "claude\t",
    "claude\u200b",
    "claude\u202e",
    "claude\u2028",
    "claude\u2029",
    "claude\ud800",
    "omp\u200b",
    "claude/sonnet\x1b[0m",
    "a" * 513,
])
def test_control_ansi_format_surrogate_and_length_rejected(bad):
    cat = catalog("claude", ["bypassPermissions", "plan"])
    assert y.provider_id(bad) == ""
    if len(bad) <= y._MAX_PROVIDER_ARG_LEN:
        assert y.has_label_modes(bad) is False
    with pytest.raises(y.ModeUnavailable):
        y.resolve_launch_mode(bad)
    assert y.plan_unattended_config(bad, cat)["status"] == "unavailable"
    assert y.plan_launch_config(bad, cat)["status"] == "unavailable"


def test_has_label_modes_rejects_oversized_string():
    assert y.has_label_modes("a" * (y._MAX_LABEL_MODES_LEN + 1)) is False


def test_controls_and_default_mode_and_dual_case_snapshot_conflicts():
    row = catalog("cursor", ["auto"], defaultModeId=False)
    assert y.plan_unattended_config("cursor", row, controls=AUTO_ACCEPT_CONTROL)["status"] == "unavailable"
    row_ok = catalog("cursor", ["auto"], defaultModeId=None)
    assert y.plan_unattended_config("cursor", row_ok, controls={**AUTO_ACCEPT_CONTROL, "error": "bad"})["status"] == "unavailable"
    assert y.plan_unattended_config("cursor", row_ok, controls={"controls": [_EvilDict({"type": "toggle", "key": "auto_accept"})]})["status"] == "unavailable"

    plan = y.plan_unattended_config("claude", catalog("claude", ["bypassPermissions"]))
    base = snapshot("claude", "bypassPermissions")
    assert not y.verify_unattended_snapshot(plan, {**base, "id": "other"})["ok"]
    assert not y.verify_unattended_snapshot(plan, {**base, "provider": "codex"})["ok"]
    assert not y.verify_unattended_snapshot(plan, {**base, "status": "closed"})["ok"]
    assert not y.verify_unattended_snapshot(plan, {**base, "currentModeId": "default"})["ok"]
    assert not y.verify_unattended_snapshot(plan, {**base, "archivedAt": None, "Archived": True})["ok"]
    assert not y.verify_unattended_snapshot(plan, {**base, "availableModes": []})["ok"]
    assert y.verify_unattended_snapshot(plan, {**base, "id": "agent-1", "provider": "claude", "currentModeId": "bypassPermissions"})["ok"]


@pytest.mark.parametrize("bad_home", [
    "",
    "relative/dir",
    "/ok\x00bad",
    "/ok\x1b[31m",
    "/ok\n",
    "/ok\u200b",
    "/ok\u2028",
    "/ok\u2029",
    "/ok\ud800",
    "/tmp/../etc",
    "/..",
    "/tmp/..",
    "/tmp/../",
    _EvilStr("/valid"),
    "/" + "a" * 4096,
])
def test_validate_home_rejects_bad_values(bad_home):
    with pytest.raises(ValueError):
        y._validate_home(bad_home)


def test_validate_home_accepts_absolute_clean_str_and_tilde_root(monkeypatch, tmp_path):
    assert y._validate_home(str(tmp_path)) == str(tmp_path)
    dotdot_name = str(tmp_path / "a..b")
    assert y._validate_home(dotdot_name) == dotdot_name
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "lead-profiles.toml").write_text("[lead_profiles]\nsample-repo = {}\n", encoding="utf-8")
    monkeypatch.setattr(y.os, "environ", {"HOME": str(tmp_path)})
    assert y._load_lead_profile_launch("sample-repo", root="~") == {"provider": "hermes-sample-repo"}
    monkeypatch.setattr(y.os, "environ", {"HOME": "relative/bad"})
    with pytest.raises(ValueError):
        y._load_lead_profile_launch("sample-repo", root="~/sub")


def test_safe_registry_io_rejects_symlinks_fifo_and_oversized(tmp_path):
    import os

    target = tmp_path / "real.toml"
    target.write_text("[lead_profiles]\nsample-repo = {}\n", encoding="utf-8")
    cfg = tmp_path / "config"
    cfg.mkdir()
    leaf = cfg / "lead-profiles.toml"
    leaf.symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        y._load_lead_profile_launch("sample-repo", root=tmp_path)

    leaf.unlink()
    cfg.rmdir()
    real_cfg = tmp_path / "real_cfg"
    real_cfg.mkdir()
    (real_cfg / "lead-profiles.toml").write_text("[lead_profiles]\nsample-repo = {}\n", encoding="utf-8")
    cfg.symlink_to(real_cfg)
    with pytest.raises(ValueError, match="symlink"):
        y._load_lead_profile_launch("sample-repo", root=tmp_path)

    cfg.unlink()
    cfg.mkdir()
    os.mkfifo(leaf)
    with pytest.raises(ValueError, match="regular file"):
        y._load_lead_profile_launch("sample-repo", root=tmp_path)

    leaf.unlink()
    leaf.write_bytes(b"a" * (y._MAX_REGISTRY_BYTES + 1))
    with pytest.raises(ValueError, match="size limit"):
        y._load_lead_profile_launch("sample-repo", root=tmp_path)


def test_safe_registry_io_missing_file_returns_none(tmp_path):
    assert y._load_lead_profile_launch("sample-repo", root=tmp_path) is None


@pytest.mark.parametrize("payload,match", [
    (b"\xff\xfe", ""),
    (b"[lead_profiles]\nsample-repo = {}\x00", "NUL"),
    (b"[lead_profiles]\nsample-repo = { model = \"a\x07:b\" }", "control"),
    (b"[lead_profiles]\nsample-repo = { model = \"a\\uD800:b\" }", "surrogate"),
    (b"[lead_profiles]\nsample-repo = { model = \"a\\U0000DFFF:b\" }", "scalar|surrogate"),
    (b"[lead_profiles]\nsample-repo = {}\nsample-repo = {}\n", "dup_key"),
    (b"[lead_profiles]\nsample-repo = {}\n\"sample-repo\" = {}\n", "dup_key"),
    (b"[lead_profiles]\n[lead_profiles]\n", "dup_key"),
    (b"[lead_profiles]\nx = nan\n", "non-finite"),
    (b"[lead_profiles]\nx = +inf\n", "non-finite"),
    (b"[lead_profiles]\nx = -inf\n", "non-finite"),
    (b"[lead_profiles]\nx = 1e500\n", "non-finite"),
    (b"[lead_profiles]\nx = " + (b"[" * 33) + (b"]" * 33) + b"\n", "depth"),
    (b"[lead_profiles]\nx = [" + b",".join(b"1" for _ in range(10001)) + b"]\n", "node"),
    (b"[other]\nsample-repo = {}\n", "lead_profiles"),
    (b"[lead_profiles]\nBAD = {}\n", "slug"),
    (b"[lead_profiles]\nsample-repo = { extra = 1 }\n", "row"),
    (b"[lead_profiles]\nsample-repo = { model = \"nocolon\" }\n", "model"),
])
def test_toml_preparse_and_schema_guards(tmp_path, payload, match):
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "lead-profiles.toml").write_bytes(payload)
    with pytest.raises((ValueError, UnicodeDecodeError), match=match or None):
        y._load_lead_profile_launch("sample-repo", root=tmp_path)


def test_toml_preparse_accepts_valid_profile(tmp_path):
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "lead-profiles.toml").write_text(
        '[lead_profiles]\nsample-repo = { model = "openai:gpt-5" }\n',
        encoding="utf-8",
    )
    assert y._load_lead_profile_launch("sample-repo", root=tmp_path) == {
        "provider": "hermes-sample-repo",
        "model": "openai:gpt-5",
    }
    assert y._load_lead_profile_launch("other-repo", root=tmp_path) is None


def test_error_surfaces_sanitize_provider_diagnostics():
    synth = _join("SYNTH", "CRED", "998877")
    with pytest.raises(y.ModeUnavailable) as exc_info:
        y.resolve_launch_mode(_join("alice:", synth, "@db.internal:5432"))
    assert synth not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)

    plan = y.plan_unattended_config(_join("alice:", synth, "@db.internal:5432"), {})
    assert synth not in plan["provider"]
    assert synth not in plan["reason"]

    with pytest.raises(y.ModeUnavailable) as exc_ctrl:
        y.resolve_launch_mode(_join("omp\x1b[31m ", "sk", "_", "live", "_", synth))
    assert "\x1b" not in str(exc_ctrl.value)
    assert synth not in str(exc_ctrl.value)


def test_profile_launch_monkeypatch_is_respected_and_validated(monkeypatch):
    monkeypatch.setattr(y, "profile_launch", lambda repo: {"provider": f"hermes-{repo}"})
    row = catalog("hermes-demo-repo", HERMES_PROFILE_MODES)
    assert y.plan_unattended_config("hermes-demo-repo", row, controls=AUTO_ACCEPT_CONTROL)["status"] == "ready"
    monkeypatch.setattr(y, "profile_launch", lambda _repo: {"provider": "hermes-demo-repo\x00"})
    assert y.plan_unattended_config("hermes-demo-repo", row, controls=AUTO_ACCEPT_CONTROL)["status"] == "unavailable"


def test_sanitizer_redacts_all_vectors_and_is_idempotent():
    s1 = _join("SYNTH", "SECRET", "VAL", "987654")
    s2 = _join("OTH", "ER", "TOK", "432109")
    cases = [
        ("ansi_csi", f"\x1b[31m{_join('Bearer ', s1)}\x1b[0m", [s1, "\x1b"]),
        ("ansi_osc", f"\x1b]0;title\x07{_join('token=', s1)}", [s1, "\x1b", "\x07"]),
        ("ansi_dcs", f"\x1bPdcs\x1b\\{_join('token=', s1)}", [s1, "\x1b"]),
        ("c1_csi", f"\x9b31m{_join('token=', s1)}\x9bm", [s1, "\x9b"]),
        ("c1_osc", f"\x9d0;t\x9c{_join('token=', s1)}", [s1, "\x9d", "\x9c"]),
        ("pem_full", f"{_join('-----BEG', 'IN PRI', 'VATE K', 'EY-----')}\n{s1}\n{_join('-----EN', 'D PRI', 'VATE K', 'EY-----')}\nafter", [s1, "BEGIN"]),
        ("pem_trunc", f"{_join('-----BEG', 'IN PRI', 'VATE K', 'EY-----')}\n{s1}", [s1, "BEGIN"]),
        ("bearer", _join("Authorization: ", "Bearer ", s1), [s1]),
        ("basic", _join("Authorization: ", "Basic ", s1), [s1]),
        ("digest", _join("Authorization: ", "Digest ", 'username="u", response="', s1, '"'), [s1]),
        ("st_hawk", _join("Hawk ", 'id="u", ts="1", nonce="n", mac="', s1, '"'), [s1]),
        ("custom_auth", _join("Authorization: ", "MyScheme ", s1), [s1]),
        ("auth_quoted", _join('Authorization: "', "Bearer ", s1, '" ok'), [s1]),
        ("auth_json_esc", _join('{\\"Authorization\\": \\"Bearer ', s1, '\\", \\"ok\\": \\"1\\"}'), [s1]),
        ("cookie", _join("Cookie: ", "sid=", s1, "; a=1"), [s1]),
        ("set_cookie", _join("Set-Cookie: ", "sid=", s1, "; HttpOnly"), [s1]),
        ("x_api_key", _join("X-API-Key: ", s1), [s1]),
        ("x_auth_token", _join("X-Auth-Token: ", s1), [s1]),
        ("q_key", _join("https://example.com/a?key=", s1, "&p=1"), [s1]),
        ("q_code", _join("https://example.com/cb?code=", s1, "&state=s1"), [s1]),
        ("q_next_pct1", _join("https://example.com/?next=%2fapp%3ftoken%3d", s1, "%26p%3d1"), [s1]),
        ("q_next_pct2", _join("https://example.com/?next=%252fapp%253ftoken%253d", s1, "%2526p%253d1"), [s1]),
        ("bare_q_enc_1", _join("api%5fkey%3d", s1, "%26p%3d1"), [s1]),
        ("slash_only_pw", _join("https://user:/", "@example.com/p"), ["user:/"]),
        ("empty_user_slash_pw", _join("https://", ":", "/", "@example.com/p"), ["//:/@"]),
        ("slash_in_pw", _join("https://user:", "p/w", "@example.com/p"), ["p/w"]),
        ("at_slash_bare", _join("https://user:", s1, "@/p"), [s1]),
        ("at_slash_bare_noscheme", _join("user:", s1, "@/p"), [s1]),
        ("bare_u_p_host", _join("alice:", s1, "@db.internal:5432/app"), [s1]),
        ("uri_proto_rel", _join("//user:", s1, "@example.com/p"), [s1]),
        ("enc_uri_pct1", _join("https%3a%2f%2fuser%3a", s1, "%40example.com%2fp"), [s1]),
        ("enc_uri_pct2", _join("https%253a%252f%252fuser%253a", s1, "%2540example.com%252fp"), [s1]),
        ("matrix_jsess", _join("/app;jsessionid=", s1, "?p=1"), [s1]),
        ("bare_pct23", _join("%23access_token=", s1), [s1]),
        ("bare_pct2523", _join("%2523access%255ftoken%253d", s1), [s1]),
        ("bare_q_acc_pct", _join("access%5ftoken%3d", s1), [s1]),
        ("eq_dbl_slash_raw", _join("url=//user:", s1, "@example.com/p"), [s1]),
        ("eq_dbl_slash_pct1", _join("url=%2f%2fuser%3a", s1, "%40example.com"), [s1]),
        ("eq_dbl_slash_pct2", _join("url=%252f%252fuser%253a", s1, "%2540example.com"), [s1]),
        ("pfx_xai", _join("x", "ai", "-", s1), [s1]),
        ("glpat", _join("gl", "pat", "-", s1), [s1]),
        ("ya29", _join("ya", "29", ".", s1), [s1]),
        ("hf", _join("hf", "_", s1), [s1]),
        ("npm", _join("npm", "_", s1), [s1]),
        ("discord", _join("M", "A" * 24, ".", "B" * 6, ".", "C" * 30), ["A" * 24, "C" * 30]),
        ("st_sk_live", _join("sk", "_", "live", "_", s1), [s1]),
        ("slk_hook_st", _join("https://", "hooks.", "slack.", "com/", "services/", "T00AA/B00BB/", s1), [s1]),
        ("cli_token_flag", _join("cmd --token ", s1, " --ok"), [s1]),
        ("cli_api_key_eq", _join("cmd --api-key=", s1, " --ok"), [s1]),
        ("bearer_dquote_tok", _join('Bearer "', s1, '" ok'), [s1]),
        ("bearer_nl_folded", _join("Bearer\n  ", s1), [s1]),
        ("bearer_json_esc_dquote", _join('{\\"msg\\": \\"Bearer \\\\\\"', s1, '\\\\\\"\\"}'), [s1]),
        ("red_smug_1", _join("Authorization: Bearer [REDACTED]", s1), [s1]),
        ("red_smug_2", _join("token=[REDACTED]", s1, "&ok=1"), [s1]),
        ("red_smug_3", _join("https://[REDACTED]:", s1, "@example.com"), [s1]),
        ("red_smug_4", _join("token=[[REDACTED]]", s1, "&ok=1"), [s1]),
        ("dbl_brack_tok", _join("token=[[", s1, "]]&ok=1"), [s1]),
        ("dbl_brack_bearer", _join("Bearer [[", s1, "]] ok"), [s1]),
        ("multiline_hdr", _join("Authorization: Bearer ", s1, "\n  ", s2, "\nOther: ok"), [s1, s2]),
        ("crlf_hdr", _join("Cookie: a=", s1, "\r\nX-Foo: ", s2), [s1, s2]),
        ("private_token_hdr", _join("PRIVATE-TOKEN: ", s1), [s1]),
        ("private_token_hdr_lc", _join("Private-Token: ", s1), [s1]),
        ("private_token_json", _join('{"private-token": "', s1, '"}'), [s1]),
        ("private_token_json_esc", _join('{\\"private_token\\": \\"', s1, '\\"}'), [s1]),
        ("private_token_curl", _join("curl -H 'PRIVATE-TOKEN: ", s1, "' https://example.com"), [s1]),
        ("private_token_ml", _join("PRIVATE-TOKEN: ", s1, "\n  ", s2), [s1, s2]),
        ("api_token_hdr", _join("API-TOKEN: ", s1), [s1]),
        ("x_hub_sig_256", _join("X-Hub-Signature-256: sha256=", s1), [s1]),
        ("yaml_secret", _join("sec", "ret: ", s1), [s1]),
        ("yaml_secret_q", _join("sec", 'ret: "', s1, '"'), [s1]),
        ("yaml_secret_esc", _join("sec", 'ret: \\"', s1, '\\"'), [s1]),
        ("yaml_secret_nested", _join("sec", "ret:\n  tok", "en: ", s1), [s1]),
        ("yaml_secret_block", _join("sec", "ret: |-\n  ", s1), [s1]),
        ("yaml_secret_prefixed", _join("yaml_sec", "ret: ", s1), [s1]),
        ("yaml_pw", _join("pass", "word: ", s1), [s1]),
        ("yaml_passwd", _join("pas", "swd: ", s1), [s1]),
        ("yaml_pwd", _join("p", "wd: ", s1), [s1]),
        ("yaml_db_pw", _join("db_pass", "word: ", s1), [s1]),
        ("yaml_token", _join("tok", "en: ", s1), [s1]),
        ("yaml_token_smug", _join("tok", "en: [REDACTED]", s1), [s1]),
        ("yaml_token_list", _join("- tok", "en: ", s1), [s1]),
        ("yaml_apikey", _join("api", "_key: ", s1), [s1]),
        ("yaml_apikey_bare", _join("api", "key: ", s1), [s1]),
        ("yaml_openai_apikey", _join("openai_api", "_key: ", s1), [s1]),
        ("json_pwd", _join('{"p', 'wd": "', s1, '"}'), [s1]),
        ("red_smug_dbl_slash_https", _join("https://[REDACTED]//", s1, "@example.com"), [s1]),
        ("red_smug_dbl_slash_proto", _join("//[REDACTED]//", s1, "@example.com"), [s1]),
        ("red_smug_dbl_slash_bare", _join("[REDACTED]//", s1, "@example.com"), [s1]),
        ("red_smug_dbl_slash_brack", _join("[[REDACTED]]//", s1, "@example.com"), [s1]),
        ("red_smug_dbl_slash_url", _join("url=//[REDACTED]//", s1, "@example.com"), [s1]),
        ("red_smug_dbl_slash_eq", _join("x=[REDACTED]//", s1, "@example.com"), [s1]),
        ("red_smug_dbl_slash_x", _join("x//[REDACTED]", s1, "@example.com"), [s1]),
        ("red_smug_dbl_slash_single", _join("https://[REDACTED]/", s1, "@example.com"), [s1]),
        ("red_smug_dbl_slash_user", _join("https://user:[REDACTED]//", s1, "@example.com"), [s1]),
        ("red_smug_dbl_slash_pct1", _join("https%3a%2f%2f[REDACTED]%2f%2f", s1, "%40example.com"), [s1]),
        ("red_smug_dbl_slash_pct2", _join("%2f%2f[REDACTED]%2f%2f", s1, "%40example.com"), [s1]),
        ("red_smug_dbl_slash_at", _join("https://[REDACTED]@//", s1, "@example.com"), [s1]),
        ("red_smug_dbl_slash_path", _join("https://example.com/[REDACTED]//", s1, "@example.com"), [s1]),
        ("red_smug_dbl_slash_trail", _join("https://[REDACTED]", s1, "//@example.com"), [s1]),
        ("dbl_slash_red_sp_1", _join("//[REDACTED] ", s1, "@example.com"), [s1]),
        ("dbl_slash_red_sp_2", _join("// [REDACTED]", s1, "@example.com"), [s1]),
        ("dbl_slash_red_sp_3", _join("// [REDACTED] ", s1, "@example.com"), [s1]),
        ("dbl_slash_red_sp_4", _join("https://[REDACTED] ", s1, "@example.com"), [s1]),
        ("dbl_slash_red_sp_5", _join("https://[REDACTED]: ", s1, "@example.com"), [s1]),
        ("dbl_slash_red_sp_6", _join("//[REDACTED]: ", s1, "@example.com"), [s1]),
        ("dbl_slash_red_sp_7", _join("//[REDACTED] : ", s1, "@example.com"), [s1]),
        ("dbl_slash_red_sp_8", _join("url=//[REDACTED] ", s1, "@example.com"), [s1]),
        ("dbl_slash_red_sp_9", _join("prefix// [REDACTED]", s1, "@example.com"), [s1]),
        ("dbl_slash_red_sp_rev", _join("//", s1, " [REDACTED]@example.com"), [s1]),
        ("dbl_slash_red_sp_tab", _join("//[REDACTED]\t", s1, "@example.com"), [s1]),
        ("dbl_slash_red_sp_pct", _join("// [REDACTED] ", s1, "%40example.com"), [s1]),
        ("cli_u_pw", _join("cu", "rl ", "-", "u ", "us", "er:", s1, " https://example.com"), [s1]),
        ("cli_u_pw_attached", _join("cu", "rl ", "-", "u", "us", "er:", s1, " https://example.com"), [s1]),
        ("cli_u_pw_eq", _join("cu", "rl ", "-", "u=", "us", "er:", s1, " https://example.com"), [s1]),
        ("cli_u_pw_q", _join("cu", "rl ", "-", "u ", '"', "us", "er:", s1, '" https://example.com'), [s1]),
        ("cli_u_pw_empty_u", _join("cu", "rl ", "-", "u ", ":", s1, " https://example.com"), [s1]),
        ("cli_u_pw_smug", _join("cu", "rl ", "-", "u ", "[REDACTED]", s1), [s1]),
        ("cli_user_pw", _join("cu", "rl ", "--", "user ", "us", "er:", s1, " https://example.com"), [s1]),
        ("cli_user_pw_eq", _join("cu", "rl ", "--", "user=", "us", "er:", s1, " https://example.com"), [s1]),
        ("cli_user_pw_q", _join("cu", "rl ", "--", "user ", '"', "us", "er:", s1, '" https://example.com'), [s1]),
        ("cli_proxy_u_pw", _join("cu", "rl ", "--", "proxy-user ", "us", "er:", s1, " https://example.com"), [s1]),
        ("cli_proxy_u_pw_eq", _join("cu", "rl ", "--", "proxy-user=", "us", "er:", s1, " https://example.com"), [s1]),
        ("cli_proxy_U_pw", _join("cu", "rl ", "-", "U ", "us", "er:", s1, " https://example.com"), [s1]),
        ("cli_proxy_U_attached", _join("cu", "rl ", "-", "U", "us", "er:", s1, " https://example.com"), [s1]),
        ("uri_q_otp", _join("https://example.com/v?otp=", s1, "&ok=1"), [s1]),
        ("uri_q_totp", _join("https://example.com/v?totp=", s1, "&ok=1"), [s1]),
        ("uri_q_otp_pct1", _join("https://example.com/?next=%2fv%3fotp%3d", s1, "%26ok%3d1"), [s1]),
        ("uri_q_otp_pct2", _join("https://example.com/?next=%252fv%253fotp%253d", s1, "%2526ok%253d1"), [s1]),
        ("uri_q_auth_code", _join("https://example.com/cb?auth_code=", s1, "&ok=1"), [s1]),
        ("uri_q_auth_code_dash", _join("https://example.com/cb?auth-code=", s1, "&ok=1"), [s1]),
        ("uri_q_authcode", _join("https://example.com/cb?authcode=", s1, "&ok=1"), [s1]),
        ("uri_q_auth_code_pct", _join("https://example.com/?next=%2fcb%3fauth%5fcode%3d", s1, "%26ok%3d1"), [s1]),
        ("uri_q_auth_code_dpct", _join("https://example.com/?next=%252fcb%253fauth%252dcode%253d", s1, "%2526ok%253d1"), [s1]),
        ("uri_q_hmac", _join("https://example.com/wh?hmac=", s1, "&ok=1"), [s1]),
        ("uri_q_hmac_sig", _join("https://example.com/wh?hmac_sig=", s1, "&ok=1"), [s1]),
        ("uri_q_hmac_pct", _join("https://example.com/?next=%2fwh%3fhmac%3d", s1, "%26ok%3d1"), [s1]),
        ("uri_q_hmac_pct2", _join("https://example.com/?next=%252fwh%253fhmac%253d", s1, "%2526ok%253d1"), [s1]),
        ("uri_q_x_hub_sig_256", _join("https://example.com/wh?x-hub-signature-256=", s1, "&ok=1"), [s1]),
        ("hdr_api_key_sp", _join("API ", "Key: ", s1), [s1]),
        ("hdr_api_key_sp_lc", _join("api ", "key: ", s1), [s1]),
        ("hdr_api_key_sp_json", _join('{"API ', 'Key": "', s1, '"}'), [s1]),
        ("hdr_api_key_sp_json_esc", _join('{\\"API ', 'Key\\": \\"', s1, '\\"}'), [s1]),
        ("hdr_api_key_sp_curl", _join("cu", "rl ", "-H ", "'API ", "Key: ", s1, "' https://example.com"), [s1]),
        ("discord_p1_26_m", _join("M", "A" * 25, ".", "B" * 6, ".", "C" * 27), ["A" * 25, "C" * 27]),
        ("discord_p1_26_o", _join("O", "A" * 25, ".", "B" * 6, ".", "C" * 27), ["A" * 25, "C" * 27]),
        ("discord_p1_19_m", _join("M", "A" * 18, ".", "B" * 6, ".", "C" * 32), ["A" * 18, "C" * 32]),
        ("discord_p1_19_o", _join("O", "A" * 18, ".", "B" * 6, ".", "C" * 32), ["A" * 18, "C" * 32]),
        ("rev_smug_pct1", _join("https%3a%2f%2f", s1, "%20[REDACTED]%40example.com"), [s1]),
        ("rev_smug_pct2", _join("https%253a%252f%252f", s1, "%20[REDACTED]%2540example.com"), [s1]),
        ("rev_smug_proto_pct2", _join("%252f%252f", s1, "%20[REDACTED]%2540example.com"), [s1]),
        ("rev_smug_chained", _join("https://", s1, " [REDACTED]@//", s2, " [REDACTED]@example.com"), [s1, s2]),
        ("cli_user_pw_like", _join("cu", "rl ", "--", "user ", "0:", s1, " https://example.com"), [s1]),
        ("cli_user_long_digits", _join("cmd ", "--", "user ", "123456"), ["123456"]),
        ("cli_user_leading_zero", _join("cmd ", "--", "user ", "0000"), ["0000"]),
        ("cli_password_zero", _join("cmd ", "--", "password ", "0"), ["password 0"]),
    ]
    for name, inp, forbidden in cases:
        out = y._sanitize_diag(inp)
        for token in forbidden:
            assert token not in out, f"leak in {name}: {out!r}"
        assert y._sanitize_diag(out) == out, f"non-idempotent {name}: {out!r}"


def test_sanitizer_direct_smuggled_rev_red_at():
    s1 = _join("SYNTH", "SECRET", "VAL", "987654")
    s2 = _join("OTH", "ER", "TOK", "432109")
    direct = [
        (_join("//", s1, " [REDACTED]@example.com"), "//[REDACTED]@example.com"),
        (_join("// ", s1, " [REDACTED]@example.com"), "// [REDACTED]@example.com"),
        (_join("//", s1, "\t[REDACTED]@example.com"), "//[REDACTED]@example.com"),
        (_join("//", s1, " [[REDACTED]]@example.com"), "//[REDACTED]@example.com"),
        (_join("https%3a%2f%2f", s1, "%20[REDACTED]%40example.com"), "https%3a%2f%2f[REDACTED]%40example.com"),
        (_join("https%3a%2f%2f%20", s1, "%20[REDACTED]%40example.com"), "https%3a%2f%2f%20[REDACTED]%40example.com"),
        (_join("https%253a%252f%252f", s1, "%20[REDACTED]%2540example.com"), "https%253a%252f%252f[REDACTED]%2540example.com"),
        (_join("%2f%2f", s1, "%20[REDACTED]%40example.com"), "%2f%2f[REDACTED]%40example.com"),
        (_join("%252f%252f", s1, "%20[REDACTED]%2540example.com"), "%252f%252f[REDACTED]%2540example.com"),
        (_join("https://", s1, " [REDACTED]@//", s2, " [REDACTED]@example.com"), "https://[REDACTED]@example.com"),
        (_join("https://", s1, " [REDACTED]@[REDACTED]@example.com"), "https://[REDACTED]@example.com"),
        (_join("https://example.com/", s1, " [REDACTED]@example.com"), _join("https://example.com/", s1, " [REDACTED]@example.com")),
        (_join("//a%2f", s1, " [REDACTED]@example.com"), _join("//a%2f", s1, " [REDACTED]@example.com")),
    ]
    for inp, expected in direct:
        out = y._redact_smuggled_uri_redacted(inp)
        assert out == expected, f"mismatch for {inp!r}: {out!r} != {expected!r}"
        assert y._redact_smuggled_uri_redacted(out) == out, f"non-idempotent: {out!r}"


def test_sanitizer_preserves_benign_text():
    benign = [
        "git@github.com:frdminc/djbclark-ade.git",
        "ssh://git@github.com/frdminc/djbclark-ade.git",
        "https://example.com/api/v1/items?page=2&sort=asc",
        "https://example.com/@author/post",
        "no verified unattended mode for 'cursor'",
        "config/lead-profiles.toml",
        "2026-12-21T04:09:40Z timeout=30s",
        "alice@example.com",
        "exit code=0 status=ok",
        "--mode plan --provider claude --timeout=60 --page=3",
        "python -u script.py",
        "curl --user-agent Mozilla/5.0 https://example.com",
        "adb --user 0 shell id",
        "adb --user 10 shell id",
        "tool -u https://example.com",
        "https://[REDACTED]@example.com ok alice@example.com",
        "https://[REDACTED] ok=1 alice@example.com",
        "https://example.com/[REDACTED]/path alice@example.com",
    ]
    for sample in benign:
        assert y._sanitize_diag(sample) == sample


def test_sanitizer_non_str_and_limit():
    assert y._sanitize_diag(None) == ""
    assert y._sanitize_diag(_EvilStr("hello")) == ""
    s = _join("Bearer ", "A" * 40)
    capped = y._sanitize_diag(s, limit=12)
    assert len(capped) <= 12
    assert "A" * 20 not in capped


def test_sanitizer_linear_time_stress_under_80ms():
    import time

    stress = [
        ("https_bare_at_50k", "https://" + "a" * 50_000 + "@"),
        ("https_bare_at_rep_50k", "https://a@" * 5_000),
        ("https_bare_at_rep_100k", "https://a@" * 10_000),
        ("https_bare_at_empty_50k", "https://@" * 5_555),
        ("https_bare_at_empty_100k", "https://@" * 11_111),
        ("enc_https_bare_at_50k", "https%3a%2f%2f" + "a" * 50_000 + "%40"),
        ("enc_https_bare_at_100k", "https%3a%2f%2f" + "a" * 100_000 + "%40"),
        ("enc_https_bare_at_red_50k", "https%3A%2F%2F[REDACTED]%40" * 1_852),
        ("enc_https_bare_at_red_100k", "https%3A%2F%2F[REDACTED]%40" * 3_704),
        ("enc_https_bare_at_rep_a_50k", "https%3A%2F%2Fa%40" * 2_777),
        ("enc_https_bare_at_rep_a_100k", "https%3A%2F%2Fa%40" * 5_555),
        ("enc_https_bare_at_mix_50k", ("https%3A%2F%2Fa" * 3_333) + "%40"),
        ("enc_https_bare_at_mix_100k", ("https%3A%2F%2Fa" * 6_666) + "%40"),
        ("enc_https_bare_at_sp_50k", "https%3A%2F%2F%20[REDACTED]%40" * 1_500),
        ("enc_https_rev_rep_50k", "https%3a%2f%2fa%20[REDACTED]%40" * 1_800),
        ("enc_https_rev_rep_100k", "https%3a%2f%2fa%20[REDACTED]%40" * 3_600),
        ("enc_https_bare_at_no_ws_50k", "https%3a%2f%2f" * 3_000 + "%40"),
        ("enc_https_bare_at_no_ws_100k", "https%3a%2f%2f" * 6_000 + "%40"),
        ("enc2_https_bare_at_50k", "https%253a%252f%252f" + "a" * 50_000 + "%2540"),
        ("enc2_https_bare_at_100k", "https%253a%252f%252f" + "a" * 100_000 + "%2540"),
        ("enc2_https_bare_at_red_50k", "https%253A%252F%252F[REDACTED]%2540" * 1_500),
        ("enc2_https_bare_at_red_100k", "https%253A%252F%252F[REDACTED]%2540" * 3_000),
        ("https_ats_up_8k", "https://" + "a:b@" * 2_000),
        ("https_ats_up_4k", "https://u:p@" * 4_000),
        ("https_ats_up_8k_rep", "https://u:p@" * 8_000),
        ("auth_red_2700", "Authorization: " + "[REDACTED]" * 270),
        ("token_eq_x5000", "token=" * 5_000),
        ("50k_pem_hdr", _join("-----BEG", "IN PRI", "VATE K", "EY-----") + "A" * 50_000),
        ("50k_query", "?a=1&" * 10_000),
        ("100k_query", "?a=1&" * 20_000),
        ("50k_auth_nl", "Authorization: Bearer " + "a\n " * 16_666),
        ("50k_cookie", "Cookie: " + "a=b; " * 10_000),
        ("50k_eq", "token=" + "=" * 50_000),
        ("100k_eq", "token=" + "=" * 100_000),
        ("50k_colon", "a:" * 25_000),
        ("100k_colon", "a:" * 50_000),
        ("50k_yaml_tok", "token: " * 7_000),
        ("50k_cli_u", "-u " * 16_000),
        ("50k_smug_1", "//[REDACTED] " * 4_000 + "@"),
        ("50k_smug_2", "//[REDACTED] ok " * 3_000 + "@"),
        ("50k_smug_3", "//" * 25_000 + "[REDACTED]@"),
        ("50k_smug_4", ("https://[REDACTED]a" * 2_500) + " " + ("b" * 25_000) + "@"),
        ("50k_smug_5", "[REDACTED]/" * 4_500 + "@"),
        ("50k_smug_rev", "//a" * 5_000 + " [REDACTED]@"),
        ("50k_brack", "token=" + "[[" * 12_500 + "s" + "]]" * 12_500),
        ("100k_https_clean", "https://example.com/p?" + "k=v&" * 25_000),
    ]
    for name, payload in stress:
        t0 = time.perf_counter()
        _ = y._sanitize_diag(payload, limit=500_000)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.08, f"{name} took {elapsed:.4f}s"

    # Confirm linear scaling (not quadratic) on repeated encoded opener+[REDACTED]%40.
    def _best(payload: str) -> float:
        times = []
        for _ in range(3):
            t0 = time.perf_counter()
            y._sanitize_diag(payload, limit=500_000)
            times.append(time.perf_counter() - t0)
        return min(times)

    t1 = _best("https%3A%2F%2F[REDACTED]%40" * 1_852)
    t2 = _best("https%3A%2F%2F[REDACTED]%40" * 3_704)
    assert t1 < 0.08 and t2 < 0.08 and t2 < t1 * 3.0, (
        f"non-linear enc_https_bare_at scaling: t1={t1:.4f}s t2={t2:.4f}s"
    )
