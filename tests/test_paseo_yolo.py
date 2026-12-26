"""Exact native catalogs and effective readback, never provider-label inference."""
import json
import shutil
import subprocess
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


NODE = shutil.which("node")
# Single documented divergence: PR #1472 added `hermes: "full-access"` to bin/paseo_yolo.py
# for same-provider Hermes lead self-handoff, while plugins/ade-yolo/server/yolo-lib.mjs
# intentionally omits `hermes` (yolo-lib.test.mjs asserts it refuses). Every other key and
# mode ID must match exactly.
PYTHON_ONLY_YOLO_MODES: dict[str, str] = {"hermes": "full-access"}


def _plugin_yolo_by_provider() -> dict[str, dict[str, str]]:
    script = 'import { YOLO_BY_PROVIDER } from "./server/yolo-lib.mjs"; console.log(JSON.stringify(YOLO_BY_PROVIDER));'
    result = subprocess.run(
        [NODE, "--input-type=module", "-e", script],
        cwd=REPO_ROOT / "plugins" / "ade-yolo",
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout)


@pytest.mark.skipif(NODE is None, reason="Node is not installed")
def test_yolo_mode_by_provider_matches_plugin_table():
    raw = _plugin_yolo_by_provider()
    assert isinstance(raw, dict) and raw
    plugin_modes = {}
    for provider, entry in raw.items():
        assert isinstance(entry, dict)
        mode_id = entry.get("modeId")
        assert isinstance(mode_id, str) and mode_id, f"missing modeId for {provider!r}: {entry!r}"
        plugin_modes[provider] = mode_id
    overlap = sorted(set(plugin_modes) & set(PYTHON_ONLY_YOLO_MODES))
    assert not overlap, f"update PYTHON_ONLY_YOLO_MODES now that plugin includes {overlap}"
    assert y.YOLO_MODE_BY_PROVIDER == {**plugin_modes, **PYTHON_ONLY_YOLO_MODES}


def test_claude_mcp_chrome_devtools_stays_refused_by_paseo_yolo():
    provider = "claude-mcp-chrome-devtools"
    assert provider not in y.YOLO_MODE_BY_PROVIDER
    assert y.yolo_mode(provider) is None
    assert y.plan_unattended_config(provider, catalog(provider, ["auto", "bypassPermissions"]))["status"] == "unavailable"
    labels = {"provider": provider, "enabled": "Enabled", "status": "available", "modes": "Default, Bypass"}
    assert y.plan_launch_config(provider, labels)["status"] == "unavailable"
    with pytest.raises(y.ModeUnavailable):
        y.resolve_launch_mode(f"{provider}/sonnet")
