"""Offline contract and safety cases, based on sanitized aiuse 1.5/Paseo shapes."""
import copy
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('quota_signals', ROOT / 'bin/quota_signals.py')
qs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(qs)
FIXTURES = ROOT / 'tests/fixtures/quota-signals'
NOW = qs.stamp('2026-11-12T12:05:00Z')
START = qs.stamp('2026-11-12T11:59:00Z')


@pytest.fixture
def inputs():
    return (json.loads((FIXTURES / 'aiuse.json').read_text()),
            json.loads((FIXTURES / 'paseo.json').read_text()),
            qs.load_config(ROOT / 'config/quota-signals.toml'))


def run(inputs):
    aiuse, paseo, cfg = inputs
    return next(p for p in qs.evaluate(aiuse, paseo, NOW, START, cfg)['pools'] if p['pool'] == 'codex/default')


def test_conserve(inputs):
    result = run(inputs)
    assert result['routable'] and result['conserve'] and not result['surplus']
    assert result['windows'][0]['projected_remaining_percent'] == -20


def test_surplus(inputs):
    inputs[0]['available'][0]['windows'][0]['pace_ratio'] = 0.2
    assert run(inputs)['surplus'] and not run(inputs)['conserve']


@pytest.mark.parametrize('field,value', [('collected_at', None), ('collected_at', 'bad'),
    ('collected_at', '2026-11-12T11:00:00Z'), ('collected_at', '2026-11-12T11:59:00Z'),
    ('collected_at', '2026-11-12T13:00:00Z'), ('stale', True), ('fresh', False),
    ('usable_now', False), ('headroom_percent', None), ('requires_operator_approval', True)])
def test_unknown_stale_and_gated_fail_closed(inputs, field, value):
    inputs[0]['available'][0][field] = value
    result = run(inputs)
    assert not result['routable'] and not result['surplus']


@pytest.mark.parametrize('field,value', [('remaining_percent', None), ('remaining_percent', float('nan')),
    ('remaining_percent', True), ('resets_at', None), ('resets_at', '2026-11-12T11:00:00Z'),
    ('state', 'unknown')])
def test_bad_window_fails_closed(inputs, field, value):
    inputs[0]['available'][0]['windows'][0][field] = value
    assert not run(inputs)['routable']


@pytest.mark.parametrize('field,value', [('pace_ratio', None), ('pace_ratio', float('inf')),
    ('pace_early', True), ('pace_early', None), ('window_minutes', 0)])
def test_no_prediction_from_unreliable_pace(inputs, field, value):
    inputs[0]['available'][0]['windows'][0][field] = value
    result = run(inputs)
    assert result['routable'] and not result['surplus'] and not result['conserve']


def test_tighter_paseo_caps_surplus(inputs):
    inputs[0]['available'][0]['windows'][0]['pace_ratio'] = 0.2
    inputs[1][0]['report']['windows'][0]['remainingPct'] = 5
    assert not run(inputs)['surplus']
    assert run(inputs)['conserve']


def test_stale_paseo_only_zero_vetoes(inputs):
    inputs[1][0]['fetchedAt'] = '2026-11-12T10:00:00Z'
    inputs[1][0]['report']['windows'][0]['remainingPct'] = 5
    assert run(inputs)['remaining_percent'] == 40
    inputs[1][0]['report']['windows'][0]['remainingPct'] = 0
    assert not run(inputs)['routable']


def test_paseo_unknown_never_creates_headroom(inputs):
    inputs[0]['available'] = []
    assert not run(inputs)['routable']


def test_paseo_failure_does_not_loosen_primary(inputs):
    inputs[1][0]['report'] = {'status': 'unavailable'}
    assert run(inputs)['conserve']


def test_fable_not_shared_quota(inputs):
    inputs[1][0]['report']['windows'].append({'id': 'weekly_model_fable', 'remainingPct': 0})
    inputs[0]['available'][0]['windows'].append({
        'window_id': 'weekly_model_fable', 'label': 'Weekly Fable',
        'pool_family': 'fable', 'quota_scope': 'model_sublimit',
        'remaining_percent': 0, 'state': 'exhausted'})
    assert run(inputs)['routable']


def test_multiple_windows_veto_surplus_and_preserve_conservation(inputs):
    row = inputs[0]['available'][0]
    other = copy.deepcopy(row['windows'][0])
    other['pace_ratio'] = 0.1
    row['windows'].append(other)
    assert run(inputs)['conserve'] and not run(inputs)['surplus']


def test_missing_pool_is_explicit(inputs):
    pools = qs.evaluate(*inputs[:2], NOW, START, inputs[2])['pools']
    pool_names = {p['pool'] for p in pools}
    assert 'antigravity/gemini_argon' not in pool_names
    assert 'antigravity/gemini' in pool_names
    claude_gpt = next(p for p in pools if p['pool'] == 'antigravity/claude_gpt')
    assert not claude_gpt['routable'] and claude_gpt['reason'] == 'missing_or_ambiguous_pool'


def test_ambiguous_accounts_fail_closed(inputs):
    inputs[0]['available'].append(copy.deepcopy(inputs[0]['available'][0]))
    assert not run(inputs)['routable']


def test_surplus_horizon(inputs):
    inputs[0]['available'][0]['windows'][0]['pace_ratio'] = 0.2
    inputs[2]['surplus_horizon_hours'] = 12
    assert not run(inputs)['surplus']


def test_threshold_config(inputs):
    inputs[2]['conserve_deficit_percent'] = 25
    assert not run(inputs)['conserve']


def test_command_collection_fail_closed(inputs, monkeypatch):
    def fail(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 60)
    monkeypatch.setattr(qs.subprocess, 'run', fail)
    assert qs.collect(None, ['aiuse', '--available', '--json'], inputs[2]) is None


def test_offline_cli(capsys):
    assert qs.main(['--aiuse-json', str(FIXTURES / 'aiuse.json'), '--paseo-json',
                    str(FIXTURES / 'paseo.json'), '--wave-start', START.isoformat(),
                    '--now', NOW.isoformat()]) == 0
    assert json.loads(capsys.readouterr().out)['schema_version'] == 1


def test_malformed_window_is_unroutable(inputs):
    inputs[0]['available'][0]['windows'] = [None]
    assert not run(inputs)['routable']


def test_small_deficit_vetoes_other_window_surplus(inputs):
    row = inputs[0]['available'][0]
    row['windows'][0]['pace_ratio'] = 0.84  # -2%, below conservation alert threshold
    other = copy.deepcopy(row['windows'][0])
    other['pace_ratio'] = 0.1
    row['windows'].append(other)
    assert not run(inputs)['conserve'] and not run(inputs)['surplus']


def test_live_clock_is_sampled_after_collection(inputs, monkeypatch, capsys):
    class Clock:
        calls = 0
        @classmethod
        def now(cls, tz):
            cls.calls += 1
            return qs.stamp('2026-11-12T11:59:30Z') if cls.calls == 1 else NOW
    values = iter(inputs[:2])
    monkeypatch.setattr(qs, 'datetime', type('TestClock', (Clock,),
        {'fromisoformat': staticmethod(qs.datetime.fromisoformat)}))
    monkeypatch.setattr(qs, 'collect', lambda *args: next(values))
    assert qs.main(['--wave-start', START.isoformat()]) == 0
    data = json.loads(capsys.readouterr().out)
    codex = next(p for p in data['pools'] if p['pool'] == 'codex/default')
    assert codex['routable']


@pytest.mark.parametrize('metadata', [
    {'pool_family': 'other'}, {'quota_scope': 'model_sublimit'},
    {'label': 'Weekly Fable'}, {'id': 'weekly_model_fable'},
    {'window_id': 'weekly_model_fable'},
])
def test_aiuse_filters_foreign_and_model_windows(inputs, metadata):
    inputs[0]['available'][0]['windows'].append(
        dict(remaining_percent=0, state='exhausted', **metadata))
    assert run(inputs)['routable']
    assert len(run(inputs)['windows']) == 1


def test_only_foreign_windows_is_unknown(inputs):
    inputs[0]['available'][0]['windows'] = [
        {'pool_family': 'other', 'remaining_percent': 50}]
    assert not run(inputs)['routable']
    assert run(inputs)['reason'] == 'no_applicable_windows'


def test_own_fable_sublimit_still_binds(inputs):
    row = inputs[0]['available'][0]
    row.update(pool_family='fable', quota_scope='model_sublimit')
    row['windows'][0].update(pool_family='fable', quota_scope='model_sublimit',
                             label='Weekly Fable', remaining_percent=0)
    pools = qs.evaluate(*inputs[:2], NOW, START, inputs[2])['pools']
    fable = next(p for p in pools if p['pool'] == 'codex/fable')
    assert not fable['routable'] and fable['conserve']


def test_cursor_grok_does_not_hide_empty_included_pools(inputs):
    cursor = json.loads((FIXTURES / 'cursor-split.json').read_text())
    pools = qs.evaluate(cursor, [], NOW, START, inputs[2])['pools']
    cursor_pools = {p['pool']: p for p in pools if p['pool'].startswith('cursor/')}
    assert cursor_pools['cursor/grok_bot']['routable']
    assert cursor_pools['cursor/grok_bot']['remaining_percent'] == 82.072928
    for family in ('total', 'auto', 'third_party'):
        assert not cursor_pools[f'cursor/{family}']['routable']
        assert cursor_pools[f'cursor/{family}']['reason'] == 'missing_or_ambiguous_pool'


@pytest.mark.parametrize('unknown_parent', [False, True])
@pytest.mark.parametrize('parent_location', ['row', 'window'])
def test_model_pool_retains_shared_parent_window(inputs, unknown_parent, parent_location):
    row = inputs[0]['available'][0]
    row.update(provider='claude', pool_family='fable', quota_scope='model_sublimit',
               shared_pool_family='default')
    parent = row['windows'][0]
    parent.update(pool_family='default', quota_scope='shared')
    cap = copy.deepcopy(parent)
    cap.update(pool_family='fable', quota_scope='model_sublimit', label='Weekly Fable',
               remaining_percent=80, pace_ratio=0.1)
    if parent_location == 'window':
        row.pop('shared_pool_family')
        cap['shared_pool_family'] = 'default'
    row['windows'].append(cap)
    if unknown_parent:
        parent['remaining_percent'] = None
    pools = qs.evaluate(*inputs[:2], NOW, START, inputs[2])['pools']
    fable = next(p for p in pools if p['pool'] == 'claude/fable')
    assert not fable['surplus']
    if unknown_parent:
        assert not fable['routable']
    else:
        assert fable['conserve'] and len(fable['windows']) == 2


_VALID_CONFIG_HEAD = """\
max_age_seconds = 1500
command_timeout_seconds = 60
conserve_deficit_percent = 5
surplus_min_percent = 20
surplus_horizon_hours = 24
"""


def _write_config(path, extra='', timeout='60', horizon='24'):
    text = (
        f'max_age_seconds = 1500\n'
        f'command_timeout_seconds = {timeout}\n'
        f'conserve_deficit_percent = 5\n'
        f'surplus_min_percent = 20\n'
        f'surplus_horizon_hours = {horizon}\n'
        f'{extra}\n'
    )
    path.write_text(text, encoding='utf-8')
    return path


def test_config_rejects_symlink_fifo_oversized_and_invalid_utf8(tmp_path, monkeypatch):
    real = _write_config(tmp_path / 'real.toml', '[[pools]]\nprovider = "codex"\n')
    link = tmp_path / 'link.toml'
    link.symlink_to(real)
    with pytest.raises(OSError):
        qs.load_config(link)

    fifo = tmp_path / 'cfg.fifo'
    import os
    os.mkfifo(fifo)
    with pytest.raises(ValueError):
        qs.load_config(fifo)

    monkeypatch.setattr(qs, 'MAX_CONFIG_BYTES', 32)
    with pytest.raises(ValueError):
        qs.load_config(real)
    monkeypatch.undo()

    bad_utf8 = tmp_path / 'bad.toml'
    bad_utf8.write_bytes(b'\xff\xfe')
    with pytest.raises(ValueError):
        qs.load_config(bad_utf8)

    bad_toml = tmp_path / 'broken.toml'
    bad_toml.write_text('max_age_seconds = [unclosed', encoding='utf-8')
    with pytest.raises(ValueError):
        qs.load_config(bad_toml)

    def boom(_text):
        raise RecursionError('deep')

    monkeypatch.setattr(qs.tomllib, 'loads', boom)
    with pytest.raises(ValueError):
        qs.load_config(real)


def test_json_file_rejects_symlink_fifo_oversized_and_invalid_utf8(tmp_path, inputs, monkeypatch):
    real = tmp_path / 'real.json'
    real.write_text('{"available": []}', encoding='utf-8')
    link = tmp_path / 'link.json'
    link.symlink_to(real)
    assert qs.collect(link, ['aiuse', '--available', '--json'], inputs[2]) is None

    fifo = tmp_path / 'data.fifo'
    import os
    os.mkfifo(fifo)
    assert qs.collect(fifo, ['aiuse', '--available', '--json'], inputs[2]) is None

    monkeypatch.setattr(qs, 'MAX_JSON_BYTES', 8)
    assert qs.collect(real, ['aiuse', '--available', '--json'], inputs[2]) is None
    monkeypatch.undo()

    bad_utf8 = tmp_path / 'bad.json'
    bad_utf8.write_bytes(b'\xff\xfe')
    assert qs.collect(bad_utf8, ['aiuse', '--available', '--json'], inputs[2]) is None


@pytest.mark.parametrize('payload', [
    '{"a": NaN}',
    '{"a": Infinity}',
    '{"a": -Infinity}',
    '{"a": 1e999}',
    '{"a": -1e999}',
    '{"a": 1, "a": 2}',
])
def test_strict_json_rejects_nonfinite_and_duplicate_keys(tmp_path, inputs, monkeypatch, payload):
    data_path = tmp_path / 'bad.json'
    data_path.write_text(payload, encoding='utf-8')
    assert qs.collect(data_path, ['aiuse', '--available', '--json'], inputs[2]) is None

    class FakeProc:
        returncode = 0
        stdout = payload
        stderr = 'secret-stderr'

    monkeypatch.setattr(qs.subprocess, 'run', lambda *args, **kwargs: FakeProc())
    assert qs.collect(None, ['aiuse', '--available', '--json'], inputs[2]) is None


def test_strict_json_catches_recursion_error(tmp_path, inputs, monkeypatch):
    data_path = tmp_path / 'ok.json'
    data_path.write_text('{}', encoding='utf-8')

    def boom(*args, **kwargs):
        raise RecursionError('too deep')

    monkeypatch.setattr(qs.json, 'loads', boom)
    assert qs.collect(data_path, ['aiuse', '--available', '--json'], inputs[2]) is None
    with pytest.raises(ValueError):
        qs._loads_strict_json('{}')


def test_command_timeout_seconds_cap(tmp_path, inputs, monkeypatch):
    cfg_path = _write_config(tmp_path / 'huge-timeout.toml', '[[pools]]\nprovider = "codex"\n', timeout='1e20')
    with pytest.raises(ValueError):
        qs.load_config(cfg_path)

    horizon_path = _write_config(tmp_path / 'huge-horizon.toml', '[[pools]]\nprovider = "codex"\n', horizon='1e308')
    with pytest.raises(ValueError):
        qs.load_config(horizon_path)

    bool_path = _write_config(tmp_path / 'bool-timeout.toml', '[[pools]]\nprovider = "codex"\n', timeout='true')
    with pytest.raises(ValueError):
        qs.load_config(bool_path)

    called = False

    def fail_if_called(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError('subprocess.run should not be called')

    inputs[2]['command_timeout_seconds'] = 1e20
    monkeypatch.setattr(qs.subprocess, 'run', fail_if_called)
    assert qs.collect(None, ['aiuse', '--available', '--json'], inputs[2]) is None
    assert not called


@pytest.mark.parametrize('returncode', [True, False, 0.0, '0', None])
def test_subprocess_rejects_non_int_and_bool_returncode(inputs, monkeypatch, returncode):
    captured = {}

    class FakeProc:
        stdout = '{"available": []}'
        stderr = 'do-not-leak'

    proc = FakeProc()
    proc.returncode = returncode

    def fake_run(argv, **kwargs):
        captured.update(kwargs)
        return proc

    monkeypatch.setattr(qs.subprocess, 'run', fake_run)
    assert qs.collect(None, ['aiuse', '--available', '--json'], inputs[2]) is None
    assert captured['stdin'] is subprocess.DEVNULL
    assert captured['encoding'] == 'utf-8'
    assert captured['errors'] == 'replace'
    assert captured['check'] is False


@pytest.mark.parametrize('exc_cls', [OSError, ValueError, OverflowError, subprocess.SubprocessError, RecursionError])
def test_subprocess_exceptions_fail_closed(inputs, monkeypatch, exc_cls):
    def boom(*args, **kwargs):
        if exc_cls is subprocess.SubprocessError:
            raise subprocess.SubprocessError('boom')
        raise exc_cls('boom')

    monkeypatch.setattr(qs.subprocess, 'run', boom)
    assert qs.collect(None, ['aiuse', '--available', '--json'], inputs[2]) is None


def test_embedded_nul_and_control_chars_in_argv_and_cli_paths(inputs, monkeypatch, capsys):
    called = False

    def fake_run(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError('should not execute')

    monkeypatch.setattr(qs.subprocess, 'run', fake_run)
    assert qs.collect(None, ['aiuse', 'bad\x00arg'], inputs[2]) is None
    assert qs.collect(None, [], inputs[2]) is None
    assert qs.collect(None, ['aiuse', 123], inputs[2]) is None
    assert not called

    for flag in ('--config', '--aiuse-json', '--paseo-json'):
        rc = qs.main([flag, 'bad\x00path', '--wave-start', START.isoformat(), '--now', NOW.isoformat()])
        assert rc == 2
        err = capsys.readouterr().err
        assert 'bad\x00path' not in err
        rc_ctrl = qs.main([flag, 'bad\npath', '--wave-start', START.isoformat(), '--now', NOW.isoformat()])
        assert rc_ctrl == 2


def test_stamp_validation_and_overflow_safety(monkeypatch):
    assert qs.stamp(None) is None
    assert qs.stamp(123) is None
    assert qs.stamp('') is None
    assert qs.stamp('2026-11-12T12:00:00Z\n') is None
    assert qs.stamp('2026-11-12T12:00:00\x00Z') is None
    assert qs.stamp('2026-11-12T12:00:00+' + '0' * 130) is None
    assert qs.stamp('0001-01-01T00:00:00+14:00') is None

    plus_two = qs.stamp('2026-11-12T12:05:00+02:00')
    assert plus_two is not None and plus_two.isoformat() == '2026-11-12T12:05:00+02:00'

    class BadTz:
        def utcoffset(self, dt):
            return None

    class OverflowTz:
        def utcoffset(self, dt):
            raise OverflowError('boom')

    class BadAstimezone:
        tzinfo = type('FakeTz', (), {'utcoffset': lambda self, dt: 0})()

        def astimezone(self, tz):
            raise OverflowError('boom')

    for fake_dt in (
        type('DtNoneOffset', (), {'tzinfo': BadTz()})(),
        type('DtOverflowOffset', (), {'tzinfo': OverflowTz()})(),
        BadAstimezone(),
    ):
        monkeypatch.setattr(qs, 'datetime', type('FakeClock', (), {'fromisoformat': staticmethod(lambda _s, d=fake_dt: d)}))
        assert qs.stamp('2026-11-12T12:05:00Z') is None


def test_fresh_and_paseo_caps_handle_overflow_and_bad_source_id(inputs):
    class OverflowNow:
        def __sub__(self, other):
            raise OverflowError('boom')

        def __ge__(self, other):
            raise OverflowError('boom')

        def __le__(self, other):
            raise OverflowError('boom')

    assert not qs.fresh('2026-11-12T12:00:00Z', OverflowNow(), inputs[2])
    inputs[1][0]['sourceId'] = ['codex']
    assert qs.paseo_caps(inputs[1], 'codex', NOW, inputs[2]) == []
    inputs[1][0]['sourceId'] = 'codex'
    assert qs.paseo_caps(inputs[1], 'codex', OverflowNow(), inputs[2]) == []
    assert qs.paseo_caps(inputs[1], '', NOW, inputs[2]) == []


@pytest.mark.parametrize('bad_family', [['bad'], {'k': 'v'}, 123])
def test_unhashable_pool_family_handled_safely(inputs, bad_family):
    row = inputs[0]['available'][0]
    row['pool_family'] = bad_family
    result = qs.evaluate(inputs[0], inputs[1], NOW, START, inputs[2])
    codex = next(p for p in result['pools'] if p['pool'] == 'codex/default')
    assert codex['routable']

    row['pool_family'] = 'default'
    row['windows'][0]['pool_family'] = bad_family
    res_win = qs.evaluate(inputs[0], inputs[1], NOW, START, inputs[2])
    codex_win = next(p for p in res_win['pools'] if p['pool'] == 'codex/default')
    assert not codex_win['routable'] and codex_win['reason'] == 'unknown_window'


def test_projected_overflow_stays_finite_for_strict_json(inputs):
    row = inputs[0]['available'][0]
    row['windows'][0]['pace_ratio'] = 1e307
    output = qs.evaluate(inputs[0], inputs[1], NOW, START, inputs[2])
    encoded = json.dumps(output, allow_nan=False)
    decoded = json.loads(encoded)
    codex = next(p for p in decoded['pools'] if p['pool'] == 'codex/default')
    assert codex['routable']
    assert not codex['surplus']
    assert codex['reason'] == 'pace_unavailable_or_early'
    assert codex['windows'][0]['projected_remaining_percent'] is None


@pytest.mark.parametrize('pools_toml', [
    'pools = ["codex"]',
    '[[pools]]\nfamily = "gemini"',
    '[[pools]]\nprovider = ""',
    '[[pools]]\nprovider = "   "',
    '[[pools]]\nprovider = "codex\\n"',
    '[[pools]]\nprovider = "codex\\u0000"',
    '[[pools]]\nprovider = "codex"\nfamily = 123',
    '[[pools]]\nprovider = "codex"\nfamily = "bad\\t"',
    '[[pools]]\nprovider = "codex"\npaseo_source = 123',
    '[[pools]]\nprovider = "codex"\npaseo_source = "bad\\u007f"',
])
def test_load_config_rejects_invalid_pools_entries(tmp_path, pools_toml):
    cfg_path = tmp_path / 'invalid-pools.toml'
    cfg_path.write_text(f'{_VALID_CONFIG_HEAD}{pools_toml}\n', encoding='utf-8')
    with pytest.raises(ValueError):
        qs.load_config(cfg_path)


def test_cli_keyboard_interrupt_returns_130(monkeypatch):
    def interrupt(_path):
        raise KeyboardInterrupt()

    monkeypatch.setattr(qs, 'load_config', interrupt)
    assert qs.main(['--wave-start', START.isoformat(), '--now', NOW.isoformat()]) == 130


def test_huge_ints_fail_closed_without_overflow_error(tmp_path, inputs, monkeypatch, capsys):
    assert qs.number(10**400) is None
    assert qs.number(-10**400) is None
    assert qs.number(10**400, 100) is None

    huge_toml = '1' + '0' * 349
    for field in ('max_age_seconds', 'command_timeout_seconds'):
        cfg_text = (
            f'max_age_seconds = {huge_toml if field == "max_age_seconds" else 1500}\n'
            f'command_timeout_seconds = {huge_toml if field == "command_timeout_seconds" else 60}\n'
            'conserve_deficit_percent = 5\n'
            'surplus_min_percent = 20\n'
            'surplus_horizon_hours = 24\n'
            '[[pools]]\nprovider = "codex"\n'
        )
        cfg_path = tmp_path / f'huge-{field}.toml'
        cfg_path.write_text(cfg_text, encoding='utf-8')
        with pytest.raises(ValueError):
            qs.load_config(cfg_path)
        rc = qs.main([
            '--config', str(cfg_path),
            '--wave-start', START.isoformat(),
            '--now', NOW.isoformat(),
        ])
        assert rc == 2
        capsys.readouterr()

    huge_int = int(huge_toml)
    for field in ('headroom_percent', 'remaining_percent', 'window_minutes', 'pace_ratio'):
        aiuse = copy.deepcopy(inputs[0])
        if field == 'headroom_percent':
            aiuse['available'][0][field] = huge_int
        else:
            aiuse['available'][0]['windows'][0][field] = huge_int
        aiuse_path = tmp_path / f'huge-aiuse-{field}.json'
        aiuse_path.write_text(json.dumps(aiuse), encoding='utf-8')
        paseo_path = tmp_path / 'paseo-ok.json'
        paseo_path.write_text(json.dumps(inputs[1]), encoding='utf-8')
        rc = qs.main([
            '--aiuse-json', str(aiuse_path),
            '--paseo-json', str(paseo_path),
            '--wave-start', START.isoformat(),
            '--now', NOW.isoformat(),
        ])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        codex = next(p for p in payload['pools'] if p['pool'] == 'codex/default')
        if field in ('headroom_percent', 'remaining_percent'):
            assert not codex['routable']
        else:
            assert codex['routable'] and not codex['surplus'] and not codex['conserve']
            assert codex['reason'] == 'pace_unavailable_or_early'

    for field in ('remainingPct', 'usedPct'):
        paseo = copy.deepcopy(inputs[1])
        win = paseo[0]['report']['windows'][0]
        win.pop('remainingPct', None)
        win.pop('usedPct', None)
        win[field] = huge_int
        aiuse_path = tmp_path / 'aiuse-ok.json'
        aiuse_path.write_text(json.dumps(inputs[0]), encoding='utf-8')
        paseo_path = tmp_path / f'huge-paseo-{field}.json'
        paseo_path.write_text(json.dumps(paseo), encoding='utf-8')
        rc = qs.main([
            '--aiuse-json', str(aiuse_path),
            '--paseo-json', str(paseo_path),
            '--wave-start', START.isoformat(),
            '--now', NOW.isoformat(),
        ])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        codex = next(p for p in payload['pools'] if p['pool'] == 'codex/default')
        assert codex['remaining_percent'] == 40

    def overflow(_path):
        raise OverflowError('boom')

    monkeypatch.setattr(qs, 'load_config', overflow)
    assert qs.main(['--wave-start', START.isoformat(), '--now', NOW.isoformat()]) == 2
    assert 'OverflowError' in capsys.readouterr().err


@pytest.mark.parametrize('bad_char', ['\x85', '\u202e', '\u2028', '\u2029'])
def test_has_control_chars_rejects_unicode_controls_and_separators(tmp_path, bad_char):
    assert qs._has_control_chars(bad_char)
    with pytest.raises(ValueError):
        qs._validate_cli_path(f'a{bad_char}b')
    assert qs.stamp(f'2026-11-12T12:00:00Z{bad_char}') is None
    cfg_path = tmp_path / 'ctrl.toml'
    cfg_path.write_text(
        f'{_VALID_CONFIG_HEAD}[[pools]]\nprovider = "codex{bad_char}"\n',
        encoding='utf-8',
    )
    with pytest.raises(ValueError):
        qs.load_config(cfg_path)


def test_collect_checks_utf8_byte_length_and_rejects_leading_hyphen_argv0(inputs, monkeypatch):
    class FakeProc:
        returncode = 0
        stdout = '{"a":"éé"}'  # 10 chars, 12 UTF-8 bytes
        stderr = ''

    monkeypatch.setattr(qs, 'MAX_JSON_BYTES', 10)
    monkeypatch.setattr(qs.subprocess, 'run', lambda *args, **kwargs: FakeProc())
    assert qs.collect(None, ['aiuse', '--available', '--json'], inputs[2]) is None

    FakeProc.stdout = '{"a":"xy"}'  # 10 chars, 10 UTF-8 bytes
    assert qs.collect(None, ['aiuse', '--available', '--json'], inputs[2]) == {'a': 'xy'}

    called = False

    def fail_if_called(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError('subprocess.run should not be called')

    monkeypatch.setattr(qs.subprocess, 'run', fail_if_called)
    assert qs.collect(None, ['-aiuse', '--available'], inputs[2]) is None
    assert not called


def test_read_regular_bytes_validates_inputs_and_guards_close(tmp_path, monkeypatch):
    with pytest.raises(ValueError):
        qs._read_regular_bytes(None, 10)

    sample = tmp_path / 'sample.txt'
    sample.write_bytes(b'hello')

    real_os = qs.os
    opened = False

    class OpenTrackingOs:
        def __getattr__(self, name):
            return getattr(real_os, name)

        def open(self, *args, **kwargs):
            nonlocal opened
            opened = True
            return real_os.open(*args, **kwargs)

    monkeypatch.setattr(qs, 'os', OpenTrackingOs())
    with pytest.raises(ValueError):
        qs._read_regular_bytes(sample, -1)
    assert not opened
    with pytest.raises(ValueError):
        qs._read_regular_bytes(sample, True)
    assert not opened

    class CloseBoomOs:
        def __getattr__(self, name):
            return getattr(real_os, name)

        def close(self, fd):
            real_os.close(fd)
            raise OSError('close boom')

    monkeypatch.setattr(qs, 'os', CloseBoomOs())
    assert qs._read_regular_bytes(sample, 10) == b'hello'

    class FstatAndCloseBoomOs(CloseBoomOs):
        def fstat(self, _fd):
            raise RuntimeError('primary error')

    monkeypatch.setattr(qs, 'os', FstatAndCloseBoomOs())
    with pytest.raises(RuntimeError, match='primary error'):
        qs._read_regular_bytes(sample, 10)


def test_signal_nan_collected_at_is_strict_json_safe(inputs):
    inputs[0]['available'][0]['collected_at'] = float('nan')
    output = qs.evaluate(inputs[0], inputs[1], NOW, START, inputs[2])
    encoded = json.dumps(output, allow_nan=False)
    decoded = json.loads(encoded)
    codex = next(p for p in decoded['pools'] if p['pool'] == 'codex/default')
    assert codex['collected_at'] is None
    assert not codex['routable']
    assert codex['reason'] == 'stale_or_pre_wave_reading'
