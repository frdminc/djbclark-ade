"""Isolated Pi durable evidence fixtures. No live session or credentials."""
import datetime
import json
import os
import stat
import sys
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'bin'))
import ade_first_turn
from ade_first_turn import pi_first_turn, owned_read, stamp, _loads_strict_json, EvidenceError

@pytest.fixture
def evidence(tmp_path):
    cwd = '/fixture/project'
    transcript = tmp_path / 'session.jsonl'
    record = {'provider': 'pi', 'successor': 'fixture-id', 'cwd': cwd, 'model': 'pool/model',
              'ack_observed_at': '2026-11-18T12:00:00.500000+00:00'}
    home = tmp_path / 'home'
    p = home / 'agents/fixture-project/fixture-id.json'
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps({'id': 'fixture-id', 'cwd': cwd, 'provider': 'pi', 'config': {'model': 'pool/model'},
        'persistence': {'provider': 'pi', 'sessionId': 'session-id', 'nativeHandle': str(transcript)}}))
    header = {'type': 'session', 'version': 3, 'id': 'session-id', 'cwd': cwd}
    terminal = {'type': 'message', 'id': 'e1', 'parentId': None, 'timestamp': '2026-11-18T12:00:01Z',
        'message': {'role': 'assistant', 'stopReason': 'stop', 'usage': {'output': 12},
                    'content': [{'type': 'text', 'text': 'read checkpoint, next action is test'}]}}
    def write(*entries):
        transcript.write_text('\n'.join(json.dumps(x) for x in [header, *(entries or [terminal])]) + '\n')
    write()
    return home, record, transcript, terminal, write

def test_completed_native_terminal_after_ack(evidence):
    home, record, _, terminal, _ = evidence
    result = pi_first_turn(home, record, {'Status': 'idle'})
    assert result['state'] == 'complete' and result['entry_id'] == terminal['id']
    assert 'read checkpoint' not in json.dumps(result)

@pytest.mark.parametrize('reason', ['error', 'aborted'])
def test_native_failure_is_secret_safe(evidence, reason):
    home, record, _, terminal, write = evidence
    terminal['message'].update(stopReason=reason, errorMessage='SECRET_SENTINEL')
    write(terminal)
    result = pi_first_turn(home, record, {'Status': 'idle'})
    assert result['state'] == 'failed' and 'SECRET' not in json.dumps(result)

@pytest.mark.parametrize('change', ['stale', 'tool', 'empty', 'zero', 'user'])
def test_non_real_or_pre_ack_terminal_does_not_accept(evidence, change):
    home, record, _, terminal, write = evidence
    if change == 'stale': terminal['timestamp'] = '2026-11-18T12:00:00.400000Z'
    if change == 'tool': terminal['message']['stopReason'] = 'toolUse'
    if change == 'empty': terminal['message']['content'] = []
    if change == 'zero': terminal['message']['usage']['output'] = 0
    if change == 'user': terminal['message']['role'] = 'user'
    write(terminal)
    assert pi_first_turn(home, record, {'Status': 'idle'})['state'] == 'pending'

def test_branched_transcript_cannot_reuse_success(evidence):
    home, record, _, terminal, write = evidence
    sibling = {**terminal, 'id': 'sibling', 'parentId': None}
    write(terminal, sibling)
    with pytest.raises(EvidenceError, match='branched'):
        pi_first_turn(home, record, {'Status': 'idle'})

def test_header_identity_and_symlink_fail_closed(evidence, tmp_path):
    home, record, transcript, _, _ = evidence
    original = transcript.read_text()
    transcript.write_text(original.replace('session-id', 'wrong-session'))
    with pytest.raises(EvidenceError, match='header mismatch'):
        pi_first_turn(home, record, {'Status': 'idle'})
    transcript.unlink()
    target = tmp_path / 'target.jsonl'; target.write_text(original); transcript.symlink_to(target)
    with pytest.raises(EvidenceError):
        pi_first_turn(home, record, {'Status': 'idle'})


def test_retirement_rereads_errors_after_original_success(evidence):
    home, record, _, terminal, write = evidence
    proof = pi_first_turn(home, record, {'Status': 'idle'})
    failed = {**terminal, 'id': 'e2', 'parentId': 'e1', 'timestamp': '2026-11-18T12:00:02Z',
              'message': {**terminal['message'], 'stopReason': 'error', 'errorMessage': 'SECRET'}}
    write(terminal, failed)
    assert pi_first_turn(home, record, {'Status': 'running'}, proof=proof)['state'] == 'failed'

def test_retirement_allows_finish_turn_but_rechecks_original_proof(evidence):
    home, record, _, terminal, write = evidence
    proof = pi_first_turn(home, record, {'Status': 'idle'})
    pending = {**terminal, 'id': 'e2', 'parentId': 'e1', 'timestamp': '2026-11-18T12:00:02Z',
               'message': {'role': 'user', 'content': 'finish'}}
    write(terminal, pending)
    assert pi_first_turn(home, record, {'Status': 'running'}, proof=proof)['state'] == 'complete'
    terminal['message']['content'][0]['text'] = 'changed'
    write(terminal, pending)
    with pytest.raises(EvidenceError, match='changed'):
        pi_first_turn(home, record, {'Status': 'running'}, proof=proof)


@pytest.mark.parametrize('metadata,bad_field', [
    ({'type': 'model_change', 'provider': 'pool', 'modelId': 'model'}, 'modelId'),
    ({'type': 'thinking_level_change', 'thinkingLevel': 'high'}, 'thinkingLevel'),
    ({'type': 'custom', 'customType': 'extension-state', 'data': {'value': 1}}, 'customType'),
    ({'type': 'label', 'targetId': 'e1', 'label': 'bookmark'}, 'label'),
    ({'type': 'session_info', 'name': 'session'}, 'name'),
])
@pytest.mark.parametrize('malformed', [False, True])
def test_supported_metadata_is_validated_before_verdict(evidence, metadata, bad_field, malformed):
    home, record, _, terminal, write = evidence
    tail = {**metadata, 'id': 'e2', 'parentId': 'e1', 'timestamp': '2026-11-18T12:00:02Z'}
    if malformed:
        tail[bad_field] = 42
    write(terminal, tail)
    if malformed:
        with pytest.raises(EvidenceError, match='malformed native metadata'):
            pi_first_turn(home, record, {'Status': 'idle'})
    else:
        assert pi_first_turn(home, record, {'Status': 'idle'})['state'] == 'complete'


def test_owned_read_rejects_fifo_symlink_and_oversized(tmp_path, monkeypatch):
    if hasattr(os, 'mkfifo'):
        fifo = tmp_path / 'pipe.jsonl'
        os.mkfifo(fifo)
        with pytest.raises(EvidenceError, match='unsafe or oversized'):
            owned_read(fifo, 1024)
    target = tmp_path / 'real.json'
    target.write_text('0123456789', encoding='utf-8')
    link = tmp_path / 'link.json'
    link.symlink_to(target)
    with pytest.raises(OSError):
        owned_read(link, 1024)
    with pytest.raises(EvidenceError, match='unsafe or oversized'):
        owned_read(target, 5)
    utf8 = tmp_path / 'utf8.txt'
    utf8.write_text('éééé', encoding='utf-8')  # 4 chars, 8 bytes
    with pytest.raises(EvidenceError, match='unsafe or oversized'):
        owned_read(utf8, 5)
    real_fstat = os.fstat

    def shrinking_fstat(fd):
        st = real_fstat(fd)
        return os.stat_result((stat.S_IFREG | 0o600, st.st_ino, st.st_dev, st.st_nlink,
                               st.st_uid, st.st_gid, 2, st.st_atime, st.st_mtime, st.st_ctime))

    monkeypatch.setattr(os, 'fstat', shrinking_fstat)
    with pytest.raises(EvidenceError, match='oversized'):
        owned_read(target, 5)


@pytest.mark.parametrize('limit', [True, False, -1, 1.5])
def test_owned_read_rejects_invalid_limits(tmp_path, limit):
    sample = tmp_path / 'sample.txt'
    sample.write_text('ok', encoding='utf-8')
    with pytest.raises(EvidenceError, match='size limit'):
        owned_read(sample, limit)


def test_owned_read_rejects_nul_and_bad_utf8(tmp_path):
    sample = tmp_path / 'sample.txt'
    sample.write_bytes(b'\xff')
    with pytest.raises(EvidenceError, match='unsafe native evidence path'):
        owned_read(str(sample) + '\x00', 1024)
    with pytest.raises(EvidenceError, match='unsafe native evidence path'):
        owned_read(os.fsencode(sample) + b'\x00', 1024)
    with pytest.raises(EvidenceError, match='unsafe or malformed native evidence file'):
        owned_read(sample, 1024)


@pytest.mark.parametrize('bad_successor', [
    '../secret',
    'a/b',
    'a\\b',
    '.',
    '..',
    'a..b',
    'bad\x00id',
    'bad\nid',
    'bad\u202eid',
    '',
])
def test_successor_path_traversal_rejected(evidence, bad_successor):
    home, record, _, _, _ = evidence
    record['successor'] = bad_successor
    with pytest.raises(EvidenceError, match='successor'):
        pi_first_turn(home, record, {'Status': 'idle'})


@pytest.mark.parametrize('raw', [
    '{"a": NaN}',
    '{"a": Infinity}',
    '{"a": -Infinity}',
    '{"a": 1e999}',
    '{"a": 1, "a": 2}',
])
def test_strict_json_rejects_nonfinite_and_duplicate_keys(evidence, raw):
    home, record, transcript, _, _ = evidence
    with pytest.raises(EvidenceError, match='malformed native json'):
        _loads_strict_json(raw)
    stored_path = home / 'agents/fixture-project/fixture-id.json'
    stored_path.write_text(raw, encoding='utf-8')
    with pytest.raises(EvidenceError, match='malformed native json'):
        pi_first_turn(home, record, {'Status': 'idle'})
    stored_path.write_text(json.dumps({
        'id': 'fixture-id', 'cwd': record['cwd'], 'provider': 'pi',
        'config': {'model': 'pool/model'},
        'persistence': {'provider': 'pi', 'sessionId': 'session-id', 'nativeHandle': str(transcript)},
    }), encoding='utf-8')
    transcript.write_text(raw + '\n', encoding='utf-8')
    with pytest.raises(EvidenceError, match='malformed native json'):
        pi_first_turn(home, record, {'Status': 'idle'})


def test_strict_json_catches_recursion_error(monkeypatch):
    def boom(*_args, **_kwargs):
        raise RecursionError('too deep')

    monkeypatch.setattr(json, 'loads', boom)
    with pytest.raises(EvidenceError, match='malformed native json'):
        _loads_strict_json('{}')


@pytest.mark.parametrize('bad_output', [float('inf'), float('-inf'), float('nan')])
def test_nonfinite_output_and_allow_nan_fail_closed(evidence, monkeypatch, bad_output):
    home, record, transcript, terminal, _ = evidence
    stored_path = home / 'agents/fixture-project/fixture-id.json'
    stored = json.loads(stored_path.read_text(encoding='utf-8'))
    header = {'type': 'session', 'version': 3, 'id': 'session-id', 'cwd': record['cwd']}
    bad_terminal = json.loads(json.dumps(terminal))
    bad_terminal['message']['usage']['output'] = bad_output
    seq = iter([stored, header, bad_terminal])
    monkeypatch.setattr(ade_first_turn, '_loads_strict_json', lambda _text: next(seq))
    assert pi_first_turn(home, record, {'Status': 'idle'}) == {
        'state': 'pending', 'cause': 'no-successful-terminal-output'
    }
    proof = {'session_id': 'session-id', 'entry_id': 'e1', 'terminal_digest': 'deadbeef'}
    extra_terminal = json.loads(json.dumps(terminal))
    extra_terminal['extra'] = bad_output
    seq2 = iter([stored, header, extra_terminal])
    monkeypatch.setattr(ade_first_turn, '_loads_strict_json', lambda _text: next(seq2))
    with pytest.raises(EvidenceError, match='unavailable or malformed'):
        pi_first_turn(home, record, {'Status': 'running'}, proof=proof)


@pytest.mark.parametrize('field,bad_value', [
    ('stored', []),
    ('stored', 'text'),
    ('persistence', []),
    ('persistence', None),
    ('config', None),
    ('config', []),
    ('header', []),
    ('header', None),
])
def test_non_dict_shapes_fail_closed(evidence, field, bad_value):
    home, record, transcript, terminal, _ = evidence
    stored_path = home / 'agents/fixture-project/fixture-id.json'
    stored = json.loads(stored_path.read_text(encoding='utf-8'))
    if field == 'stored':
        stored_path.write_text(json.dumps(bad_value), encoding='utf-8')
    elif field in ('persistence', 'config'):
        stored[field] = bad_value
        stored_path.write_text(json.dumps(stored), encoding='utf-8')
    else:
        transcript.write_text(json.dumps(bad_value) + '\n' + json.dumps(terminal) + '\n', encoding='utf-8')
    with pytest.raises(EvidenceError):
        pi_first_turn(home, record, {'Status': 'idle'})


@pytest.mark.parametrize('bad_usage', [None, [], 'invalid', 42])
def test_non_dict_usage_is_pending(evidence, bad_usage):
    home, record, _, terminal, write = evidence
    terminal['message']['usage'] = bad_usage
    write(terminal)
    assert pi_first_turn(home, record, {'Status': 'idle'}) == {
        'state': 'pending', 'cause': 'no-successful-terminal-output'
    }


@pytest.mark.parametrize('bad_version', [True, False, 3.0, '3'])
def test_header_version_requires_exact_int_3(evidence, bad_version):
    home, record, transcript, terminal, _ = evidence
    header = {'type': 'session', 'version': bad_version, 'id': 'session-id', 'cwd': record['cwd']}
    transcript.write_text(json.dumps(header) + '\n' + json.dumps(terminal) + '\n', encoding='utf-8')
    with pytest.raises(EvidenceError, match='header mismatch'):
        pi_first_turn(home, record, {'Status': 'idle'})


@pytest.mark.parametrize('bad_stamp', [
    '',
    123,
    '2026-11-18T12:00:01',
    '2026-11-18T12:00:01Z\n',
    '2026-11-18T12:00:01Z\u202e',
    '2026-11-18T12:00:01Z\u2028',
    '2026-11-18T12:00:01Z\u2029',
    '2026-11-18T12:00:01Z' + '0' * 115,
    '0001-01-01T00:00:00+14:00',
    '9999-12-31T23:59:59-14:00',
])
def test_stamp_rejects_unsafe_overlong_and_overflow(bad_stamp):
    with pytest.raises(EvidenceError, match='invalid native timestamp'):
        stamp(bad_stamp)


def test_stamp_preserves_tzinfo():
    parsed = stamp('2026-11-18T12:00:01+02:00')
    assert parsed.utcoffset() == datetime.timedelta(hours=2)


def test_input_and_handle_validation(evidence):
    home, record, _, _, _ = evidence
    with pytest.raises(EvidenceError):
        pi_first_turn(home, [], {'Status': 'idle'})
    with pytest.raises(EvidenceError):
        pi_first_turn(home, record, [])
    with pytest.raises(EvidenceError):
        pi_first_turn(home, record, {'Status': 'idle'}, proof=[])
    with pytest.raises(EvidenceError):
        pi_first_turn('', record, {'Status': 'idle'})
    with pytest.raises(EvidenceError):
        pi_first_turn(str(home) + '\x00', record, {'Status': 'idle'})
    bad_cwd = {**record, 'cwd': '/fixture/\x00project'}
    with pytest.raises(EvidenceError):
        pi_first_turn(home, bad_cwd, {'Status': 'idle'})
    stored_path = home / 'agents/fixture-project/fixture-id.json'
    stored = json.loads(stored_path.read_text(encoding='utf-8'))
    for bad_handle in (None, '', '/fixture/a\x00.jsonl', '/fixture/a\n.jsonl'):
        stored['persistence']['nativeHandle'] = bad_handle
        stored_path.write_text(json.dumps(stored), encoding='utf-8')
        with pytest.raises(EvidenceError, match='not canonical'):
            pi_first_turn(home, record, {'Status': 'idle'})


def test_native_handle_symlink_loop_fails_closed_without_path_leak(evidence, tmp_path):
    home, record, _, _, _ = evidence
    loop_a = tmp_path / 'loop_a.jsonl'
    loop_b = tmp_path / 'loop_b.jsonl'
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    stored_path = home / 'agents/fixture-project/fixture-id.json'
    stored = json.loads(stored_path.read_text(encoding='utf-8'))
    stored['persistence']['nativeHandle'] = str(loop_a)
    stored_path.write_text(json.dumps(stored), encoding='utf-8')
    with pytest.raises(EvidenceError, match='native transcript path is not canonical') as exc_info:
        pi_first_turn(home, record, {'Status': 'idle'})
    assert str(tmp_path) not in str(exc_info.value)
    assert 'loop_a' not in str(exc_info.value)
    assert exc_info.value.__suppress_context__ is True
    assert exc_info.value.__cause__ is None


@pytest.mark.parametrize('huge_output', [10**400, -10**400])
def test_huge_int_output_is_pending(evidence, huge_output):
    home, record, _, terminal, write = evidence
    terminal['message']['usage']['output'] = huge_output
    write(terminal)
    assert pi_first_turn(home, record, {'Status': 'idle'}) == {
        'state': 'pending', 'cause': 'no-successful-terminal-output'
    }


def test_owned_read_invalid_utf8_raises_evidence_error(tmp_path):
    bad = tmp_path / 'bad-utf8.json'
    bad.write_bytes(b'\x80\x81')
    with pytest.raises(EvidenceError, match='unsafe or malformed native evidence file') as exc_info:
        owned_read(bad, 1024)
    assert exc_info.value.__suppress_context__ is True
    assert exc_info.value.__cause__ is None


@pytest.mark.parametrize('bad_home', ['rel/home', Path('rel/home'), '   ', ' /fixture/home', '/fixture/home ', '/fixture/home\n'])
def test_home_outer_whitespace_and_relative_rejected(evidence, bad_home):
    home, record, _, _, _ = evidence
    with pytest.raises(EvidenceError, match='invalid native home path'):
        pi_first_turn(bad_home, record, {'Status': 'idle'})
    with pytest.raises(EvidenceError, match='invalid native home path'):
        pi_first_turn(' ' + str(home), record, {'Status': 'idle'})
    with pytest.raises(EvidenceError, match='invalid native home path'):
        pi_first_turn(str(home) + ' ', record, {'Status': 'idle'})


def test_has_unsafe_chars_rejects_lone_surrogate():
    assert ade_first_turn._has_unsafe_chars('\ud800') is True
