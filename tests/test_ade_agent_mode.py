"""Mock native API/CLI: no mode switches, sends, restarts, installs or state writes."""
import copy
import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'bin'))
from ade_agent_mode import audit, Refused

class Native:
    def __init__(self):
        self.calls=[]
        self.state={'Id':'agent-1','Provider':'codex','Mode':'auto','AvailableModes':[{'id':'auto'},{'id':'full-access'}],
                    'Archived':False,'Status':'idle'}
        self.rows=[{'provider':'codex','enabled':'Enabled','status':'available','defaultMode':'auto','modes':'Full Access'}]
        self.after=None
    def __call__(self,args):
        self.calls.append(args)
        if 'inspect' in args:
            return copy.deepcopy(self.after if self.after and any('mode' in c for c in self.calls) else self.state)
        if 'ls' in args: return copy.deepcopy(self.rows)
        assert 'mode' in args
        return {'agentId':'agent-','mode':'full-access'}  # ack never proof


def test_default_repair_is_native_read_only_plan():
    n=Native(); result=audit('agent-1',repair=True,call=n)
    assert result['status']=='planned'
    assert all('mode' not in c for c in n.calls)


def test_yes_refuses_without_atomic_live_only_native_mutation():
    n=Native()
    # Even a fake willing to acknowledge/return matching mode cannot cause an
    # apply: the native mutation can race close and reopen the agent.
    n.after={**n.state,'Mode':'full-access'}
    with pytest.raises(Refused,match='atomic live-only'):
        audit('agent-1',repair=True,yes=True,home='/host',call=n)
    assert all(c[:3]==['paseo','--home','/host'] for c in n.calls)
    assert all('mode' not in c for c in n.calls)


@pytest.mark.parametrize('bad',['../x','--help','a b','a/b',''])
def test_invalid_identifier_never_runs_process(bad):
    n=Native()
    with pytest.raises(Refused): audit(bad,repair=True,yes=True,call=n)
    assert n.calls==[]


def test_missing_ids_or_unavailable_provider_never_mutates():
    for patch in [{'enabled':'Disabled'},{'status':'loading'}]:
        n=Native(); n.rows[0].update(patch)
        with pytest.raises(Refused): audit('agent-1',repair=True,yes=True,call=n)
        assert all('mode' not in c for c in n.calls)
    n=Native(); n.state.pop('AvailableModes')
    with pytest.raises(Refused,match='IDs unavailable'): audit('agent-1',repair=True,yes=True,call=n)


@pytest.mark.parametrize('status',['running','closed','error'])
def test_repair_does_not_open_resume_or_interrupt(status):
    n=Native(); n.state['Status']=status
    with pytest.raises(Refused,match='already-live idle'): audit('agent-1',repair=True,yes=True,call=n)
    assert all('mode' not in c for c in n.calls)


def test_restriction_preserved_check_detects_drift_and_correct_state_is_noop():
    n=Native(); n.state['Mode']='plan'
    assert audit('agent-1',repair=True,yes=True,call=n)['status']=='exempt'
    assert len(n.calls)==1
    n=Native(); assert audit('agent-1',call=n)['status']=='drift'
    n=Native(); n.state['Mode']='full-access'
    assert audit('agent-1',repair=True,yes=True,call=n)['status']=='verified'
    assert all('mode' not in c for c in n.calls)

@pytest.mark.parametrize('returncode,output',[(1,'{"Id":"agent-1"}'),(0,'not-json'),(0,'{"error":{"message":"offline"}}')])
def test_native_adapter_rejects_failure_even_with_json(monkeypatch,returncode,output):
    import ade_agent_mode as m
    from types import SimpleNamespace
    monkeypatch.setattr(m.subprocess,'run',lambda *a,**kw:SimpleNamespace(returncode=returncode,stdout=output,stderr=''))
    with pytest.raises(Refused): m.native(['paseo','agent','inspect','agent-1','--json'])


@pytest.mark.parametrize('bad_home', ['', '   ', '--flag', ' --flag', '\x00', 'a\nb', 123])
def test_invalid_home_raises_without_native_calls(bad_home):
    n = Native()
    with pytest.raises(Refused, match='invalid home path'):
        audit('agent-1', home=bad_home, call=n)
    assert n.calls == []


@pytest.mark.parametrize(
    'bad_argv',
    ['', b'paseo', bytearray(b'paseo'), memoryview(b'paseo'), [], ['paseo', 123], ['paseo', 'a\x00b'], ['paseo', '']],
)
def test_native_rejects_invalid_argv(monkeypatch, bad_argv):
    import ade_agent_mode as m

    def fail_run(*args, **kwargs):
        raise AssertionError('subprocess.run should not be called')

    monkeypatch.setattr(m.subprocess, 'run', fail_run)
    with pytest.raises(Refused, match='invalid native command argv'):
        m.native(bad_argv)


def test_native_subprocess_kwargs(monkeypatch):
    import ade_agent_mode as m
    from types import SimpleNamespace

    captured = {}

    def fake_run(cmd, **kwargs):
        captured['cmd'] = cmd
        captured['kwargs'] = kwargs
        return SimpleNamespace(returncode=0, stdout='{"Id":"agent-1"}', stderr='')

    monkeypatch.setattr(m.subprocess, 'run', fake_run)
    data = m.native(('paseo', 'agent', 'inspect', 'agent-1', '--json'))
    assert data == {'Id': 'agent-1'}
    assert captured['cmd'] == ['paseo', 'agent', 'inspect', 'agent-1', '--json']
    assert captured['kwargs'] == {
        'stdin': m.subprocess.DEVNULL,
        'capture_output': True,
        'encoding': 'utf-8',
        'errors': 'replace',
        'timeout': 60,
        'check': False,
    }


def test_native_checks_returncode_before_json_loads(monkeypatch):
    import ade_agent_mode as m
    from types import SimpleNamespace

    monkeypatch.setattr(m.subprocess, 'run', lambda *a, **kw: SimpleNamespace(returncode=2, stdout='not-json', stderr=''))

    def fail_loads(*args, **kwargs):
        raise AssertionError('json.loads should not run on nonzero returncode')

    monkeypatch.setattr(m.json, 'loads', fail_loads)
    with pytest.raises(Refused, match='native command failed'):
        m.native(['paseo', 'agent', 'inspect', 'agent-1', '--json'])


def test_native_rejects_oversized_or_non_string_stdout(monkeypatch):
    import ade_agent_mode as m
    from types import SimpleNamespace

    oversized = 'x' * (m._MAX_STDOUT_BYTES + 1)
    monkeypatch.setattr(m.subprocess, 'run', lambda *a, **kw: SimpleNamespace(returncode=0, stdout=oversized, stderr=''))
    with pytest.raises(Refused, match='exceeds limit'):
        m.native(['paseo', 'agent', 'inspect', 'agent-1', '--json'])

    monkeypatch.setattr(m.subprocess, 'run', lambda *a, **kw: SimpleNamespace(returncode=0, stdout=b'{}', stderr=''))
    with pytest.raises(Refused, match='output invalid'):
        m.native(['paseo', 'agent', 'inspect', 'agent-1', '--json'])


def test_native_rejects_json_recursion_error(monkeypatch):
    import ade_agent_mode as m
    from types import SimpleNamespace

    monkeypatch.setattr(m.subprocess, 'run', lambda *a, **kw: SimpleNamespace(returncode=0, stdout='[]', stderr=''))

    def raise_recursion(*args, **kwargs):
        raise RecursionError('too deep')

    monkeypatch.setattr(m.json, 'loads', raise_recursion)
    with pytest.raises(Refused, match='RecursionError'):
        m.native(['paseo', 'agent', 'inspect', 'agent-1', '--json'])


def test_unhashable_mode_does_not_crash():
    n = Native()
    n.state['Mode'] = {'a': 1}
    result = audit('agent-1', call=n)
    assert result['status'] == 'drift'


@pytest.mark.parametrize('bad_provider', ['', '   ', 'codex\n', 'codex\x00', '-codex', ' -codex', 'a/b', 123])
def test_invalid_provider_raises_refused(bad_provider):
    n = Native()
    n.state['Provider'] = bad_provider
    with pytest.raises(Refused, match='native exact provider identity unavailable'):
        audit('agent-1', call=n)
    assert len(n.calls) == 1


@pytest.mark.parametrize('bad_mode_id', ['--evil', ' --evil', 'bad\nmode', 'bad\x00mode', 'a/b'])
def test_invalid_mode_id_raises_before_repair_argv(monkeypatch, bad_mode_id):
    import ade_agent_mode as m

    n = Native()
    monkeypatch.setattr(
        m,
        'plan_unattended_config',
        lambda provider, catalog: {'status': 'ready', 'provider': provider, 'mode_id': bad_mode_id, 'reason': 'ok'},
    )
    monkeypatch.setattr(
        m,
        'verify_unattended_snapshot',
        lambda plan, snapshot, agent_id=None: {'ok': False, 'reason': 'drift'},
    )
    with pytest.raises(Refused, match='invalid mode_id'):
        audit('agent-1', repair=True, call=n)
    assert all('mode' not in c for c in n.calls)


def test_invalid_plan_and_verified_shapes_raise(monkeypatch):
    import ade_agent_mode as m

    n = Native()
    monkeypatch.setattr(m, 'plan_unattended_config', lambda provider, catalog: ['bad'])
    with pytest.raises(Refused, match='plan invalid'):
        audit('agent-1', call=n)

    monkeypatch.setattr(
        m,
        'plan_unattended_config',
        lambda provider, catalog: {'status': 'ready', 'provider': provider, 'mode_id': 'full-access', 'reason': 'ok'},
    )
    monkeypatch.setattr(m, 'verify_unattended_snapshot', lambda plan, snapshot, agent_id=None: {'ok': True})
    with pytest.raises(Refused, match='verification result invalid'):
        audit('agent-1', call=n)


def test_main_keyboard_interrupt_allow_nan_and_clean_text(monkeypatch, capsys):
    import ade_agent_mode as m

    def raise_interrupt(*args, **kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr(m, 'audit', raise_interrupt)
    assert m.main(['check', 'agent-1']) == 130

    monkeypatch.setattr(
        m,
        'audit',
        lambda *a, **kw: {'status': 'drift', 'reason': 'line1\x1b[31m\n\tline2\x7f  line3'},
    )
    assert m.main(['check', 'agent-1']) == 1
    out = capsys.readouterr().out
    assert out == 'drift: line1 [31m line2 line3\n'

    monkeypatch.setattr(
        m,
        'audit',
        lambda *a, **kw: {'status': 'drift', 'reason': 'bad', 'score': float('nan')},
    )
    with pytest.raises(ValueError, match='Out of range float values'):
        m.main(['check', 'agent-1', '--json'])
