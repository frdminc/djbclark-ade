"""Synthetic Git integration tests. Run in Linux CI, never against live forks."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
from ade_fork_sync import Held, PatchCiAuthority, Sync, SyncSpec, is_patch_bump, release_version


def git(path, *args):
    return subprocess.run(['git', *args], cwd=path, check=True, text=True,
                          capture_output=True).stdout.strip()


class Permit:
    def permits(self, spec, operation):
        return True


class Network:
    """Map trusted-looking URLs to local fixture repos; fake only GitHub."""
    def __init__(self, mapping):
        self.mapping = mapping
        self.prs = []
        self.created = 0
        self.release = {'draft': False, 'prerelease': False, 'tag_name': 'v1'}
        self.pushed = 0

    def __call__(self, argv, cwd=None):
        if argv[0] == 'gh':
            if argv[1:3] == ['api', 'repos/up/repo/releases/latest']:
                out = json.dumps(self.release)
            elif argv[1:3] == ['pr', 'list']:
                out = json.dumps(self.prs)
            elif argv[1:3] == ['pr', 'create']:
                self.created += 1
                branch = argv[argv.index('--head') + 1]
                head = git(self.mapping['https://github.com/fork/repo'], 'rev-parse', branch)
                self.prs = [{'url': 'https://github.com/fork/repo/pull/1',
                             'headRefName': branch, 'headRefOid': head, 'baseRefName': 'main'}]
                out = self.prs[0]['url']
            else:
                raise AssertionError(argv)
            return subprocess.CompletedProcess(argv, 0, out, '')
        if 'push' in argv:
            self.pushed += 1
        args = [self.mapping.get(x, x) for x in argv]
        return subprocess.run(args, cwd=cwd, text=True, capture_output=True, timeout=30)


@pytest.fixture
def setup(tmp_path):
    up, fork, work = [tmp_path / n for n in ('up', 'fork', 'work')]
    up.mkdir()
    git(up, 'init', '-b', 'main')
    git(up, 'config', 'user.name', 'Fixture')
    git(up, 'config', 'user.email', 'fixture@example.invalid')
    (up / 'shared').write_text('base\n')
    git(up, 'add', '.')
    git(up, 'commit', '-m', 'base')
    git(tmp_path, 'clone', '--bare', str(up), str(fork))
    git(tmp_path, 'clone', str(fork), str(work))
    git(work, 'config', 'user.name', 'Fixture')
    git(work, 'config', 'user.email', 'fixture@example.invalid')
    (work / 'patch').write_text('local patch')
    git(work, 'add', '.')
    git(work, 'commit', '-m', 'patch')
    git(work, 'push', 'origin', 'main')
    (up / 'new').write_text('upstream')
    git(up, 'add', '.')
    git(up, 'commit', '-m', 'upstream')
    git(up, 'tag', 'v1')
    network = Network({'https://github.com/up/repo': str(up), 'https://github.com/fork/repo': str(fork)})
    sync = Sync(network, Permit())
    spec = SyncSpec('test', 'https://github.com/fork/repo', 'https://github.com/up/repo')
    return sync, spec, up, fork, work, network


def test_merge_and_retry(setup):
    sync, spec, up, fork, work, net = setup
    plan = sync.discover(spec)
    result = sync.apply(plan, work, spec.fork)
    assert result['status'] == 'pr_pending'
    assert (work / 'patch').read_text() == 'local patch'
    assert (work / 'new').read_text() == 'upstream'
    assert git(fork, 'rev-parse', 'main') == plan.base
    assert git(work, 'show', '-s', '--format=%P', result['head']).split() == [plan.base, plan.upstream_commit]
    assert sync.apply(plan, work, spec.fork) == result
    assert net.created == net.pushed == 1


def test_detached_recorded_base_stages_without_moving_default_branch(setup):
    sync, spec, up, fork, work, net = setup
    plan = sync.discover(spec)
    git(work, 'checkout', '--detach', plan.base)
    result = sync.apply(plan, work, spec.fork)
    assert result['status'] == 'pr_pending'
    assert git(work, 'symbolic-ref', '--short', 'HEAD') == plan.branch
    assert (work / 'patch').read_text() == 'local patch'
    assert (work / 'new').read_text() == 'upstream'
    assert git(fork, 'rev-parse', 'main') == plan.base
    assert git(work, 'show', '-s', '--format=%P', result['head']).split() == [plan.base, plan.upstream_commit]
    assert sync.apply(plan, work, spec.fork) == result
    assert net.created == net.pushed == 1


def test_fatal_branch_lookup_is_not_treated_as_detached(setup):
    sync, spec, up, fork, work, net = setup
    plan = sync.discover(spec)
    original = sync.runner
    def fail_lookup(argv, cwd=None):
        if argv[1:3] == ['symbolic-ref', '--quiet']:
            return subprocess.CompletedProcess(argv, 128, '', 'fatal fixture error')
        return original(argv, cwd)
    sync.runner = fail_lookup
    with pytest.raises(Held, match='command_failed:git'):
        sync.apply(plan, work, spec.fork)
    assert net.created == net.pushed == 0
    assert git(fork, 'rev-parse', 'main') == plan.base


def test_conflict_retains_diagnostics(setup):
    sync, spec, up, fork, work, net = setup
    (work / 'shared').write_text('fork\n')
    git(work, 'commit', '-am', 'fork conflict'); git(work, 'push', 'origin', 'main')
    (up / 'shared').write_text('upstream\n')
    git(up, 'commit', '-am', 'upstream conflict'); git(up, 'tag', '-f', 'v1')
    plan = sync.discover(spec)
    with pytest.raises(Held, match='conflict'):
        sync.apply(plan, work, spec.fork)
    assert git(fork, 'rev-parse', 'main') == plan.base
    assert git(work, 'ls-files', '--unmerged')
    assert (work.parent / 'work.fork-sync-conflict.txt').exists()
    assert net.pushed == 0


def test_dirty_refuses(setup):
    sync, spec, _, _, work, net = setup
    plan = sync.discover(spec)
    (work / 'untracked').write_text('WIP')
    with pytest.raises(Held, match='dirty'):
        sync.apply(plan, work, spec.fork)
    assert net.pushed == 0


@pytest.mark.parametrize('advance', ['tag', 'base'])
def test_moving_refs(setup, advance):
    sync, spec, up, _, work, net = setup
    plan = sync.discover(spec)
    if advance == 'tag':
        git(up, 'tag', '-f', 'v1', 'HEAD~1')
    else:
        (work / 'extra').write_text('advance')
        git(work, 'add', '.'); git(work, 'commit', '-m', 'advance'); git(work, 'push', 'origin', 'main')
    with pytest.raises(Held, match='changed'):
        sync.apply(plan, work, spec.fork)
    assert net.pushed == 0


@pytest.mark.parametrize('remote', ['https://github.com/up/repo', 'https://github.com/other/repo'])
def test_wrong_remote(setup, remote):
    sync, spec, _, _, work, net = setup
    with pytest.raises(Held, match='publication_remote'):
        sync.apply(sync.discover(spec), work, remote)
    assert net.pushed == 0


def test_authority_and_patch_queue(setup):
    sync, spec, _, _, work, net = setup
    plan = sync.discover(spec)
    with pytest.raises(Held, match='policy_authority'):
        Sync(net).apply(plan, work, spec.fork)
    from dataclasses import replace
    with pytest.raises(Held, match='adapter_required'):
        sync.discover(replace(spec, strategy='patch-queue'))


def test_stable_no_release_and_bad_runner(setup):
    sync, spec, *_, net = setup
    net.release = {'message': 'Not Found'}
    with pytest.raises(Held, match='stable_release'):
        sync.discover(spec)
    with pytest.raises(Held, match='malformed_runner'):
        Sync(lambda *_: {}).discover(spec)


def test_unrelated_pr_and_malformed_api(setup):
    sync, spec, _, _, work, net = setup
    plan = sync.discover(spec)
    net.prs = [{'url': 'https://github.com/fork/repo/pull/2', 'headRefName': 'contribution',
                'headRefOid': plan.base, 'baseRefName': 'main'}]
    with pytest.raises(Held, match='unrelated_active_pr'):
        sync.apply(plan, work, spec.fork)
    net.prs = [None]
    with pytest.raises(Held, match='malformed_pr'):
        sync.apply(plan, work, spec.fork)
    assert net.pushed == 0


def test_publish_disables_inherited_extra_writes(setup):
    sync, spec, _, fork, work, net = setup
    dep = work.parent / 'dependency-source'
    dep.mkdir()
    git(dep, 'init', '-b', 'main')
    git(dep, 'config', 'user.name', 'Fixture')
    git(dep, 'config', 'user.email', 'fixture@example.invalid')
    (dep / 'file').write_text('baseline')
    git(dep, 'add', '.'); git(dep, 'commit', '-m', 'baseline')
    remote = work.parent / 'dependency-remote'
    git(work.parent, 'clone', '--bare', str(dep), str(remote))
    git(work, '-c', 'protocol.file.allow=always', 'submodule', 'add', str(remote), 'dependency')
    sub = work / 'dependency'
    git(sub, 'config', 'user.name', 'Fixture')
    git(sub, 'config', 'user.email', 'fixture@example.invalid')
    (sub / 'file').write_text('unpublished dependency change')
    git(sub, 'commit', '-am', 'unpublished dependency')
    git(work, 'add', '.'); git(work, 'commit', '-m', 'dependency pointer')
    git(work, 'push', 'origin', 'main')
    git(work, 'tag', '-a', 'private-reachable-tag', '-m', 'must stay local')
    git(work, 'config', 'push.followTags', 'true')
    git(work, 'config', 'push.recurseSubmodules', 'on-demand')
    fork_before = set(git(fork, 'show-ref').splitlines())
    dep_before = git(remote, 'show-ref')
    plan = sync.discover(spec)
    result = sync.apply(plan, work, spec.fork)
    assert set(git(fork, 'show-ref').splitlines()) - fork_before == {
        result['head'] + ' refs/heads/' + plan.branch}
    assert git(remote, 'show-ref') == dep_before
    assert not git(fork, 'tag', '--list')
    assert net.pushed == 1


def test_process_death_releases_persistent_lock(setup):
    sync, spec, _, _, work, _ = setup
    plan = sync.discover(spec)
    code = '''
import os, signal, sys
from types import SimpleNamespace
from ade_fork_sync import Sync, SyncSpec
class Permit:
    def permits(self, *args): return True
class Crash(Sync):
    def _apply(self, *args, **kwargs):
        os.kill(os.getpid(), signal.SIGKILL)
spec = SyncSpec('test', 'https://github.com/fork/repo', 'https://github.com/up/repo')
Crash(authority=Permit()).apply(SimpleNamespace(spec=spec), sys.argv[1], spec.fork)
'''
    import os
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / 'bin'))
    child = subprocess.run([sys.executable, '-c', code, str(work)], env=env,
                           capture_output=True, text=True, timeout=30)
    assert child.returncode == -9, child.stderr
    lock = work.parent / 'work.fork-sync.lock'
    inode = lock.stat().st_ino
    assert sync.apply(plan, work, spec.fork)['status'] == 'pr_pending'
    assert lock.stat().st_ino == inode
    assert sync.apply(plan, work, spec.fork)['status'] == 'pr_pending'
    assert lock.stat().st_ino == inode


@pytest.mark.parametrize('revoke_at', ['merge', 'push'])
@pytest.mark.parametrize('revoked_value', [False, 1, 'true', None])
def test_unattended_authority_rechecked_at_each_write(setup, revoke_at, revoked_value):
    sync, spec, _, _, work, net = setup
    class Revocable:
        app = True
        def permits(self, spec, operation):
            return self.app if operation == 'app-token-ci' else True
    authority = Revocable()
    def runner(argv, cwd=None):
        result = net(argv, cwd)
        if revoke_at in argv:
            authority.app = revoked_value
        return result
    sync = Sync(runner, authority)
    plan = sync.discover(spec)
    with pytest.raises(Held, match='github_app_token_required'):
        sync.apply(plan, work, spec.fork, unattended=True)
    assert net.created == 0
    assert net.pushed == (1 if revoke_at == 'push' else 0)


def test_monorepo_tag_prefix_selects_newest_matching_stable_release(setup):
    """Monorepo releases (e.g. omercnet/paseo-plugins): filter by tag_prefix instead of /releases/latest."""
    sync, base_spec, up, fork, _work, net = setup
    git(up, 'tag', 'pr-radar-v3.5.0')
    (up / 'newer').write_text('v3.5.1\n')
    git(up, 'add', 'newer')
    git(up, 'commit', '-m', 'pr-radar 3.5.1')
    git(up, 'tag', 'pr-radar-v3.5.1')
    (up / 'other').write_text('other plugin\n')
    git(up, 'add', 'other')
    git(up, 'commit', '-m', 'top 2.0.1')
    git(up, 'tag', 'top-v2.0.1')

    releases = [
        {'draft': False, 'prerelease': False, 'tag_name': 'top-v2.0.1', 'published_at': '2026-11-30T06:06:04Z', 'created_at': '2026-11-30T06:06:04Z'},
        # Sibling prefix without version boundary must NOT match `pr-radar-v`.
        {'draft': False, 'prerelease': False, 'tag_name': 'pr-radar-viewer-v9.0.0', 'published_at': '2026-11-30T06:06:05Z', 'created_at': '2026-11-30T06:06:05Z'},
        {'draft': False, 'prerelease': True, 'tag_name': 'pr-radar-v3.6.0-rc1', 'published_at': '2026-11-30T06:06:03Z', 'created_at': '2026-11-30T06:06:03Z'},
        {'draft': True, 'prerelease': False, 'tag_name': 'pr-radar-v3.6.0', 'published_at': '2026-11-30T06:06:02Z', 'created_at': '2026-11-30T06:06:02Z'},
        {'draft': False, 'prerelease': False, 'tag_name': 'pr-radar-v3.5.0', 'published_at': None, 'created_at': '2026-11-29T06:06:00Z'},
        {'draft': False, 'prerelease': False, 'tag_name': 'pr-radar-v3.5.1', 'published_at': None, 'created_at': '2026-11-30T06:06:00Z'},
    ]

    def runner(argv, cwd=None):
        if argv[0] == 'gh' and argv[1:3] == ['api', 'repos/up/repo/releases?per_page=100']:
            return subprocess.CompletedProcess(argv, 0, json.dumps(releases), '')
        return net(argv, cwd)

    spec = SyncSpec('pr-radar', base_spec.fork, base_spec.upstream, tag_prefix='pr-radar-v')
    plan = Sync(runner, Permit()).discover(spec)
    assert plan.upstream_ref == 'refs/tags/pr-radar-v3.5.1'
    assert plan.upstream_commit == git(up, 'rev-parse', 'pr-radar-v3.5.1^{commit}')

    # No matching stable release fails closed.
    spec_none = SyncSpec('other', base_spec.fork, base_spec.upstream, tag_prefix='missing-v')
    with pytest.raises(Held, match='stable_release_unavailable'):
        Sync(runner, Permit()).discover(spec_none)

    # Invalid tag_prefix fails closed.
    for bad in ('', '../x', 'a//b', 'a/', 'bad prefix', 123):
        with pytest.raises(Held, match='invalid_tag_prefix'):
            Sync(runner, Permit()).discover(SyncSpec('pr-radar', base_spec.fork, base_spec.upstream, tag_prefix=bad))


def test_main_plan_passes_tag_prefix_from_policy(monkeypatch, capsys):
    import ade_fork_sync as mod
    captured = []
    fake_policy = [{
        'id': 'pr-radar',
        'fork': 'https://github.com/frdminc/paseo-plugins-omercnet',
        'upstream': 'https://github.com/omercnet/paseo-plugins',
        'channel': 'stable',
        'strategy': 'merge',
        'tag_prefix': 'pr-radar-v',
    }]

    class FakeSync:
        def run(self, argv, cwd=None, allowed=(0,)):
            return subprocess.CompletedProcess(argv, 0, json.dumps({'default_branch': 'main'}), '')

        def discover(self, spec):
            captured.append(spec)
            return mod.Plan(spec, 'a' * 40, 'refs/tags/pr-radar-v3.5.1', 'b' * 40, 'b' * 40, 'ade-sync/pr-radar/' + '0' * 24)

    monkeypatch.setattr(mod, 'load_policy', lambda: fake_policy)
    monkeypatch.setattr(mod, 'Sync', FakeSync)
    rc = mod.main(['plan', '--id', 'pr-radar'])
    assert rc == 0
    assert len(captured) == 1 and captured[0].tag_prefix == 'pr-radar-v'
    payload = json.loads(capsys.readouterr().out)
    assert payload['plan']['spec']['tag_prefix'] == 'pr-radar-v'


def test_release_version_is_patch_only():
    assert release_version('v1.2.3') == (1, 2, 3)
    assert release_version('pr-radar-v1.2.4', 'pr-radar-v') == (1, 2, 4)
    assert release_version('v1.2.3-rc1') is None
    assert release_version('v1.2') is None
    assert release_version('v01.2.3') is None
    assert is_patch_bump((1, 2, 3), (1, 2, 4))
    assert not is_patch_bump((1, 2, 3), (1, 3, 0))
    assert not is_patch_bump((1, 2, 3), (2, 0, 0))
    assert not is_patch_bump((1, 2, 3), (1, 2, 3))


def _patch_runner(net, *, contexts):
    def runner(argv, cwd=None):
        if argv[:2] == ['gh', 'api'] and argv[-1].endswith('/protection'):
            if contexts is None:
                return subprocess.CompletedProcess(argv, 1, '', 'missing')
            body = {'required_status_checks': {'contexts': contexts}}
            return subprocess.CompletedProcess(argv, 0, json.dumps(body), '')
        if argv[:3] == ['gh', 'pr', 'merge']:
            assert '--auto' in argv and '--merge' in argv and '--squash' not in argv
            net.armed = True
            return subprocess.CompletedProcess(argv, 0, '', '')
        return net(argv, cwd)
    return runner


def _prepare_patch(setup, tag):
    sync, _spec, up, _fork, work, net = setup
    git(up, 'tag', 'v1.0.0', 'HEAD~1')
    git(up, 'tag', tag)
    net.release = {'draft': False, 'prerelease': False, 'tag_name': tag}
    spec = SyncSpec('paseo', 'https://github.com/fork/repo', 'https://github.com/up/repo')
    return sync, spec, work, net


def test_patch_release_arms_auto_merge(setup):
    _sync, spec, work, net = _prepare_patch(setup, 'v1.0.1')
    sync = Sync(_patch_runner(net, contexts=['build']), Permit())
    result = sync.patch_release(sync.discover(spec), work)
    assert result['auto_merge'] == 'armed'
    assert result['previous_tag'] == 'v1.0.0'
    assert result['qualified'] is False
    assert net.armed is True
    assert net.pushed == net.created == 1
    assert git(work, 'rev-parse', 'main') != result['head']


def test_patch_release_skips_minor_and_unknown_base(setup):
    _sync, spec, work, net = _prepare_patch(setup, 'v1.1.0')
    sync = Sync(_patch_runner(net, contexts=['build']), Permit())
    with pytest.raises(Held, match='not_patch_release'):
        sync.patch_release(sync.discover(spec), work)
    assert net.pushed == 0

    git(setup[2], 'tag', '-d', 'v1.0.0')
    net.release = {'draft': False, 'prerelease': False, 'tag_name': 'v1.0.1'}
    git(setup[2], 'tag', 'v1.0.1')
    with pytest.raises(Held, match='integrated_tag_unknown'):
        sync.patch_release(sync.discover(spec), work)
    assert net.pushed == 0


def test_patch_release_leaves_pr_open_without_required_check(setup):
    _sync, spec, work, net = _prepare_patch(setup, 'v1.0.1')
    sync = Sync(_patch_runner(net, contexts=None), Permit())
    with pytest.raises(Held, match='required_check_absent'):
        sync.patch_release(sync.discover(spec), work)
    assert net.pushed == 1
    assert getattr(net, 'armed', False) is False


def test_patch_cli_holds_without_attestation(monkeypatch, capsys, tmp_path):
    import ade_fork_sync as mod
    monkeypatch.delenv('ADE_FORK_APP_TOKEN_CI', raising=False)
    assert mod.main(['patch', '--id', 'paseo', '--workspace', str(tmp_path / 'unused-fork-sync')]) == 1
    assert json.loads(capsys.readouterr().out)['reason'] == 'github_app_token_required'


def test_apply_cli_stays_held(capsys):
    import ade_fork_sync as mod
    assert mod.main(['apply', '--id', 'paseo']) == 1
    assert 'foundation_has_no_operation_grants' in json.loads(capsys.readouterr().out)['reason']


def test_patch_workflow_binds_default_branch_and_mints_a_token():
    text = (Path(__file__).resolve().parents[1] / '.github/workflows/fork-patch-release.yml').read_text()
    assert "environment: fork-sync" in text
    assert "github.event.repository.default_branch" in text
    assert "persist-credentials: false" in text
    assert "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1" in text
    assert "actions/create-github-app-token@64ab729a6294000f5aa4a4bc0b73d1f32bc45510" in text
    assert "FORK_SYNC_APP_PRIVATE_KEY" in text
    assert "FORK_SYNC_APP_TOKEN" not in text
    assert "user.email" in text
    assert "setup-python@" not in text
    doc = (Path(__file__).resolve().parents[1] / "docs/fork-sync.md").read_text()
    assert "environment secret" in doc
    assert "not stored as one" in doc


def test_patch_ci_authority_rejects_actions_token(monkeypatch):
    spec = SyncSpec('paseo', 'https://github.com/frdminc/paseo', 'https://github.com/getpaseo/paseo')
    authority = PatchCiAuthority()
    monkeypatch.setenv('ADE_FORK_APP_TOKEN_CI', '1')
    monkeypatch.setenv('GH_TOKEN', 'app' + '-token')
    monkeypatch.setenv('GITHUB_TOKEN', 'app' + '-token')
    assert authority.permits(spec, 'stage') is False
    monkeypatch.setenv('GITHUB_TOKEN', 'actions' + '-token')
    assert authority.permits(spec, 'stage') is True
    assert authority.permits(spec, 'auto-merge') is True
    assert authority.permits(spec, 'install') is False
    other = SyncSpec('hermes-agent', 'https://github.com/djbclark/hermes-agent',
                     'https://github.com/NousResearch/hermes-agent', channel='main')
    assert authority.permits(other, 'stage') is False


def test_runner_subprocess_flags_and_timeout_guards(monkeypatch, tmp_path):
    import ade_fork_sync as mod
    captured = {}
    real_popen = subprocess.Popen

    def spy_popen(argv, **kwargs):
        captured['argv'] = argv
        captured['kwargs'] = kwargs
        return real_popen(argv, **kwargs)

    monkeypatch.setattr(mod.subprocess, 'Popen', spy_popen)
    monkeypatch.setenv('HOME', str(tmp_path))
    runner = mod.Runner()
    res = runner([sys.executable, '-c', 'print("ok")'], cwd=tmp_path)
    assert res.returncode == 0
    assert res.stdout == 'ok\n'
    assert res.stderr == ''
    kw = captured['kwargs']
    assert kw['stdin'] is subprocess.DEVNULL
    assert kw['stdout'] is subprocess.PIPE
    assert kw['stderr'] is subprocess.PIPE
    assert kw['close_fds'] is True
    assert kw['shell'] is False
    assert kw['env']['HOME'] == str(tmp_path)
    assert kw['env']['GIT_TERMINAL_PROMPT'] == '0'
    assert kw['env']['GIT_MERGE_AUTOEDIT'] == 'no'
    monkeypatch.setattr(mod.subprocess, 'Popen', real_popen)

    # Newline normalization, UTF-8 errors="replace", and multi-byte chunk safety.
    utf8_res = runner([
        sys.executable, '-c',
        'import sys; sys.stdout.buffer.write(b"a\\r\\nb\\xff\\xc3\\xa9"); sys.stderr.buffer.write(b"err\\xfe\\r\\n")',
    ])
    assert utf8_res.stdout == 'a\nb\ufffd\u00e9'
    assert utf8_res.stderr == 'err\ufffd\n'

    # Exact byte cap succeeds; cap + 1 on stdout, stderr, or combined kills child and raises Held.
    capped = mod.Runner(timeout=10.0, max_output_bytes=10)
    exact_res = capped([sys.executable, '-c', 'import sys; sys.stdout.buffer.write(b"0123456789")'])
    assert exact_res.stdout == '0123456789'

    for script in (
        'import sys, time; sys.stdout.buffer.write(b"x" * 1024 * 1024); sys.stdout.flush(); time.sleep(5)',
        'import sys, time; sys.stderr.buffer.write(b"e" * 11); sys.stderr.flush(); time.sleep(5)',
        'import sys; sys.stdout.buffer.write(b"123456"); sys.stderr.buffer.write(b"12345")',
    ):
        with pytest.raises(Held, match='command_output_limit:'):
            capped([sys.executable, '-c', script])

    # Timeout kills child cleanly both while streaming and when hanging after closing pipes.
    for script in (
        'import os, sys, time; os.close(1); os.close(2); time.sleep(5)',
        'import sys, time\nwhile True:\n sys.stdout.write("a"); sys.stdout.flush(); time.sleep(0.01)\n',
    ):
        with pytest.raises(subprocess.TimeoutExpired):
            mod.Runner(timeout=0.15)([sys.executable, '-c', script])

    for bad_timeout in (10**400, True, False, 0, -5, float('nan'), float('inf'), float('-inf'), 1e9, '10'):
        with pytest.raises(Held, match='invalid_timeout'):
            mod.Runner(timeout=bad_timeout)
        with pytest.raises(Held, match='invalid_timeout'):
            runner(['git', '--version'], timeout=bad_timeout)

    for bad_limit in (True, False, 0, -1, 10.5, '10', mod.MAX_SUBPROCESS_OUTPUT_BYTES + 1):
        with pytest.raises(Held, match='invalid_output_limit'):
            mod.Runner(max_output_bytes=bad_limit)

    def raise_timeout(argv, cwd=None):
        raise subprocess.TimeoutExpired(argv, 1)

    with pytest.raises(Held, match='command_timeout:git'):
        Sync(raise_timeout, Permit()).run(['git', '--version'])
    with pytest.raises(Held, match='invalid_command'):
        Sync(runner, Permit()).run(['echo', 'hi'])
    with pytest.raises(Held, match='invalid_command'):
        Sync(runner, Permit()).run(['git', 'bad\x00arg'])
    with pytest.raises(Held, match='malformed_runner_output'):
        Sync(lambda argv, cwd=None: subprocess.CompletedProcess(argv, True, '', ''), Permit()).run(['git', '--version'])
    with pytest.raises(Held, match='invalid_allowed_codes'):
        Sync(runner, Permit()).run(['git', '--version'], allowed=(True,))


def test_option_injection_and_exact_validation(setup):
    import ade_fork_sync as mod
    sync, spec, _up, _fork, work, net = setup
    plan = sync.discover(spec)

    for bad_url in (
        'https://github.com/-owner/repo',
        'https://github.com/owner/-repo',
        'https://github.com/owner/..',
        'https://github.com/owner/repo.',
        'https://github.com/owner/a..b',
        'https://github.com/owner/repo\n',
        'https://example.com/owner/repo',
    ):
        with pytest.raises(Held, match='invalid_repository_identity'):
            sync.validate(SyncSpec('test', bad_url, spec.upstream))

    for bad_ref in (
        'refs/heads/-bad',
        'refs/tags/-v1',
        'refs/heads/a..b',
        'refs/heads/a//b',
        'refs/heads/.hidden',
        'refs/heads/foo.lock',
        'refs/heads/bad%20name',
        'refs/heads/bad#frag',
        'refs/heads/bad\nname',
        'HEAD',
    ):
        with pytest.raises(Held, match='invalid_ref'):
            sync.ref(bad_ref)

    with pytest.raises(Held, match='invalid_component'):
        sync.validate(SyncSpec('a..b', spec.fork, spec.upstream))
    with pytest.raises(Held, match='invalid_tag_prefix'):
        sync.validate(SyncSpec('test', spec.fork, spec.upstream, tag_prefix='a/-b'))
    with pytest.raises(Held, match='invalid_tag_prefix'):
        sync.validate(SyncSpec('test', spec.fork, spec.upstream, tag_prefix='a/b.lock'))
    with pytest.raises(Held, match='invalid_gh_api_path'):
        sync._gh_rest_get('-XPOST')
    with pytest.raises(Held, match='invalid_gh_api_path'):
        sync._gh_rest_get('repos/a/../b')
    with pytest.raises(Held, match='malformed_pr_url'):
        mod._validate_pr_url(spec.fork, spec.fork + '/pull/0')
    with pytest.raises(Held, match='malformed_pr_url'):
        mod._validate_pr_url(spec.fork, spec.fork + '/pull/1\n')
    with pytest.raises(Held, match='invalid_unattended_flag'):
        sync.apply(plan, work, spec.fork, unattended=1)
    assert release_version('v' + '9' * 5000 + '.0.0') is None
    assert release_version(True) is None
    assert is_patch_bump((True, 0, 0), (1, 0, 1)) is False
    assert is_patch_bump((1, 0, 0), (1, 0, True)) is False

    # arm_auto_merge validates spec and uses `--` before PR URL.
    seen = []

    def spy(argv, cwd=None):
        seen.append(argv)
        if argv[:2] == ['gh', 'api']:
            body = {'required_status_checks': {'contexts': ['build']}}
            return subprocess.CompletedProcess(argv, 0, json.dumps(body), '')
        if argv[:3] == ['gh', 'pr', 'merge']:
            return subprocess.CompletedProcess(argv, 0, '', '')
        return net(argv, cwd)

    s2 = Sync(spy, Permit())
    s2.arm_auto_merge(spec, spec.fork + '/pull/7')
    merge_cmd = next(cmd for cmd in seen if cmd[:3] == ['gh', 'pr', 'merge'])
    assert '--' in merge_cmd and merge_cmd[merge_cmd.index('--') + 1] == spec.fork + '/pull/7'
    with pytest.raises(Held, match='invalid_repository_identity'):
        s2.arm_auto_merge(SyncSpec('test', 'https://github.com/-bad/repo', spec.upstream), 'https://github.com/-bad/repo/pull/1')


def test_git_commands_use_option_separators(setup):
    _sync, spec, work, net = _prepare_patch(setup, 'v1.0.1')
    calls = []
    inner = _patch_runner(net, contexts=['build'])

    def recording(argv, cwd=None):
        calls.append(argv)
        return inner(argv, cwd)

    sync = Sync(recording, Permit())
    sync.patch_release(sync.discover(spec), work)
    by_sub = {}
    for cmd in calls:
        if cmd[0] == 'git':
            by_sub.setdefault(cmd[1], []).append(cmd)
    for sub in ('ls-remote', 'fetch', 'push', 'merge-base', 'for-each-ref'):
        assert any('--' in cmd for cmd in by_sub[sub]), (sub, by_sub[sub])
    assert any('--end-of-options' in cmd for cmd in by_sub['show']), by_sub['show']


def test_strict_json_prescan_bounds_and_hooks(monkeypatch):
    import ade_fork_sync as mod
    loads_called = 0
    real_loads = json.loads

    def spy_loads(*args, **kwargs):
        nonlocal loads_called
        loads_called += 1
        return real_loads(*args, **kwargs)

    monkeypatch.setattr(mod.json, 'loads', spy_loads)
    for payload in ('[],' * 100_005, '[' + '[],' * 100_005 + '[]]'):
        with pytest.raises(Held, match='json_complexity_limit'):
            mod._strict_json_loads(payload)
    with pytest.raises(Held, match='json_depth_limit'):
        mod._strict_json_loads('[' * 65 + ']' * 65)
    with pytest.raises(Held, match='json_int_limit'):
        mod._strict_json_loads('[' + '9' * 4301 + ']')
    with pytest.raises(Held, match='json_size_limit'):
        mod._strict_json_loads('"' + 'a' * 50 + '"', max_bytes=20)
    with pytest.raises(Held, match='invalid_json'):
        mod._strict_json_loads('["\ud800"]')
    assert loads_called == 0

    for bad in (
        '{"a": 1, "a": 2}',
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e999}',
        '{"\\ud800": 1}',
        '["\\udc00"]',
    ):
        with pytest.raises(Held, match='invalid_json'):
            mod._strict_json_loads(bad)

    assert mod._strict_json_loads('{"emoji": "\\ud83d\\ude00", "ok": true}') == {'emoji': '😀', 'ok': True}


def test_home_handling(monkeypatch, tmp_path):
    import ade_fork_sync as mod
    assert mod.resolve_home({'HOME': str(tmp_path)}) == str(tmp_path)
    monkeypatch.setattr(mod.Path, 'home', classmethod(lambda cls: tmp_path))
    assert mod.resolve_home({}) == str(tmp_path)
    monkeypatch.setattr(mod.Path, 'home', classmethod(lambda cls: Path('relative/home')))
    with pytest.raises(Held, match='invalid_home'):
        mod.resolve_home({})

    def boom(cls):
        raise RuntimeError('no passwd')

    monkeypatch.setattr(mod.Path, 'home', classmethod(boom))
    with pytest.raises(Held, match='invalid_home'):
        mod.resolve_home({})

    # Present-but-invalid HOME must never fall back to Path.home().
    monkeypatch.setattr(mod.Path, 'home', classmethod(lambda cls: tmp_path))
    for bad in (
        '',
        None,
        '   ',
        ' ' + str(tmp_path),
        str(tmp_path) + ' ',
        str(tmp_path / 'a b'),
        'relative/dir',
        '~',
        '~/sub',
        str(tmp_path / '~' / 'sub'),
        str(tmp_path) + '/../other',
        str(tmp_path) + '\x00x',
        str(tmp_path) + '\x1bx',
        str(tmp_path) + '\u200bx',
        str(tmp_path) + '\u202ex',
        str(tmp_path) + '\ud800x',
        str(tmp_path) + '\u2028x',
        str(tmp_path) + '\u2029x',
    ):
        with pytest.raises(Held, match='invalid_home'):
            mod.resolve_home({'HOME': bad})


def test_dirfd_symlink_macos_lock_and_atomic_json(monkeypatch, tmp_path):
    import ade_fork_sync as mod
    import os
    import stat as stat_mod

    # Raw `..` is rejected before normalization.
    with pytest.raises(Held, match='invalid_path'):
        mod._open_dir_nofollow(str(tmp_path) + '/a/../b')

    real_dir = tmp_path / 'real'
    real_dir.mkdir()
    link_dir = tmp_path / 'link'
    link_dir.symlink_to(real_dir)
    with pytest.raises(Held, match='unsafe_path'):
        mod._open_dir_nofollow(link_dir)

    # create=True calls fchmod and fsync(cur_fd) after os.mkdir.
    events = []
    orig_mkdir = os.mkdir
    orig_fchmod = os.fchmod
    orig_fsync = os.fsync

    def spy_mkdir(p, mode=0o777, *, dir_fd=None):
        events.append(('mkdir', p, mode))
        return orig_mkdir(p, mode, dir_fd=dir_fd)

    def spy_fchmod(fd, mode):
        events.append(('fchmod', mode))
        return orig_fchmod(fd, mode)

    def spy_fsync(fd):
        events.append(('fsync', fd))
        return orig_fsync(fd)

    monkeypatch.setattr(mod.os, 'mkdir', spy_mkdir)
    monkeypatch.setattr(mod.os, 'fchmod', spy_fchmod)
    monkeypatch.setattr(mod.os, 'fsync', spy_fsync)
    created_target = tmp_path / 'newsub'
    fd, canonical = mod._open_dir_nofollow(created_target, create=True, mode=0o700)
    os.close(fd)
    assert canonical == created_target
    kinds = [e[0] for e in events]
    assert 'mkdir' in kinds and 'fchmod' in kinds and kinds.count('fsync') >= 2
    assert kinds.index('mkdir') < kinds.index('fchmod') < kinds.index('fsync')

    # Atomic JSON write: fchmod BEFORE fsync(fd), fsync(dir_fd) after replace, allow_nan=False, cleanup on error.
    monkeypatch.setattr(mod.os, 'mkdir', orig_mkdir)
    events.clear()
    orig_replace = os.replace

    def spy_replace(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        events.append(('replace', dst))
        return orig_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(mod.os, 'replace', spy_replace)
    out_file = mod._atomic_write_json(created_target, 'state.json', {'ok': True})
    assert out_file.exists() and stat_mod.S_IMODE(out_file.stat().st_mode) == 0o600
    assert json.loads(out_file.read_text()) == {'ok': True}
    fchmod_idx = next(i for i, e in enumerate(events) if e[0] == 'fchmod')
    replace_idx = next(i for i, e in enumerate(events) if e[0] == 'replace')
    assert events[fchmod_idx + 1][0] == 'fsync'
    assert fchmod_idx < replace_idx < len(events) - 1
    assert events[-1][0] == 'fsync'

    with pytest.raises(ValueError):
        mod._atomic_write_json(created_target, 'bad.json', {'x': float('nan')})
    assert not (created_target / 'bad.json').exists()

    # Refuses replacing a symlink destination.
    sym_dst = created_target / 'sym.json'
    sym_dst.symlink_to(out_file)
    with pytest.raises(Held, match='unsafe_path'):
        mod._atomic_write_json(created_target, 'sym.json', {'ok': False})

    # Temp file cleaned up on mid-write failure.
    def fail_write(fd, data):
        raise OSError('disk full')

    monkeypatch.setattr(mod.os, 'write', fail_write)
    with pytest.raises(OSError, match='disk full'):
        mod._atomic_write_json(created_target, 'fail.json', {'ok': 1})
    assert [p.name for p in created_target.iterdir() if p.name.endswith('.tmp')] == []
    monkeypatch.undo()

    # Lockfile hardening: rejects symlink, hardlink, and non-0600 mode.
    parent_fd, _ = mod._open_dir_nofollow(tmp_path)
    try:
        sym_lock = tmp_path / 'sym.lock'
        sym_lock.symlink_to(out_file)
        with pytest.raises(OSError):
            mod._open_lockfile(parent_fd, 'sym.lock')
        bad_mode = tmp_path / 'mode.lock'
        bad_mode.write_text('')
        os.chmod(bad_mode, 0o644)
        with pytest.raises(Held, match='unsafe_lockfile'):
            mod._open_lockfile(parent_fd, 'mode.lock')
        hl_a = tmp_path / 'hla.lock'
        hl_a.write_text('')
        os.chmod(hl_a, 0o600)
        os.link(hl_a, tmp_path / 'hlb.lock')
        with pytest.raises(Held, match='unsafe_lockfile'):
            mod._open_lockfile(parent_fd, 'hla.lock')
    finally:
        os.close(parent_fd)

    # macOS root-owned /var|/tmp|/etc -> private/<part> allowance and rejections.
    import errno as errno_mod

    def run_macos_case(
        *,
        platform,
        sym_uid,
        target,
        priv_uid,
        priv_mode,
        tgt_uid,
        tgt_mode,
        path_arg=None,
        open_errno=errno_mod.ELOOP,
        direct_open_ok=False,
    ):
        part_name = 't' + 'mp'
        root_target = '/' + part_name
        walk_path = root_target if path_arg is None else path_arg
        fake_fds = {10: '/', 15: '/sub', 20: '/private', 30: '/private/' + part_name}
        closed = []
        lstat_calls = []

        class FakeStat:
            def __init__(self, st_mode, st_uid):
                self.st_mode = st_mode
                self.st_uid = st_uid

        def fake_open(p, flags, mode=0o777, *, dir_fd=None):
            if p == '/':
                return 10
            if p == part_name and dir_fd == 10:
                if direct_open_ok:
                    return 30
                raise OSError(open_errno, 'alias')
            if p == 'sub' and dir_fd == 10:
                return 15
            if p == 'private' and dir_fd == 10:
                return 20
            if p == part_name and dir_fd == 20:
                return 30
            if p == part_name and dir_fd == 15:
                raise OSError(errno_mod.ELOOP, 'Too many levels of symbolic links')
            raise OSError('unexpected open')

        def fake_lstat(p, *, dir_fd=None):
            lstat_calls.append((p, dir_fd))
            assert p == part_name and dir_fd == 10
            return FakeStat(stat_mod.S_IFLNK | 0o777, sym_uid)

        def fake_readlink(p, *, dir_fd=None):
            return target

        def fake_fstat(fd):
            if fd == 20:
                return FakeStat(priv_mode, priv_uid)
            if fd == 30:
                return FakeStat(tgt_mode, tgt_uid)
            return FakeStat(stat_mod.S_IFDIR | 0o755, 0)

        def fake_close(fd):
            assert fd in fake_fds
            closed.append(fd)

        with monkeypatch.context() as mp:
            mp.setattr(mod.sys, 'platform', platform)
            mp.setattr(mod.os, 'open', fake_open)
            mp.setattr(mod.os, 'lstat', fake_lstat)
            mp.setattr(mod.os, 'readlink', fake_readlink)
            mp.setattr(mod.os, 'fstat', fake_fstat)
            mp.setattr(mod.os, 'close', fake_close)
            try:
                fd_out, canon = mod._open_dir_nofollow(walk_path)
                assert fd_out == 30 and str(canon) == root_target
                if direct_open_ok:
                    assert lstat_calls == []
            finally:
                assert 10 in closed or 20 in closed or 30 in closed

    part = 't' + 'mp'
    # Direct open succeeds on macOS without calling lstat.
    run_macos_case(
        platform='darwin', sym_uid=0, target='private/' + part,
        priv_uid=0, priv_mode=stat_mod.S_IFDIR | 0o755,
        tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o755,
        direct_open_ok=True,
    )
    run_macos_case(
        platform='darwin', sym_uid=0, target='private/' + part,
        priv_uid=0, priv_mode=stat_mod.S_IFDIR | 0o755,
        tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o1777,
        open_errno=errno_mod.ELOOP,
    )
    run_macos_case(
        platform='darwin', sym_uid=0, target='/private/' + part,
        priv_uid=0, priv_mode=stat_mod.S_IFDIR | 0o755,
        tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o1777,
        open_errno=errno_mod.ENOTDIR,
    )
    for bad_kw in (
        dict(platform='linux', sym_uid=0, target='private/' + part, priv_uid=0, priv_mode=stat_mod.S_IFDIR | 0o755, tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o1777),
        dict(platform='darwin', sym_uid=501, target='private/' + part, priv_uid=0, priv_mode=stat_mod.S_IFDIR | 0o755, tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o1777),
        dict(platform='darwin', sym_uid=0, target='other/' + part, priv_uid=0, priv_mode=stat_mod.S_IFDIR | 0o755, tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o1777),
        dict(platform='darwin', sym_uid=0, target='private/' + part, priv_uid=501, priv_mode=stat_mod.S_IFDIR | 0o755, tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o1777),
        dict(platform='darwin', sym_uid=0, target='private/' + part, priv_uid=0, priv_mode=stat_mod.S_IFDIR | 0o755, tgt_uid=501, tgt_mode=stat_mod.S_IFDIR | 0o1777),
        dict(platform='darwin', sym_uid=0, target='private/' + part, priv_uid=0, priv_mode=stat_mod.S_IFREG | 0o644, tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o1777),
        dict(platform='darwin', sym_uid=0, target='private/' + part, priv_uid=0, priv_mode=stat_mod.S_IFDIR | 0o775, tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o1777),
        dict(platform='darwin', sym_uid=0, target='private/' + part, priv_uid=0, priv_mode=stat_mod.S_IFDIR | 0o777, tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o1777),
        dict(platform='darwin', sym_uid=0, target='private/' + part, priv_uid=0, priv_mode=stat_mod.S_IFDIR | 0o755, tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o775),
        dict(platform='darwin', sym_uid=0, target='private/' + part, priv_uid=0, priv_mode=stat_mod.S_IFDIR | 0o755, tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o777),
        dict(platform='darwin', sym_uid=0, target='private/' + part, priv_uid=0, priv_mode=stat_mod.S_IFDIR | 0o755, tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o757),
        dict(platform='darwin', sym_uid=0, target='private/' + part, priv_uid=0, priv_mode=stat_mod.S_IFDIR | 0o755, tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o1777, open_errno=errno_mod.EACCES),
        dict(platform='darwin', sym_uid=0, target='private/' + part, priv_uid=0, priv_mode=stat_mod.S_IFDIR | 0o755, tgt_uid=0, tgt_mode=stat_mod.S_IFDIR | 0o1777, path_arg='/sub/' + part),
    ):
        with pytest.raises(Held, match='unsafe_path'):
            run_macos_case(**bad_kw)

    # Guarded unlock/close preserves the active exception.
    ws_dir = tmp_path / 'ws_lock_guard'
    ws_dir.mkdir()
    spec = SyncSpec('test', 'https://github.com/fork/repo', 'https://github.com/up/repo')
    plan = mod.Plan(spec, 'a' * 40, 'refs/tags/v1', 'b' * 40, 'b' * 40, 'ade-sync/test/' + '0' * 24)

    class BoomSync(Sync):
        def _apply(self, *args, **kwargs):
            raise Held('primary_failure')

    real_flock = mod.fcntl.flock

    def fail_unlock(fd, op):
        if op == mod.fcntl.LOCK_UN:
            raise OSError('unlock failed')
        return real_flock(fd, op)

    with monkeypatch.context() as mp:
        mp.setattr(mod.fcntl, 'flock', fail_unlock)
        with pytest.raises(Held, match='primary_failure'):
            BoomSync(authority=Permit()).apply(plan, ws_dir, spec.fork)



def test_sanitizer_probes_and_linear_benchmarks():
    import ade_fork_sync as mod
    import time

    # Dynamic fixtures (RFC 2606 domains only).
    sec = 'SEC' + 'RET_' + 'FIXTURE'
    u = 'us' + 'er'
    p = 'pa' + 'ss'
    scheme = 'ht' + 'tps://'

    # ANSI probes including malformed/truncated/C1/multiline.
    assert mod.strip_ansi('\x1b7') == ''
    assert mod.strip_ansi('\x1b !b') == ''
    assert mod.strip_ansi('\x1b[123') == ''
    assert mod.strip_ansi('\x9b123') == ''
    assert mod.strip_ansi('\x1b[31 \x1b]0;title\x07ok') == 'ok'
    assert mod.strip_ansi('\x1b/def') == '/def'
    assert mod.strip_ansi('\x1b]0;a\nb\x07x') == 'x'
    assert mod.strip_ansi('\x9d0;a\nb\x9cx') == 'x'
    assert mod.strip_ansi('\x1bPa\nb\x1b\\x') == 'x'
    assert mod.strip_ansi('\x90a\nb\x9cx') == 'x'
    assert mod.strip_ansi('\x1bXa\nb\x1b\\x') == 'x'
    assert mod.strip_ansi('\x98a\nb\x9cx') == 'x'
    assert mod.strip_ansi('\x1b^a\nb\x1b\\x') == 'x'
    assert mod.strip_ansi('\x9ea\nb\x9cx') == 'x'
    assert mod.strip_ansi('\x1b_a\nb\x1b\\x') == 'x'
    assert mod.strip_ansi('\x9fa\nb\x9cx') == 'x'

    # Authorization: two-token AND single-token AND JSON-quoted.
    hdr = 'Auth' + 'orization'
    assert sec not in mod.sanitize_text(hdr + ': ' + 'Bea' + 'rer ' + sec)
    assert sec not in mod.sanitize_text(hdr + ': ' + sec)
    assert sec not in mod.sanitize_text('{"' + hdr + '": "' + sec + '", "ok": 1}')
    assert '"ok": 1' in mod.sanitize_text('{"' + hdr + '": "' + sec + '", "ok": 1}')

    # PEM block redaction (closed and unclosed).
    pem_hdr = '-----' + 'BEGIN ' + 'PRIVATE KEY' + '-----'
    pem_ftr = '-----' + 'END ' + 'PRIVATE KEY' + '-----'
    assert mod.sanitize_text('a ' + pem_hdr + '\n' + sec + '\n' + pem_ftr + ' b') == 'a [REDACTED_PEM] b'
    assert mod.sanitize_text(pem_hdr + '\n' + sec) == '[REDACTED_PEM]'

    # URL / authority / query / fragment / nested / go_ probes.
    sec2 = 'SEC' + 'RET_' + 'TWO'
    sw1 = 's' + '/' + 'w'
    sw2 = 's.example' + '/' + 'w'
    assert sec not in mod.sanitize_text(scheme + u + ':' + sec + '@example.com/repo')
    assert sec not in mod.sanitize_text(scheme + u + ':' + sec + '/@example.com/repo')
    assert sec not in mod.sanitize_text(scheme + u + ':/@example.com/repo')
    assert sec not in mod.sanitize_text(scheme + u + ':08080/@example.com/repo')
    assert sec not in mod.sanitize_text(scheme + u + ':0/@example.com/repo')
    assert sec not in mod.sanitize_text(scheme + u + ':80.1/@example.com/repo')
    assert sec not in mod.sanitize_text(scheme + u + ':' + p + '/w@example.com/repo')
    # Comma/semicolon adjacent URLs (cred+cred and clean+cred).
    comma_cc = mod.sanitize_text(scheme + u + ':' + sec + '@a.example/x,' + scheme + u + ':' + sec2 + '@b.example/y')
    assert sec not in comma_cc and sec2 not in comma_cc
    semi_cc = mod.sanitize_text(scheme + u + ':' + sec + '@a.example/x;' + scheme + u + ':' + sec2 + '@b.example/y')
    assert sec not in semi_cc and sec2 not in semi_cc
    comma_cl = mod.sanitize_text(scheme + 'a.example/x,' + scheme + u + ':' + sec + '@b.example/y')
    assert sec not in comma_cl and 'a.example/x,' in comma_cl
    semi_cl = mod.sanitize_text(scheme + 'a.example/x;' + scheme + u + ':' + sec + '@b.example/y')
    assert sec not in semi_cl and 'a.example/x;' in semi_cl
    # @ + / password forms (short host and dotted host) and slash-only passwords.
    out_sw1 = mod.sanitize_text(scheme + u + ':' + p + '@' + sw1 + '@evil.test/repo')
    assert sw1 not in out_sw1 and p not in out_sw1 and 'evil.test/repo' in out_sw1
    out_sw2 = mod.sanitize_text(scheme + u + ':' + p + '@' + sw2 + '@evil.test/repo')
    assert sw2 not in out_sw2 and p not in out_sw2 and 'evil.test/repo' in out_sw2
    out_slash_only = mod.sanitize_text(scheme + 'alice' + '/' + sec + '@evil.test/repo')
    assert sec not in out_slash_only and 'evil.test/repo' in out_slash_only
    out_slash_only_no_path = mod.sanitize_text(scheme + 'alice' + '/' + sec + '@evil.test')
    assert sec not in out_slash_only_no_path and 'evil.test' in out_slash_only_no_path
    out_slash_only_dot = mod.sanitize_text(scheme + 'alice.bob' + '/' + sec + '@evil.test/repo')
    assert sec not in out_slash_only_dot and 'evil.test/repo' in out_slash_only_dot
    # Nested path URLs (clean outer + cred inner, and cred outer + cred inner).
    nested_clean = mod.sanitize_text(scheme + 'a.example/r/' + scheme + u + ':' + sec + '@b.example/y')
    assert sec not in nested_clean and 'a.example/r/' in nested_clean
    nested_both = mod.sanitize_text(scheme + u + ':' + sec + '@a.example/r/' + scheme + u + ':' + sec2 + '@b.example/y')
    assert sec not in nested_both and sec2 not in nested_both and 'a.example/r/' in nested_both
    assert mod.sanitize_text(scheme + 'example.com/?access_token=' + sec) == scheme + 'example.com/?access_token=[REDACTED]'
    assert mod.sanitize_text(scheme + 'example.com/?token=' + sec) == scheme + 'example.com/?token=[REDACTED]'
    assert mod.sanitize_text(scheme + 'example.com/?access%5Ftoken=' + sec) == scheme + 'example.com/?access%5Ftoken=[REDACTED]'
    assert mod.sanitize_text(scheme + 'example.com/?access%255Ftoken=' + sec) == scheme + 'example.com/?access%255Ftoken=[REDACTED]'
    assert mod.sanitize_text(scheme + 'example.com/?a=1;token=' + sec) == scheme + 'example.com/?a=1;token=[REDACTED]'
    assert mod.sanitize_text(scheme + 'example.com/?a=1,token=' + sec) == scheme + 'example.com/?a=1,token=[REDACTED]'
    assert mod.sanitize_text(scheme + 'example.com/#id_token=' + sec) == scheme + 'example.com/#id_token=[REDACTED]'
    assert mod.sanitize_text(scheme + 'example.com/#route?token=' + sec) == scheme + 'example.com/#route?token=[REDACTED]'
    assert sec not in mod.sanitize_text(scheme + 'example.com/?next=https%3A%2F%2F' + u + '%3A' + sec + '%40other.example%2F%3Faccess%255Ftoken%3D' + sec)
    assert sec not in mod.sanitize_text('go_' + scheme + u + ':' + sec + '@example.com/?go_token=' + sec)
    assert sec not in mod.sanitize_text(scheme + 'example.com/?go_url=' + scheme + u + ':' + sec + '@other.example/')
    # Bare query and fragment secret-KV scrubbing (without `://`, and alongside clean URLs).
    assert mod.sanitize_text('#id_token=' + sec) == '#id_token=[REDACTED]'
    assert mod.sanitize_text('#access_token=' + sec) == '#access_token=[REDACTED]'
    assert mod.sanitize_text('cb #id_token=' + sec + '&ok=1') == 'cb #id_token=[REDACTED]&ok=1'
    assert mod.sanitize_text('(#id_token=' + sec + ')') == '(#id_token=[REDACTED])'
    assert mod.sanitize_text('?access_token=' + sec) == '?access_token=[REDACTED]'
    assert mod.sanitize_text('cb ?access_token=' + sec + '&x=1') == 'cb ?access_token=[REDACTED]&x=1'
    assert mod.sanitize_text('cb ?access%255Ftoken=' + sec) == 'cb ?access%255Ftoken=[REDACTED]'
    assert mod.sanitize_text('#route?token=' + sec) == '#route?token=[REDACTED]'
    mixed = mod.sanitize_text('see ' + scheme + 'example.com/docs ?access_token=' + sec + ' #id_token=' + sec2)
    assert sec not in mixed and sec2 not in mixed and 'example.com/docs' in mixed

    # Preserved safe forms.
    for safe in (
        scheme + '[::1]:8080/@alice/repo',
        scheme + 'intranet:8080/@alice/repo',
        '[::1]:8080/@alice/repo',
        'intranet:8080/@alice/repo',
        '@alice/repo',
        scheme + 'example.com/#section-2',
        scheme + 'example.com/?page=2&sort=asc',
        '#section-2',
        '?page=2&sort=asc',
    ):
        assert mod.sanitize_text(safe) == safe

    # 65_536 cap with URL-boundary cutback.
    assert len(mod.sanitize_text('a' * 66_000)) == 65_536
    prefix = 'prefix '
    cut = mod.sanitize_text(prefix + scheme + u + ':' + sec + '@example.com/' + 'x' * 70_000)
    assert cut == prefix

    # Linear-time benchmarks (< 0.1s each).
    for label, sample in (
        ('50k_a', 'a' * 50_000),
        ('66k_a', 'a' * 66_000),
        ('50k_esc_space', ('\x1b ' * 25_000)),
        ('url_30k_slash_at_10k_a', scheme + ('/' * 30_000) + '@' + ('a' * 10_000)),
        ('url_30k_close_parens', scheme + 'example.com/' + (')' * 30_000)),
        ('65k_bare_q', '?' + ('a=1&' * 16_000)),
        ('5950_pem_begin', ('-----' + 'BEGIN ') * 5950),
    ):
        t0 = time.perf_counter()
        mod.sanitize_text(sample)
        dt = time.perf_counter() - t0
        assert dt < 0.1, f'{label} took {dt:.4f}s'


def test_conflict_diagnostics_are_sanitized_and_0600(setup):
    import stat as stat_mod
    sync, spec, up, _fork, work, net = setup
    (work / 'shared').write_text('fork\n')
    git(work, 'commit', '-am', 'fork conflict')
    git(work, 'push', 'origin', 'main')
    (up / 'shared').write_text('upstream\n')
    git(up, 'commit', '-am', 'upstream conflict')
    git(up, 'tag', '-f', 'v1')
    plan = sync.discover(spec)
    sec = 'CONFLICT_' + 'SECRET_' + 'VAL'
    orig = sync.runner

    def inject_conflict(argv, cwd=None):
        if 'merge' in argv:
            return subprocess.CompletedProcess(
                argv, 1, '\x1b[31mconflict\x1b[0m\n',
                'Auth' + 'orization: ' + sec + '\nht' + 'tps://u:' + sec + '@example.com/\n',
            )
        return orig(argv, cwd)

    sync.runner = inject_conflict
    with pytest.raises(Held, match='merge_conflict_diagnostics_retained'):
        sync.apply(plan, work, spec.fork)
    diag = work.parent / 'work.fork-sync-conflict.txt'
    assert diag.exists()
    assert stat_mod.S_IMODE(diag.stat().st_mode) == 0o600
    body = diag.read_text()
    assert sec not in body
    assert '\x1b' not in body
    assert 'conflict' in body
