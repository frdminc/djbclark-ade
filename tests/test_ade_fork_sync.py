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


def test_patch_cli_holds_without_attestation(monkeypatch, capsys):
    import ade_fork_sync as mod
    monkeypatch.delenv('ADE_FORK_APP_TOKEN_CI', raising=False)
    assert mod.main(['patch', '--id', 'paseo', '--workspace', '/tmp/unused-fork-sync']) == 1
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
    monkeypatch.setenv('GH_TOKEN', 'app-token')
    monkeypatch.setenv('GITHUB_TOKEN', 'app-token')
    assert authority.permits(spec, 'stage') is False
    monkeypatch.setenv('GITHUB_TOKEN', 'actions-token')
    assert authority.permits(spec, 'stage') is True
    assert authority.permits(spec, 'auto-merge') is True
    assert authority.permits(spec, 'install') is False
    other = SyncSpec('hermes-agent', 'https://github.com/djbclark/hermes-agent',
                     'https://github.com/NousResearch/hermes-agent', channel='main')
    assert authority.permits(other, 'stage') is False
