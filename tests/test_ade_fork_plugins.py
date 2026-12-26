"""Offline CI fixtures only; never run plugin installs or a daemon."""
from __future__ import annotations

import base64
import json
from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'bin'))
import ade_fork_plugins as p


def command(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args]).decode().strip()


@pytest.fixture
def source(tmp_path):
    command(tmp_path, 'init', '-q')
    command(tmp_path, 'config', 'user.email', 'fixture@example.invalid')
    command(tmp_path, 'config', 'user.name', 'Fixture')
    (tmp_path / 'helper').write_text('exact bytes\n')
    command(tmp_path, 'add', 'helper')
    command(tmp_path, 'commit', '-qm', 'fixture')
    return tmp_path, command(tmp_path, 'rev-parse', 'HEAD')


def test_exact_and_dirty_ignored(source):
    root, commit = source
    first = p.produce(root, commit)
    (root / 'helper').write_text('dirty')
    (root / 'untracked').write_text('ignored')
    assert p.produce(root, commit) == first
    assert base64.b64decode(p.inspect(first)['files'][0]['content']) == b'exact bytes\n'


def test_stage_retention_and_native_hash(source, tmp_path):
    payload = p.produce(*source); digest = p.payload_tree_hash(payload)
    root = p.stage(payload, tmp_path / 'store', digest)
    assert p.tree_hash(root) == digest
    assert p.stage(payload, tmp_path / 'store', digest) == root
    (root / 'helper').chmod(0o644)
    (root / 'helper').write_text('corruption')
    with pytest.raises(p.ContractError):
        p.stage(payload, tmp_path / 'store', digest)


@pytest.mark.parametrize('kind', ['escape', 'duplicate', 'content', 'mode', 'overlap'])
def test_reject_before_writing(source, tmp_path, kind):
    payload = json.loads(p.produce(*source)); row = payload['files'][0]
    if kind == 'escape': row['path'] = '../escape'
    if kind == 'duplicate': payload['files'].append(dict(row))
    if kind == 'content': row['content'] = base64.b64encode(b'substitution').decode()
    if kind == 'mode': row['mode'] = 0o777
    if kind == 'overlap':
        other = dict(row); other['path'] = 'helper/child'; payload['files'].append(other)
    with pytest.raises(p.ContractError):
        p.stage(p.canonical(payload), tmp_path / 'never', '0' * 64)
    assert not (tmp_path / 'never').exists()


def test_unsafe_link(source):
    root, _ = source
    (root / 'escape').symlink_to('/etc/passwd')
    command(root, 'add', 'escape'); command(root, 'commit', '-qm', 'link')
    with pytest.raises(p.ContractError):
        p.produce(root, command(root, 'rev-parse', 'HEAD'))


def test_substituted_tree(source, tmp_path):
    with pytest.raises(p.ContractError):
        p.stage(p.produce(*source), tmp_path / 'never', '0' * 64)
    assert not (tmp_path / 'never').exists()


def test_missing_helpers_hold(source):
    payload = p.produce(*source)
    assert p.qualify(payload, 'ade-claim', None, {'fork_commit': source[1]}, {}, None, {}, {}) == 'HOLD'


def test_cold_plugin_behavior_from_sealed_source(tmp_path):
    repo = Path(__file__).resolve().parents[1]
    payload = p.produce(repo, command(repo, 'rev-parse', 'HEAD'))
    root = p.stage(payload, tmp_path / 'store', p.payload_tree_hash(payload))
    for plugin in p.PLUGINS:
        subprocess.run(['node', '--test', *map(str, (root / 'plugins' / plugin / 'server').glob('*.test.mjs'))], check=True)
    # Python helper binding survives normal plugins/ID/../../bin layout.
    assert (root / 'plugins/ade-window-name/../../bin/ade_ws_names.py').is_file()
    assert (root / 'libexec/agent-bin/git').is_file()
    assert not (root / 'libexec/agent-bin/git').is_symlink()


@pytest.mark.parametrize('mutation', ['missing', 'toolchain', 'cold', 'binding'])
def test_evidence_mismatch_holds(source, mutation):
    root, _ = source
    plugin = root / 'plugins/ade-yolo'; plugin.mkdir(parents=True)
    (plugin / 'index.server.ts').write_text('export {}')
    (plugin / 'paseo-plugin.json').write_text('{}')
    command(root, 'add', 'plugins'); command(root, 'commit', '-qm', 'plugin')
    commit = command(root, 'rev-parse', 'HEAD'); payload = p.produce(root, commit)
    protected = dict.fromkeys((*p.TOOLS, 'helper_bindings', 'cold_compatibility',
                             'native_tree_sha256', 'server_bundle_sha256', 'master_commit'), 'identity')
    protected['master_commit'] = commit
    protected['native_tree_sha256'] = p.payload_tree_hash(payload)
    evidence = dict(protected)
    expected = {'fork_commit': commit, 'toolchain': p.canonical({'plugin_snapshot_evidence': p.sha(p.canonical(protected))}).decode()}
    if mutation == 'missing': del evidence['python']
    if mutation == 'toolchain': evidence['node'] = 'other-node'
    if mutation == 'cold': evidence['cold_compatibility'] = False
    if mutation == 'binding': expected['toolchain'] = p.canonical({'plugin_snapshot_evidence': '0' * 64}).decode()
    assert p.qualify(payload, 'ade-yolo', None, expected, {}, None, evidence, protected) == 'HOLD'


def test_positive_qualification_real_core_receipt(source):
    """Trusted synthetic evaluator only; this is no claim of real plugin closure."""
    from ade_fork_release import digest, make_receipt
    from types import SimpleNamespace
    root, _ = source
    plugin = root / 'plugins/ade-yolo'; plugin.mkdir(parents=True)
    (plugin / 'index.server.ts').write_text('export {}')
    (plugin / 'paseo-plugin.json').write_text('{}')
    command(root, 'add', 'plugins'); command(root, 'commit', '-qm', 'plugin')
    commit = command(root, 'rev-parse', 'HEAD'); payload = p.produce(root, commit)
    evidence = dict.fromkeys((*p.TOOLS, 'helper_bindings', 'cold_compatibility',
                             'native_tree_sha256', 'server_bundle_sha256', 'master_commit'), 'synthetic-fixture')
    evidence.update(master_commit=commit, native_tree_sha256=p.payload_tree_hash(payload))
    policy = {'compatibility_group': 'fixture', 'features': {'closure': {'assertion': 'fixture-only'}}}
    expected = dict(schema_version=1, component='ade-yolo', upstream_commit=commit,
                    fork_commit=commit, dependencies={}, applied_patches=[],
                    patch_manifest_digest=digest([]), recipe_revision='fixture', platform='linux',
                    toolchain=p.canonical({'plugin_snapshot_evidence': digest(evidence)}).decode(),
                    artifact_sha256=p.sha(payload), policy_digest=digest(policy),
                    feature_contract_digest=digest(policy['features']), authority='fixture', evaluator='fixture')
    results = {k: {'status': 'passed', 'contract_digest': digest(v)} for k, v in policy['features'].items()}
    receipt = make_receipt(expected, policy, results)
    auth = SimpleNamespace(authenticates=lambda candidate: candidate.sha256 == receipt.sha256)
    assert p.qualify(payload, 'ade-yolo', receipt, expected, policy, auth, evidence, evidence) == 'QUALIFIED'
    denied = SimpleNamespace(authenticates=lambda candidate: False)
    assert p.qualify(payload, 'ade-yolo', receipt, expected, policy, denied, evidence, evidence) == 'HOLD'
    wrong = dict(expected, toolchain=p.canonical({'plugin_snapshot_evidence': '0' * 64}).decode())
    assert p.qualify(payload, 'ade-yolo', receipt, wrong, policy, auth, evidence, evidence) == 'HOLD'


@pytest.mark.parametrize('partial', [False, True])
def test_stalled_git_child_is_bounded_and_reaped(monkeypatch, tmp_path, partial):
    import time
    real_popen = subprocess.Popen
    children = []
    def fake_git(argv, **kwargs):
        assert kwargs['env']['GIT_NO_LAZY_FETCH'] == '1'
        code = ('import os,time; ' + ('os.write(1,b"partial"); ' if partial else '') + 'time.sleep(60)')
        child = real_popen([sys.executable, '-c', code], **kwargs)
        children.append(child)
        return child
    monkeypatch.setattr(p.subprocess, 'Popen', fake_git)
    monkeypatch.setattr(p, 'GIT_TIMEOUT', 0.2)
    start = time.monotonic()
    with pytest.raises(p.ContractError, match='timed out'):
        p.git(tmp_path, 'cat-file', 'blob', 'a' * 40)
    assert time.monotonic() - start < 5
    assert children[0].returncode is not None


def test_git_output_bound(monkeypatch, tmp_path):
    real_popen = subprocess.Popen
    children = []
    def fake_git(argv, **kwargs):
        child = real_popen([sys.executable, '-c', 'import os,time; os.write(1,b"x"*1024); time.sleep(60)'], **kwargs)
        children.append(child)
        return child
    monkeypatch.setattr(p.subprocess, 'Popen', fake_git)
    monkeypatch.setattr(p, 'MAX_BYTES', 16)
    with pytest.raises(p.ContractError, match='exceeds bound'):
        p.git(tmp_path, 'cat-file', 'blob', 'a' * 40)
    assert children[0].returncode is not None


def test_sealed_materialized_guard_refuses_foreign_claim(tmp_path, monkeypatch):
    from test_ade_git_guard import base_env, claim, mk_repo
    repo = Path(__file__).resolve().parents[1]
    payload = p.produce(repo, command(repo, 'rev-parse', 'HEAD'))
    snapshot = p.stage(payload, tmp_path / 'store', p.payload_tree_hash(payload))
    state = tmp_path / 'registry'
    monkeypatch.setenv('ADE_STATE_DIR', str(state))
    foreign = mk_repo(tmp_path, state, 'foreign')
    claim(foreign, 'foreign-owner', agent='other-agent')
    env = base_env(state, who='different-claim', ADE_REAL_GIT=__import__('shutil').which('git'), ADE_PYTHON=sys.executable)
    shim = snapshot / 'libexec/agent-bin/git'
    assert not shim.is_symlink()
    before = (foreign / 'f').read_bytes()
    run = subprocess.run([str(shim), 'reset', '--hard', 'HEAD'], cwd=foreign, env=env,
                         text=True, capture_output=True, timeout=20)
    assert run.returncode == 77, run.stderr
    assert 'REFUSED' in run.stderr
    assert 'guard unavailable' not in run.stderr
    assert (foreign / 'f').read_bytes() == before
    # Actual hook install still derives root/libexec/git-hooks from root/bin/__file__.
    clean = tmp_path / 'clean'; clean.mkdir()
    command(clean, 'init', '-q')
    install = subprocess.run([str(snapshot / 'bin/ade-git-guard'), 'install', str(clean)],
                             env=base_env(state, ADE_PYTHON=sys.executable), text=True,
                             capture_output=True, timeout=20)
    assert install.returncode == 0, install.stderr
    assert (clean / '.git/hooks/reference-transaction').is_file()


def test_cold_cjs_entry_context_b_over_old_registration(tmp_path):
    """Actual esbuild CJS fixture, not native compiler/daemon qualification."""
    import os
    esbuild = os.environ.get('ADE_CI_ESBUILD')
    if not esbuild:
        pytest.fail('CI must supply its explicit esbuild binary')
    repo = Path(__file__).resolve().parents[1]
    payload = p.produce(repo, command(repo, 'rev-parse', 'HEAD'))
    snapshot = p.stage(payload, tmp_path / 'store', p.payload_tree_hash(payload))
    for plugin in ('ade-claim', 'ade-window-name'):
        output = tmp_path / (plugin + '.cjs')
        subprocess.run([esbuild, str(snapshot / 'plugins' / plugin / 'index.server.ts'),
                        '--bundle', '--platform=node', '--target=node20', '--format=cjs',
                        '--external:@getpaseo/plugin/server', '--outfile=' + str(output)], check=True, timeout=120)
        script = r'''
const assert = require('node:assert/strict');
const fs = require('node:fs');
const original = fs.readFileSync;
let configReads = 0;
fs.readFileSync = function(file, ...args) {
  if (String(file).endsWith('/.paseo/config.json')) {
    configReads++;
    return JSON.stringify({plugins:{[process.argv[3]]:{path:'/old/A/plugins/'+process.argv[3]}}});
  }
  return original.call(this, file, ...args);
};
const plugin = require(process.argv[1]);
const handlers = new Map();
const server = {sourceDirectory: process.argv[2], managedSource: true, addHook(name, fn) {handlers.set(name,fn); return ()=>handlers.delete(name);}};
const off = plugin.default(server);
assert.equal(typeof off, 'function'); assert.ok(handlers.size > 0);
assert.equal(configReads, 0);
off(); assert.equal(handlers.size, 0);
assert.throws(()=>plugin.default({...server,managedSource:"true"}), /Invalid native managedSource/);
assert.throws(()=>plugin.default({...server,sourceDirectory:undefined}), /Managed source directory is required/);
assert.notEqual(fs.statSync(process.argv[4]).mode & 0o222, 0, "fixture checkout is writable");
for (const managedSource of [false, undefined]) {
  const ordinary = {...server, sourceDirectory: process.argv[4], managedSource};
  const stop = plugin.default(ordinary);
  assert.equal(typeof stop, "function");
  assert.ok(handlers.size > 0);
  assert.equal(configReads, 0, "provided unmanaged source binds helpers without stale registration");
  stop(); assert.equal(handlers.size, 0);
}
assert.throws(()=>plugin.default({...server,sourceDirectory:process.argv[4]}));

assert.throws(()=>plugin.default({...server,sourceDirectory:'/missing/B/plugins/'+process.argv[3]}));
process.env.ADE_PYTHON = '/unbound/python';
assert.throws(()=>plugin.default(server), /Unbound managed helper override/);
assert.equal(configReads, 0);
'''
        env = {k: v for k, v in os.environ.items() if k not in ('ADE_CLAIMS_PY', 'ADE_GIT_GUARD', 'ADE_AGENT_BIN', 'ADE_WS_AUTONAME_PY', 'ADE_PYTHON', 'ADE_REAL_GIT')}
        subprocess.run(['node', '-e', script, str(output), str(snapshot / 'plugins' / plugin), plugin, str(repo / 'plugins' / plugin)], env=env, check=True)


def test_managed_helper_argv_bound_to_snapshot(tmp_path):
    repo = Path(__file__).resolve().parents[1]
    payload = p.produce(repo, command(repo, 'rev-parse', 'HEAD'))
    snapshot = p.stage(payload, tmp_path / 'store', p.payload_tree_hash(payload))
    state = tmp_path / 'mode'; state.mkdir(mode=0o700)
    script = r'''
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
const [root, state] = process.argv.slice(1);
const claim = await import(pathToFileURL(root+'/plugins/ade-claim/server/hook.mjs'));
const naming = await import(pathToFileURL(root+'/plugins/ade-window-name/server/name-lib.mjs'));
const hooks = new Map(); const logs=[];
const server = {addHook(n,f){hooks.set(n,f);return ()=>{};}};
claim.registerAdeClaimHooks(server, {managed:true,pluginRoot:root+'/plugins/ade-claim',
  env:{ADE_CLAIM_DRY_RUN:'1'},stateDir:state,log:s=>logs.push(s),
  spawn:(cmd,args)=>({status:0,stdout:cmd==='git'?'a'.repeat(40):'[]',stderr:''})});
await hooks.get('worktree.create.after')({worktree:{path:state,branch:'fixture',sourceCheckout:'/old/A'}});
assert.ok(logs.some(s=>s.includes(root+'/bin/ade_claims.py')), logs.join('\n'));
assert.ok(logs.some(s=>s.includes(root+'/bin/ade-git-guard')));
let observed;
naming.registerAdeWindowNameHooks(server,{managed:true,pluginRoot:root+'/plugins/ade-window-name',env:{},
  log:()=>{},run:async args=>{observed=args;return {action:'skip'};}});
const agent={id:'fixture-agent',workspaceId:'window',cwd:state,title:'Fix fixture'};
const context={paseo:{workspaces:{ref:()=>({refresh:async()=>({title:null})})},agents:{
 ref:()=>({refresh:async()=>({agent})}),list:async()=>({agents:[agent]})}}};
await hooks.get('agent.create.after')({agent},context);
assert.equal(observed?.script,root+'/bin/ade_ws_autoname.py');
assert.equal(observed?.python,'python3'); // external identity deliberately still HOLD
'''
    subprocess.run(['node', '--input-type=module', '-e', script, str(snapshot), str(state)], check=True)


def test_sanitize_ansi_edge_cases():
    cases = [
        ('\x1b7', ''),
        ('\x1b !b', ''),
        ('\x1b[123', ''),
        ('\x9b123', ''),
        ('\x1b[31 \x1b]0;title\x07ok', 'ok'),
        ('\x1b/def', '/def'),
        ('\x1b]0;line1\nline2\x07ok', 'ok'),
        ('\x1b]0;line1\nline2\x1b\\ok', 'ok'),
        ('\x1bPline1\nline2\x1b\\ok', 'ok'),
        ('\x1bXline1\nline2\x9cok', 'ok'),
        ('\x1b^line1\nline2\x1b\\ok', 'ok'),
        ('\x1b_line1\nline2\x9cok', 'ok'),
        ('\x9d0;title\x07ok', 'ok'),
        ('\x90dcs\nbody\x9cok', 'ok'),
        ('\x98sos\nbody\x1b\\ok', 'ok'),
        ('\x9epm\nbody\x9cok', 'ok'),
        ('\x9fapc\nbody\x1b\\ok', 'ok'),
        ('\x1b]0;unterminated\nsecret', ''),
        ('a\x00b\u202ec\u2028d\u2029e', 'abcde'),
    ]
    for raw, expected in cases:
        assert p.sanitize_text(raw) == expected, raw


def test_sanitize_url_redaction_and_preservation():
    user = 'alice'
    secret = 's3cret'
    alt = 'p2'
    tok = 'tok_xyz'
    scheme = 'https://'
    cases = [
        (scheme + user + ':' + secret + '@example.test/repo', scheme + '[REDACTED]@example.test/repo'),
        (scheme + tok + '@example.test/repo', scheme + '[REDACTED]@example.test/repo'),
        (scheme + '[::1]:8080/@alice/repo', scheme + '[::1]:8080/@alice/repo'),
        (scheme + 'intranet:8080/@alice/repo', scheme + 'intranet:8080/@alice/repo'),
        (scheme + 'example.test/@alice/repo', scheme + 'example.test/@alice/repo'),
        (scheme + user + ':' + secret + '@example.test:8080/@alice/repo', scheme + '[REDACTED]@example.test:8080/@alice/repo'),
        (scheme + user + ':/@example.test/repo', scheme + '[REDACTED]@example.test/repo'),
        (scheme + user + '://@example.test/repo', scheme + '[REDACTED]@example.test/repo'),
        (scheme + user + ':' + secret + '://@example.test/repo', scheme + '[REDACTED]@example.test/repo'),
        (scheme + user + ':' + secret + '/word@example.test/repo', scheme + '[REDACTED]@example.test/repo'),
        (scheme + 'u:p@s/w@evil.test/x', scheme + '[REDACTED]@evil.test/x'),
        (scheme + 'u:p@s.com/w@example.com/x', scheme + '[REDACTED]@example.com/x'),
        (scheme + user + '/SEC1@evil.test/x', scheme + '[REDACTED]@evil.test/x'),
        (scheme + 'u:p@s/w@evil.test/@alice/repo', scheme + '[REDACTED]@evil.test/@alice/repo'),
        (scheme + user + ':' + 'pa,ss' + '@example.test/repo', scheme + '[REDACTED]@example.test/repo'),
        (scheme + user + ':' + 'pa;ss' + '@example.test/repo', scheme + '[REDACTED]@example.test/repo'),
        (scheme + 'u:p@s,w@evil.test/x', scheme + '[REDACTED]@evil.test/x'),
        (scheme + 'example.test:08080/@alice/repo', scheme + '[REDACTED]@alice/repo'),
        (scheme + 'example.test:12.34/@alice/repo', scheme + '[REDACTED]@alice/repo'),
        (scheme + '[::1]:08080/@alice/repo', scheme + '[REDACTED]@alice/repo'),
        (scheme + 'a.test,' + scheme + user + ':' + secret + '@example.test/r',
         scheme + 'a.test,' + scheme + '[REDACTED]@example.test/r'),
        (scheme + 'a.test;' + scheme + user + ':' + secret + '@example.test/r',
         scheme + 'a.test;' + scheme + '[REDACTED]@example.test/r'),
        (scheme + 'a.test/p?access_token=' + secret + '&ok=1', scheme + 'a.test/p?access_token=[REDACTED]&ok=1'),
        (scheme + 'a.test/p?token=' + secret + ';ok=1', scheme + 'a.test/p?token=[REDACTED];ok=1'),
        (scheme + 'a.test/p?access%5Ftoken=' + secret, scheme + 'a.test/p?access%5Ftoken=[REDACTED]'),
        (scheme + 'a.test/p?access%255Ftoken=' + secret, scheme + 'a.test/p?access%255Ftoken=[REDACTED]'),
        (scheme + 'a.test/p#access_token=' + secret, scheme + 'a.test/p#access_token=[REDACTED]'),
        (scheme + 'a.test/p#section-2', scheme + 'a.test/p#section-2'),
        ('#section-2', '#section-2'),
        ('#id_token=' + secret, '#id_token=[REDACTED]'),
        ('#access_token=' + secret, '#access_token=[REDACTED]'),
        ('#access%5Ftoken=' + secret, '#access%5Ftoken=[REDACTED]'),
        ('#access%255Ftoken=' + secret, '#access%255Ftoken=[REDACTED]'),
        ('#ok=1&id_token=' + secret + '&page=2', '#ok=1&id_token=[REDACTED]&page=2'),
        ('#next=https%3A%2F%2F' + user + '%2F' + secret + '%40evil.test%2Fx',
         '#next=' + scheme + '[REDACTED]@evil.test/x'),
        (scheme + 'a.test/r?next=' + scheme + user + ':' + secret + '@example.test/x&token=' + alt,
         scheme + 'a.test/r?next=' + scheme + '[REDACTED]@example.test/x&token=[REDACTED]'),
        (scheme + 'a.test/r?next=https%3A%2F%2F' + user + '%3A' + secret + '%40example.test%2F%3Ftoken%3D' + alt,
         scheme + 'a.test/r?next=' + scheme + '[REDACTED]@example.test/?token=[REDACTED]'),
        ('go_' + scheme + user + ':' + secret + '@example.test/x', 'go_' + scheme + '[REDACTED]@example.test/x'),
        (scheme + 'a.test/r?token=' + secret + ',' + scheme + user + ':' + alt + '@example.test/x',
         scheme + 'a.test/r?token=[REDACTED],' + scheme + '[REDACTED]@example.test/x'),
        (scheme + 'a.test/r?token=' + scheme + user + ':' + secret + '@example.test/secretpath&ok=1',
         scheme + 'a.test/r?token=[REDACTED]&ok=1'),
        (scheme + 'a.test/r?token=' + scheme + user + ':' + secret + '@example.test/s,' + scheme + user + ':' + alt + '@example.com/x',
         scheme + 'a.test/r?token=[REDACTED],' + scheme + '[REDACTED]@example.com/x'),
        (scheme + 'a.test/p#token=' + scheme + user + ':' + secret + '@example.test/s,' + scheme + user + ':' + alt + '@example.com/x',
         scheme + 'a.test/p#token=[REDACTED],' + scheme + '[REDACTED]@example.com/x'),
        ('Authorization: ' + 'single_' + 'secret', 'Authorization: [REDACTED]'),
        ('Authorization: ' + 'ab' + 'c', 'Authorization: [REDACTED]'),
        ('Authorization: Bearer ' + 'bearer_secret_' + '123456', 'Authorization: [REDACTED]'),
        ('Authorization: CustomScheme ' + 'csecret' + '123', 'Authorization: [REDACTED]'),
        ('Proxy-Authorization: CustomScheme ' + 'csecret' + '123', 'Proxy-Authorization: [REDACTED]'),
        ('proxy-authorization: ' + 'ab' + 'c\nkeep=1', 'proxy-authorization: [REDACTED]\nkeep=1'),
    ]
    for raw, expected in cases:
        assert p.sanitize_text(raw) == expected, raw

    boundary = 'x ' + 'a' * (p.MAX_SANITIZE_CHARS - 10) + scheme + user + ':' + secret + '@example.test/repo'
    scrubbed_boundary = p.sanitize_text(boundary)
    assert secret not in scrubbed_boundary and user not in scrubbed_boundary

    split_scheme = 'x ' + 'a' * (p.MAX_SANITIZE_CHARS - 8) + 'https:/' + '/' + user + ':' + secret + '@example.test/repo'
    scrubbed_split = p.sanitize_text(split_scheme)
    assert secret not in scrubbed_split and user not in scrubbed_split


def test_sanitize_linear_benchmarks():
    import time
    cases = [
        ('50k a', 'a' * 50_000, 50_000),
        ('66k a', 'a' * 66_000, 65_536),
        ('50k esc+spaces', '\x1b' + ' ' * 50_000, 0),
        ('25k esc-space pairs', '\x1b ' * 25_000, 0),
        ('https+30k/+@+10ka', 'https://' + '/' * 30_000 + '@' + 'a' * 10_000, 40_009),
        ('5950 BEGIN', '-----BEGIN ' * 5950, 65_450),
        ('15k scheme repeats', 'https://' + 'a://' * 15_000, None),
        ('30k commas after nested token', 'https://a.test/r?token=https://b.test/' + ',' * 30_000, None),
        ('20k /@ repeats', 'https://a@' + '/@' * 20_000, None),
        ('30k bare frag pairs', '#' + 'a=' * 30_000, None),
        ('50k auth header', 'Authorization: ' + 'a' * 50_000, len('Authorization: [REDACTED]')),
    ]
    for name, value, expected_len in cases:
        start = time.perf_counter()
        result = p.sanitize_text(value)
        elapsed = time.perf_counter() - start
        assert elapsed < 0.1, f'{name} took {elapsed:.4f}s'
        if expected_len is not None:
            assert len(result) == expected_len, name


def test_prescan_json_bounds(source):
    payload = p.produce(*source)
    p._prescan_json(payload.decode('utf-8'))
    bad_inputs = [
        '[' + '[],' * 100_005 + '[]]',
        '[' * 20 + ']' * 20,
        '[' + '9' * 4301 + ']',
        '[-' + '1' * 4301 + ']',
        '[1e9999]',
        '{"unterminated": "abc',
        '{"extra": 1}}',
    ]
    for bad in bad_inputs:
        with pytest.raises(p.ContractError):
            p._prescan_json(bad)
    with pytest.raises(p.ContractError):
        p.inspect(b'["a": 1]')


def test_numeric_and_exact_type_validation(source):
    class SubStr(str):
        pass

    for bad_timeout in (10**400, float('nan'), float('inf'), float('-inf'), 0, -1, True, False, '30', 1e308):
        with pytest.raises(p.ContractError):
            p._validate_timeout(bad_timeout)
    assert p._validate_timeout(15) == 15.0

    with pytest.raises(p.ContractError):
        p.safe_path(SubStr('helper'))
    with pytest.raises(p.ContractError):
        p.safe_path('a\x00b')
    with pytest.raises(p.ContractError):
        p.safe_path('a/../b')
    with pytest.raises(p.ContractError):
        p.produce(source[0], source[1] + '\n')
    with pytest.raises(p.ContractError):
        p.produce(source[0], 123)  # type-mismatch input

    with pytest.raises(p.ContractError):
        p.inspect('not-bytes')
    base = json.loads(p.produce(*source))
    for mutate in (
        lambda d: d.__setitem__('version', True),
        lambda d: d.__setitem__('commit', d['commit'] + '\n'),
        lambda d: d.__setitem__('files', ['not-a-dict']),
        lambda d: d['files'][0].__setitem__('mode', True),
    ):
        copy = json.loads(json.dumps(base))
        mutate(copy)
        with pytest.raises(p.ContractError):
            p.inspect(p.canonical(copy))

    # qualify rejects 1 vs True spoofing in evidence/trusted_evidence.
    root, _ = source
    plugin = root / 'plugins/ade-yolo'
    plugin.mkdir(parents=True)
    (plugin / 'index.server.ts').write_text('export {}')
    (plugin / 'paseo-plugin.json').write_text('{}')
    command(root, 'add', 'plugins')
    command(root, 'commit', '-qm', 'plugin')
    commit = command(root, 'rev-parse', 'HEAD')
    payload = p.produce(root, commit)
    trusted = dict.fromkeys((*p.TOOLS, 'helper_bindings', 'cold_compatibility',
                             'native_tree_sha256', 'server_bundle_sha256', 'master_commit'), 'identity')
    trusted.update(master_commit=commit, native_tree_sha256=p.payload_tree_hash(payload), cold_compatibility=True)
    spoofed = dict(trusted, cold_compatibility=1)
    expected = {'fork_commit': commit, 'toolchain': p.canonical({'plugin_snapshot_evidence': p.sha(p.canonical(trusted))}).decode()}
    assert p.qualify(payload, 'ade-yolo', None, expected, {}, None, spoofed, trusted) == 'HOLD'


def test_home_validation(monkeypatch):
    valid = str(Path.home())
    assert p._resolve_home({}) == valid
    assert p._resolve_home({'HOME': valid}) == valid
    bad_values = [
        '', None, '   ', ' ' + valid, valid + ' ', 'relative/dir',
        '~', '~/dir', '/a/../b', '/a\x00b', '/a\u202eb', '/a\u2028b', '/a\u2029b',
    ]
    for bad in bad_values:
        with pytest.raises(p.ContractError, match='HOME'):
            p._resolve_home({'HOME': bad})
    monkeypatch.setenv('HOME', '')
    with pytest.raises(p.ContractError, match='HOME'):
        p._resolve_home()


def test_dirfd_symlink_and_cleanup_safety(source, tmp_path, monkeypatch):
    payload = p.produce(*source)
    digest = p.payload_tree_hash(payload)

    real_store = tmp_path / 'real-store'
    real_store.mkdir(mode=0o700)
    sym_store = tmp_path / 'sym-store'
    sym_store.symlink_to(real_store)
    with pytest.raises(p.ContractError):
        p.stage(payload, sym_store, digest)

    sym_parent = tmp_path / 'sym-parent'
    sym_parent.symlink_to(real_store)
    with pytest.raises(p.ContractError):
        p.stage(payload, sym_parent / 'nested', digest)

    with pytest.raises(p.ContractError):
        p.stage(payload, real_store / '..' / 'real-store', digest)

    open_store = tmp_path / 'open-store'
    open_store.mkdir(mode=0o755)
    with pytest.raises(p.ContractError, match='private and owned'):
        p.stage(payload, open_store, digest)

    # Destination symlink is rejected before reading.
    dest_sym_store = tmp_path / 'dest-sym-store'
    dest_sym_store.mkdir(mode=0o700)
    (dest_sym_store / p.sha(payload)).symlink_to(real_store)
    with pytest.raises(p.ContractError):
        p.stage(payload, dest_sym_store, digest)

    # Newly created staging directory is cleaned up on publication failure.
    fail_store = tmp_path / 'fail-store'
    fail_store.mkdir(mode=0o700)
    monkeypatch.setattr(p, '_publish_noreplace', lambda *a: (_ for _ in ()).throw(p.ContractError('forced refusal')))
    with pytest.raises(p.ContractError, match='forced refusal'):
        p.stage(payload, fail_store, digest)
    assert list(fail_store.iterdir()) == []

    # tree_hash rejects symlinked root, child symlink, hardlink, and raw '..'.
    snap = tmp_path / 'snap'
    snap.mkdir(mode=0o700)
    (snap / 'link').symlink_to('helper')
    with pytest.raises(p.ContractError):
        p.tree_hash(snap)
    (snap / 'link').unlink()
    (snap / 'a').write_text('x')
    import os
    os.link(snap / 'a', snap / 'b')
    with pytest.raises(p.ContractError):
        p.tree_hash(snap)
    with pytest.raises(p.ContractError):
        p.tree_hash(snap / '..' / 'snap')
    with pytest.raises(p.ContractError):
        p.sync_dir(sym_store)
    with pytest.raises(p.ContractError):
        p.sync_dir(snap / '..' / 'snap')


def test_macos_root_alias_validation(monkeypatch):
    import errno
    import os
    import stat
    from types import SimpleNamespace

    monkeypatch.setattr(p.sys, 'platform', 'darwin')
    monkeypatch.setattr(p.os, 'geteuid', lambda: 501)
    monkeypatch.setattr(p.os, 'getuid', lambda: 501)

    state = {
        'link_uid': 0,
        'link_mode': stat.S_IFLNK | 0o777,
        'link_target': 'private/var',
        'priv_uid': 0,
        'priv_mode': stat.S_IFDIR | 0o755,
        'target_uid': 0,
        'target_mode': stat.S_IFDIR | 0o755,
        'closed': [],
    }
    real_fstat = os.fstat
    real_close = os.close
    fds = {100010: 'root', 100011: 'private', 100012: 'var', 100013: 'leaf'}

    def fake_open(name, flags, dir_fd=None):
        if name == '/' and dir_fd is None:
            return 100010
        if name == 'var' and dir_fd == 100010:
            raise OSError(errno.ELOOP, 'symlink')
        if name == 'private' and dir_fd == 100010:
            return 100011
        if name == 'var' and dir_fd == 100011:
            return 100012
        if name == 'leaf' and dir_fd == 100012:
            return 100013
        raise OSError(errno.ENOENT, 'missing')

    def fake_lstat(name, dir_fd=None):
        assert (name, dir_fd) == ('var', 100010)
        return SimpleNamespace(st_mode=state['link_mode'], st_uid=state['link_uid'])

    def fake_readlink(name, dir_fd=None):
        assert (name, dir_fd) == ('var', 100010)
        return state['link_target']

    def fake_fstat(fd):
        if fd == 100011:
            return SimpleNamespace(st_mode=state['priv_mode'], st_uid=state['priv_uid'])
        if fd == 100012:
            return SimpleNamespace(st_mode=state['target_mode'], st_uid=state['target_uid'])
        if fd == 100013:
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=501)
        return real_fstat(fd)

    def fake_close(fd):
        if fd in fds:
            state['closed'].append(fd)
            return
        real_close(fd)

    monkeypatch.setattr(os, 'open', fake_open)
    monkeypatch.setattr(os, 'lstat', fake_lstat)
    monkeypatch.setattr(os, 'readlink', fake_readlink)
    monkeypatch.setattr(os, 'fstat', fake_fstat)
    monkeypatch.setattr(os, 'close', fake_close)

    fd, resolved = p._open_dir_chain('/var/leaf', create=False)
    assert fd == 100013 and str(resolved) == '/var/leaf'
    assert sorted(state['closed']) == [100010, 100011, 100012]

    for mutation, expected_closed in (
        ({'link_uid': 501}, [100010]),
        ({'link_target': 'other/var'}, [100010]),
        ({'priv_uid': 501}, [100010, 100011]),
        ({'priv_mode': stat.S_IFDIR | 0o777}, [100010, 100011]),
        ({'target_uid': 501}, [100010, 100011, 100012]),
        ({'target_mode': stat.S_IFDIR | 0o775}, [100010, 100011, 100012]),
    ):
        state['closed'].clear()
        backup = dict(state)
        state.update(mutation)
        with pytest.raises(p.ContractError):
            p._open_dir_chain('/var/leaf', create=False)
        assert sorted(state['closed']) == expected_closed, mutation
        state.update(backup)
        state['closed'].clear()

    # Sticky root-owned target directory (e.g., /private/tmp) is accepted.
    state['target_mode'] = stat.S_IFDIR | 0o1777
    fd, resolved = p._open_dir_chain('/var/leaf', create=False)
    assert fd == 100013 and str(resolved) == '/var/leaf'
    assert sorted(state['closed']) == [100010, 100011, 100012]
    state['target_mode'] = stat.S_IFDIR | 0o755
    state['closed'].clear()

    # Non-ELOOP errors (EACCES, ENOTDIR) must fail immediately without calling _open_macos_root_alias.
    def fail_alias(*_args):
        raise AssertionError('_open_macos_root_alias must not be called for non-ELOOP errors')

    monkeypatch.setattr(p, '_open_macos_root_alias', fail_alias)
    for non_loop_err in (errno.EACCES, errno.ENOTDIR):
        def fake_open_non_loop(name, flags, dir_fd=None, _err=non_loop_err):
            if name == '/' and dir_fd is None:
                return 100010
            if name == 'var' and dir_fd == 100010:
                raise OSError(_err, 'not eloop')
            raise OSError(errno.ENOENT, 'missing')

        state['closed'].clear()
        monkeypatch.setattr(os, 'open', fake_open_non_loop)
        with pytest.raises(p.ContractError):
            p._open_dir_chain('/var/leaf', create=False)
        assert sorted(state['closed']) == [100010]

    # Non-zero idx alias (/sub/var) must be rejected.
    def fake_open_nested(name, flags, dir_fd=None):
        if name == '/' and dir_fd is None:
            return 100010
        if name == 'sub' and dir_fd == 100010:
            return 100011
        if name == 'var' and dir_fd == 100011:
            raise OSError(errno.ELOOP, 'symlink')
        raise OSError(errno.ENOENT, 'missing')

    state['closed'].clear()
    monkeypatch.setattr(os, 'open', fake_open_nested)
    with pytest.raises(p.ContractError):
        p._open_dir_chain('/sub/var', create=False)
    assert sorted(state['closed']) == [100010, 100011]


def test_open_dir_chain_syncs_only_on_create(tmp_path, monkeypatch):
    import os
    sync_calls = []
    real_sync = p._sync_dir_fd

    def spy_sync(fd):
        sync_calls.append(fd)
        real_sync(fd)

    monkeypatch.setattr(p, '_sync_dir_fd', spy_sync)
    target = tmp_path / 'new-dir'
    fd, _ = p._open_dir_chain(target, create=True, mode=0o700, check_owner_perms=True, require_private_leaf=True)
    os.close(fd)
    assert len(sync_calls) == 1

    sync_calls.clear()
    fd, _ = p._open_dir_chain(target, create=True, mode=0o700, check_owner_perms=True, require_private_leaf=True)
    os.close(fd)
    assert sync_calls == []


def test_git_subprocess_hardening(monkeypatch, tmp_path):
    for bad_args in (
        ('-c', 'core.pager=sh', 'cat-file', 'blob', 'a' * 40),
        ('--upload-pack=sh', 'cat-file', 'blob', 'a' * 40),
        ('rev-parse', '-x'),
        ('cat-file', 'blob', '-' + 'a' * 39),
        ('cat-file', 'blob', 'a' * 40 + '\x00'),
        ('ls-tree', '-rz', '--full-tree', '--', 'not-an-oid'),
    ):
        with pytest.raises(p.ContractError, match='disallowed git arguments'):
            p.git(tmp_path, *bad_args)

    monkeypatch.setattr(p, 'GIT_TIMEOUT', 10**400)
    with pytest.raises(p.ContractError, match='invalid timeout'):
        p.git(tmp_path, 'cat-file', 'blob', 'a' * 40)
    monkeypatch.setattr(p, 'GIT_TIMEOUT', 5.0)

    monkeypatch.setenv('HOME', '')
    with pytest.raises(p.ContractError, match='HOME'):
        p.git(tmp_path, 'cat-file', 'blob', 'a' * 40)
    monkeypatch.setenv('HOME', str(Path.home()))

    real_popen = subprocess.Popen
    observed = {}

    def fake_fail_stderr(argv, **kwargs):
        observed.update(kwargs)
        msg = '\x1b[31mhttps://' + 'alice' + ':' + 's3cret' + '@example.test/r?token=tok123\x1b[0m'
        code = f'import sys; sys.stderr.write({msg!r}); sys.exit(128)'
        return real_popen([sys.executable, '-c', code], **kwargs)

    monkeypatch.setattr(p.subprocess, 'Popen', fake_fail_stderr)
    with pytest.raises(p.ContractError) as exc_info:
        p.git(tmp_path, 'cat-file', 'blob', 'a' * 40)
    assert observed['stdin'] is subprocess.DEVNULL
    assert observed['close_fds'] is True
    assert observed['start_new_session'] is True
    err_text = str(exc_info.value)
    assert 's3cret' not in err_text and 'tok123' not in err_text and '\x1b' not in err_text
    assert '[REDACTED]' in err_text

    def fake_stderr_flood(argv, **kwargs):
        code = 'import os,time; os.write(2, b"e"*1024); time.sleep(60)'
        return real_popen([sys.executable, '-c', code], **kwargs)

    monkeypatch.setattr(p.subprocess, 'Popen', fake_stderr_flood)
    monkeypatch.setattr(p, 'MAX_STDERR_BYTES', 32)
    with pytest.raises(p.ContractError, match='stderr exceeds bound'):
        p.git(tmp_path, 'cat-file', 'blob', 'a' * 40)
