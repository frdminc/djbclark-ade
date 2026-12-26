"""Fake adapters exercise evidence and crash/recovery boundaries, without live state."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import sys

import pytest

_RELEASE_PATH = (Path(__file__).resolve().parents[1] / 'bin/ade_fork_release.py').resolve()
_existing = sys.modules.get('ade_fork_release')
if (
    _existing is not None
    and getattr(_existing, '__file__', None) is not None
    and Path(_existing.__file__).resolve() == _RELEASE_PATH
):
    m = _existing
else:
    spec = importlib.util.spec_from_file_location('ade_fork_release', _RELEASE_PATH)
    m = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = m
    spec.loader.exec_module(m)
RULE = 'e' * 64


@pytest.fixture
def evidence():
    artifact = b'exact artifact'
    policy = {'compatibility_group': 'compatible-pilot', 'features': {'sessions': {'assertion': 'new writes survive recovery', 'revision': 1}}}
    bindings = dict(schema_version=1, component='pilot', upstream_commit='a' * 40,
                    fork_commit='b' * 40, dependencies={'lib': 'c' * 40},
                    patch_manifest_digest=m.digest({'patch': 'content'}), applied_patches=['fix-1'],
                    recipe_revision='recipe-commit', platform='linux-x86_64', toolchain='python-3',
                    artifact_sha256=hashlib.sha256(artifact).hexdigest(), policy_digest=m.digest(policy),
                    feature_contract_digest=m.digest(policy['features']), authority='protected-ci', evaluator='v1')
    results = {k: {'contract_digest': m.digest(v), 'status': 'passed'} for k, v in policy['features'].items()}
    return artifact, policy, bindings, results


def receipt(e):
    return m.make_receipt(e[2], e[1], e[3])


class Fake:
    def __init__(self, policy):
        self.actual = 'old'
        self.artifacts = {'old': b'old'}
        self.current_policy = policy
        self.calls = []
        self.allowed = True
        self.busy = False
        self.fail = None
        self.crash = False
        self.authenticated = True
        self.contexts = []
        self.native_counter = 40
        self.plugin_counter = 9
        self.release_failure = False
        self.idle_proven = True
        self.original_context = None
        self.original_intent = None
        self.live_token = False
        self.confirmed = False
        self.known_activation = None
        self.known_recovery = None
        self.adapter = m.Adapters(self.observe, self.preflight, self.stage, self.activate,
                                  self.verify, self.recover, lambda t: t in self.artifacts,
                                  authority=lambda op, t: self.allowed,
                                  authenticate=lambda r: self.authenticated,
                                  policy=lambda: self.current_policy, reserve=self.reserve,
                                   prepare=self.prepare, finish=self.finish, released=self.released, reuse=self.reuse)

    def prepare(self, context):
        self.contexts.append(context)
        return m.ReservationIntent(self.native_counter if self.confirmed else self.native_counter + 1, self.plugin_counter, 'server', 'incarnation')

    def reserve(self, context, intent):
        self.calls.append('begin')
        if self.busy: return m.BeginResult('busy')
        self.native_counter = intent.native_generation
        self.original_context, self.original_intent = context, intent
        self.live_token = True
        return m.BeginResult('held')

    def reuse(self, context, intent, original_context, original_intent):
        self.calls.append('reuse')
        if not self.live_token or not self.confirmed:
            raise RuntimeError('no live confirmed owner')
        assert original_context == self.original_context
        assert original_intent == self.original_intent
        assert intent.native_generation == original_intent.native_generation
        assert intent.plugin_generation == self.plugin_counter
        self.confirmed = False
        return m.BeginResult('held')

    def finish(self, context, intent):
        self.calls.append('end')
        if self.release_failure: raise RuntimeError('lost END response')
        return True

    def released(self, context, intent):
        self.calls.append('released')
        return self.idle_proven

    def observe(self):
        self.calls.append('observe')
        return self.actual

    def preflight(self, target):
        self.calls.append('preflight')
        return self.fail != 'preflight'

    def stage(self, target, artifact):
        self.calls.append('stage')
        self.artifacts[target] = artifact
        if self.fail == 'policy':
            self.current_policy = {}
        if self.fail == 'stage':
            raise RuntimeError('stage failed')

    def activate(self, target):
        self.calls.append('activate')
        if self.known_activation:
            self.actual = 'absent'
            self.plugin_counter += 1
            self.confirmed = True
            return m.KnownFailedHeld(self.known_activation, self.plugin_counter)
        self.actual = target
        if self.crash:
            raise SystemExit('process death')
        if self.fail == 'activate':
            raise RuntimeError('lost acknowledgement')

    def verify(self, target):
        self.calls.append('verify')
        return self.fail != 'verify' and self.actual == target

    def recover(self, target):
        self.calls.append('recover')
        if self.known_recovery:
            self.actual = 'absent'
            self.plugin_counter += 1
            self.confirmed = True
            return m.KnownFailedHeld(self.known_recovery, self.plugin_counter)
        if self.fail == 'recover':
            raise RuntimeError('recovery failed')
        self.actual = target


@pytest.fixture
def deployment(tmp_path, evidence):
    f = Fake(evidence[1])
    j = m.Journal(tmp_path / 'journal', 'compatible-pilot')
    j.enroll('old', f.adapter)
    return j, f


def deploy(j, f, e, **kw):
    args = dict(previous='old', generation=0, migration='binary_only', rule_digest=RULE)
    args.update(kw)
    return j.deploy(receipt(e), e[2], e[1], e[0], f.adapter, **args)


def test_receipt_exact_and_immutable(evidence):
    r = receipt(evidence)
    m.validate(r, evidence[2], evidence[1], artifact=evidence[0])
    original = r.encoded
    evidence[2]['platform'] = 'other'
    assert r.encoded == original
    with pytest.raises(m.ContractError):
        m.validate(r, evidence[2], evidence[1], artifact=evidence[0])


@pytest.mark.parametrize('key', sorted(m.FIELDS))
def test_every_binding_is_protected(evidence, key):
    r = receipt(evidence)
    changed = copy.deepcopy(evidence[2])
    changed[key] = {'x': 'd' * 40} if key == 'dependencies' else ['other'] if key == 'applied_patches' else 2 if key == 'schema_version' else 'changed'
    with pytest.raises(m.ContractError):
        m.validate(r, changed, evidence[1], artifact=evidence[0])


@pytest.mark.parametrize('status', ['missing', 'skipped', 'pending', 'failed', 'green'])
def test_no_claimed_green(evidence, status):
    evidence[3]['sessions']['status'] = status
    with pytest.raises(m.ContractError):
        m.validate(receipt(evidence), evidence[2], evidence[1], artifact=evidence[0])


def test_deleted_and_weakened_features(evidence):
    r = receipt(evidence)
    evidence[3].clear()
    with pytest.raises(m.ContractError):
        m.validate(receipt(evidence), evidence[2], evidence[1], artifact=evidence[0])
    evidence[1]['features']['sessions'] = {'assertion': 'always true'}
    with pytest.raises(m.ContractError):
        m.validate(r, evidence[2], evidence[1], artifact=evidence[0])


@pytest.mark.parametrize('bad', [float('nan'), float('inf'), {1: 'x'}, (1, 2), object()])
def test_non_json_rejected(bad):
    with pytest.raises(m.ContractError):
        m.digest(bad)


@pytest.mark.parametrize('bad', ['{"x":1,"x":2}', '{"x":NaN}', 'oops'])
def test_bad_json(bad):
    with pytest.raises(m.ContractError):
        m.parse(bad)


def test_wrong_artifact(evidence):
    with pytest.raises(m.ContractError):
        m.validate(receipt(evidence), evidence[2], evidence[1], artifact=b'wrong')
    with pytest.raises(m.ContractError):
        m.validate(receipt(evidence), evidence[2], evidence[1], artifact_digest='0' * 64)


def test_success_and_retention(deployment, evidence):
    j, f = deployment
    assert deploy(j, f, evidence).status == 'runtime_verified'
    assert j.read()['verified'] == receipt(evidence).sha256
    assert f.artifacts['old'] == b'old'
    assert j.read()['generation'] == 1
    assert deploy(j, f, evidence).reason == 'stale_job'


@pytest.mark.parametrize('mode,reason', [('permission', 'permission_preflight'), ('auth', 'unauthenticated_evidence'), ('reservation', 'reservation_required'), ('artifact', 'recovery_artifact_missing')])
def test_holds_without_mutation(deployment, evidence, mode, reason):
    j, f = deployment
    before = j.path.read_bytes()
    if mode == 'permission': f.allowed = False
    if mode == 'busy': f.busy = True
    if mode == 'auth': f.authenticated = False
    if mode == 'reservation': f.adapter.reserve = None
    if mode == 'artifact': f.artifacts.clear()
    assert deploy(j, f, evidence).reason == reason
    assert j.path.read_bytes() == before
    assert 'activate' not in f.calls


def test_defaults_deny(deployment, evidence):
    j, f = deployment
    f.adapter.authority = m.Adapters.__dataclass_fields__['authority'].default
    assert deploy(j, f, evidence).status == 'hold'


def test_unsafe_migration_and_dry_run(deployment, evidence, tmp_path):
    j, f = deployment
    assert deploy(j, f, evidence, migration='snapshot_restore').reason == 'unsafe_migration'
    untouched = m.Journal(tmp_path / 'absent', 'compatible-pilot')
    calls = list(f.calls)
    assert deploy(untouched, f, evidence, dry_run=True).status == 'dry_run'
    assert not untouched.directory.exists()
    assert f.calls == calls


@pytest.mark.parametrize('failure', ['preflight', 'stage', 'activate', 'verify', 'policy'])
def test_failure_preserves_last_verified(deployment, evidence, failure):
    j, f = deployment
    f.fail = failure
    assert deploy(j, f, evidence).status == 'recovery_required'
    assert j.read()['verified'] == 'old'
    count = f.calls.count('activate')
    assert deploy(j, f, evidence, generation=1).status == 'recovery_required'
    assert f.calls.count('activate') == count
    if failure == 'policy': assert count == 0


def test_process_crash_holds_without_reconnect_or_new_generation(deployment, evidence):
    j, f = deployment
    f.crash = True
    with pytest.raises(SystemExit): deploy(j, f, evidence)
    assert j.read()['state'] == 'activate'
    assert f.actual == receipt(evidence).sha256
    assert deploy(j, f, evidence, generation=1).status == 'recovery_required'
    assert f.calls.count('activate') == 1
    assert j.recover(f.adapter, rule_digest=RULE, generation=1).reason == 'reservation_unknown'
    assert j.read()['generation'] == 1
    assert j.read()['verified'] == 'old' and f.actual == receipt(evidence).sha256
    assert j.recover(f.adapter, rule_digest=RULE, generation=0).reason == 'stale_job'


def test_drift_and_recovery_failure(deployment, evidence):
    j, f = deployment
    f.actual = 'foreign'
    assert deploy(j, f, evidence).reason == 'runtime_drift'
    f.actual = 'old'
    f.fail = 'preflight'
    deploy(j, f, evidence)
    f.fail = 'recover'
    assert j.recover(f.adapter, rule_digest=RULE, generation=1).status == 'recovery_required'
    assert j.read()['verified'] == 'old'


def test_group_mismatch(deployment):
    j, f = deployment
    row = j.read()
    row['group'] = 'different'
    j.write(row)
    with pytest.raises(m.ContractError): j.read()


def test_forged_receipt_not_authorization(deployment, evidence):
    j, f = deployment
    f.adapter.authenticate = lambda r: False
    assert deploy(j, f, evidence).reason == 'unauthenticated_evidence'
    f.adapter.authenticate = lambda r: 'green'
    assert deploy(j, f, evidence).reason == 'unauthenticated_evidence'


def test_revocation_after_stage(deployment, evidence):
    j, f = deployment
    stage = f.adapter.stage
    def revoke(target, artifact):
        stage(target, artifact)
        f.allowed = False
    f.adapter.stage = revoke
    assert deploy(j, f, evidence).reason == 'authority_revoked'
    assert f.actual == 'old'
    assert 'activate' not in f.calls


def test_durable_intent_visible_to_adapter(deployment, evidence):
    j, f = deployment
    activate = f.adapter.activate
    def inspect(target):
        row = j.read()
        assert row['state'] == 'activate'
        assert row['generation'] == 1
        assert row['verified'] == 'old'
        activate(target)
    f.adapter.activate = inspect
    assert deploy(j, f, evidence).status == 'runtime_verified'


def test_recovery_missing_artifact_and_permission(deployment, evidence):
    j, f = deployment
    f.fail = 'activate'
    deploy(j, f, evidence)
    f.artifacts.pop('old')
    assert j.recover(f.adapter, rule_digest=RULE, generation=1).status == 'hold'
    assert 'recover' not in f.calls
    f.artifacts['old'] = b'old'
    f.allowed = False
    assert j.recover(f.adapter, rule_digest=RULE, generation=1).status == 'hold'


def test_changed_group_is_rejected(deployment, evidence):
    j, f = deployment
    other = m.Journal(j.directory, 'incompatible')
    with pytest.raises(m.ContractError, match='group'):
        deploy(other, f, evidence)


@pytest.mark.parametrize('after_replace', [False, True])
def test_final_commit_failure_preserves_baseline_but_holds_unknown(deployment, evidence, monkeypatch, after_replace):
    j, f = deployment
    original_write = j.write
    failed = False

    def fail_final(row):
        nonlocal failed
        if row['state'] == 'verified_held' and row['verified'] != 'old' and not failed:
            failed = True
            if after_replace:
                original_write(row)
                assert j.read()['verified'] == receipt(evidence).sha256
            raise OSError('final journal commit acknowledgement lost')
        original_write(row)

    monkeypatch.setattr(j, 'write', fail_final)
    outcome = deploy(j, f, evidence)
    assert failed
    assert outcome.status == 'recovery_required'
    assert f.actual == receipt(evidence).sha256
    row = j.read()
    assert row['verified'] == 'old'
    assert row['candidate'] == receipt(evidence).sha256
    assert row['state'] == 'reservation_unknown'
    assert row['generation'] == 1
    assert j.recover(f.adapter, rule_digest=RULE, generation=1).reason == 'reservation_unknown'
    assert f.actual == receipt(evidence).sha256
    assert j.read()['verified'] == 'old'
    assert j.read()['generation'] == 1
    assert f.artifacts['old'] == b'old'


def test_invalid_receipt_utf8_is_contract_error(evidence):
    with pytest.raises(m.ContractError, match='UTF-8'):
        m.validate(m.Receipt(b'\xff'), evidence[2], evidence[1], artifact=evidence[0])


def test_array_journal_state_is_contract_error(deployment):
    j, f = deployment
    row = j.read()
    row['state'] = []
    j.write(row)
    with pytest.raises(m.ContractError, match='journal state'):
        j.read()


# All adapters below are synthetic orchestration fixtures, never native acceptance.
def next_evidence(evidence, content):
    e = copy.deepcopy(evidence)
    e = (content, e[1], e[2], e[3])
    e[2]['artifact_sha256'] = hashlib.sha256(content).hexdigest()
    return e


def promote(j, f, e):
    row = j.read()
    return deploy(j, f, e, previous=row['verified'], generation=row['generation'])


def rollback(j, f, target='old', **kw):
    args = dict(generation=j.read()['generation'], rollback_target=target, rule_digest=RULE)
    args.update(kw)
    return j.recover(f.adapter, **args)


def test_rotation_failed_c_preserves_b_and_a(deployment, evidence):
    j, f = deployment
    assert promote(j, f, evidence).status == 'runtime_verified'
    b = receipt(evidence).sha256
    assert j.read()['baseline'] == 'old'
    f.fail = 'preflight'
    assert promote(j, f, next_evidence(evidence, b'C')).status == 'recovery_required'
    assert (j.read()['verified'], j.read()['baseline']) == (b, 'old')
    f.fail = None
    assert j.recover(f.adapter, generation=2, rule_digest=RULE).status == 'runtime_verified'
    assert (j.read()['verified'], j.read()['baseline']) == (b, 'old')
    assert f.contexts[-1].kind == 'reconcile'
    assert f.contexts[-1].target == b
    assert set(f.artifacts) == {'old', b}  # Refused before staging C.


def test_explicit_rollback_consumes_baseline_requires_distinct_resume(deployment, evidence):
    j, f = deployment
    promote(j, f, evidence)
    b = receipt(evidence).sha256
    assert rollback(j, f).status == 'runtime_verified'
    assert j.read()['verified'] == f.actual == 'old'
    assert j.read()['baseline'] is None and j.read()['promotion_hold'] is True
    assert promote(j, f, evidence).reason == 'promotion_hold'
    before_calls = list(f.calls)
    f.adapter.authority = lambda op, identity: op != 'resume'
    assert j.resume(f.adapter, generation=2, rule_digest=RULE).status == 'hold'
    assert f.calls.count('begin') == before_calls.count('begin')
    f.adapter.authority = lambda op, identity: True
    assert j.resume(f.adapter, generation=1, rule_digest=RULE).reason == 'stale_job'
    assert j.resume(f.adapter, generation=2, rule_digest=RULE).reason == 'resumed'
    assert j.read()['generation'] == 3 and j.read()['promotion_hold'] is False
    assert promote(j, f, evidence).status == 'runtime_verified'
    assert b in f.artifacts and 'old' in f.artifacts


@pytest.mark.parametrize('target', [None, 'arbitrary', '', 'other-retained'])
def test_healthy_default_or_nonbaseline_never_restarts(deployment, evidence, target):
    j, f = deployment
    promote(j, f, evidence)
    before = j.path.read_bytes()
    f.artifacts['other-retained'] = b'other'
    assert rollback(j, f, target).status == 'hold'
    assert j.path.read_bytes() == before
    assert 'recover' not in f.calls


@pytest.mark.parametrize('operation', ['recover', 'verify'])
def test_rollback_grants_are_independent_and_current(deployment, evidence, operation):
    j, f = deployment
    promote(j, f, evidence)
    before = j.path.read_bytes()
    f.adapter.authority = lambda op, identity: op != operation
    assert rollback(j, f).status == 'hold'
    assert j.path.read_bytes() == before
    assert 'recover' not in f.calls


def test_no_baseline_on_enrollment_and_no_arbitrary_retained_rollback(deployment):
    j, f = deployment
    assert j.read()['baseline'] is None
    assert rollback(j, f, 'retained').reason == 'rollback_target_not_baseline'


@pytest.mark.parametrize('state', ['recover', 'verified_held'])
def test_interrupted_rollback_keeps_direction(deployment, evidence, monkeypatch, state):
    j, f = deployment
    promote(j, f, evidence)
    original = j.write
    def crash(row):
        if row['state'] == state:
            if state == 'recover': original(row)
            raise SystemExit('process terminated')
        original(row)
    monkeypatch.setattr(j, 'write', crash)
    with pytest.raises(SystemExit): rollback(j, f)
    row = j.read()
    assert row['transaction']['context']['kind'] == 'verified-rollback'
    assert row['transaction']['context']['target'] == 'old'
    monkeypatch.setattr(j, 'write', original)
    # Lost process/ACK cannot reconnect/recover, and cannot reverse the durable target.
    before = list(f.calls)
    assert j.recover(f.adapter, generation=2, rule_digest=RULE).reason == 'reservation_unknown'
    assert f.calls == before
    assert j.read()['transaction']['context']['target'] == 'old'


def test_busy_consumes_only_journal_sequence_no_end_or_native_increment(deployment, evidence):
    j, f = deployment
    f.busy = True
    assert promote(j, f, evidence).reason == 'busy'
    assert j.read()['generation'] == 1
    assert j.read()['verified'] == 'old' and j.read()['baseline'] is None
    assert j.read()['transaction'] is None
    assert f.native_counter == 40 and f.plugin_counter == 9
    assert 'end' not in f.calls
    f.busy = False
    assert promote(j, f, evidence).status == 'runtime_verified'
    c = f.contexts[-1]
    assert (c.cas_generation, c.generation) == (1, 2)
    assert f.native_counter == 41 and f.plugin_counter == 9


@pytest.mark.parametrize('outcome', [True, False, None, 'busy', {'status': 'busy'}, m.BeginResult('other')])
def test_untyped_or_unknown_begin_retains_durable_intent(deployment, evidence, outcome):
    j, f = deployment
    def begin(c, r):
        row = j.read()
        assert row['state'] == 'reservation_intent'
        assert row['transaction'] == {'context': m.asdict(c), 'reservation': m.asdict(r)}
        assert (r.native_generation, r.plugin_generation) == (41, 9)
        return outcome
    f.adapter.reserve = begin
    assert promote(j, f, evidence).reason == 'reservation_unknown'
    row = j.read()
    assert row['state'] == 'reservation_unknown' and row['generation'] == 1
    before = j.path.read_bytes()
    assert j.recover(f.adapter, generation=1, rule_digest=RULE).reason == 'reservation_unknown'
    assert j.path.read_bytes() == before
    assert not set(f.calls) & {'activate', 'recover', 'end'}


def test_begin_exception_cannot_be_permission_to_fallback(deployment, evidence):
    j, f = deployment
    def fail(c, r): raise RuntimeError('busy')  # Generic message is not typed authority.
    f.adapter.reserve = fail
    assert promote(j, f, evidence).reason == 'reservation_unknown'
    assert j.read()['transaction'] is not None
    assert 'end' not in f.calls and 'activate' not in f.calls


@pytest.mark.parametrize('where', ['before-intent', 'after-intent', 'after-begin'])
def test_reservation_crash_boundaries(deployment, evidence, monkeypatch, where):
    j, f = deployment
    write = j.write
    def crash_write(row):
        if row['state'] == 'reservation_intent' and where != 'after-begin':
            if where == 'after-intent': write(row)
            raise SystemExit('crash')
        write(row)
    monkeypatch.setattr(j, 'write', crash_write)
    def crash_begin(c, r):
        assert j.read()['state'] == 'reservation_intent'
        raise SystemExit('BEGIN lost')
    f.adapter.reserve = crash_begin
    with pytest.raises(SystemExit): promote(j, f, evidence)
    if where == 'before-intent':
        assert j.read()['generation'] == 0
    else:
        assert j.read()['state'] == 'reservation_intent'
        assert j.recover(f.adapter, generation=1, rule_digest=RULE).reason == 'reservation_unknown'
    assert not set(f.calls) & {'activate', 'recover', 'end'}


def test_release_loss_never_rolls_back_or_replays_end(deployment, evidence):
    j, f = deployment
    f.release_failure = True
    assert promote(j, f, evidence).status == 'release_uncertain'
    row = j.read()
    assert row['verified'] == f.actual == receipt(evidence).sha256
    assert row['baseline'] == 'old'
    assert row['state'] == 'release_uncertain'
    assert j.recover(f.adapter, generation=1, rule_digest=RULE).reason == 'release_reconciliation_required'
    assert promote(j, f, next_evidence(evidence, b'C')).reason == 'unfinished_transaction'
    f.idle_proven = False
    assert j.reconcile_release(f.adapter, generation=1, rule_digest=RULE).status == 'hold'
    f.idle_proven = True
    f.adapter.authority = lambda op, identity: op != 'reconcile-release'
    assert j.reconcile_release(f.adapter, generation=1, rule_digest=RULE).status == 'hold'
    f.adapter.authority = lambda op, identity: True
    assert j.reconcile_release(f.adapter, generation=1, rule_digest=RULE).reason == 'release_reconciled'
    assert j.read()['generation'] == 2
    assert f.calls.count('end') == 1 and 'recover' not in f.calls
    assert j.read()['baseline'] == 'old'


@pytest.mark.parametrize('state', ['release_intent', 'runtime_verified'])
def test_release_commit_crash_never_allows_binary_recovery(deployment, evidence, monkeypatch, state):
    j, f = deployment
    write = j.write
    def fail(row):
        if row['state'] == state and row['verified'] != 'old':
            if state == 'release_intent': write(row)
            raise SystemExit('lost process')
        write(row)
    monkeypatch.setattr(j, 'write', fail)
    with pytest.raises(SystemExit): promote(j, f, evidence)
    assert j.read()['state'] == 'release_intent'
    assert j.recover(f.adapter, generation=1, rule_digest=RULE).reason == 'release_reconciliation_required'
    assert 'recover' not in f.calls
    assert f.calls.count('end') == (1 if state == 'runtime_verified' else 0)


@pytest.mark.parametrize('field,value', [
    ('schema_version', 1), ('schema_version', True), ('baseline', []), ('baseline', ''),
    ('baseline', 'old'), ('promotion_hold', 1), ('generation', True), ('transaction', {}),
    ('candidate', 'unexpected'), ('state', []),
])
def test_strict_schema_no_legacy_reconstruction(deployment, field, value):
    j, f = deployment
    row = j.read(); row[field] = value; j.write(row)
    with pytest.raises(m.ContractError): j.read()


@pytest.mark.parametrize('missing', ['schema_version', 'baseline', 'transaction', 'promotion_hold'])
def test_missing_schema_fields_hold_without_invention(deployment, missing):
    j, f = deployment
    row = j.read(); del row[missing]; j.write(row)
    before = j.path.read_bytes()
    with pytest.raises(m.ContractError): j.read()
    assert j.path.read_bytes() == before


@pytest.mark.parametrize('hook', ['prepare', 'reserve', 'finish'])
def test_old_adapters_fail_closed(deployment, evidence, hook):
    j, f = deployment
    setattr(f.adapter, hook, None)
    before = j.path.read_bytes()
    assert promote(j, f, evidence).reason == 'reservation_required'
    assert j.path.read_bytes() == before


@pytest.mark.parametrize('rule', [None, '', 'x' * 64, True])
def test_missing_or_malformed_rule_context_denies(deployment, evidence, rule):
    j, f = deployment
    assert deploy(j, f, evidence, rule_digest=rule).reason == 'reservation_required'
    assert j.read()['generation'] == 0


def test_contexts_frozen_and_no_secret_fields(deployment, evidence):
    j, f = deployment
    promote(j, f, evidence)
    c = f.contexts[-1]
    with pytest.raises(AttributeError): c.target = 'substitution'
    assert c.rule_digest == RULE and c.baseline is None and c.verified == 'old'
    assert 'token' not in j.path.read_text().lower()


def test_stale_cas_has_no_prepare_or_callbacks(deployment, evidence):
    j, f = deployment
    promote(j, f, evidence)
    before = j.path.read_bytes(); calls = list(f.calls); plans = list(f.contexts)
    assert deploy(j, f, evidence).reason == 'stale_job'
    assert rollback(j, f, generation=0).reason == 'stale_job'
    assert j.path.read_bytes() == before and f.calls == calls and f.contexts == plans



def test_concurrent_fresh_cas_has_one_winner(deployment, evidence):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    j, f = deployment
    barrier = Barrier(2)
    def contender():
        other = m.Journal(j.directory, j.group)
        barrier.wait(timeout=10)
        return deploy(other, f, evidence)
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [pool.submit(contender) for _ in range(2)]
        outcomes = [job.result(timeout=20) for job in jobs]
    assert sorted(x.status for x in outcomes) == ['hold', 'runtime_verified']
    assert any(x.reason == 'stale_job' for x in outcomes)
    assert j.read()['generation'] == 1 and j.read()['baseline'] == 'old'
    assert f.calls.count('activate') == f.calls.count('end') == 1


@pytest.mark.parametrize('field,value', [
    ('kind', []), ('generation', True), ('generation', 99), ('cas_generation', -1),
    ('transaction_id', 'candidate'), ('rule_digest', None), ('target', ''),
    ('verified', 'substitution'), ('baseline', 'invented'), ('group', 'other'),
])
def test_corrupt_transaction_context_never_reconstructed(deployment, evidence, field, value):
    j, f = deployment
    f.fail = 'activate'
    promote(j, f, evidence)
    row = j.read(); row['transaction']['context'][field] = value; j.write(row)
    before = j.path.read_bytes()
    with pytest.raises(m.ContractError): j.recover(f.adapter, generation=1, rule_digest=RULE)
    assert j.path.read_bytes() == before and 'recover' not in f.calls


@pytest.mark.parametrize('field,value', [
    ('native_generation', 0), ('native_generation', True), ('plugin_generation', -1),
    ('plugin_generation', True), ('server_id', ''), ('daemon_incarnation', None),
])
def test_corrupt_reservation_intent_never_guesses_counters(deployment, evidence, field, value):
    j, f = deployment
    f.fail = 'activate'
    promote(j, f, evidence)
    row = j.read(); row['transaction']['reservation'][field] = value; j.write(row)
    with pytest.raises(m.ContractError): j.read()
    assert 'recover' not in f.calls


def test_revoked_after_reservation_cannot_activate_or_end(deployment, evidence):
    j, f = deployment
    begin = f.adapter.reserve
    def revoke(c, r):
        result = begin(c, r); f.allowed = False; return result
    f.adapter.reserve = revoke
    assert promote(j, f, evidence).status == 'recovery_required'
    assert j.read()['state'] == 'recovery_required'
    assert not set(f.calls) & {'activate', 'end'}


def test_revoked_during_resume_verification_keeps_hold(deployment, evidence):
    j, f = deployment
    promote(j, f, evidence); rollback(j, f)
    verify = f.adapter.verify
    def revoke(t):
        result = verify(t); f.allowed = False; return result
    f.adapter.verify = revoke
    before = j.path.read_bytes()
    assert j.resume(f.adapter, generation=2, rule_digest=RULE).status == 'hold'
    assert j.path.read_bytes() == before


def test_release_observation_cannot_relabel_original_transaction(deployment, evidence):
    j, f = deployment
    f.release_failure = True
    promote(j, f, evidence)
    original = j.read()['transaction']
    def observe_release(c, r):
        assert m.asdict(c) == original['context']
        assert m.asdict(r) == original['reservation']
        assert f.contexts[-1].kind == 'reconcile-release'
        assert f.contexts[-1].rule_digest == 'f' * 64
        f.allowed = False  # revocation during native status wait
        return True
    f.adapter.released = observe_release
    assert j.reconcile_release(f.adapter, generation=1, rule_digest='f' * 64).status == 'hold'
    assert j.read()['transaction'] == original
    assert f.calls.count('end') == 1



@pytest.mark.parametrize('reason', ['compiler_error', 'initialization_rejected'])
def test_confirmed_known_failure_recovery_reuses_exact_original_reservation(deployment, evidence, reason):
    j, f = deployment
    f.known_activation = reason
    assert promote(j, f, evidence).status == 'known_failed_held'
    row = j.read()
    assert row['state'] == 'known_failed_held' and row['verified'] == 'old'
    original = copy.deepcopy(row['transaction']['origin'])
    assert original['context'] == m.asdict(f.original_context)
    assert original['reservation'] == m.asdict(f.original_intent)
    assert row['transaction']['reservation']['plugin_generation'] == 10
    assert not set(f.calls) & {'verify', 'end', 'recover'}
    f.known_activation = None
    def must_not_begin(c, r): raise AssertionError('second BEGIN forbidden')
    f.adapter.reserve = must_not_begin
    assert j.recover(f.adapter, generation=1, rule_digest=RULE).status == 'runtime_verified'
    assert f.calls.count('begin') == f.calls.count('reuse') == f.calls.count('end') == 1
    assert f.native_counter == 41 and f.plugin_counter == 10
    assert j.read()['verified'] == f.actual == 'old' and j.read()['generation'] == 2
    assert f.contexts[-1].transaction_id != original['context']['transaction_id']
    assert f.contexts[-1].kind == 'reconcile' and f.contexts[-1].target == 'old'
    assert set(f.artifacts) == {'old', receipt(evidence).sha256}


def test_known_failure_failed_c_preserves_b_baseline_a(deployment, evidence):
    j, f = deployment
    promote(j, f, evidence)
    b = receipt(evidence).sha256
    f.known_activation = 'compiler_error'
    assert promote(j, f, next_evidence(evidence, b'C')).status == 'known_failed_held'
    assert (j.read()['verified'], j.read()['baseline']) == (b, 'old')
    f.known_activation = None
    assert j.recover(f.adapter, generation=2, rule_digest=RULE).status == 'runtime_verified'
    assert (j.read()['verified'], j.read()['baseline']) == (b, 'old')
    assert f.contexts[-1].target == b
    assert f.native_counter == 42 and f.calls.count('begin') == 2
    assert set(f.artifacts) >= {'old', b, receipt(next_evidence(evidence, b'C')).sha256}


def test_repeated_confirmed_recovery_failure_preserves_origin_target_and_kind(deployment, evidence):
    j, f = deployment
    promote(j, f, evidence)
    f.known_recovery = 'initialization_rejected'
    assert rollback(j, f).status == 'known_failed_held'
    origin = copy.deepcopy(j.read()['transaction']['origin'])
    assert origin['context']['kind'] == 'verified-rollback'
    assert j.recover(f.adapter, generation=2, rule_digest=RULE).status == 'known_failed_held'
    row = j.read()
    assert row['transaction']['origin'] == origin
    assert row['transaction']['context']['kind'] == 'verified-rollback'
    assert row['transaction']['context']['target'] == 'old'
    assert row['transaction']['reservation']['plugin_generation'] == 11
    assert row['verified'] == receipt(evidence).sha256 and row['baseline'] == 'old'
    assert f.calls.count('begin') == 2 and f.calls.count('end') == 1
    f.known_recovery = None
    assert j.recover(f.adapter, generation=3, rule_digest=RULE).status == 'runtime_verified'
    assert f.calls.count('begin') == 2 and f.calls.count('reuse') == 2
    assert j.read()['verified'] == 'old' and j.read()['baseline'] is None
    assert j.read()['promotion_hold'] is True


@pytest.mark.parametrize('bad', [
    {}, {'outcome': 'known_failed_held', 'reason': 'compiler_error', 'plugin_generation': 10},
    m.KnownFailedHeld('other', 10), m.KnownFailedHeld('compiler_error', True),
    m.KnownFailedHeld('compiler_error', -1), m.KnownFailedHeld('compiler_error', 8),
    m.KnownFailedHeld('compiler_error', 2**53),
])
def test_unconfirmed_or_malformed_callback_result_is_unknown_never_reused(deployment, evidence, bad):
    j, f = deployment
    f.adapter.activate = lambda target: bad
    assert promote(j, f, evidence).status == 'recovery_required'
    assert j.read()['state'] == 'reservation_unknown'
    assert j.recover(f.adapter, generation=1, rule_digest=RULE).reason == 'reservation_unknown'
    assert f.calls.count('begin') == 1 and 'reuse' not in f.calls and 'end' not in f.calls


@pytest.mark.parametrize('mode', ['throw', 'unbranded', 'busy', 'lost-token'])
def test_failed_reuse_is_sticky_unknown_without_new_begin(deployment, evidence, mode):
    j, f = deployment
    f.known_activation = 'compiler_error'
    promote(j, f, evidence)
    origin = copy.deepcopy(j.read()['transaction']['origin'])
    if mode == 'throw':
        def fail(*args): raise RuntimeError('lost acknowledgement')
        f.adapter.reuse = fail
    elif mode == 'unbranded': f.adapter.reuse = lambda *args: {'status': 'held'}
    elif mode == 'busy': f.adapter.reuse = lambda *args: m.BeginResult('busy')
    else: f.live_token = False
    assert j.recover(f.adapter, generation=1, rule_digest=RULE).reason == 'reservation_unknown'
    row = j.read()
    assert row['transaction']['origin'] == origin
    assert row['state'] == 'reservation_unknown'
    assert j.recover(f.adapter, generation=2, rule_digest=RULE).reason == 'reservation_unknown'
    assert f.calls.count('begin') == 1 and 'recover' not in f.calls and 'end' not in f.calls


@pytest.mark.parametrize('field,value', [
    ('native_generation', 42), ('server_id', 'other'), ('daemon_incarnation', 'new'),
    ('plugin_generation', 11), ('plugin_generation', 9),
])
def test_fresh_plan_must_match_original_native_identity_and_recorded_plugin_cas(deployment, evidence, field, value):
    j, f = deployment
    f.known_activation = 'compiler_error'
    promote(j, f, evidence)
    before = j.path.read_bytes()
    prepare = f.adapter.prepare
    def substitute(c):
        data = m.asdict(prepare(c)); data[field] = value; return m.ReservationIntent(**data)
    f.adapter.prepare = substitute
    assert j.recover(f.adapter, generation=1, rule_digest=RULE).reason == 'same_held_identity_or_CAS_changed'
    assert j.path.read_bytes() == before
    assert 'reuse' not in f.calls and f.calls.count('begin') == 1


@pytest.mark.parametrize('operation', ['recover', 'verify'])
def test_known_failure_does_not_grant_recovery_consent(deployment, evidence, operation):
    j, f = deployment
    f.known_activation = 'compiler_error'
    promote(j, f, evidence)
    before = j.path.read_bytes()
    f.adapter.authority = lambda op, t: op != operation
    assert j.recover(f.adapter, generation=1, rule_digest=RULE).status == 'hold'
    assert j.path.read_bytes() == before and 'reuse' not in f.calls
    f.allowed = False


@pytest.mark.parametrize('phase', ['prepare', 'reuse'])
def test_revocation_during_same_held_boundaries_never_recovers(deployment, evidence, phase):
    j, f = deployment
    f.known_activation = 'compiler_error'
    promote(j, f, evidence)
    callback = getattr(f.adapter, phase)
    def revoke(*args):
        result = callback(*args); f.allowed = False; return result
    setattr(f.adapter, phase, revoke)
    assert j.recover(f.adapter, generation=1, rule_digest=RULE).status in {'hold', 'recovery_required'}
    assert 'recover' not in f.calls and 'end' not in f.calls and f.calls.count('begin') == 1


@pytest.mark.parametrize('state', ['reservation_intent', 'recover', 'verified_held', 'release_intent'])
def test_same_held_crash_never_rebegins_or_reverses_direction(deployment, evidence, monkeypatch, state):
    j, f = deployment
    f.known_activation = 'compiler_error'
    promote(j, f, evidence)
    origin = copy.deepcopy(j.read()['transaction']['origin'])
    write = j.write
    def crash(row):
        write(row)
        if row['state'] == state: raise SystemExit('process lost')
    monkeypatch.setattr(j, 'write', crash)
    with pytest.raises(SystemExit): j.recover(f.adapter, generation=1, rule_digest=RULE)
    row = j.read()
    assert row['transaction']['origin'] == origin
    assert row['transaction']['context']['target'] == 'old'
    assert row['transaction']['context']['transaction_id'] != origin['context']['transaction_id']
    monkeypatch.setattr(j, 'write', write)
    assert j.recover(f.adapter, generation=2, rule_digest=RULE).status == 'hold'
    assert f.calls.count('begin') == 1


def test_same_held_release_loss_reconciles_origin_without_replaying_end(deployment, evidence):
    j, f = deployment
    f.known_activation = 'compiler_error'
    promote(j, f, evidence)
    origin = copy.deepcopy(j.read()['transaction']['origin'])
    f.release_failure = True
    assert j.recover(f.adapter, generation=1, rule_digest=RULE).status == 'release_uncertain'
    def released(context, intent):
        assert context.target == 'old'  # Current recovered target, never original failed B.
        assert j.read()['transaction']['origin'] == origin
        assert intent.native_generation == origin['reservation']['native_generation']
        return True
    f.adapter.released = released
    assert j.reconcile_release(f.adapter, generation=2, rule_digest=RULE).status == 'runtime_verified'
    assert f.calls.count('begin') == f.calls.count('end') == 1
    assert j.read()['verified'] == 'old'


@pytest.mark.parametrize('corruption', ['missing', 'extra', 'tx', 'native', 'direction'])
def test_corrupt_known_failure_origin_never_reconstructs_ownership(deployment, evidence, corruption):
    j, f = deployment
    f.known_activation = 'compiler_error'
    promote(j, f, evidence)
    row = j.read(); origin = row['transaction']['origin']
    if corruption == 'missing': del row['transaction']['origin']
    elif corruption == 'extra': origin['token'] = 'not-authority'
    elif corruption == 'tx': origin['context']['transaction_id'] = '0' * 32
    elif corruption == 'native': origin['reservation']['native_generation'] = 42
    else: origin['context']['verified'] = 'other'
    j.write(row)
    with pytest.raises(m.ContractError): j.read()
    assert f.calls.count('begin') == 1 and 'reuse' not in f.calls


# --- Hardening regression tests ---

def _join(*parts):
    return ''.join(parts)


def _rfc_url(*parts):
    return ''.join(parts)


def _fake_pem(label='PRIVATE KEY', body='ZmFrZS1rZXktbWF0ZXJpYWw=', closed=True):
    head = '-----' + 'BEG' + 'IN ' + label + '-----'
    if not closed:
        return head + '\n' + body
    tail = '-----' + 'EN' + 'D ' + label + '-----'
    return head + '\n' + body + '\n' + tail


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _DictSub(dict):
    pass


class _ListSub(list):
    pass


class _BytesSub(bytes):
    pass


def test_parse_precheck_blocks_before_json_loads(monkeypatch):
    def boom(*_args, **_kwargs):
        raise AssertionError('json.loads must not be called')

    monkeypatch.setattr(m.json, 'loads', boom)
    with pytest.raises(m.ContractError, match='maximum size'):
        m.parse(' ' * (m._MAX_JSON_BYTES + 1))
    # Multi-byte UTF-8 under char cap but over UTF-8 byte cap.
    with pytest.raises(m.ContractError, match='maximum size'):
        m.parse('"' + ('é' * (m._MAX_JSON_BYTES // 2 + 2)) + '"')
    with pytest.raises(m.ContractError, match='nesting too deep'):
        m.parse('[' * 129 + '1' + ']' * 129)
    with pytest.raises(m.ContractError, match='nesting too deep'):
        m.parse('{"a":' * 129 + '1' + '}' * 129)
    with pytest.raises(m.ContractError, match='too many nodes'):
        m.parse('[' + ','.join(['0'] * (m._MAX_JSON_NODES + 1)) + ']')
    with pytest.raises(m.ContractError, match='integer too large'):
        m.parse('1' * 4301)
    with pytest.raises(m.ContractError, match='integer too large'):
        m.parse('-' + '9' * 4301)
    with pytest.raises(m.ContractError, match='integer too large'):
        m.parse('0.' + '1' * 4300)
    with pytest.raises(m.ContractError):
        m.parse('"\ud800"')
    with pytest.raises(m.ContractError):
        m.parse('"unterminated')


def test_parse_and_canonical_edge_limits():
    assert m.parse('[' * 128 + '1' + ']' * 128) is not None
    assert m.parse('{"a": ' + ('9' * 4300) + '}')['a'] == 10 ** 4300 - 1
    assert m.parse(r'"\\"') == '\\'
    assert m.parse(r'"\""') == '"'
    assert m.parse(r'"\ud83d\ude00"') == '😀'
    assert m.canonical(10 ** 4300 - 1)
    with pytest.raises(m.ContractError, match='integer too large'):
        m.canonical(10 ** 4300)
    for bad in ('1e309', '-1e309', 'NaN', 'Infinity', '-Infinity',
                '{"a":1,"a":2}', '{"x":{"a":1,"a":2}}',
                r'"\ud800"', r'{"\udfff":1}', '"\ud800"'):
        with pytest.raises(m.ContractError):
            m.parse(bad)
    for bad_obj in ('\ud800', {'\udfff': 1}, _StrSub('x'), _IntSub(1),
                    _DictSub({'a': 1}), _ListSub([1]), float('nan'), float('-inf')):
        with pytest.raises(m.ContractError):
            m.canonical(bad_obj)


def test_canonical_rejects_cycles_and_allows_small_dag():
    cyclic_list = []
    cyclic_list.append(cyclic_list)
    with pytest.raises(m.ContractError, match='cyclic'):
        m.canonical(cyclic_list)
    cyclic_dict = {}
    cyclic_dict['self'] = cyclic_dict
    with pytest.raises(m.ContractError, match='cyclic'):
        m.canonical(cyclic_dict)
    shared = [1, 2]
    assert m.canonical([shared, shared]) == b'[[1,2],[1,2]]'
    # Exponential DAG blowup is caught by the node cap.
    node = [1]
    for _ in range(25):
        node = [node, node]
    with pytest.raises(m.ContractError, match='too many nodes'):
        m.canonical(node)


def test_parse_wraps_recursion_error(monkeypatch):
    def recurse(*_args, **_kwargs):
        raise RecursionError('too deep')

    monkeypatch.setattr(m.json, 'loads', recurse)
    with pytest.raises(m.ContractError, match='invalid JSON'):
        m.parse('[1]')


def test_strict_types_and_control_char_validation(evidence, tmp_path):
    artifact, policy, bindings, results = evidence
    r = receipt(evidence)
    with pytest.raises(m.ContractError):
        m.Receipt(_BytesSub(b'abc'))
    with pytest.raises(m.ContractError):
        m.validate('not-a-receipt', bindings, policy, artifact=artifact)
    with pytest.raises(m.ContractError):
        m.validate(r, bindings, policy, artifact=_BytesSub(artifact))
    with pytest.raises(m.ContractError):
        m.validate(r, bindings, policy, artifact_digest=_StrSub(bindings['artifact_sha256']))
    with pytest.raises(m.ContractError):
        m.make_receipt(bindings, _DictSub(policy), results)
    with pytest.raises(m.ContractError):
        m.make_receipt(bindings, policy, _ListSub([]))
    bad_policy = copy.deepcopy(policy)
    bad_policy['features'] = _DictSub(policy['features'])
    with pytest.raises(m.ContractError):
        m.make_receipt(bindings, bad_policy, results)
    bad_bindings = copy.deepcopy(bindings)
    bad_bindings['component'] = 'bad\x7fname'
    with pytest.raises(m.ContractError):
        m.make_receipt(bad_bindings, policy, results)
    assert not m._identity('   ')
    assert not m._identity('a\x7fb')
    assert not m._identity('a\x85b')
    assert not m._identity('a\ud800b')
    assert not m._identity(_StrSub('ok'))
    j = m.Journal(tmp_path / 'j', 'pilot.v1')
    assert j.group == 'pilot.v1'
    with pytest.raises(m.ContractError):
        j.deploy(r, bindings, policy, artifact, Fake(policy).adapter,
                 previous='old', generation=True, dry_run=True)
    with pytest.raises(m.ContractError):
        j.deploy(r, bindings, policy, artifact, Fake(policy).adapter,
                 previous='old', generation=-1, dry_run=True)
    with pytest.raises(m.ContractError):
        j.deploy(r, bindings, policy, artifact, Fake(policy).adapter,
                 previous='old', generation=0, dry_run='yes')


@pytest.mark.parametrize('bad_group', [
    '', ' ', 'a b', 'a\tb', 'a/b', 'a\\b', '.', '..', 'a..b',
    'a\x00b', 'a\nb', 'a\x7fb', 'a\x85b', '\ud800', _StrSub('grp'), 123, None,
])
def test_journal_rejects_bad_group(tmp_path, bad_group):
    with pytest.raises(m.ContractError, match='group'):
        m.Journal(tmp_path / 'j', bad_group)


class _BadFspath:
    def __init__(self, err):
        self.err = err

    def __fspath__(self):
        raise self.err


@pytest.mark.parametrize('bad_dir', [
    None, b'/example/dir', 123, '', '   ', _BadFspath(TypeError('nope')),
    _BadFspath(ValueError('nope')), '~', '~/journal', '~user/journal', '~user',
    'bad\x00dir', 'bad\ndir', 'bad\x7fdir', 'bad\x85dir', 'bad\ud800dir',
    'a/../b', '/a/../b',
])
def test_journal_rejects_bad_directory(bad_dir):
    with pytest.raises(m.ContractError, match='directory'):
        m.Journal(bad_dir, 'compatible-pilot')


def test_journal_accepts_pathlike_and_rejects_tilde_even_with_home(tmp_path, monkeypatch):
    class _GoodPath:
        def __fspath__(self):
            return str(tmp_path / 'via-pathlike')

    j = m.Journal(_GoodPath(), 'compatible-pilot')
    assert j.directory == tmp_path / 'via-pathlike'
    monkeypatch.setenv('HOME', str(tmp_path))
    with pytest.raises(m.ContractError, match='tilde'):
        m.Journal('~/journal', 'compatible-pilot')
    monkeypatch.delenv('HOME', raising=False)
    with pytest.raises(m.ContractError, match='tilde'):
        m.Journal('~/journal', 'compatible-pilot')


def test_journal_dir_lock_and_file_modes_and_symlink_guards(tmp_path, evidence):
    import os
    import stat

    f = Fake(evidence[1])
    nested = tmp_path / 'a' / 'b' / 'journal'
    j = m.Journal(nested, 'compatible-pilot')
    j.enroll('old', f.adapter)
    assert stat.S_IMODE(nested.stat().st_mode) == 0o700
    assert stat.S_IMODE(j.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(j.path.with_suffix('.lock').stat().st_mode) == 0o600
    assert j.read()['verified'] == 'old'

    # Symlinked journal file rejected on read.
    real_copy = tmp_path / 'real.json'
    real_copy.write_bytes(j.path.read_bytes())
    j.path.unlink()
    j.path.symlink_to(real_copy)
    with pytest.raises(m.ContractError, match='unsafe journal file'):
        j.read()
    # Enroll refuses dangling symlink too.
    j.path.unlink()
    j.path.symlink_to(tmp_path / 'nonexistent.json')
    with pytest.raises(m.ContractError, match='already enrolled'):
        j.enroll('old', f.adapter)
    j.path.unlink()

    # Hardlinked journal file rejected on read.
    j.path.write_bytes(real_copy.read_bytes())
    os.link(j.path, tmp_path / 'hardlink.json')
    with pytest.raises(m.ContractError, match='unsafe journal file'):
        j.read()
    (tmp_path / 'hardlink.json').unlink()

    # Symlinked lockfile rejected.
    lock_path = j.path.with_suffix('.lock')
    lock_path.unlink()
    lock_path.symlink_to(tmp_path / 'other.lock')
    with pytest.raises(m.ContractError, match='unsafe journal lock'):
        with j.locked():
            pass
    lock_path.unlink()

    # Hardlinked lockfile rejected.
    lock_path.write_bytes(b'')
    os.link(lock_path, tmp_path / 'hardlink.lock')
    with pytest.raises(m.ContractError, match='unsafe journal lock'):
        with j.locked():
            pass
    (tmp_path / 'hardlink.lock').unlink()
    lock_path.unlink()

    # FIFO journal file and lockfile rejected without blocking.
    os.mkfifo(lock_path)
    with pytest.raises(m.ContractError, match='unsafe journal lock'):
        with j.locked():
            pass
    lock_path.unlink()
    j.path.unlink()
    os.mkfifo(j.path)
    with pytest.raises(m.ContractError, match='unsafe journal file'):
        j.read()
    j.path.unlink()

    # Symlinked directory rejected.
    link_dir = tmp_path / 'sym-journal'
    link_dir.symlink_to(nested)
    sym_j = m.Journal(link_dir, 'compatible-pilot')
    with pytest.raises(m.ContractError, match='unsafe journal path'):
        with sym_j.locked():
            pass
    with pytest.raises(m.ContractError, match='unsafe journal path'):
        sym_j.read()
    with pytest.raises(m.ContractError, match='unsafe journal path'):
        sym_j.write({'a': 1})

    # Oversize journal rejected on read.
    j.path.write_bytes(b' ' * (m._MAX_JOURNAL_BYTES + 1))
    with pytest.raises(m.ContractError, match='maximum size'):
        j.read()
    # Invalid UTF-8 rejected on read.
    j.path.write_bytes(b'\xff\xfe')
    with pytest.raises(m.ContractError, match='UTF-8'):
        j.read()


def test_journal_read_rejects_growing_file_and_unrolls_lock_on_error(tmp_path, evidence, monkeypatch):
    import fcntl
    import os

    f = Fake(evidence[1])
    j = m.Journal(tmp_path / 'j', 'compatible-pilot')
    j.enroll('old', f.adapter)

    unlock_calls = []
    real_flock = fcntl.flock

    def track_flock(fd, op):
        if op == fcntl.LOCK_UN:
            unlock_calls.append(op)
        return real_flock(fd, op)

    monkeypatch.setattr(m.fcntl, 'flock', track_flock)
    with pytest.raises(RuntimeError, match='boom'):
        with j.locked():
            raise RuntimeError('boom')
    assert unlock_calls == [fcntl.LOCK_UN]

    # Simulate file growing beyond cap after fstat.
    def fake_read(_fd, size):
        return b' ' * size

    monkeypatch.setattr(os, 'read', fake_read)
    with pytest.raises(m.ContractError, match='maximum size'):
        j.read()


def test_journal_write_fchmod_before_fsync_and_cleanup(tmp_path, evidence, monkeypatch):
    import os

    f = Fake(evidence[1])
    j = m.Journal(tmp_path / 'j', 'compatible-pilot')
    j.enroll('old', f.adapter)
    row = j.read()

    events = []
    real_fchmod = os.fchmod
    real_fsync = os.fsync
    real_replace = os.replace

    def track_fchmod(fd, mode):
        events.append(('fchmod', mode))
        return real_fchmod(fd, mode)

    def track_fsync(fd):
        events.append(('fsync', fd))
        return real_fsync(fd)

    def track_replace(*args, **kwargs):
        events.append(('replace',))
        return real_replace(*args, **kwargs)

    monkeypatch.setattr(os, 'fchmod', track_fchmod)
    monkeypatch.setattr(os, 'fsync', track_fsync)
    monkeypatch.setattr(os, 'replace', track_replace)
    j.write(row)
    assert events[0] == ('fchmod', 0o600)
    assert events[1][0] == 'fsync'
    assert events[2] == ('replace',)
    assert events[3][0] == 'fsync'

    # Failure before replace cleans up temp file.
    def fail_replace(*_args, **_kwargs):
        raise OSError('replace failed')

    monkeypatch.setattr(os, 'replace', fail_replace)
    with pytest.raises(OSError, match='replace failed'):
        j.write(row)
    assert [p.name for p in j.directory.iterdir() if p.name.startswith('.transaction-')] == []

    # Failure on dir fsync after replace does not remove committed file.
    monkeypatch.setattr(os, 'replace', real_replace)
    fsync_count = {'n': 0}

    def fail_dir_fsync(fd):
        fsync_count['n'] += 1
        if fsync_count['n'] == 2:
            raise OSError('dir fsync failed')
        return real_fsync(fd)

    monkeypatch.setattr(os, 'fsync', fail_dir_fsync)
    with pytest.raises(OSError, match='dir fsync failed'):
        j.write(row)
    assert j.path.exists()


def test_open_dir_nofollow_mkdir_fsync_errno_tolerance(tmp_path, monkeypatch):
    import errno
    import os

    for code in (errno.EINVAL, errno.EROFS, errno.ENOTSUP):
        def _unsupported(_fd, _code=code):
            raise OSError(_code, os.strerror(_code))

        monkeypatch.setattr(os, 'fsync', _unsupported)
        fd = m._open_dir_nofollow(tmp_path / f'dir-{code}', create=True)
        os.close(fd)
        assert (tmp_path / f'dir-{code}').is_dir()

    def _io_err(_fd):
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    monkeypatch.setattr(os, 'fsync', _io_err)
    with pytest.raises(OSError) as excinfo:
        m._open_dir_nofollow(tmp_path / 'dir-eio', create=True)
    assert excinfo.value.errno == errno.EIO


def test_macos_root_alias_guard(monkeypatch):
    import errno
    import os
    import stat as stat_mod
    from types import SimpleNamespace

    monkeypatch.setattr(m.sys, 'platform', 'darwin')
    real_open = os.open
    real_stat = os.stat
    real_fstat = os.fstat
    real_readlink = os.readlink
    real_close = os.close

    def run_case(*, link_uid=0, link_target='private/var', priv_uid=0, priv_mode=0o755,
                 target_uid=0, target_mode=0o755):
        closed = []
        fds = {10: 'root', 20: 'priv', 30: 'target'}

        def fake_open(path, flags, mode=0o777, *, dir_fd=None):
            if path == '/' and dir_fd is None:
                return 10
            if path == 'var' and dir_fd == 10:
                raise OSError(errno.ELOOP, 'symlink loop')
            if path == 'private' and dir_fd == 10:
                return 20
            if path == 'var' and dir_fd == 20:
                return 30
            return real_open(path, flags, mode, dir_fd=dir_fd)

        def fake_stat(path, *, dir_fd=None, follow_symlinks=True):
            if path == 'var' and dir_fd == 10 and not follow_symlinks:
                return SimpleNamespace(st_mode=stat_mod.S_IFLNK | 0o777, st_uid=link_uid)
            return real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

        def fake_fstat(fd):
            if fd == 20:
                return SimpleNamespace(st_mode=stat_mod.S_IFDIR | priv_mode, st_uid=priv_uid)
            if fd == 30:
                return SimpleNamespace(st_mode=stat_mod.S_IFDIR | target_mode, st_uid=target_uid)
            return real_fstat(fd)

        def fake_readlink(path, *, dir_fd=None):
            if path == 'var' and dir_fd == 10:
                return link_target
            return real_readlink(path, dir_fd=dir_fd)

        def fake_close(fd):
            if fd in fds:
                closed.append(fd)
                return
            real_close(fd)

        monkeypatch.setattr(os, 'open', fake_open)
        monkeypatch.setattr(os, 'stat', fake_stat)
        monkeypatch.setattr(os, 'fstat', fake_fstat)
        monkeypatch.setattr(os, 'readlink', fake_readlink)
        monkeypatch.setattr(os, 'close', fake_close)
        return m._open_dir_nofollow(Path('/var'), create=False), closed

    fd, closed = run_case(link_target='private/var')
    assert fd == 30 and 10 in closed and 20 in closed
    fd, _ = run_case(link_target='/private/var', target_mode=0o1777)
    assert fd == 30
    for bad in (
        dict(link_uid=1000),
        dict(link_target='/evil/var'),
        dict(priv_uid=1000),
        dict(priv_mode=0o777),
        dict(target_uid=1000),
        dict(target_mode=0o777),
    ):
        with pytest.raises(m.ContractError, match='unsafe journal path'):
            run_case(**bad)


def test_sanitize_urls_auth_pem_ansi_and_controls():
    pw = 's3cr3t' + '_pw'
    tok = 'tok_' + '987654321'
    # Userinfo edge cases: comma, semicolon, @+/, slash-only pw, dotted, leading-zero, port-0, go_
    cases = [
        _rfc_url('https://', 'alice:p,w', '@example.com/a'),
        _rfc_url('https://', 'alice:p;w', '@example.com/a'),
        _rfc_url('https://', 'alice:p/w', '@example.com/a'),
        _rfc_url('https://', 'alice:/', '@example.com/a'),
        _rfc_url('https://', ':/', '@example.com/a'),
        _rfc_url('https://', 'a.b:', pw, '/x@example.com/a'),
        _rfc_url('https://', 'a.b:0123/x', '@example.com/a'),
        _rfc_url('https://', 'a.b:0/x', '@example.com/a'),
        _rfc_url('https://', 'a.b:8080/', pw, '@example.com/a'),
        _rfc_url('go_https://', 'alice:', pw, '@example.com/a'),
    ]
    for raw in cases:
        cleaned = m._sanitize_text('err ' + raw)
        assert '[REDACTED]@example.com/a' in cleaned, (raw, cleaned)
        assert pw not in cleaned and 'alice' not in cleaned

    # Nested and percent-encoded nested URLs in non-secret query values + sensitive keys.
    nested = (
        'https://example.com/proxy?next='
        + 'https%3A%2F%2F' + 'user%3A' + pw + '%40inner.example.com%2F%3Fapi_key%3D' + tok
        + '&foo%5Ftoken=' + tok + '&page=2'
    )
    cleaned_nested = m._sanitize_text(nested)
    assert pw not in cleaned_nested and tok not in cleaned_nested
    assert 'page=2' in cleaned_nested

    # Double and 5x percent-encoded URLs.
    from urllib.parse import quote
    dbl = 'https://example.com/?r=https%253A%252F%252F' + 'user%253A' + pw + '%2540inner.example.com'
    assert pw not in m._sanitize_text(dbl)
    five_val = 'https://' + 'user:' + pw + '@inner.example.com/'
    for _ in range(5):
        five_val = quote(five_val, safe='')
    five = 'https://example.com/?r=' + five_val
    cleaned_five = m._sanitize_text(five)
    assert '[REDACTED]' in cleaned_five and pw not in cleaned_five

    # Bare #id_token= without :// and percent-encoded bare form.
    bare = '/callback#id_token=' + tok + '&ok=1'
    cleaned_bare = m._sanitize_text(bare)
    assert tok not in cleaned_bare and '#id_token=[REDACTED]&ok=1' in cleaned_bare
    enc_bare = 'err %23id_token%3D' + tok
    assert tok not in m._sanitize_text(enc_bare)

    # Authorization / Proxy-Authorization: two-token, custom scheme, single-token, 3-char, quoted.
    for hdr in (
        'Authorization: Bearer ' + tok,
        'Authorization: Basic ' + 'dXNlcjpwYXNz',
        'Authorization: CustomScheme ' + tok,
        'Authorization: ' + tok,
        'Authorization: abc',
        'Proxy-Authorization: Bearer ' + tok,
        'Proxy-Authorization: xyz',
        "{'Authorization': 'Bearer " + tok + "', 'ok': 1}",
    ):
        cleaned_hdr = m._sanitize_text(hdr)
        assert tok not in cleaned_hdr
        assert 'abc' not in cleaned_hdr or 'Authorization: [REDACTED]' in cleaned_hdr
        assert 'xyz' not in cleaned_hdr
        assert 'dXNlcjpwYXNz' not in cleaned_hdr
        assert '[REDACTED]' in cleaned_hdr
        assert m._sanitize_text(cleaned_hdr) == cleaned_hdr

    # Escaped quoted auth headers (single- and double-escaped), trailing backslash, and unterminated quote.
    auth_quoted = _join('Authoriz', 'ation: "quoted \\"', tok, '\\" val"')
    cleaned_aq = m._sanitize_text(auth_quoted)
    assert tok not in cleaned_aq and 'val' not in cleaned_aq and '"[REDACTED]"' in cleaned_aq
    assert m._sanitize_text(cleaned_aq) == cleaned_aq

    auth_json_esc = _join('{"Authoriz', 'ation": "Bear', 'er \\"', tok, '\\"", "ok": 1}')
    cleaned_aje = m._sanitize_text(auth_json_esc)
    assert tok not in cleaned_aje and '"[REDACTED]"' in cleaned_aje and '"ok": 1' in cleaned_aje
    assert m._sanitize_text(cleaned_aje) == cleaned_aje

    auth_json_dbl_esc = _join('{\\"Authoriz', 'ation\\": \\"Bear', 'er \\\\\\"', tok, '\\\\\\"\\", \\"ok\\": 1}')
    cleaned_ajde = m._sanitize_text(auth_json_dbl_esc)
    assert tok not in cleaned_ajde and '\\"[REDACTED]\\"' in cleaned_ajde and '\\"ok\\": 1' in cleaned_ajde
    assert m._sanitize_text(cleaned_ajde) == cleaned_ajde

    auth_tail_bs = _join('{"Authoriz', 'ation": "tail \\\\", "ok": 1}')
    cleaned_tb = m._sanitize_text(auth_tail_bs)
    assert '"[REDACTED]", "ok": 1' in cleaned_tb and 'tail' not in cleaned_tb
    assert m._sanitize_text(cleaned_tb) == cleaned_tb

    auth_open_nl = _join('Authoriz', 'ation: "open \\"', tok, '\nnext_ok')
    cleaned_on = m._sanitize_text(auth_open_nl)
    assert tok not in cleaned_on and 'next_ok' in cleaned_on and '[REDACTED]' in cleaned_on
    assert m._sanitize_text(cleaned_on) == cleaned_on

    auth_nl_val = _join('Authoriz', 'ation:\nBear', 'er ', tok)
    cleaned_nv = m._sanitize_text(auth_nl_val)
    assert tok not in cleaned_nv and '[REDACTED]' in cleaned_nv
    assert m._sanitize_text(cleaned_nv) == cleaned_nv

    # Bare authority @ segments, scheme-relative // URLs, token=//, and [REDACTED]://.
    at_slash_bare = _join('u:', tok, '@s/w@evil.example.test/p')
    cleaned_asb = m._sanitize_text(at_slash_bare)
    assert tok not in cleaned_asb and cleaned_asb == '[REDACTED]@evil.example.test/p'
    assert m._sanitize_text(cleaned_asb) == cleaned_asb

    bare_before_url = _join('u:', tok, '@s/w@evil.example.test/p,https://u2:', tok, '@other.example.test/q')
    cleaned_bbu = m._sanitize_text(bare_before_url)
    assert tok not in cleaned_bbu and '[REDACTED]@evil.example.test/p' in cleaned_bbu
    assert '[REDACTED]@other.example.test/q' in cleaned_bbu
    assert m._sanitize_text(cleaned_bbu) == cleaned_bbu

    for raw_url_case in (
        _join('?x=//u:', tok, '@evil.example.test/p'),
        _join('https://example.com/?x=//u:', tok, '@evil.example.test/p'),
        _join('https://example.com/?next=//u:', tok, '@evil.example.test/p&page=2'),
        _join('x=//u:', tok, '@evil.example.test/p'),
        _join('[REDACTED]://u:', tok, '@evil.example.test/p'),
        _join('https://example.com/?next=[REDACTED]://u:', tok, '@evil.example.test/p&page=2'),
    ):
        cleaned_u = m._sanitize_text(raw_url_case)
        assert tok not in cleaned_u and '[REDACTED]@evil.example.test/p' in cleaned_u, (raw_url_case, cleaned_u)
        if 'page=2' in raw_url_case:
            assert 'page=2' in cleaned_u
        assert m._sanitize_text(cleaned_u) == cleaned_u

    for raw_tok_dbl in (
        _join('tok', 'en=//', tok),
        _join('https://example.com/?tok', 'en=//', tok),
        _join('my_tok', 'en=//', tok),
        _join('err tok', 'en = //', tok),
    ):
        cleaned_td = m._sanitize_text(raw_tok_dbl)
        assert tok not in cleaned_td and '[REDACTED]' in cleaned_td, (raw_tok_dbl, cleaned_td)
        assert m._sanitize_text(cleaned_td) == cleaned_td

    # PEM redaction (closed and unterminated).
    pem_secret = 'MII' + 'secretbody123'
    assert pem_secret not in m._sanitize_text('fail ' + _fake_pem(body=pem_secret) + ' done')
    assert 'done' in m._sanitize_text('fail ' + _fake_pem(body=pem_secret) + ' done')
    assert pem_secret not in m._sanitize_text('fail ' + _fake_pem(body=pem_secret, closed=False))

    # ANSI nF 0x20..0x2E boundary + multiline 7-bit & C1 OSC/DCS/SOS/PM/APC + controls.
    assert m._sanitize_text('\x1b/def') == '/def'
    assert m._sanitize_text('\x1b(Bdef') == 'def'
    assert m._sanitize_text('\x1b.Adef') == 'def'
    assert m._sanitize_text('\x1b[31mred\x1b[0m') == 'red'
    for seq in (
        '\x1b]0;line1\nline2\x07',
        '\x1b]0;line1\nline2\x1b\\',
        '\x9d0;line1\nline2\x9c',
        '\x1bPline1\nline2\x1b\\',
        '\x90line1\nline2\x9c',
        '\x1bXline1\nline2\x1b\\',
        '\x98line1\nline2\x9c',
        '\x1b^line1\nline2\x1b\\',
        '\x9eline1\nline2\x9c',
        '\x1b_line1\nline2\x1b\\',
        '\x9fline1\nline2\x9c',
    ):
        assert m._sanitize_text('a' + seq + 'b') == 'ab'
    assert m._sanitize_text('\x1b[123') == ''
    assert m._sanitize_text('\x9b123') == ''
    assert m._sanitize_text('\x1b[') == ''
    assert m._sanitize_text('\x9b') == ''
    assert m._sanitize_text('\x1b[31\x1b]0;title\x07ok') == 'ok'
    assert m._sanitize_text('\x9b31\x1b]0;title\x07ok') == 'ok'
    assert m._sanitize_text('\x1b[31\x01ok') == 'ok'
    assert m._sanitize_text('a\x00\x07\x08\x7f\x80\x85\x97b') == 'ab'
    for benign in (
        '100% ok',
        'bad%20input',
        'contact support@example.com for help',
        'installing @scope/pkg failed',
        'pkg@v1.2.3',
        'git@github.com:org/repo.git',
        'mailto:alice@example.com',
        'exit code=0',
        'error: user@example.com',
        'err // comment here',
        'https://example.com/a//b',
        'next=//example.com/ok',
    ):
        assert m._sanitize_text(benign) == benign, benign


def test_adapter_contract_error_is_sanitized_and_str_subclass_rejected(deployment, evidence):
    j, f = deployment
    tok = _join('tok_', 'adaptersecret')
    def bad_prepare(_ctx):
        raise m.ContractError(_join('Authoriz', 'ation: Bear', 'er ', tok, '\x1b[31m\n#id_tok', 'en=', tok))
    f.adapter.prepare = bad_prepare
    res = deploy(j, f, evidence)
    assert res.status == 'hold'
    assert tok not in res.reason and '\x1b' not in res.reason and '\n' not in res.reason

    # observe returning a str subclass must fail closed.
    f2 = Fake(evidence[1])
    j2 = m.Journal(j.directory.parent / 'j2', 'compatible-pilot')
    j2.enroll('old', f2.adapter)
    f2.adapter.observe = lambda: _StrSub('old')
    assert deploy(j2, f2, evidence).status == 'recovery_required'


def test_scrubber_linear_time_benchmarks():
    import time

    pem_prefix = '-----' + 'BEG' + 'IN '
    auth_prefix = _join('Authoriz', 'ation: "')
    payloads = [
        pem_prefix * 5950,
        '://' * 16666,
        'https://example.com/' + (')' * 50000),
        '\x1b]a\x07' * 12500,
        '\x1b[0' * 16666,
        '%25' * 16666,
        'https://example.com/?' + ('a=1&' * 12500),
        auth_prefix + (r'\"' * 25000),
        auth_prefix + ('\\' * 50000),
        _join('authoriz', 'ation ') * 3500,
        'a//' * 16666,
        '//' * 25000,
        'u@h ' * 12500,
        'a:b' * 16000 + '@c',
        '@' * 50000,
        'a=//b ' * 8300,
        _join('x=', '//u:t@', 'a' * 49990),
        '[REDACTED]://' * 3800,
    ]
    for data in payloads:
        t0 = time.perf_counter()
        m._sanitize_text(data)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.5, (len(data), elapsed)


def test_cross_module_receipt_accepted_and_spoofs_rejected(deployment, evidence):
    from dataclasses import dataclass
    import hashlib as _hashlib
    from types import SimpleNamespace

    j, f = deployment
    artifact, policy, bindings, results = evidence
    valid_bytes = m.canonical({'bindings': bindings, 'results': results})
    valid_sha = _hashlib.sha256(valid_bytes).hexdigest()

    # Load a separate module instance under the same name without replacing sys.modules.
    saved = sys.modules.get('ade_fork_release')
    other_spec = importlib.util.spec_from_file_location('ade_fork_release', _RELEASE_PATH)
    other = importlib.util.module_from_spec(other_spec)
    other_spec.loader.exec_module(other)
    assert sys.modules.get('ade_fork_release') is saved
    assert other.Receipt is not m.Receipt

    other_receipt = other.make_receipt(bindings, policy, results)
    own_receipt = m.make_receipt(bindings, policy, results)
    m.validate(other_receipt, bindings, policy, artifact=artifact)
    other.validate(own_receipt, bindings, policy, artifact=artifact)
    res = j.deploy(
        other_receipt, bindings, policy, artifact, f.adapter,
        previous='old', generation=0, migration='binary_only', rule_digest=RULE,
    )
    assert res.status == 'runtime_verified'

    # Different module name is rejected.
    alt_spec = importlib.util.spec_from_file_location('ade_fork_release_alt', _RELEASE_PATH)
    alt = importlib.util.module_from_spec(alt_spec)
    prev_alt = sys.modules.get(alt_spec.name)
    sys.modules[alt_spec.name] = alt
    try:
        alt_spec.loader.exec_module(alt)
    finally:
        if prev_alt is None:
            sys.modules.pop(alt_spec.name, None)
        else:
            sys.modules[alt_spec.name] = prev_alt
    alt_receipt = alt.make_receipt(bindings, policy, results)

    class SubReceipt(m.Receipt):
        pass

    class SameNameSub(m.Receipt):
        pass

    SameNameSub.__name__ = 'Receipt'
    SameNameSub.__qualname__ = 'Receipt'
    SameNameSub.__module__ = 'ade_fork_release'

    class PlainSpoof:
        def __init__(self, encoded):
            self.encoded = encoded

        @property
        def sha256(self):
            return _hashlib.sha256(self.encoded).hexdigest()

    PlainSpoof.__name__ = 'Receipt'
    PlainSpoof.__qualname__ = 'Receipt'
    PlainSpoof.__module__ = 'ade_fork_release'

    @dataclass
    class MutableSpoof:
        encoded: bytes

        @property
        def sha256(self):
            return _hashlib.sha256(self.encoded).hexdigest()

    MutableSpoof.__name__ = 'Receipt'
    MutableSpoof.__qualname__ = 'Receipt'
    MutableSpoof.__module__ = 'ade_fork_release'

    @dataclass(frozen=True)
    class ExtraFieldSpoof:
        encoded: bytes
        extra: int = 0

        @property
        def sha256(self):
            return _hashlib.sha256(self.encoded).hexdigest()

    ExtraFieldSpoof.__name__ = 'Receipt'
    ExtraFieldSpoof.__qualname__ = 'Receipt'
    ExtraFieldSpoof.__module__ = 'ade_fork_release'

    @dataclass(frozen=True)
    class FrozenSpoof:
        encoded: bytes

        @property
        def sha256(self):
            return _hashlib.sha256(self.encoded).hexdigest()

    FrozenSpoof.__name__ = 'Receipt'
    FrozenSpoof.__qualname__ = 'Receipt'
    FrozenSpoof.__module__ = 'ade_fork_release'
    FrozenSpoof.sha256.fget.__module__ = 'ade_fork_release'
    FrozenSpoof.sha256.fget.__qualname__ = 'Receipt.sha256'

    class Meta(type):
        pass

    @dataclass(frozen=True)
    class MetaSpoof(metaclass=Meta):
        encoded: bytes

        @property
        def sha256(self):
            return _hashlib.sha256(self.encoded).hexdigest()

    MetaSpoof.__name__ = 'Receipt'
    MetaSpoof.__qualname__ = 'Receipt'
    MetaSpoof.__module__ = 'ade_fork_release'

    tampered_own = m.make_receipt(bindings, policy, results)
    object.__setattr__(tampered_own, 'encoded', bytearray(valid_bytes))
    tampered_own_sub = m.make_receipt(bindings, policy, results)
    object.__setattr__(tampered_own_sub, 'encoded', _BytesSub(valid_bytes))
    tampered_own_none = m.make_receipt(bindings, policy, results)
    object.__setattr__(tampered_own_none, 'encoded', None)
    tampered_own_sha = m.make_receipt(bindings, policy, results)
    object.__getattribute__(tampered_own_sha, '__dict__')['sha256'] = '0' * 64
    tampered_own_setattr = m.make_receipt(bindings, policy, results)
    object.__setattr__(tampered_own_setattr, '__setattr__', lambda *_: None)
    tampered_own_extra = m.make_receipt(bindings, policy, results)
    object.__setattr__(tampered_own_extra, 'extra', 1)
    tampered_own_deleted = m.make_receipt(bindings, policy, results)
    object.__delattr__(tampered_own_deleted, 'encoded')
    tampered_other = other.make_receipt(bindings, policy, results)
    object.__setattr__(tampered_other, 'encoded', bytearray(valid_bytes))
    tampered_other_sub = other.make_receipt(bindings, policy, results)
    object.__setattr__(tampered_other_sub, 'encoded', _BytesSub(valid_bytes))
    tampered_other_sha = other.make_receipt(bindings, policy, results)
    object.__getattribute__(tampered_other_sha, '__dict__')['sha256'] = '0' * 64
    tampered_other_extra = other.make_receipt(bindings, policy, results)
    object.__setattr__(tampered_other_extra, 'extra', 1)
    tampered_other_deleted = other.make_receipt(bindings, policy, results)
    object.__delattr__(tampered_other_deleted, 'encoded')

    # compile(..., own_code.co_filename) + forged sha256 + post-creation __setattr__ spoof.
    own_code = m.Receipt.sha256.fget.__code__
    forged_src = (
        'from __future__ import annotations\n'
        '@dataclass(frozen=True)\n'
        'class Receipt:\n'
        '    """Immutable encoded content, not an authentication credential."""\n'
        '    encoded: bytes\n'
        '    def __post_init__(self):\n'
        '        if type(self.encoded) is not bytes:\n'
        "            raise ContractError('receipt must contain immutable bytes')\n"
        '    @property\n'
        '    def sha256(self):\n'
        f'        return {"0" * 64!r}\n'
    )
    forged_ns = {'__name__': 'ade_fork_release', '__file__': m.__file__, 'dataclass': dataclass, 'ContractError': m.ContractError}
    exec(compile(forged_src, own_code.co_filename, 'exec'), forged_ns)
    ForgedReceipt = forged_ns['Receipt']
    ForgedReceipt.__setattr__ = lambda self, k, v: object.__setattr__(self, k, v)
    compiled_spoof = ForgedReceipt(valid_bytes)
    assert compiled_spoof.sha256 == '0' * 64
    compiled_spoof.encoded = b'mutated'
    compiled_spoof.encoded = valid_bytes

    # Exact Receipt source compiled with own filename: reject fake hashlib and post-creation mutations.
    pad = '\n' * max(0, getattr(m.Receipt, '__firstlineno__', 2) - 2)
    exact_src = (
        'from __future__ import annotations\n' + pad
        + '@dataclass(frozen=True)\n'
        'class Receipt:\n'
        '    """Immutable encoded content, not an authentication credential."""\n'
        '    encoded: bytes\n'
        '\n'
        '    def __post_init__(self):\n'
        '        if type(self.encoded) is not bytes:\n'
        "            raise ContractError('receipt must contain immutable bytes')\n"
        '\n'
        '    @property\n'
        '    def sha256(self):\n'
        '        return hashlib.sha256(self.encoded).hexdigest()\n'
    )

    def _compile_exact(hl):
        ns = {
            '__name__': 'ade_fork_release',
            '__file__': m.__file__,
            'dataclass': dataclass,
            'ContractError': m.ContractError,
            'hashlib': hl,
        }
        exec(compile(exact_src, own_code.co_filename, 'exec'), ns)
        return ns['Receipt']

    fake_hashlib = SimpleNamespace(sha256=lambda _: SimpleNamespace(hexdigest=lambda: '0' * 64))
    fake_hl_spoof = _compile_exact(fake_hashlib)(valid_bytes)
    assert fake_hl_spoof.sha256 == '0' * 64

    mut_setattr_cls = _compile_exact(_hashlib)
    mut_setattr_cls.__setattr__ = lambda self, k, v: object.__setattr__(self, k, v)
    mut_setattr_spoof = mut_setattr_cls(valid_bytes)
    mut_setattr_spoof.encoded = b'mutated'
    mut_setattr_spoof.encoded = valid_bytes

    mut_delattr_cls = _compile_exact(_hashlib)
    mut_delattr_cls.__delattr__ = lambda self, k: object.__delattr__(self, k)
    mut_delattr_spoof = mut_delattr_cls(valid_bytes)

    extra_attr_cls = _compile_exact(_hashlib)
    extra_attr_cls.extra = 1
    extra_attr_spoof = extra_attr_cls(valid_bytes)

    wrong_closure_cls = _compile_exact(_hashlib)
    wrong_closure_cls.__setattr__ = m.Receipt.__setattr__
    wrong_closure_spoof = wrong_closure_cls(valid_bytes)

    fset_sha_cls = _compile_exact(_hashlib)
    fset_sha_cls.sha256 = property(fget=fset_sha_cls.sha256.fget, fset=lambda *_: None)
    fset_sha_spoof = fset_sha_cls(valid_bytes)

    def _load_other(*, register=False):
        sp = importlib.util.spec_from_file_location('ade_fork_release', _RELEASE_PATH)
        mod = importlib.util.module_from_spec(sp)
        if register:
            prev = sys.modules.get(sp.name)
            sys.modules[sp.name] = mod
            try:
                sp.loader.exec_module(mod)
            finally:
                if prev is None:
                    sys.modules.pop(sp.name, None)
                else:
                    sys.modules[sp.name] = prev
        else:
            sp.loader.exec_module(mod)
        return mod

    # Registered same-name reload (so __init__/user_function bind to other.__dict__) is accepted.
    reg_other = _load_other(register=True)
    reg_receipt = reg_other.make_receipt(bindings, policy, results)
    m.validate(reg_receipt, bindings, policy, artifact=artifact)

    def _rebuild_repr(base_repr, **overrides):
        import types as _types

        fvs = base_repr.__code__.co_freevars
        cells = []
        for fv, orig_cell in zip(fvs, base_repr.__closure__, strict=True):
            val = overrides[fv] if fv in overrides else orig_cell.cell_contents
            cells.append((lambda v: (lambda: v).__closure__[0])(val))
        rebuilt = _types.FunctionType(
            base_repr.__code__,
            overrides.get('__globals__', base_repr.__globals__),
            base_repr.__name__,
            base_repr.__defaults__,
            tuple(cells),
        )
        rebuilt.__module__ = base_repr.__module__
        rebuilt.__qualname__ = base_repr.__qualname__
        rebuilt.__kwdefaults__ = base_repr.__kwdefaults__
        return rebuilt

    class _SetSub(set):
        pass

    import types as _types

    repr_sub_mod = _load_other(register=True)
    repr_sub_mod.Receipt.__repr__ = _rebuild_repr(repr_sub_mod.Receipt.__repr__, repr_running=_SetSub())
    repr_sub_spoof = repr_sub_mod.make_receipt(bindings, policy, results)

    repr_list_mod = _load_other(register=True)
    repr_list_mod.Receipt.__repr__ = _rebuild_repr(repr_list_mod.Receipt.__repr__, repr_running=[])
    repr_list_spoof = repr_list_mod.make_receipt(bindings, policy, results)

    repr_fn_mod = _load_other(register=True)
    repr_fn_mod.Receipt.__repr__ = _rebuild_repr(repr_fn_mod.Receipt.__repr__, user_function=lambda self: 'spoof')
    repr_fn_spoof = repr_fn_mod.make_receipt(bindings, policy, results)

    repr_gl_mod = _load_other(register=True)
    orig_uf = repr_gl_mod.Receipt.__repr__.__closure__[
        repr_gl_mod.Receipt.__repr__.__code__.co_freevars.index('user_function')
    ].cell_contents
    bad_uf = _types.FunctionType(orig_uf.__code__, {'__name__': 'evil'}, orig_uf.__name__, orig_uf.__defaults__, orig_uf.__closure__)
    bad_uf.__module__ = orig_uf.__module__
    bad_uf.__qualname__ = orig_uf.__qualname__
    repr_gl_mod.Receipt.__repr__ = _rebuild_repr(repr_gl_mod.Receipt.__repr__, user_function=bad_uf)
    repr_gl_spoof = repr_gl_mod.make_receipt(bindings, policy, results)

    repr_wrap_gl_mod = _load_other(register=True)
    repr_wrap_gl_mod.Receipt.__repr__ = _rebuild_repr(
        repr_wrap_gl_mod.Receipt.__repr__,
        __globals__=dict(repr_wrap_gl_mod.Receipt.__repr__.__globals__),
    )
    repr_wrap_gl_spoof = repr_wrap_gl_mod.make_receipt(bindings, policy, results)

    ce_valerr_mod = _load_other(register=True)
    ce_valerr_spoof = ce_valerr_mod.make_receipt(bindings, policy, results)
    ce_valerr_mod.ContractError = ValueError

    ce_sub_mod = _load_other(register=True)
    ce_sub_spoof = ce_sub_mod.make_receipt(bindings, policy, results)

    class _FakeCE(ce_sub_mod.ContractError):
        pass

    ce_sub_mod.ContractError = _FakeCE

    ce_cross_mod = _load_other(register=True)
    ce_cross_spoof = ce_cross_mod.make_receipt(bindings, policy, results)
    ce_cross_mod.ContractError = m.ContractError

    ce_init_mod = _load_other(register=True)
    ce_init_spoof = ce_init_mod.make_receipt(bindings, policy, results)
    ce_init_mod.ContractError.__init__ = lambda self, *a: ValueError.__init__(self, *a)

    te_shadow_mod = _load_other(register=True)
    te_shadow_spoof = te_shadow_mod.make_receipt(bindings, policy, results)
    te_shadow_mod.TypeError = lambda *a: RuntimeError(*a)

    max_len_mod = _load_other(register=True)
    max_len_spoof = max_len_mod.make_receipt(bindings, policy, results)
    max_len_mod._MAX_REASON_LEN = 999999

    san_mod = _load_other(register=True)
    san_spoof = san_mod.make_receipt(bindings, policy, results)
    san_mod._sanitize_text = lambda s, *, max_len=None: s

    # Non-empty closure on user_function (even with identical code/globals) is rejected.
    uf_cl_mod = _load_other(register=True)
    orig_uf2 = uf_cl_mod.Receipt.__repr__.__closure__[
        uf_cl_mod.Receipt.__repr__.__code__.co_freevars.index('user_function')
    ].cell_contents
    uf_ns = {'__name__': uf_cl_mod.__name__}
    exec(
        'def _mk(x):\n'
        '    def __repr__(self):\n'
        '        _ = x\n'
        "        return f'{self.__class__.__qualname__}(encoded={self.encoded!r})'\n"
        '    return __repr__\n',
        uf_ns,
    )
    cl_uf = uf_ns['_mk'](1)
    cl_uf.__module__ = orig_uf2.__module__
    cl_uf.__qualname__ = orig_uf2.__qualname__
    uf_cl_mod.Receipt.__repr__ = _rebuild_repr(uf_cl_mod.Receipt.__repr__, user_function=cl_uf)
    uf_cl_spoof = uf_cl_mod.make_receipt(bindings, policy, results)

    for bad in (
        alt_receipt,
        SubReceipt(valid_bytes),
        SameNameSub(valid_bytes),
        PlainSpoof(valid_bytes),
        MutableSpoof(valid_bytes),
        ExtraFieldSpoof(valid_bytes),
        FrozenSpoof(valid_bytes),
        MetaSpoof(valid_bytes),
        {'encoded': valid_bytes},
        valid_bytes,
        valid_bytes.decode('utf-8'),
        None,
        SimpleNamespace(encoded=valid_bytes, sha256=valid_sha),
        tampered_own,
        tampered_own_sub,
        tampered_own_none,
        tampered_own_sha,
        tampered_own_setattr,
        tampered_own_extra,
        tampered_own_deleted,
        tampered_other,
        tampered_other_sub,
        tampered_other_sha,
        tampered_other_extra,
        tampered_other_deleted,
        compiled_spoof,
        fake_hl_spoof,
        mut_setattr_spoof,
        mut_delattr_spoof,
        extra_attr_spoof,
        wrong_closure_spoof,
        fset_sha_spoof,
        repr_sub_spoof,
        repr_list_spoof,
        repr_fn_spoof,
        repr_gl_spoof,
        repr_wrap_gl_spoof,
        uf_cl_spoof,
        ce_valerr_spoof,
        ce_sub_spoof,
        ce_cross_spoof,
        ce_init_spoof,
        te_shadow_spoof,
        max_len_spoof,
        san_spoof,
    ):
        with pytest.raises(m.ContractError, match='receipt required'):
            m.validate(bad, bindings, policy, artifact=artifact)
