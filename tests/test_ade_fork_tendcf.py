"""Synthetic adapter proof, not evidence for an actual CFEngine artifact."""
import hashlib
import sys
import time
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
from ade_fork_release import Receipt, digest, make_receipt
from ade_fork_tendcf import Authorities, _is_valid_receipt_json, assess


def fixture():
    payload = b"synthetic fixture"
    inputs = {"consumer_commit": "a" * 40, "core_repo": "djbclark/core",
              "core_commit": "b" * 40, "libntech_repo": "djbclark/libntech",
              "libntech_commit": "c" * 40, "libntech_gitlink_mode": "160000",
              "overlay_digest": "d" * 64, "workflow_digest": "e" * 64,
              "recipe_digest": "f" * 64, "platform": "linux-x86_64"}
    features = {"strict-json": {"disposition": "required", "evidence_ids": ["json-unit"],
                                "requirement": "Reject duplicate members and trailing input through the opt-in strict API"}}
    evidence = {"json-unit": {"scope": "full-fork", "job": "debian-13",
                              "platform": inputs["platform"], "test": "json_test"}}
    policy = {"features": features, "compatibility_group": "cfengine-libntech"}
    contract = {"schema_version": 1, "complete": True,
                "consumer_repo": "frdminc/tendcf", "core_repo": "djbclark/core",
                "libntech_repo": "djbclark/libntech", "features": features,
                "inputs": inputs, "evidence": evidence, "overlay_equivalent_to_full_fork": False}
    bindings = {"schema_version": 1, "component": "cfengine-libntech",
                "upstream_commit": "1" * 40, "fork_commit": inputs["core_commit"],
                "dependencies": {"libntech:djbclark/libntech": inputs["libntech_commit"]},
                "patch_manifest_digest": inputs["overlay_digest"], "applied_patches": [],
                "recipe_revision": inputs["consumer_commit"], "platform": inputs["platform"],
                "toolchain": "synthetic-controlled-fixture", "authority": "synthetic",
                "evaluator": "synthetic", "artifact_sha256": hashlib.sha256(payload).hexdigest(),
                "policy_digest": digest(policy), "feature_contract_digest": digest(features)}
    receipt = make_receipt(bindings, policy, {key: {"contract_digest": digest(value), "status": "passed"}
                                            for key, value in features.items()})
    proof = {"inputs": dict(inputs), "attempt": {"repository": "frdminc/tendcf",
             "run_id": 10, "run_attempt": 2, "consumer_commit": inputs["consumer_commit"]},
             "artifact_sha256": bindings["artifact_sha256"], "artifact_name": "cfengine-fork-debian13",
             "revision": inputs["consumer_commit"], "coupling_proof": "authenticated-job-receipt"}
    proof["evidence"] = {name: {"definition_digest": digest(definition), "attempt": proof["attempt"],
                        "job": definition["job"], "platform": definition["platform"],
                        "scope": definition["scope"], "status": "passed", "exit_code": 0,
                        "failed": 0, "errors": 0, "unexpected_skips": 0, "xpass": 0}
                        for name, definition in evidence.items()}
    return dict(contract=contract, bindings=bindings, policy=policy, receipt=receipt,
                proof=proof, payload=payload,
                authority=Authorities(lambda value: value == digest(contract),
                                      lambda value: value == receipt,
                                      lambda value: value == digest(proof), lambda value: True))


def test_missing_contract_is_always_hold():
    args = fixture(); args["contract"] = None
    result = assess(**args)
    assert result.holds == ("missing-full-fork-contract",)
    assert not result.eligible and not result.deployment_authorized and not result.pin_authorized


def test_independently_authenticated_synthetic_proof_can_be_eligible_only():
    result = assess(**fixture())
    assert result.eligible, result.holds
    assert not result.deployment_authorized and not result.pin_authorized


@pytest.mark.parametrize("field", ["contract", "receipt", "build_proof", "retention"])
def test_no_report_flag_replaces_each_independent_authority(field):
    args = fixture()
    callbacks = {name: getattr(args["authority"], name)
                 for name in ["contract", "receipt", "build_proof", "retention"]}
    callbacks[field] = lambda value: False
    args["authority"] = Authorities(**callbacks)
    args["proof"].update(approved=True, authenticated=True, retained=True)
    assert not assess(**args).eligible


@pytest.mark.parametrize("change", [
    lambda a: a["contract"].update(complete=False),
    lambda a: a["proof"]["inputs"].update(libntech_commit="9" * 40),
    lambda a: a["proof"]["inputs"].update(libntech_gitlink_mode="100644"),
    lambda a: a["proof"]["attempt"].update(run_attempt=0),
    lambda a: a["proof"].update(revision="wrong"),
    lambda a: a["proof"].update(coupling_proof=None),
    lambda a: a.update(payload=b"substituted"),
])
def test_incomplete_mismatched_or_substituted_evidence_holds(change):
    args = fixture(); change(args)
    assert not assess(**args).eligible


def test_default_authorities_refuse_even_a_self_consistent_report():
    args = fixture(); args.pop("authority")
    assert not assess(**args).eligible


def test_authority_transport_failure_is_a_hold():
    args = fixture()
    def unavailable(value):
        raise OSError("unavailable")
    args["authority"] = Authorities(contract=unavailable)
    assert not assess(**args).eligible


@pytest.mark.parametrize("field,value", [("exit_code", 1), ("xpass", 1),
    ("unexpected_skips", 1), ("errors", 1), ("scope", "overlay"),
    ("job", "other"), ("platform", "other"), ("status", "skipped")])
def test_green_run_or_gate_done_cannot_substitute_for_suite_proof(field, value):
    args = fixture()
    args["proof"]["evidence"]["json-unit"][field] = value
    assert "suite-not-qualified" in assess(**args).holds


def test_overlay_suite_never_proves_required_full_fork_feature():
    args = fixture()
    args["contract"]["evidence"]["json-unit"]["scope"] = "overlay"
    assert "overlay-evidence-is-not-full-fork-proof" in assess(**args).holds


@pytest.mark.parametrize("field", ["job", "platform"])
def test_missing_pair_cannot_pass_by_none_equality(field):
    args = fixture()
    args["contract"]["evidence"]["json-unit"].pop(field)
    args["proof"]["evidence"]["json-unit"].pop(field)
    args["proof"]["evidence"]["json-unit"]["definition_digest"] = digest(args["contract"]["evidence"]["json-unit"])
    assert "suite-not-qualified" in assess(**args).holds


def test_subclass_spoofing_fails_closed():
    class DictSub(dict):
        pass

    class ListSub(list):
        pass

    class StrSub(str):
        pass

    class BytesSub(bytes):
        pass

    class ReceiptSub(Receipt):
        pass

    class AuthoritiesSub(Authorities):
        pass

    args = fixture()
    args["contract"] = DictSub(args["contract"])
    assert args["contract"] and not assess(**args).eligible
    assert assess(**args).holds == ("missing-full-fork-contract",)

    args = fixture()
    args["contract"]["features"]["strict-json"]["evidence_ids"] = ListSub(["json-unit"])
    assert assess(**args).holds == ("malformed-contract-or-evidence",)

    args = fixture()
    args["contract"]["consumer_repo"] = StrSub("frdminc/tendcf")
    assert assess(**args).holds == ("malformed-contract-or-evidence",)

    args = fixture()
    args["payload"] = BytesSub(args["payload"])
    assert "unauthenticated-build-receipt" in assess(**args).holds

    args = fixture()
    args["receipt"] = ReceiptSub(args["receipt"].encoded)
    assert "unauthenticated-build-receipt" in assess(**args).holds

    args = fixture()
    args["authority"] = AuthoritiesSub()
    assert assess(**args).holds == ("malformed-contract-or-evidence",)

    assert not _is_valid_receipt_json(BytesSub(b'{"a":1}'))


def test_falsy_non_none_authority_fails_closed():
    class FalsyAuth:
        def __bool__(self):
            return False

    args = fixture()
    args["authority"] = FalsyAuth()
    assert assess(**args).holds == ("malformed-contract-or-evidence",)


def test_callback_mutation_toctou_cannot_alter_assessed_snapshot():
    args = fixture()
    original_contract_digest = digest(args["contract"])
    original_proof_digest = digest(args["proof"])

    def mutating_contract_auth(value):
        args["contract"]["complete"] = False
        return value == original_contract_digest

    def mutating_proof_auth(value):
        args["proof"]["artifact_name"] = "tampered"
        return value == original_proof_digest

    args["authority"] = Authorities(
        contract=mutating_contract_auth,
        receipt=args["authority"].receipt,
        build_proof=mutating_proof_auth,
        retention=args["authority"].retention,
    )
    result = assess(**args)
    assert result.eligible, result.holds

    args = fixture()

    def mutating_receipt_auth(receipt):
        object.__setattr__(receipt, "encoded", b'{"tampered":true}')
        return True

    args["authority"] = Authorities(
        contract=args["authority"].contract,
        receipt=mutating_receipt_auth,
        build_proof=args["authority"].build_proof,
        retention=args["authority"].retention,
    )
    assert "release-receipt-mismatch" in assess(**args).holds


def test_iterative_bounds_reject_depth_cycles_dag_nodes_ints_and_non_finite():
    args = fixture()
    deep = {"leaf": 1}
    for _ in range(70):
        deep = {"nested": deep}
    args["contract"]["extra"] = deep
    assert assess(**args).holds == ("malformed-contract-or-evidence",)

    args = fixture()
    cyc = {}
    cyc["self"] = cyc
    args["proof"]["extra"] = cyc
    assert assess(**args).holds == ("malformed-contract-or-evidence",)

    args = fixture()
    dag = [1]
    for _ in range(30):
        dag = [dag, dag]
    args["proof"]["extra"] = dag
    start = time.monotonic()
    assert assess(**args).holds == ("malformed-contract-or-evidence",)
    assert time.monotonic() - start < 1.0

    args = fixture()
    args["proof"]["extra"] = [0] * 50_005
    assert assess(**args).holds == ("malformed-contract-or-evidence",)

    args = fixture()
    args["proof"]["extra"] = 1 << 4097
    assert assess(**args).holds == ("malformed-contract-or-evidence",)

    for bad_float in (float("nan"), float("inf"), float("-inf")):
        args = fixture()
        args["proof"]["extra"] = bad_float
        assert assess(**args).holds == ("malformed-contract-or-evidence",)

    args = fixture()
    args["proof"]["extra"] = {1: "non-str-key"}
    assert assess(**args).holds == ("malformed-contract-or-evidence",)

    args = fixture()
    args["proof"]["extra"] = ["a" * 1_000_000] * 9
    assert assess(**args).holds == ("malformed-contract-or-evidence",)


@pytest.mark.parametrize("bad", [
    "ok\x00nul",
    "ok\x1b[31mred",
    "ok\nline",
    "ok\rcr",
    "ok\ttab",
    "ok\x7fdel",
    "ok\x9bcsi",
    "ok\u200bzwsp",
    "ok\u202erlo",
    "\ufeffbom",
    "bad\ud800sur",
    "bad\udfffsur",
    "bad\u2028zl",
    "bad\u2029zp",
])
def test_control_ansi_bidi_and_surrogates_rejected(bad):
    args = fixture()
    args["contract"]["features"]["strict-json"]["requirement"] = bad
    assert assess(**args).holds == ("malformed-contract-or-evidence",)

    args = fixture()
    args["contract"]["extra"] = {bad: "val"}
    assert assess(**args).holds == ("malformed-contract-or-evidence",)


def test_blank_fields_and_valid_non_bmp_emoji():
    args = fixture()
    args["contract"]["features"]["strict-json"]["requirement"] = "   "
    assert "incomplete-feature-disposition" in assess(**args).holds

    args = fixture()
    args["contract"]["features"]["strict-json"]["evidence_ids"] = ["   "]
    assert "incomplete-feature-disposition" in assess(**args).holds

    args = fixture()
    args["contract"]["evidence"]["json-unit"]["job"] = "  "
    assert "suite-not-qualified" in assess(**args).holds

    args = fixture()
    args["contract"]["inputs"]["platform"] = "   "
    assert "missing-exact-coupled-inputs" in assess(**args).holds

    args = fixture()
    args["contract"]["features"]["strict-json"]["requirement"] = "Valid check \U0001f600"
    args["policy"]["features"] = args["contract"]["features"]
    args["bindings"]["policy_digest"] = digest(args["policy"])
    args["bindings"]["feature_contract_digest"] = digest(args["policy"]["features"])
    args["receipt"] = make_receipt(
        args["bindings"],
        args["policy"],
        {k: {"contract_digest": digest(v), "status": "passed"} for k, v in args["policy"]["features"].items()},
    )
    args["authority"] = Authorities(
        lambda value: value == digest(args["contract"]),
        lambda value: value == args["receipt"],
        lambda value: value == digest(args["proof"]),
        lambda value: True,
    )
    assert assess(**args).eligible


def test_missing_repo_or_digest_never_stringifies_none():
    called = []
    args = fixture()
    args["contract"]["core_repo"] = None
    args["contract"]["libntech_repo"] = None
    args["contract"]["inputs"]["core_repo"] = None
    args["contract"]["inputs"]["libntech_repo"] = None
    args["proof"]["inputs"]["core_repo"] = None
    args["proof"]["inputs"]["libntech_repo"] = None
    args["bindings"]["dependencies"] = {"libntech:None": args["contract"]["inputs"]["libntech_commit"]}
    args["bindings"].pop("artifact_sha256")
    args["authority"] = Authorities(
        lambda value: value == digest(args["contract"]),
        lambda value: value == args["receipt"],
        lambda value: value == digest(args["proof"]),
        lambda value: called.append(value) or True,
    )
    result = assess(**args)
    assert not result.eligible
    assert "receipt-coupling-mismatch" in result.holds
    assert "missing-exact-coupled-inputs" in result.holds
    assert "permanent-retention-not-approved-or-proven" in result.holds
    assert called == []


def test_bool_int_float_equality_confusion_rejected():
    args = fixture()
    args["contract"]["schema_version"] = True
    assert "missing-full-fork-contract" in assess(**args).holds

    args = fixture()
    args["contract"]["features"]["strict-json"]["extra"] = 1
    args["policy"]["features"] = {"strict-json": dict(args["contract"]["features"]["strict-json"], extra=True)}
    assert "feature-policy-mismatch" in assess(**args).holds

    args = fixture()
    args["contract"]["features"]["strict-json"]["extra"] = 1
    args["policy"]["features"] = {"strict-json": dict(args["contract"]["features"]["strict-json"], extra=1.0)}
    assert "feature-policy-mismatch" in assess(**args).holds

    args = fixture()
    args["proof"]["evidence"]["json-unit"]["attempt"] = dict(args["proof"]["attempt"], run_id=1.0)
    args["proof"]["attempt"]["run_id"] = 1
    assert "suite-not-qualified" in assess(**args).holds

    args = fixture()
    args["proof"]["evidence"]["json-unit"]["exit_code"] = False
    assert "suite-not-qualified" in assess(**args).holds

    args = fixture()
    args["proof"]["evidence"]["json-unit"]["failed"] = False
    assert "suite-not-qualified" in assess(**args).holds


def test_non_dict_bindings_and_suite_entries_fail_closed():
    args = fixture()
    args["bindings"] = None
    assert assess(**args).holds == ("malformed-contract-or-evidence",)

    args = fixture()
    args["policy"] = None
    assert "feature-policy-mismatch" in assess(**args).holds

    args = fixture()
    args["contract"]["evidence"]["json-unit"] = "not-a-dict"
    result = assess(**args)
    assert not result.eligible
    assert "suite-not-qualified" in result.holds
    assert "overlay-evidence-is-not-full-fork-proof" in result.holds


@pytest.mark.parametrize("raw", [
    b"",
    b"   ",
    b'{"a":1} trailing',
    b'{"a":1,"a":2}',
    b'{"a":1,"\\u0061":2}',
    b'{"a":NaN}',
    b'{"a":Infinity}',
    b'{"a":-Infinity}',
    b'{"a":1e9999}',
    b'{"a":' + b"9" * 1201 + b"}",
    b'{"a":"\\ud800"}',
    b'{"a":"\\udc00"}',
    b'{"a":"\\ud83d\\ud83d"}',
    b'{"a":"\\ud83dX"}',
    b'{"a":"\xed\xa0\x80"}',
    b'{"a":"\\u0000"}',
    b'{"a":"\\u001b[31m"}',
    b'{"a":"\\u202e"}',
    b'{"a":"\\u2028"}',
    b'{"a":"\\u2029"}',
    b'{"a":"\\n"}',
    b'{"a":"\\t"}',
    b'{"a":"\\x41"}',
    b'{"a":01}',
    b'{"a":+1}',
    b'{"a":.5}',
    b'{"a":1e}',
    b'{"a":1,}',
    b"[1 2]",
    b"[" * 65 + b"]" * 65,
    b"[" + b",".join([b"0"] * 50_005) + b"]",
    b"{" + b'"a":"' + b"x" * 1_048_600 + b'"}',
])
def test_receipt_json_pre_parse_gate_rejects_malformed_inputs(raw):
    assert not _is_valid_receipt_json(raw)
    called = []
    args = fixture()
    args["receipt"] = Receipt(raw)
    args["authority"] = Authorities(
        contract=args["authority"].contract,
        receipt=lambda r: called.append(r) or True,
        build_proof=args["authority"].build_proof,
        retention=args["authority"].retention,
    )
    assert "release-receipt-mismatch" in assess(**args).holds
    assert called == []


def test_receipt_json_pre_parse_gate_accepts_surrogate_pair_and_is_linear():
    assert _is_valid_receipt_json(b'{"emoji":"\\ud83d\\ude00","n":-1.25e2}')
    large_valid = b'{"data":"' + (b"abcd" * 125_000) + b'"}'
    start = time.monotonic()
    assert _is_valid_receipt_json(large_valid)
    assert time.monotonic() - start < 0.2
