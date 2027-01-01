"""Owner-reviewed tendcf eligibility checks; no pin, archive or deployment writes.

Authority callbacks are protected in-process adapters, never flags deserialized
from a build report. All default to refusal. Current owner contract is missing.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import re
from typing import Callable
import unicodedata

from ade_fork_release import ContractError, Receipt, canonical, digest, validate

_MAX_JSON_DEPTH = 64
_MAX_JSON_NODES = 50_000
_MAX_JSON_STR_LEN = 1_048_576
_MAX_JSON_TOTAL_BYTES = 8_388_608
_MAX_RECEIPT_BYTES = 1_048_576
_MAX_INT_DIGITS = 1_200
_MAX_INT_BIT_LENGTH = 4_096
_MAX_JSON_NUMBER_CHARS = 1_280

_BAD_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_BAD_ASCII_RE = re.compile(r"[\x00-\x1f\x7f]")
_COMMIT_RE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_HEX4_RE = re.compile(r"[0-9a-fA-F]{4}")
_JSON_WS_RE = re.compile(r"[ \t\r\n]*")
_JSON_STR_SAFE_ASCII_RE = re.compile(r"[\x20\x21\x23-\x5b\x5d-\x7e]+")
_JSON_NUM_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")

_ALLOWED_DISPOSITIONS = frozenset({"required", "retired-patch", "platform-inapplicable"})
_ALLOWED_SCOPES = frozenset({"full-fork", "overlay", "static", "platform-inapplicable"})
_ALLOWED_COUPLING_PROOFS = frozenset({"embedded-receipt", "authenticated-job-receipt"})
_INPUT_KEYS = frozenset({
    "consumer_commit", "core_repo", "core_commit", "libntech_repo",
    "libntech_commit", "libntech_gitlink_mode", "overlay_digest",
    "workflow_digest", "recipe_digest", "platform",
})
_ATTEMPT_KEYS = frozenset({"repository", "run_id", "run_attempt", "consumer_commit"})
_ZERO_RESULT_FIELDS = ("failed", "errors", "unexpected_skips", "xpass")


def _deny_identity(identity: str) -> bool:
    return False


def _deny_receipt(receipt: Receipt) -> bool:
    return False


def _is_clean_str(value: object) -> bool:
    if type(value) is not str:
        return False
    if len(value) > _MAX_JSON_STR_LEN:
        return False
    if value.isascii():
        return _BAD_ASCII_RE.search(value) is None
    return all(unicodedata.category(ch) not in _BAD_UNICODE_CATEGORIES for ch in value)


def _is_nonblank_clean_str(value: object) -> bool:
    return _is_clean_str(value) and bool(value.strip())


def _snapshot_json(value: object) -> object:
    """Iteratively validate and copy exact JSON types with O(N) bounds.

    Rejects subclasses, non-str dict keys, cycles, DAG/depth/size blowups,
    non-finite floats, oversized integers, NUL/ANSI, and Cc/Cf/Cs/Zl/Zp chars.
    """
    nodes = 1
    total_bytes = 0
    active: set[int] = set()
    root_box: list[object] = []
    # Stack frames:
    #   ("exit", obj_id)
    #   ("root", root_box, value, depth)
    #   ("list", target_list, value, depth)
    #   ("dict", target_dict, key, value, depth)
    stack: list[tuple] = [("root", root_box, value, 0)]

    def _validate_str(raw: object) -> str:
        nonlocal total_bytes
        if not _is_clean_str(raw):
            raise ContractError("invalid string")
        encoded_len = len(raw.encode("utf-8", "strict"))
        if total_bytes + encoded_len > _MAX_JSON_TOTAL_BYTES:
            raise ContractError("JSON byte budget exceeded")
        total_bytes += encoded_len
        return raw

    while stack:
        frame = stack.pop()
        kind = frame[0]
        if kind == "exit":
            active.remove(frame[1])
            continue
        if kind == "root":
            _, target, raw, depth = frame
            key = None
        elif kind == "list":
            _, target, raw, depth = frame
            key = None
        else:
            _, target, key, raw, depth = frame

        raw_type = type(raw)
        if raw is None or raw_type is bool:
            copied: object = raw
        elif raw_type is int:
            if raw.bit_length() > _MAX_INT_BIT_LENGTH:
                raise ContractError("integer magnitude limit exceeded")
            copied = raw
        elif raw_type is float:
            if not math.isfinite(raw):
                raise ContractError("non-finite float")
            copied = raw
        elif raw_type is str:
            copied = _validate_str(raw)
        elif raw_type is list:
            if depth >= _MAX_JSON_DEPTH:
                raise ContractError("JSON depth limit exceeded")
            obj_id = id(raw)
            if obj_id in active:
                raise ContractError("cyclic JSON container")
            count = len(raw)
            if count > _MAX_JSON_NODES - nodes:
                raise ContractError("JSON node limit exceeded")
            nodes += count
            copied_list: list[object] = []
            active.add(obj_id)
            stack.append(("exit", obj_id))
            next_depth = depth + 1
            for item in reversed(raw):
                stack.append(("list", copied_list, item, next_depth))
            copied = copied_list
        elif raw_type is dict:
            if depth >= _MAX_JSON_DEPTH:
                raise ContractError("JSON depth limit exceeded")
            obj_id = id(raw)
            if obj_id in active:
                raise ContractError("cyclic JSON container")
            count = len(raw)
            if count > _MAX_JSON_NODES - nodes:
                raise ContractError("JSON node limit exceeded")
            nodes += count
            copied_dict: dict[str, object] = {}
            active.add(obj_id)
            stack.append(("exit", obj_id))
            next_depth = depth + 1
            items = list(raw.items())
            for raw_key, item in reversed(items):
                clean_key = _validate_str(raw_key)
                if clean_key in copied_dict:
                    raise ContractError("duplicate key")
                # Reserve slot to detect duplicates across reversed push if needed.
                copied_dict[clean_key] = None
                stack.append(("dict", copied_dict, clean_key, item, next_depth))
            copied = copied_dict
        else:
            raise ContractError("unsupported JSON type")

        if kind == "root":
            target.append(copied)
        elif kind == "list":
            target.append(copied)
        else:
            target[key] = copied

    return root_box[0]


def _decode_json_string(text: str, start: int) -> tuple[str, int] | None:
    i = start + 1
    n = len(text)
    chunks: list[str] = []
    decoded_len = 0
    while i < n:
        match = _JSON_STR_SAFE_ASCII_RE.match(text, i)
        if match is not None:
            segment = match.group(0)
            decoded_len += len(segment)
            if decoded_len > _MAX_JSON_STR_LEN:
                return None
            chunks.append(segment)
            i = match.end()
            continue
        ch = text[i]
        if ch == '"':
            return "".join(chunks), i + 1
        if ch == "\\":
            i += 1
            if i >= n:
                return None
            esc = text[i]
            if esc in ('"', "\\", "/"):
                chunks.append(esc)
                i += 1
            elif esc == "u":
                if i + 5 > n:
                    return None
                hex4 = text[i + 1 : i + 5]
                if _HEX4_RE.fullmatch(hex4) is None:
                    return None
                code = int(hex4, 16)
                i += 5
                if 0xD800 <= code <= 0xDBFF:
                    if i + 6 > n or text[i : i + 2] != "\\u":
                        return None
                    low_hex = text[i + 2 : i + 6]
                    if _HEX4_RE.fullmatch(low_hex) is None:
                        return None
                    low = int(low_hex, 16)
                    if not (0xDC00 <= low <= 0xDFFF):
                        return None
                    code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                    i += 6
                elif 0xDC00 <= code <= 0xDFFF:
                    return None
                decoded_ch = chr(code)
                if unicodedata.category(decoded_ch) in _BAD_UNICODE_CATEGORIES:
                    return None
                chunks.append(decoded_ch)
            else:
                return None
            decoded_len += 1
            if decoded_len > _MAX_JSON_STR_LEN:
                return None
        else:
            if ord(ch) < 0x20 or ord(ch) == 0x7F:
                return None
            if unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES:
                return None
            decoded_len += 1
            if decoded_len > _MAX_JSON_STR_LEN:
                return None
            chunks.append(ch)
            i += 1
    return None


def _consume_json_number(text: str, start: int) -> int | None:
    match = _JSON_NUM_RE.match(text, start)
    if match is None:
        return None
    num_text = match.group(0)
    if len(num_text) > _MAX_JSON_NUMBER_CHARS:
        return None
    if "." in num_text or "e" in num_text or "E" in num_text:
        try:
            value = float(num_text)
        except (ValueError, OverflowError):
            return None
        if not math.isfinite(value):
            return None
    else:
        digits = num_text[1:] if num_text.startswith("-") else num_text
        if len(digits) > _MAX_INT_DIGITS:
            return None
        if int(num_text).bit_length() > _MAX_INT_BIT_LENGTH:
            return None
    return match.end()


def _is_valid_receipt_json(raw: bytes) -> bool:
    """Iterative O(N) RFC 8259 pre-parse gate for untrusted receipt bytes."""
    if type(raw) is not bytes or not raw or len(raw) > _MAX_RECEIPT_BYTES:
        return False
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return False

    n = len(text)
    i = 0
    nodes = 0
    stack: list[tuple[str, set[str] | None]] = []
    state = "VALUE"

    def _after_value() -> str:
        if not stack:
            return "DONE"
        return "OBJ_AFTER_VAL" if stack[-1][0] == "obj" else "ARR_AFTER_VAL"

    while True:
        i = _JSON_WS_RE.match(text, i).end()
        if state == "DONE":
            return i == n
        if i >= n:
            return False
        ch = text[i]
        if state in ("OBJ_KEY_OR_END", "OBJ_KEY"):
            if state == "OBJ_KEY_OR_END" and ch == "}":
                stack.pop()
                i += 1
                state = _after_value()
                continue
            if ch != '"':
                return False
            decoded = _decode_json_string(text, i)
            if decoded is None:
                return False
            key, i = decoded
            seen = stack[-1][1]
            if seen is None or key in seen:
                return False
            seen.add(key)
            i = _JSON_WS_RE.match(text, i).end()
            if i >= n or text[i] != ":":
                return False
            i += 1
            state = "VALUE"
            continue
        if state == "OBJ_AFTER_VAL":
            if ch == ",":
                i += 1
                state = "OBJ_KEY"
                continue
            if ch == "}":
                stack.pop()
                i += 1
                state = _after_value()
                continue
            return False
        if state == "ARR_AFTER_VAL":
            if ch == ",":
                i += 1
                state = "VALUE"
                continue
            if ch == "]":
                stack.pop()
                i += 1
                state = _after_value()
                continue
            return False
        if state == "ARR_VAL_OR_END" and ch == "]":
            stack.pop()
            i += 1
            state = _after_value()
            continue

        nodes += 1
        if nodes > _MAX_JSON_NODES:
            return False
        if ch == "{":
            if len(stack) >= _MAX_JSON_DEPTH:
                return False
            stack.append(("obj", set()))
            i += 1
            state = "OBJ_KEY_OR_END"
            continue
        if ch == "[":
            if len(stack) >= _MAX_JSON_DEPTH:
                return False
            stack.append(("arr", None))
            i += 1
            state = "ARR_VAL_OR_END"
            continue
        if ch == '"':
            decoded = _decode_json_string(text, i)
            if decoded is None:
                return False
            _, i = decoded
        elif ch == "t" and text.startswith("true", i):
            i += 4
        elif ch == "f" and text.startswith("false", i):
            i += 5
        elif ch == "n" and text.startswith("null", i):
            i += 4
        elif ch == "-" or "0" <= ch <= "9":
            end = _consume_json_number(text, i)
            if end is None:
                return False
            i = end
        else:
            return False
        state = _after_value()


@dataclass(frozen=True)
class Authorities:
    contract: Callable[[str], bool] = _deny_identity
    receipt: Callable[[Receipt], bool] = _deny_receipt
    build_proof: Callable[[str], bool] = _deny_identity
    retention: Callable[[str], bool] = _deny_identity


@dataclass(frozen=True)
class Eligibility:
    eligible: bool
    holds: tuple[str, ...]
    deployment_authorized: bool = False
    pin_authorized: bool = False


def assess(*, contract: dict | None, bindings: dict, policy: dict,
           receipt: Receipt | None, proof: dict | None,
           payload: bytes | None, authority: Authorities | None = None) -> Eligibility:
    """Check independently authenticated facts against protected expectations.

    No subprocesses, filesystem access or callbacks that mutate state belong
    here. An approved contract is not evidence that a particular build passed.
    """
    if authority is None:
        authority = Authorities()
    elif type(authority) is not Authorities:
        return Eligibility(False, ("malformed-contract-or-evidence",))
    contract_cb = authority.contract
    receipt_cb = authority.receipt
    build_proof_cb = authority.build_proof
    retention_cb = authority.retention

    holds: list[str] = []

    def hold(reason: str) -> None:
        if reason not in holds:
            holds.append(reason)

    def authorized(callback: Callable, value: object) -> bool:
        try:
            return callback(value) is True
        except Exception:  # noqa: BLE001 - an untrusted callback that raises counts as not True (fails closed)
            return False

    if type(contract) is not dict:
        return Eligibility(False, ("missing-full-fork-contract",))
    try:
        contract_snap = _snapshot_json(contract)
        if type(contract_snap) is not dict:
            return Eligibility(False, ("malformed-contract-or-evidence",))
        canonical(contract_snap)
        approved = authorized(contract_cb, digest(contract_snap))
        schema_version = contract_snap.get("schema_version")
        if (type(schema_version) is not int
                or schema_version != 1
                or contract_snap.get("complete") is not True
                or not approved):
            hold("missing-full-fork-contract")
        if type(contract_snap.get("consumer_repo")) is not str or contract_snap["consumer_repo"] != "frdminc/tendcf":
            hold("consumer-identity-mismatch")
        features = contract_snap.get("features")
        if type(features) is not dict or not features:
            hold("missing-full-fork-contract")
            features = {}
        for feature, definition in features.items():
            if (not _is_nonblank_clean_str(feature)
                    or type(definition) is not dict
                    or type(definition.get("disposition")) is not str
                    or definition["disposition"] not in _ALLOWED_DISPOSITIONS
                    or not _is_nonblank_clean_str(definition.get("requirement"))
                    or type(definition.get("evidence_ids")) is not list
                    or not definition["evidence_ids"]
                    or any(not _is_nonblank_clean_str(eid) for eid in definition["evidence_ids"])):
                hold("incomplete-feature-disposition")
        if contract_snap.get("overlay_equivalent_to_full_fork") is not False:
            hold("overlay-full-fork-conflation")

        policy_snap: dict | None
        if type(policy) is not dict:
            hold("feature-policy-mismatch")
            policy_snap = None
        else:
            raw_policy = _snapshot_json(policy)
            if type(raw_policy) is not dict:
                return Eligibility(False, ("malformed-contract-or-evidence",))
            policy_snap = raw_policy
            policy_features = policy_snap.get("features")
            if (type(policy_features) is not dict
                    or canonical(policy_features) != canonical(features)
                    or type(policy_snap.get("compatibility_group")) is not str
                    or policy_snap["compatibility_group"] != "cfengine-libntech"):
                hold("feature-policy-mismatch")

        if type(bindings) is not dict:
            return Eligibility(False, ("malformed-contract-or-evidence",))
        raw_bindings = _snapshot_json(bindings)
        if type(raw_bindings) is not dict:
            return Eligibility(False, ("malformed-contract-or-evidence",))
        bindings_snap = raw_bindings

        if type(receipt) is not Receipt or type(payload) is not bytes:
            hold("unauthenticated-build-receipt")
        else:
            encoded = receipt.encoded
            if type(encoded) is not bytes or not _is_valid_receipt_json(encoded):
                hold("release-receipt-mismatch")
            elif not authorized(receipt_cb, receipt):
                hold("unauthenticated-build-receipt")
            elif policy_snap is None or type(receipt.encoded) is not bytes or receipt.encoded != encoded:
                hold("release-receipt-mismatch")
            else:
                try:
                    validate(Receipt(encoded), bindings_snap, policy_snap, artifact=payload)
                except ContractError:
                    hold("release-receipt-mismatch")

        if type(proof) is not dict:
            hold("missing-coupled-build-evidence")
            return Eligibility(False, tuple(holds))
        raw_proof = _snapshot_json(proof)
        if type(raw_proof) is not dict:
            return Eligibility(False, ("malformed-contract-or-evidence",))
        proof_snap = raw_proof
        canonical(proof_snap)
        # Digest binds the COMPLETE proof, including suite results and attempts.
        if not authorized(build_proof_cb, digest(proof_snap)):
            hold("unauthenticated-coupled-build-evidence")

        expected = contract_snap.get("inputs")
        if type(expected) is not dict or not expected:
            hold("missing-coupled-input-expectations")
            expected = {}
        measured = proof_snap.get("inputs")
        if type(measured) is not dict or canonical(measured) != canonical(expected):
            hold("coupled-input-mismatch")
        if set(expected) != _INPUT_KEYS or type(expected.get("libntech_gitlink_mode")) is not str or expected["libntech_gitlink_mode"] != "160000":
            hold("missing-exact-coupled-inputs")
        for key in ("consumer_commit", "core_commit", "libntech_commit"):
            val = expected.get(key)
            if type(val) is not str or _COMMIT_RE.fullmatch(val) is None:
                hold("missing-exact-coupled-inputs")
        for key in ("overlay_digest", "workflow_digest", "recipe_digest"):
            val = expected.get(key)
            if type(val) is not str or _SHA256_RE.fullmatch(val) is None:
                hold("missing-exact-coupled-inputs")
        for key in ("core_repo", "libntech_repo", "platform"):
            if not _is_nonblank_clean_str(expected.get(key)):
                hold("missing-exact-coupled-inputs")

        # The recipe consumes the gitlink from THIS core tree, not .gitmodules
        # provenance or a separately advanced libntech integration branch.
        libntech_repo = expected.get("libntech_repo")
        libntech_commit = expected.get("libntech_commit")
        core_repo = expected.get("core_repo")
        contract_core_repo = contract_snap.get("core_repo")
        contract_libntech_repo = contract_snap.get("libntech_repo")
        deps = bindings_snap.get("dependencies")
        expected_deps = (
            {"libntech:" + libntech_repo: libntech_commit}
            if _is_nonblank_clean_str(libntech_repo) and type(libntech_commit) is str
            else None
        )
        if (type(bindings_snap.get("fork_commit")) is not str
                or bindings_snap["fork_commit"] != expected.get("core_commit")
                or type(bindings_snap.get("recipe_revision")) is not str
                or bindings_snap["recipe_revision"] != expected.get("consumer_commit")
                or type(bindings_snap.get("patch_manifest_digest")) is not str
                or bindings_snap["patch_manifest_digest"] != expected.get("overlay_digest")
                or type(bindings_snap.get("platform")) is not str
                or bindings_snap["platform"] != expected.get("platform")
                or expected_deps is None
                or type(deps) is not dict
                or canonical(deps) != canonical(expected_deps)
                or not _is_nonblank_clean_str(core_repo)
                or not _is_nonblank_clean_str(contract_core_repo)
                or core_repo != contract_core_repo
                or not _is_nonblank_clean_str(libntech_repo)
                or not _is_nonblank_clean_str(contract_libntech_repo)
                or libntech_repo != contract_libntech_repo):
            hold("receipt-coupling-mismatch")

        attempt = proof_snap.get("attempt")
        if (type(attempt) is not dict
                or set(attempt) != _ATTEMPT_KEYS
                or type(attempt.get("repository")) is not str
                or attempt["repository"] != contract_snap.get("consumer_repo")
                or type(attempt.get("consumer_commit")) is not str
                or attempt["consumer_commit"] != expected.get("consumer_commit")
                or type(attempt.get("run_id")) is not int or attempt["run_id"] <= 0
                or type(attempt.get("run_attempt")) is not int or attempt["run_attempt"] <= 0):
            hold("invalid-attempt-provenance")
        attempt_canonical = canonical(attempt) if type(attempt) is dict else b""

        suites = contract_snap.get("evidence")
        observed = proof_snap.get("evidence")
        if type(suites) is not dict or not suites or type(observed) is not dict:
            hold("missing-suite-evidence")
            suites, observed = {}, {}
        if set(observed) != set(suites):
            hold("suite-evidence-mismatch")
        for definition in features.values():
            if type(definition) is not dict:
                continue
            ids = definition.get("evidence_ids")
            if type(ids) is not list or any(type(i) is not str or i not in suites for i in ids):
                hold("feature-evidence-unmapped")
        for name, suite in suites.items():
            result = observed.get(name)
            if (not _is_nonblank_clean_str(name)
                    or type(suite) is not dict or type(result) is not dict
                    or not _is_nonblank_clean_str(suite.get("job"))
                    or not _is_nonblank_clean_str(suite.get("platform"))
                    or type(suite.get("scope")) is not str
                    or suite["scope"] not in _ALLOWED_SCOPES
                    or type(result.get("definition_digest")) is not str
                    or result["definition_digest"] != digest(suite)
                    or type(result.get("attempt")) is not dict
                    or canonical(result["attempt"]) != attempt_canonical
                    or type(result.get("job")) is not str
                    or result["job"] != suite["job"]
                    or type(result.get("platform")) is not str
                    or result["platform"] != suite["platform"]
                    or type(result.get("scope")) is not str
                    or result["scope"] != suite["scope"]
                    or type(result.get("status")) is not str
                    or result["status"] != "passed"
                    or type(result.get("exit_code")) is not int or result["exit_code"] != 0
                    or any(type(result.get(k)) is not int or result[k] != 0
                           for k in _ZERO_RESULT_FIELDS)):
                hold("suite-not-qualified")

        # Full-fork feature evidence must actually be from that coupled tree.
        for definition in features.values():
            if type(definition) is dict and definition.get("disposition") == "required":
                ids = definition.get("evidence_ids")
                if (type(ids) is not list or not ids
                        or any(
                            type(i) is not str
                            or type(suites.get(i)) is not dict
                            or suites[i].get("scope") != "full-fork"
                            for i in ids
                        )):
                    hold("overlay-evidence-is-not-full-fork-proof")

        artifact_sha = bindings_snap.get("artifact_sha256")
        valid_artifact_sha = type(artifact_sha) is str and _SHA256_RE.fullmatch(artifact_sha) is not None
        if (not valid_artifact_sha
                or type(proof_snap.get("artifact_sha256")) is not str
                or proof_snap["artifact_sha256"] != artifact_sha
                or type(proof_snap.get("artifact_name")) is not str
                or proof_snap["artifact_name"] != "cfengine-fork-debian13"
                or type(proof_snap.get("revision")) is not str
                or proof_snap["revision"] != expected.get("consumer_commit")
                or type(proof_snap.get("coupling_proof")) is not str
                or proof_snap["coupling_proof"] not in _ALLOWED_COUPLING_PROOFS):
            hold("artifact-coupled-receipt-missing-or-mismatched")
        if not valid_artifact_sha or not authorized(retention_cb, artifact_sha):
            hold("permanent-retention-not-approved-or-proven")
        return Eligibility(not holds, tuple(holds))
    except (ContractError, TypeError, ValueError, KeyError, AttributeError):
        return Eligibility(False, ("malformed-contract-or-evidence",))
