"""bin/ade_lead_succession.py: a lead's replacement chain, read from ade-self-session's handoff records (offline)."""
import json
import os
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_lead_succession as succ  # noqa: E402

A, B, C, D = (f"{n}{n}{n}{n}{n}{n}{n}{n}-0000-4000-8000-00000000000{n}" for n in "1234")
STRANGER = "99999999-0000-4000-8000-000000000009"


def write_link(state: Path, home_dir: Path, pred: str, nxt: str, status="archived", ack="ok", **over):
    state.mkdir(parents=True, exist_ok=True)
    rec = {"schema_version": 1, "kind": "handoff", "predecessor": pred, "successor": nxt, "home": str(home_dir.resolve()),
           "status": status, "ack": ack}
    rec.update(over)
    if ack == "ok":  # the ack names the successor as finally recorded, so an overridden successor is tested on its own
        rec["ack"] = {"agent_id": rec["successor"]}
    (state / f"handoff-{pred}.json").write_text(json.dumps(rec))


@pytest.fixture
def ledger(tmp_path):
    return tmp_path / "self-session", tmp_path / "paseo-home"


def chain3(state, home):
    for pred, nxt in ((A, B), (B, C), (C, D)):
        write_link(state, home, pred, nxt)


def test_three_step_chain_resolves_forward_and_back(ledger):
    state, home = ledger
    chain3(state, home)
    assert succ.chain(A, state, home) == [A, B, C, D]
    assert succ.effective_lead(A, state, home) == D and succ.effective_lead(C, state, home) == D
    assert succ.effective_lead(D, state, home) == D
    assert succ.predecessors(D, state, home) == {A, B, C}
    assert succ.lineage(D, state, home) == {A, B, C, D}
    assert succ.lineage(B, state, home) == {A, B}  # a mid-chain id inherits only what came before it


def test_unreplaced_lead_is_its_own_lineage(ledger):
    state, home = ledger
    assert succ.effective_lead(A, state, home) == A and succ.lineage(A, state, home) == {A}  # no state dir at all
    chain3(state, home)
    assert succ.lineage(STRANGER, state, home) == {STRANGER}


@pytest.mark.parametrize("bad", [
    {"status": "awaiting-ack"}, {"status": "acknowledged"}, {"status": "archive-unknown"}, {"status": "creation-unknown"}, {"status": "creation-refused"},
    {"ack": None}, {"ack": {"agent_id": STRANGER}}, {"kind": "compact"}, {"predecessor": STRANGER},
    {"home": "/somewhere/else"}, {"successor": "not-a-uuid"}, {"successor": B}, {"successor": None},
])
def test_incomplete_or_foreign_record_is_no_link(ledger, bad):
    state, home = ledger
    write_link(state, home, A, B)
    write_link(state, home, B, C, **bad)  # the second hop is broken
    assert succ.chain(A, state, home) == [A, B]
    assert succ.effective_lead(A, state, home) == B
    assert succ.predecessors(C, state, home) == set()


def test_the_successor_of_a_record_is_checked_on_its_own(ledger):
    """Each bad successor carries a matching ack, so only the successor check itself can reject it (mutation guard)."""
    state, home = ledger
    for bad in ("not-a-uuid", B, None, 7, "AAAA"):  # B is the predecessor of its own record: a self-link
        write_link(state, home, B, C, successor=bad)
        assert succ.successor_of(B, state, home) is None, bad


def test_recent_lineage_is_bounded_but_lineage_is_whole(ledger):
    state, home = ledger
    ids = [f"{i:08x}-0000-4000-8000-000000000000" for i in range(1, 31)]
    for pred, nxt in zip(ids, ids[1:], strict=False):
        write_link(state, home, pred, nxt)
    head = ids[-1]
    assert len(succ.lineage(head, state, home)) == 30
    recent = succ.recent_lineage(head, state, home)
    assert recent == [head, *reversed(ids[-1 - succ.RECENT_PREDECESSORS:-1])]  # nearest first, bounded
    assert len(recent) == succ.RECENT_PREDECESSORS + 1
    assert succ.effective_lead(ids[0], state, home) == head  # no hop cap on the forward walk


def test_a_fifo_or_nested_json_record_never_hangs_or_raises(ledger):
    state, home = ledger
    write_link(state, home, A, B)
    state.joinpath(f"handoff-{B}.json").write_text("[" * 200000)  # RecursionError in a naive json.loads
    assert succ.effective_lead(A, state, home) == B
    (state / f"handoff-{B}.json").unlink()
    os.mkfifo(state / f"handoff-{B}.json")
    assert succ.effective_lead(A, state, home) == B  # O_NONBLOCK: a FIFO is neither opened blocking nor followed


def test_corrupt_oversized_symlinked_and_misnamed_records_are_no_link(ledger, tmp_path):
    state, home = ledger
    write_link(state, home, A, B)
    (state / f"handoff-{B}.json").write_text("{not json")
    assert succ.effective_lead(A, state, home) == B
    (state / f"handoff-{B}.json").write_text(json.dumps({"pad": "x" * (succ.MAX_RECORD_BYTES + 1)}))
    assert succ.effective_lead(A, state, home) == B
    (state / f"handoff-{B}.json").unlink()
    real = tmp_path / "elsewhere.json"
    write_link(tmp_path, home, B, C)
    (tmp_path / f"handoff-{B}.json").rename(real)
    os.symlink(real, state / f"handoff-{B}.json")
    assert succ.effective_lead(A, state, home) == B and succ.predecessors(C, state, home) == set()
    (state / "handoff-notauuid.json").write_text("{}")  # a stray name is skipped, not an error
    assert succ.predecessors(B, state, home) == {A}
    assert succ.successor_of("not-a-uuid", state, home) is None


def test_record_for_a_different_daemon_home_is_ignored(ledger, tmp_path):
    state, home = ledger
    write_link(state, tmp_path / "other-home", A, B)
    assert succ.effective_lead(A, state, home) == A and succ.predecessors(B, state, home) == set()


def test_cycle_raises_and_never_loops(ledger):
    state, home = ledger
    write_link(state, home, A, B)
    write_link(state, home, B, C)
    write_link(state, home, C, A)
    with pytest.raises(succ.SuccessionError):
        succ.chain(A, state, home)
    with pytest.raises(succ.SuccessionError):  # the backward walk terminates too, and resolves nothing
        succ.predecessors(A, state, home)
    with pytest.raises(succ.SuccessionError):
        succ.lineage(B, state, home)


def test_defaults_come_from_the_environment(tmp_path, monkeypatch):
    state, home = tmp_path / "s", tmp_path / "h"
    chain3(state, home)
    monkeypatch.setenv("ADE_SELF_SESSION_STATE", str(state))
    monkeypatch.setenv("PASEO_HOME", str(home))
    assert succ.effective_lead(A) == D and succ.lineage(D) == {A, B, C, D}


def test_a_group_writable_record_and_a_relative_home_are_no_link(ledger):
    state, home = ledger
    write_link(state, home, A, B)
    assert succ.successor_of(A, state, home) == B
    os.chmod(state / f"handoff-{A}.json", 0o664)  # planted-record defence: group/world-writable files never count
    assert succ.successor_of(A, state, home) is None
    write_link(state, home, C, D, home=".")
    assert succ.successor_of(C, state, home) is None
    write_link(state, home, B, C, home=None)  # a missing/non-string home was read as the literal "None" path
    assert succ.successor_of(B, state, home) is None


def test_a_record_owned_by_someone_else_is_no_link(ledger, monkeypatch):
    state, home = ledger
    write_link(state, home, A, B)
    assert succ.successor_of(A, state, home) == B
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(state / f"handoff-{A}.json").st_uid + 1)
    assert succ.successor_of(A, state, home) is None


# ---- Hardening tests: I/O, JSON, env/Unicode/StrSub, exact types, registered-host guards ------------------------------------

class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _DictSub(dict):
    pass


class _PathSub(type(Path())):
    pass


def _j(*parts: str) -> str:
    return "".join(parts)


def test_symlinked_or_writable_state_dir_is_rejected(ledger, tmp_path):
    state, home = ledger
    real_state = tmp_path / "real-state"
    write_link(real_state, home, A, B)
    os.symlink(real_state, state)
    assert succ.successor_of(A, state, home) is None
    assert succ.predecessors(B, state, home) == set()
    assert succ.acknowledged_predecessors(B, state, home) == []

    state.unlink()
    write_link(state, home, A, B)
    os.chmod(state, 0o775)
    assert succ.successor_of(A, state, home) is None
    assert succ.predecessors(B, state, home) == set()
    assert succ.acknowledged_predecessors(B, state, home) == []
    os.chmod(state, 0o755)
    assert succ.successor_of(A, state, home) == B


def test_strict_json_rejects_nonfinite_duplicates_depth_and_bad_utf8(ledger):
    state, home = ledger
    state.mkdir(parents=True, exist_ok=True)
    rec_path = state / f"handoff-{A}.json"
    base = {
        "schema_version": 1,
        "kind": "handoff",
        "predecessor": A,
        "successor": B,
        "home": str(home.resolve()),
        "status": "archived",
        "ack": {"agent_id": B},
    }
    bad_payloads = [
        b"",
        b"\xff\xfe",
        json.dumps(base).replace('"archived"', '"archived", "extra": NaN').encode("utf-8"),
        json.dumps(base).replace('"archived"', '"archived", "extra": Infinity').encode("utf-8"),
        json.dumps(base).replace('"archived"', '"archived", "extra": -Infinity').encode("utf-8"),
        json.dumps(base).replace('"archived"', '"archived", "extra": 1e500').encode("utf-8"),
        json.dumps(base).replace('"status": "archived"', '"status": "failed", "status": "archived"').encode("utf-8"),
        b'{"a":' * 40 + b"1" + b"}" * 40,
    ]
    for raw in bad_payloads:
        rec_path.write_bytes(raw)
        assert succ._read_record(rec_path) is None
        assert succ.successor_of(A, state, home) is None


def test_json_preparse_rejects_before_loads(monkeypatch):
    real_loads = json.loads
    calls = [0]

    def spy_loads(*args, **kwargs):
        calls[0] += 1
        return real_loads(*args, **kwargs)

    monkeypatch.setattr(json, "loads", spy_loads)
    rejected_at_zero = [
        b"",
        b"\xff\xfe",
        b'["not", "an", "object"]',
        b'{"a":' * 65 + b"1" + b"}" * 65,
        b"[" * 129 + b"1" + b"]" * 129,
        _j('{"n": ', "1e", "309}").encode("utf-8"),
        _j('{"n": ', "-1e", "309}").encode("utf-8"),
        _j('{"n": ', "1" * 4301, "}").encode("utf-8"),
        _j('{"n": ', "NaN", "}").encode("utf-8"),
        _j('{"n": ', "Infinity", "}").encode("utf-8"),
        _j('{"n": ', "-Infinity", "}").encode("utf-8"),
        _j('{"s": "\\u', "D800", '"}').encode("utf-8"),
        _j('{"s": "\\u', "dfff", '"}').encode("utf-8"),
        _j('{"s": "\\u', "D83D", "\\u", 'DE00"}').encode("utf-8"),
        _j('{"\\u', "D800", '": 1}').encode("utf-8"),
        b'{"a": 1} trailing',
        b'{"a": 1}{}',
        b'{"a": 1,}',
        b'{"s": "\\x41"}',
        b'{"s": "a\x00b"}',
        b'{"n": 01}',
    ]
    for raw in rejected_at_zero:
        calls[0] = 0
        assert succ._parse_record_bytes(raw) is None, raw[:40]
        assert calls[0] == 0, raw[:40]

    calls[0] = 0
    assert succ._parse_record_bytes(b'{"a": 1, "a": 2}') is None
    assert calls[0] == 1

    calls[0] = 0
    valid = succ._parse_record_bytes(b'{"a": 1, "b": [true, false, null, -0, 1.5e-3, "\\u0041"]}\n')
    assert valid == {"a": 1, "b": [True, False, None, 0, 1.5e-3, "A"]}
    assert calls[0] == 1


def test_env_path_validation_rejects_bad_unicode_strsub_and_relative(tmp_path):
    bad_chars = ["\x00", "\n", "\r", "\t", "\x85", "\u2028", "\u2029", "\u202e", "\ufeff", "\u200b", "\ud800"]
    for ch in bad_chars:
        with pytest.raises(ValueError):
            succ.default_state_dir({"ADE_SELF_SESSION_STATE": str(tmp_path) + ch})
        with pytest.raises(ValueError):
            succ.default_home({"PASEO_HOME": str(tmp_path) + ch})
        with pytest.raises(ValueError):
            succ.default_state_dir({"HOME": str(tmp_path) + ch})
        with pytest.raises(ValueError):
            succ.default_home({"HOME": str(tmp_path) + ch})
    for bad in (_StrSub(str(tmp_path)), "relative/path", 123, "x" * 5000):
        with pytest.raises(ValueError):
            succ.default_state_dir({"ADE_SELF_SESSION_STATE": bad})
        with pytest.raises(ValueError):
            succ.default_home({"PASEO_HOME": bad})
    with pytest.raises(ValueError):
        succ.default_state_dir({"HOME": _StrSub(str(tmp_path))})
    with pytest.raises(ValueError):
        succ.default_home({"HOME": ""})
    with pytest.raises(ValueError):
        succ.default_state_dir("not-a-mapping")


def test_exact_type_checks_and_unicode_guards_on_records_and_args(ledger):
    state, home = ledger
    write_link(state, home, A, B)
    assert succ.successor_of(_StrSub(A), state, home) is None
    assert succ.successor_of(A, _PathSub(str(state)), home) is None
    assert succ.successor_of(A, state, _PathSub(str(home))) is None
    assert succ.successor_of(A, state, home, statuses=("archived", _StrSub("other"))) is None
    assert succ.acknowledged_predecessors(_StrSub(B), state, home) == []
    assert succ.predecessors_by_distance(_StrSub(B), state, home) == []

    with pytest.raises(succ.SuccessionError):
        succ.chain(_StrSub(A), state, home)
    with pytest.raises(succ.SuccessionError):
        succ.effective_lead(_StrSub(A), state, home)
    with pytest.raises(ValueError):
        succ.recent_lineage(B, state, home, limit=True)
    with pytest.raises(ValueError):
        succ.recent_lineage(B, state, home, limit=_IntSub(2))
    with pytest.raises(ValueError):
        succ.recent_lineage(B, state, home, limit=-1)

    good = {
        "schema_version": 1,
        "kind": "handoff",
        "predecessor": A,
        "successor": B,
        "home": str(home.resolve()),
        "status": "archived",
        "ack": {"agent_id": B},
    }
    assert succ._link(good, A, home) == B
    assert succ._link(_DictSub(good), A, home) is None
    for field, value in (
        ("schema_version", True),
        ("schema_version", 2),
        ("schema_version", "1"),
        ("kind", _StrSub("handoff")),
        ("predecessor", _StrSub(A)),
        ("successor", _StrSub(B)),
        ("status", _StrSub("archived")),
        ("home", _StrSub(str(home.resolve()))),
        ("home", str(home.resolve()) + "\u202e"),
        ("home", str(home.resolve()) + "\ud800"),
        ("ack", _DictSub({"agent_id": B})),
        ("ack", {"agent_id": _StrSub(B)}),
    ):
        bad = dict(good)
        bad[field] = value
        assert succ._link(bad, A, home) is None, (field, value)


def test_ack_is_fresh_strict_timestamp_and_types():
    from datetime import datetime, timezone
    now_stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rec = {"status": "acknowledged", "acknowledged_at": now_stamp, "native_error": None}
    assert succ._ack_is_fresh(rec) is True
    assert succ._ack_is_fresh({**rec, "acknowledged_at": _StrSub(now_stamp)}) is False
    assert succ._ack_is_fresh({**rec, "acknowledged_at": "2026-1-1T0:0:0Z"}) is False
    assert succ._ack_is_fresh({**rec, "status": _StrSub("acknowledged")}) is False
    assert succ._ack_is_fresh({**rec, "status": "archive-unknown"}) is False
    assert succ._ack_is_fresh({**rec, "status": "archive-unknown", "native_error": {"code": "AGENT_RUNNING"}}) is True
    assert succ._ack_is_fresh({**rec, "status": "archive-unknown", "native_error": {"code": _StrSub("AGENT_RUNNING")}}) is False
    assert succ._ack_is_fresh({**rec, "status": "archive-unknown", "native_error": _DictSub({"code": "AGENT_RUNNING"})}) is False


def test_registered_successor_exact_types_and_invalid_rows():
    class _FakeFleet:
        def inspect(self, ident, server=None):
            return {"Id": ident, "ServerId": server, "Archived": False, "Labels": {"ade.predecessor": A, "ade.chain": A}}

        def agents(self, include_archived=True):
            return "not-a-list"

    assert succ._label_dict(_DictSub({"a": "b"})) == {}
    with pytest.raises(succ.SuccessionError):
        succ._registered_successor("bad", _FakeFleet())
    with pytest.raises(succ.SuccessionError):
        succ._registered_successor({"Id": _StrSub(A), "ServerId": "s1", "Labels": {}}, _FakeFleet())
    with pytest.raises(succ.SuccessionError):
        succ._registered_successor({"Id": A, "ServerId": "s1", "Archived": True, "Labels": {}}, _FakeFleet())
    # _StrSub("true") is not treated as retired, so Archived=False returns None (no redirect).
    assert succ._registered_successor(
        {"Id": A, "ServerId": "s1", "Archived": False, "Labels": {"ade.retired": _StrSub("true"), "ade.retired_to": B}},
        _FakeFleet(),
    ) is None
    assert succ._registered_successor(
        {"Id": A, "ServerId": "s1", "Archived": False, "Labels": {"ade.retired": "1", "ade.retired_to": B}},
        _FakeFleet(),
    )["Id"] == B


def test_sanitizer_secret_probes_46_plus():
    tok_gh = _j("gh", "p_", "AbCdEfGhIjKlMnOpQrStUvWx12")
    tok_pat = _j("github", "_pat_", "1234567890AbCdEfGhIjKlMnOp")
    tok_sk = _j("sk-", "ant-", "AbCdEfGhIjKlMnOpQrStUvWx12")
    tok_oai = _j("sk-", "proj-", "AbCdEfGhIjKlMnOpQrStUvWx12")
    tok_aws = _j("AK", "IA", "IOSFODNN7EXAMPLE")
    tok_aws2 = _j("AS", "IA", "IOSFODNN7EXAMPLE")
    tok_gcp = _j("AI", "za", "SyA1234567890abcdefghijklmno")
    tok_slack = _j("xo", "xb-", "1234567890-abcdef123456")
    tok_xapp = _j("xa", "pp-", "1-A0123456789-abcdef123456")
    tok_stripe = _j("sk_", "live_", "1234567890AbCdEfGhIjKl")
    tok_whsec = _j("wh", "sec_", "1234567890AbCdEfGhIjKl")
    tok_sg = _j("SG.", "1234567890abcdef.", "fedcba0987654321zyxw")
    tok_npm = _j("np", "m_", "1234567890AbCdEfGhIjKlMn")
    tok_pypi = _j("py", "pi-", "1234567890AbCdEfGhIjKlMn")
    tok_hf = _j("h", "f_", "1234567890AbCdEfGhIjKlMn")
    tok_gl = _j("gl", "pat-", "1234567890AbCdEfGh")
    tok_do = _j("do", "p_v1_", "a" * 32)
    tok_lin = _j("lin_", "ap", "i_", "12345", "67890", "AbCdEf", "GhIjKl")
    tok_sbp = _j("sb", "p_", "1234567890AbCdEfGhIjKl")
    tok_jwt = _j("ey", "JhbGciOiJIUzI1NiJ9", ".", "ey", "JzdWIiOiIxMjM0NTY3ODkwIn0", ".", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
    tok_der = _j("MI", "IE", "owIBAAKCAQEA", "A" * 32, "==")
    pem_blk = _j("-----BEGIN RSA PRI", "VATE ", "KE", "Y----- ", "ABC", "DEF", "123", "456 ", "-----END RSA PRI", "VATE ", "KE", "Y-----")
    pem_unterm = _j("-----BEGIN OPENSSH PRI", "VATE ", "KEY----- ", "TRUNCATEDSECRET999")
    hook_url = _j("https://", "hooks.", "slack.com", "/services/", "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX")

    probes = [
        # URI creds (incl. slash_only_pw, q_next_pct1/2, bare_q_next_enc, at_slash_bare, [REDACTED]://, =//)
        ("uri_basic", _j("https://", "alice", ":", "s3cr3t!", "@", "example.test/path"), "s3cr3t!"),
        ("uri_empty_user", _j("https://", ":", "s3cr3t!", "@", "example.test/path"), "s3cr3t!"),
        ("uri_empty_pw", _j("https://", "alice_tok", ":", "@", "example.test/path"), "alice_tok"),
        ("uri_token_user", _j("https://", "tok_only_99", "@", "example.test/path"), "tok_only_99"),
        ("uri_slash_only_pw", _j("https://", "user", ":", "/", "@", "example.test/path"), "user:/"),
        ("uri_double_slash_pw", _j("https://", "user", ":", "//", "@", "example.test/path"), "user://"),
        ("uri_pw_with_slash", _j("https://", "user", ":", "pa/ss", "@", "example.test/path"), "pa/ss"),
        ("uri_pw_with_at", _j("https://", "user", ":", "p@ss", "@", "example.test/path"), "p@ss"),
        ("uri_digits_pw", _j("https://", "user", ":", "98765", "@", "example.test/path"), "98765"),
        ("uri_at_slash_bare", _j("https://", "user", ":", "s3cr3t", "@/"), "s3cr3t"),
        ("uri_rel_at_slash_bare", _j("//", "user", ":", "s3cr3t", "@/"), "s3cr3t"),
        ("uri_rel_creds", _j("//", "user", ":", "s3cr3t", "@", "example.test/path"), "s3cr3t"),
        ("uri_rel_slash_only_pw", _j("//", "user", ":", "/", "@", "example.test/path"), "user:/"),
        ("uri_redacted_scheme", _j("[REDACTED]", "://", "user", ":", "s3cr3t", "@", "example.test/path"), "s3cr3t"),
        ("uri_redacted_user", _j("https://", "[REDACTED]", ":", "s3cr3t", "@", "example.test/path"), "s3cr3t"),
        ("q_next_pct1", _j("https://example.test/?next=https%3A%2F%2F", "usr", "%3A", "s3cr3t", "%40", "h%2Fp"), "s3cr3t"),
        ("q_next_pct2", _j("https://example.test/?next=https%253A%252F%252F", "usr", "%253A", "s3cr3t", "%2540", "h%252Fp"), "s3cr3t"),
        ("q_next_pct1_slash_pw", _j("https://example.test/?next=https%3A%2F%2F", "usr", "%3A%2F", "%40", "h%2Fp"), "usr%3A%2F"),
        ("bare_q_next_enc", _j("next=", "usr", "%3A", "s3cr3t", "%40", "h"), "s3cr3t"),
        ("bare_q_next_enc2", _j("next=", "usr", "%253A", "s3cr3t", "%2540", "h"), "s3cr3t"),
        ("q_eq_slash_slash_uri", _j("https://example.test/?next=//", "usr", ":", "s3cr3t", "@", "h/p"), "s3cr3t"),
        ("q_eq_slash_slash_tok", _j("https://example.test/?tok", "en=//", "s3cr3t", "&ok=1"), "s3cr3t"),
        ("bare_tok_slash_slash", _j("tok", "en=//", "s3cr3t"), "s3cr3t"),
        ("q_pct5f", _j("https://example.test/?access%5F", "tok", "en=", "s3cr3t"), "s3cr3t"),
        ("q_pct255f", _j("https://example.test/?access%255F", "tok", "en=", "s3cr3t"), "s3cr3t"),
        ("q_pct2d", _j("https://example.test/?api%2D", "key=", "s3cr3t"), "s3cr3t"),
        ("matrix_jsess", _j("https://example.test/app;jsession", "id=", "ABC123DEF", "?ok=1"), "ABC123DEF"),
        ("matrix_jsess_semi", _j("https://example.test/app;JSESSION", "ID=", "ABC123DEF", ";v=1"), "ABC123DEF"),
        ("matrix_jsess_pct", _j("https://example.test/app%3Bjsession", "id%3D", "ABC123DEF", "%3Fv=1"), "ABC123DEF"),
        ("bare_q_acc_pct", _j("access%5F", "tok", "en=", "s3cr3t"), "s3cr3t"),
        ("bare_q_acc_pct2", _j("access%255F", "tok", "en%253D", "s3cr3t"), "s3cr3t"),
        # Auth headers, JSON-quoted, backslash-escaped, [REDACTED] smuggling
        ("auth_bearer", _j("Authorization: ", "Bearer ", "tok_abc_123"), "tok_abc_123"),
        ("auth_proxy_basic", _j("Proxy-Authorization: ", "Basic ", "dXNlcjpwYXNz"), "dXNlcjpwYXNz"),
        ("auth_digest", _j("Authorization: ", "Digest ", 'username="u1", realm="r1", response="deadbeef"'), "deadbeef"),
        ("auth_hawk", _j("Authorization: ", "Hawk ", 'id="abc", mac="', "secret_mac_123", '"'), "secret_mac_123"),
        ("pauth_hawk", _j("Proxy-Authorization: ", "Hawk ", 'id="abc", mac="', "secret_mac_123", '"'), "secret_mac_123"),
        ("auth_hawk_json", _j('{"Authorization": "', "Hawk ", 'id=\\"abc\\", mac=\\"', "secret_mac_123", '\\""}'), "secret_mac_123"),
        ("auth_sigv4", _j("Authorization: ", "AWS4-HMAC-SHA256 ", "Cred", "ential=abc/20261221/us-east-1/s3/", "aws4", "_request, ", "Sign", "ature=", "cafebabe"), "cafebabe"),
        ("auth_quoted", _j('{"Authorization": "Bearer ', 'tok_q_123', '", "ok": true}'), "tok_q_123"),
        ("auth_proxy_quoted", _j('{"Proxy-Authorization": "Basic ', 'dXNlcjpwYXNz', '"}'), "dXNlcjpwYXNz"),
        ("auth_json_esc", _j('\\"Authorization\\": \\"Bearer ', 'tok_esc_123', '\\"'), "tok_esc_123"),
        ("auth_json_esc_proxy", _j('{\\"Proxy-Authorization\\": \\"raw_esc_99\\"}'), "raw_esc_99"),
        ("auth_bearer_quoted_val", _j("Authorization: ", "Bearer ", '"', "tok_q_val_123", '"'), "tok_q_val_123"),
        ("auth_redacted_smug_bearer", _j("Authorization: Bearer [REDACTED] ", "smuggled_tok_1"), "smuggled_tok_1"),
        ("auth_redacted_smug_bare", _j("Authorization: [REDACTED] ", "smuggled_tok_2"), "smuggled_tok_2"),
        ("auth_redacted_smug_dbl", _j("Authorization: Bearer [REDACTED] [REDACTED] ", "smuggled_tok_3"), "smuggled_tok_3"),
        ("red_smug_auth_quote", _j('Authorization: "[REDACTED]" ', "smuggled_tok_4"), "smuggled_tok_4"),
        ("red_smug_auth_squote", _j("Authorization: '[REDACTED]' ", "smuggled_tok_5"), "smuggled_tok_5"),
        ("red_smug_auth_esc_q", _j('Authorization: \\"[REDACTED]\\" ', "smuggled_tok_6"), "smuggled_tok_6"),
        ("red_smug_bearer_q", _j('Authorization: Bearer "[REDACTED]" ', "smuggled_tok_7"), "smuggled_tok_7"),
        ("red_smug_bearer_esc_q", _j('Authorization: Bearer \\"[REDACTED]\\" ', "smuggled_tok_8"), "smuggled_tok_8"),
        ("red_smug_auth_b_q", _j('Authorization: "Bearer [REDACTED]" ', "smuggled_tok_9"), "smuggled_tok_9"),
        ("red_smug_pauth_q", _j('Proxy-Authorization: "[REDACTED]" ', "smuggled_tok_10"), "smuggled_tok_10"),
        ("red_smug_hawk_q", _j('Authorization: "Hawk [REDACTED]" mac="', "secret_mac_456", '"'), "secret_mac_456"),
        ("auth_esc_newline", _j("Authorization: Bearer ", "tok_nl_1", r"\n", "Host: example.test"), "tok_nl_1"),
        ("standalone_bearer", _j("Bearer ", "eyJabc123456"), "eyJabc123456"),
        ("standalone_basic", _j("Basic ", "dXNlcjpwYXNz"), "dXNlcjpwYXNz"),
        # KV secrets & headers
        ("kv_pw", _j("pass", "word", "=", "myS3cr3t"), "myS3cr3t"),
        ("kv_api_key", _j("api_key", "=", "key_123456"), "key_123456"),
        ("kv_cli", _j("--api-key ", "cli_secret_9"), "cli_secret_9"),
        ("hdr_x_api_key", _j("X-Api-Key: ", "xkey_777"), "xkey_777"),
        ("hdr_amz_sig", _j("X-Amz-", "Sign", "ature=", "deadbeef99"), "deadbeef99"),
        # PEM and API keys
        ("pem_rsa", pem_blk, "ABCDEF123456"),
        ("pem_unterm", pem_unterm, "TRUNCATEDSECRET999"),
        ("slack_hook", hook_url, "XXXXXXXXXXXXXXXXXXXX"),
        ("tok_gh", tok_gh, tok_gh),
        ("tok_pat", tok_pat, tok_pat),
        ("tok_sk", tok_sk, tok_sk),
        ("tok_oai", tok_oai, tok_oai),
        ("tok_aws", tok_aws, tok_aws),
        ("tok_aws2", tok_aws2, tok_aws2),
        ("tok_gcp", tok_gcp, tok_gcp),
        ("tok_slack", tok_slack, tok_slack),
        ("tok_xapp", tok_xapp, tok_xapp),
        ("tok_stripe", tok_stripe, tok_stripe),
        ("tok_whsec", tok_whsec, tok_whsec),
        ("tok_sg", tok_sg, tok_sg),
        ("tok_npm", tok_npm, tok_npm),
        ("tok_pypi", tok_pypi, tok_pypi),
        ("tok_hf", tok_hf, tok_hf),
        ("tok_gl", tok_gl, tok_gl),
        ("tok_do", tok_do, tok_do),
        ("tok_lin", tok_lin, tok_lin),
        ("tok_sbp", tok_sbp, tok_sbp),
        ("tok_jwt", tok_jwt, tok_jwt),
        ("tok_der", tok_der, tok_der),
    ]
    assert len(probes) >= 46
    for label, raw, leaked in probes:
        once = succ.sanitize_diagnostic(raw)
        twice = succ.sanitize_diagnostic(once)
        assert leaked not in once, (label, once)
        assert "[REDACTED]" in once, (label, once)
        assert "]]" not in once, (label, once)
        assert twice == once, (label, once, twice)

    # Check escaped newline preserved host header, no ]] doubling on already redacted values
    esc_out = succ.sanitize_diagnostic(_j("Authorization: Bearer ", "tok_nl_1", r"\n", "Host: example.test"))
    assert "Host: example.test" in esc_out
    kv_after_red = succ.sanitize_diagnostic(_j("Authorization: Bearer [REDACTED] ", "tok", "en=", "SECRET999"))
    assert kv_after_red == _j("Authorization: Bearer [REDACTED] ", "tok", "en=[REDACTED]")
    assert succ.sanitize_diagnostic(kv_after_red) == kv_after_red
    for already in (
        "Authorization: Bearer [REDACTED]",
        "Authorization: [REDACTED]",
        'Authorization: "[REDACTED]"',
        'Authorization: "Bearer [REDACTED]"',
        'Authorization: Bearer "[REDACTED]"',
        '{"Authorization": "[REDACTED]", "ok": true}',
        '{"Authorization": "Hawk [REDACTED]", "ok": true}',
        'Authorization: "[REDACTED]" Host: example.test',
        'Authorization: "[REDACTED]" foo=bar',
        "[REDACTED]://[REDACTED]@example.test/p",
        "token=[REDACTED]",
    ):
        assert succ.sanitize_diagnostic(already) == already


def test_sanitizer_ansi_control_bidi_and_line_sep_22_plus():
    import unicodedata

    seqs = [
        ("sgr", "\x1b[31mhi\x1b[0m"),
        ("sgr_multi", "\x1b[1;38;5;196mhi"),
        ("cursor", "\x1b[2J\x1b[Hhi"),
        ("priv_csi", "\x1b[?25lhi"),
        ("c1_csi", "\x9b31mhi"),
        ("unterm_csi", "ok\x1b[31;1"),
        ("unterm_c1_csi", "ok\x9b31;1"),
        ("osc_bel", "\x1b]0;spoof\x07ok"),
        ("osc_st", "\x1b]8;;https://evil.test\x1b\\ok\x1b]8;;\x1b\\"),
        ("osc_c1_st", "\x1b]0;spoof\x9cok"),
        ("unterm_osc", "ok\x1b]0;spoof"),
        ("unterm_c1_osc", "ok\x9d0;spoof"),
        ("dcs_st", "\x1bP1$r\x1b\\ok"),
        ("unterm_dcs", "ok\x1bPpayload"),
        ("unterm_c1_dcs", "ok\x90payload"),
        ("unterm_sos", "ok\x1bXsos"),
        ("unterm_pm", "ok\x1b^pm"),
        ("unterm_apc", "ok\x1b_apc"),
        ("c1_sos_pm_apc", "ok\x98s\x1b\\\x9ep\x1b\\\x9fa"),
        ("charset_esc", "\x1b(B\x1bMok\x1b"),
        ("c0_c1_ctrl", "a\x00\x07\x08\x0b\x0c\r\n\t\x1f\x7f\x85b"),
        ("bidi_and_seps", "a\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\ufeff\u2028\u2029\ud800\udfff\U000e0001b"),
    ]
    assert len(seqs) >= 22
    for label, raw in seqs:
        once = succ.sanitize_diagnostic(raw)
        twice = succ.sanitize_diagnostic(once)
        assert "\x1b" not in once, (label, repr(once))
        assert "spoof" not in once and "payload" not in once, (label, repr(once))
        assert all(unicodedata.category(c) not in {"Cc", "Cf", "Cs", "Zl", "Zp"} for c in once), (label, repr(once))
        assert twice == once, (label, repr(once), repr(twice))


def test_sanitizer_benign_preservation_probes():
    benign = [
        "alice@example.com",
        "org/pkg@1.2.3",
        "//example.test:8080/@alice/repo",
        "https://example.test:8080/@alice/repo",
        "file:///etc/hosts",
        "mailto:alice@example.com",
        "git@github.com:org/repo",
        "email:alice@example.com",
        "https://example.test/api/v1/status?ok=1",
        "Bearer token expired",
        "Basic auth failed",
    ]
    assert len(benign) >= 7
    for s in benign:
        assert succ.sanitize_diagnostic(s) == s, s


def test_sanitizer_adversarial_linear_time_18_inputs():
    import time as _time

    inputs = [
        "a" * 65536,
        "/" * 65536,
        "//" * 32768,
        _j("https://", "u", ":", "p", "@", "h/") * 4500,
        "https://u:" + "a" * 65536,
        "https://u:" + "/" * 65536,
        "https://a:b//" * 5000,
        "%" * 65536,
        "%25" * 22000,
        "%253A%252F%2540" * 4400,
        "\x1b[" + "1;" * 32000,
        "\x1b]0;" + "x" * 65536,
        "\x1bP" + "x" * 65536,
        "\x1b]" * 32768,
        "Authorization: Bearer " * 3000,
        "Authorization: Bearer [REDACTED] " * 2000,
        _j("tok", "en=", "x" * 65536),
        _j("-----BEGIN PRI", "VATE ", "KEY-----", "A" * 65536),
    ]
    assert len(inputs) == 18
    for idx, payload in enumerate(inputs):
        t0 = _time.perf_counter()
        out = succ.sanitize_diagnostic(payload)
        dt = _time.perf_counter() - t0
        assert dt < 0.1, (idx, dt)
        assert succ.sanitize_diagnostic(out) == out, idx


def test_sanitizer_repeated_kv_and_auth_linear_time():
    import time as _time

    tight_inputs = [
        ("tok_5000", _j("tok", "en=") * 5000),
        ("tok_8500", _j("tok", "en=") * 8500),
        ("tok_q_8500", _j("tok", 'en="') * 8500),
        ("tok_eq_6500", _j("tok", 'en=""') * 6500),
        ("jsess_5000", _j("jsession", "id=") * 5000),
        ("sig_col_13000", "sig:" * 13000),
        ("cli_tok_6500", _j("--", "tok", "en ") * 6500),
        ("auth_bearer_3000", _j("Authorization: ", "Bearer ") * 3000),
        ("auth_red_2500", _j("Authorization: ", "Bearer [REDACTED] x ") * 2500),
        ("auth_50k_bs", _j("Authorization: ", "Bearer ", "\\" * 50000, '"')),
        ("tok_50k_brack", _j("tok", "en=", "[" * 50000)),
        ("pct5f_50k", "%5f" * 17000),
    ]
    for label, payload in tight_inputs:
        t0 = _time.perf_counter()
        out = succ.sanitize_diagnostic(payload)
        dt = _time.perf_counter() - t0
        assert dt < 0.05, (label, dt)
        assert succ.sanitize_diagnostic(out) == out, label
