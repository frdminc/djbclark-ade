"""Tests for Phase 0 item-24 signing core (bin/ade_sign.py, lib/ade-sign/, bin/ade-sign-*)."""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = REPO_ROOT / "bin"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "item24"
SCHEMAS_DIR = REPO_ROOT / "config" / "schemas"

sys.path.insert(0, str(BIN_DIR))
import ade_sign  # noqa: E402


def _make_private_env(tmp_path: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    state = _private_dir(tmp_path)
    env = os.environ.copy()
    env["ADE_SIGN_KEYS_TOML"] = str(state / "sign-keys.toml")
    env["ADE_SIGN_SESSION_KEYS_DB"] = str(state / "session-keys.sqlite")
    env["ADE_SIGN_REPLAY_DB"] = str(state / "replay.sqlite")
    env["ADE_SIGN_AUDIT_LOG"] = str(state / "verify.jsonl")
    if extra:
        env.update(extra)
    return env


def _private_dir(tmp_path: Path, name: str = "state") -> Path:
    d = tmp_path / name
    d.mkdir(mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def test_jcs_vectors_python_and_node_parity_and_utf8_bom() -> None:
    vectors = json.loads((FIXTURES_DIR / "canonical-jcs-vectors.json").read_text(encoding="utf-8"))
    for case in vectors["valid"]:
        py_val = ade_sign.parse_strict_json(case["raw"])
        py_canon = ade_sign.canonicalize_jcs(py_val)
        assert py_canon == case["canonical"], case["name"]

        node_res = ade_sign._run_node_core("canonicalize", case["raw"])
        assert node_res["canonical"] == case["canonical"], case["name"]
        assert node_res["digest"] == ade_sign.sha256_digest(py_canon), case["name"]

    for case in vectors["invalid"]:
        with pytest.raises(ade_sign.SignError):
            ade_sign.parse_strict_json(case["raw"])
        with pytest.raises(ade_sign.SignError):
            ade_sign._run_node_core("canonicalize", case["raw"])

    for bad_bytes in (b"\xff\xfe", b"\xef\xbb\xbf{}"):
        with pytest.raises(ade_sign.SignError):
            ade_sign.decode_strict_utf8(bad_bytes)
        r = subprocess.run(
            [ade_sign.resolve_trusted_node(), str(ade_sign.SIGN_CLI_JS), "canonicalize"],
            input=bad_bytes,
            capture_output=True,
        )
        assert r.returncode == 1
        assert json.loads(r.stdout.decode("utf-8"))["ok"] is False


def test_schemas_canonical_signature_regex_and_golden_fixtures() -> None:
    msg_schema = json.loads((SCHEMAS_DIR / "signed-agent-message.v1.schema.json").read_text(encoding="utf-8"))
    appr_schema = json.loads((SCHEMAS_DIR / "operator-approval.v1.schema.json").read_text(encoding="utf-8"))
    expected_sig_pattern = "^[A-Za-z0-9+/]{85}[AQgw]==$"

    for schema in (msg_schema, appr_schema):
        sig_prop = schema["properties"]["sig"]
        assert sig_prop["minLength"] == 88
        assert sig_prop["maxLength"] == 88
        assert sig_prop["pattern"] == expected_sig_pattern

        # Validate schema constraints directly (minLength + maxLength + search-based regex)
        sig_rx = re.compile(sig_prop["pattern"])

        def _schema_accepts(
            val: str,
            min_len: int = sig_prop["minLength"],
            max_len: int = sig_prop["maxLength"],
            rx: re.Pattern[str] = sig_rx,
        ) -> bool:
            return min_len <= len(val) <= max_len and rx.search(val) is not None

        assert _schema_accepts("A" * 85 + "A==")
        assert _schema_accepts("A" * 85 + "Q==")
        assert _schema_accepts("A" * 85 + "g==")
        assert _schema_accepts("A" * 85 + "w==")
        assert not _schema_accepts("A" * 85 + "B==")  # non-zero padding bits rejected
        assert not _schema_accepts("A" * 85 + "A==\n")  # trailing LF rejected even by search()!

    msg_fix = ade_sign.parse_strict_json((FIXTURES_DIR / "unsigned-message.v1.json").read_text(encoding="utf-8"))
    assert msg_fix["type"] == "ade-agent-message" and msg_fix["v"] == 1 and "sig" not in msg_fix
    appr_fix = ade_sign.parse_strict_json((FIXTURES_DIR / "unsigned-approval.v1.json").read_text(encoding="utf-8"))
    assert appr_fix["unsigned_assertion"]["type"] == "ade-operator-approval" and "action_type" in appr_fix["action_request"]
    assert appr_fix["unsigned_assertion"]["action_digest"] == ade_sign.sha256_digest(
        ade_sign.canonicalize_jcs(appr_fix["action_request"])
    )


def test_message_verify_endpoint_binding_all_failure_classes_and_no_leaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1796565600
    state = _private_dir(tmp_path)
    static_path = state / "sign-keys.toml"
    session_db = state / "session-keys.sqlite"
    replay_db = state / "replay.sqlite"
    audit_log = state / "verify.jsonl"

    kp = ade_sign.generate_keypair()
    ade_sign.add_key(
        key_id="cloud-sess-1",
        owner_type="agent",
        owner_id="cloud:cursor:sess-1",
        provenance="cloud",
        public_key=kp["public_key_pem"],
        expires=ade_sign.format_utc(now + 86400),
        store="session",
        static_path=static_path,
        session_db=session_db,
        now_epoch=now,
    )
    monkeypatch.setenv("ADE_SIGN_PRIVATE_KEY_PEM", kp["private_key_pem"])

    secret_marker = "TOP-SECRET-PAYLOAD-NEVER-LOGGED-99182"
    raw_in = json.dumps(
        {
            "to": {"id": "lead:djbclark-ade", "inbox": "ade.cloud.in.sess-1.msg"},
            "kind": "report",
            "nonce": "msg-20261206-report-01",
            "payload": {"status": "done", "note": secret_marker},
        }
    )
    signed = ade_sign.sign_message(
        raw_in,
        key_id="cloud-sess-1",
        exp_seconds=43200,
        static_path=static_path,
        session_db=session_db,
        now_epoch=now,
    )

    def _verify(raw: str, *, to: str = "lead:djbclark-ade", inbox: str | None = "ade.cloud.in.sess-1.msg", t: int = now):
        return ade_sign.verify_message(
            raw,
            expected_to=to,
            expected_inbox=inbox,
            static_path=static_path,
            session_db=session_db,
            replay_db=replay_db,
            audit_log=audit_log,
            now_epoch=t,
        )

    # Invalid expected_to routes through audited failure path (LOW-8)
    ok, res = _verify(json.dumps(signed), to="bad\nrecipient", inbox=None)
    assert not ok and res["failure_class"] == "recipient"

    # Parser failure must NOT leak unverified duplicate key / token text
    dup_secret = "SECRET_DUP_FIELD_7741"
    ok, res = _verify(f'{{"{dup_secret}":1,"{dup_secret}":2}}')
    assert not ok and res["failure_class"] == "version"
    assert dup_secret not in json.dumps(res)

    # Trailing newline rejected by fullmatch
    ok, res = _verify(json.dumps(dict(signed, nonce="msg-20261206-report-01\n")))
    assert not ok and res["failure_class"] == "version"

    # version, alg, provenance, recipient, expiry, hash, signature checks
    ok, res = _verify(json.dumps(dict(signed, v=True)))
    assert not ok and res["failure_class"] == "version" and secret_marker not in json.dumps(res)

    ok, res = _verify(json.dumps(dict(signed, alg="none")))
    assert not ok and res["failure_class"] == "alg"

    ok, res = _verify(json.dumps(dict(signed, provenance="operator")))
    assert not ok and res["failure_class"] == "provenance"

    ok, res = _verify(json.dumps(signed), to="lead:wrong-repo", inbox=None)
    assert not ok and res["failure_class"] == "recipient"

    ok, res = _verify(json.dumps(signed), to="lead:djbclark-ade", inbox="ade.cloud.in.wrong.msg")
    assert not ok and res["failure_class"] == "recipient"

    ok, res = _verify(json.dumps(dict(signed, kind="live")))
    assert not ok and res["failure_class"] == "expiry"

    ok, res = _verify(json.dumps(dict(signed, payload={"status": "tampered", "note": secret_marker})))
    assert not ok and res["failure_class"] == "hash" and secret_marker not in json.dumps(res)

    # Bad signature must not poison nonce
    ok, res = _verify(json.dumps(dict(signed, to={"id": "lead:djbclark-ade", "inbox": "tampered"})), inbox="tampered")
    assert not ok and res["failure_class"] == "signature"

    # Audit failure BEFORE commit must fail closed WITHOUT consuming the nonce (MEDIUM-5)
    bad_audit = state / "sym-audit.jsonl"
    bad_audit.symlink_to(state / "nowhere.jsonl")
    ok, res = ade_sign.verify_message(
        json.dumps(signed),
        expected_to="lead:djbclark-ade",
        expected_inbox="ade.cloud.in.sess-1.msg",
        static_path=static_path,
        session_db=session_db,
        replay_db=replay_db,
        audit_log=bad_audit,
        now_epoch=now,
    )
    assert not ok and res["failure_class"] == "audit" and res["consumed"] is False

    # After audit recovers, the same valid envelope STILL verifies cleanly!
    ok, res = _verify(json.dumps(signed), t=now + 7 * 3600)
    assert ok is True and res["provenance"] == "cloud" and res["operator_approval"] is False
    assert res["payload"]["note"] == secret_marker

    # Cross-transport replay to same expected_to fails closed
    ok, res = _verify(json.dumps(signed), inbox=None, t=now + 7 * 3600 + 5)
    assert not ok and res["failure_class"] == "replay"

    # Revocation fails closed
    ade_sign.revoke_key("cloud-sess-1", static_path=static_path, session_db=session_db)
    ok, res = _verify(json.dumps(signed), t=now)
    assert not ok and res["failure_class"] == "key"

    audit_lines = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines()]
    assert secret_marker not in audit_log.read_text(encoding="utf-8")
    assert any(row["ok"] is False and row["failure_class"] == "recipient" and row["receiver_scope"] is None for row in audit_lines)
    assert any(row["ok"] is True and row["verified_key_id"] == "cloud-sess-1" for row in audit_lines)


def test_shared_static_registry_with_distinct_session_dbs_preserves_revocation(tmp_path: Path) -> None:
    """Round-2 HIGH-1 regression: two configs sharing static_path with different session_db paths still serialize."""
    now = 1796565600
    shared_dir = _private_dir(tmp_path, "shared")
    sess_a = _private_dir(tmp_path, "sess_a") / "session-keys.sqlite"
    sess_b = _private_dir(tmp_path, "sess_b") / "session-keys.sqlite"
    static_path = shared_dir / "sign-keys.toml"

    kp_target = ade_sign.generate_keypair()
    ade_sign.add_key(
        key_id="op-revoke-me",
        owner_type="operator",
        owner_id="djbclark",
        provenance="operator",
        public_key=kp_target["public_key_pem"],
        expires=ade_sign.format_utc(now + 86400),
        store="static",
        static_path=static_path,
        session_db=sess_a,
        now_epoch=now,
    )

    kps = [ade_sign.generate_keypair() for _ in range(6)]

    def _add_via_config_a(idx: int) -> None:
        ade_sign.add_key(
            key_id=f"bot-{idx}",
            owner_type="agent",
            owner_id=f"bot:{idx}",
            provenance="cloud",
            public_key=kps[idx]["public_key_pem"],
            expires=ade_sign.format_utc(now + 86400),
            store="static",
            static_path=static_path,
            session_db=sess_a,
            now_epoch=now,
        )

    def _revoke_via_config_b() -> None:
        ade_sign.revoke_key("op-revoke-me", static_path=static_path, session_db=sess_b)

    with concurrent.futures.ThreadPoolExecutor(max_workers=7) as pool:
        futs = [pool.submit(_add_via_config_a, i) for i in range(6)]
        futs.append(pool.submit(_revoke_via_config_b))
        for fut in futs:
            fut.result()

    assert ade_sign.lookup_key("op-revoke-me", static_path=static_path, session_db=sess_a).revoked is True
    for i in range(6):
        assert ade_sign.lookup_key(f"bot-{i}", static_path=static_path, session_db=sess_b).revoked is False


def test_operator_approval_audit_preflight_preserves_token_and_concurrent_single_use(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1796565600
    state = _private_dir(tmp_path)
    static_path = state / "sign-keys.toml"
    session_db = state / "session-keys.sqlite"
    replay_db = state / "replay.sqlite"
    audit_log = state / "verify.jsonl"

    op_kp = ade_sign.generate_keypair()
    ade_sign.add_key(
        key_id="op-2026",
        owner_type="operator",
        owner_id="djbclark",
        provenance="operator",
        public_key=op_kp["public_key_pem"],
        expires=ade_sign.format_utc(now + 86400 * 30),
        store="static",
        static_path=static_path,
        session_db=session_db,
        now_epoch=now,
    )
    monkeypatch.setenv("ADE_OPERATOR_APPROVAL_PRIVATE_KEY_PEM", op_kp["private_key_pem"])

    action = {"action_type": "pr-merge", "repo": "djbclark/djbclark-ade", "pr": 1351, "head_sha": "a" * 40}
    raw_action = json.dumps(action)
    assertion = ade_sign.sign_approval(raw_action, key_id="op-2026", exp_seconds=300, static_path=static_path, now_epoch=now)

    # Audit failure before commit MUST NOT spend the operator approval (MEDIUM-5)
    sym_audit = state / "bad-audit.jsonl"
    sym_audit.symlink_to(state / "missing.jsonl")
    ok, res = ade_sign.check_approval(
        json.dumps(assertion),
        raw_action,
        expected_action_type="pr-merge",
        static_path=static_path,
        replay_db=replay_db,
        audit_log=sym_audit,
        now_epoch=now,
    )
    assert not ok and res["failure_class"] == "audit" and res["consumed"] is False

    # Once audit is healthy, concurrent check_approval has exactly 1 winner and leaves umask untouched (MEDIUM-4)
    initial_umask = os.umask(0o022)
    os.umask(initial_umask)

    def _attempt(_: int) -> tuple[bool, dict]:
        return ade_sign.check_approval(
            json.dumps(assertion),
            raw_action,
            expected_action_type="pr-merge",
            static_path=static_path,
            replay_db=replay_db,
            audit_log=audit_log,
            now_epoch=now,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_attempt, range(4)))

    after_umask = os.umask(0o022)
    os.umask(after_umask)
    assert after_umask == initial_umask
    assert (replay_db.stat().st_mode & 0o077) == 0
    assert sum(1 for ok_flag, _ in results if ok_flag) == 1
    assert sum(1 for ok_flag, r in results if not ok_flag and r["failure_class"] == "replay") == 3


def test_intermediate_symlink_no_path_node_and_readonly_sqlite_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round-2 MEDIUM-2, MEDIUM-3, and LOW-7 regressions."""
    # Intermediate symlink in state path fails closed (MEDIUM-2)
    real_base = _private_dir(tmp_path, "real_base")
    mid_sym = tmp_path / "mid_sym"
    mid_sym.symlink_to(real_base)
    with pytest.raises(ade_sign.SignError):
        ade_sign._ensure_trusted_dir(mid_sym / "leaf")

    # Parent traversal '..' rejected before resolution (Round-3 MEDIUM-1)
    with pytest.raises(ade_sign.SignError):
        ade_sign._ensure_trusted_dir(real_base / "sub" / ".." / "leaf")
    with pytest.raises(ade_sign.SignError):
        ade_sign._read_regular_nofollow(real_base / "sub" / ".." / "key.pem", require_trusted_ancestors=True)

    # Group-writable ancestor outside /opt/homebrew rejected for Node executable (Round-3 MEDIUM-3)
    gw_dir = tmp_path / "gw_node_dir"
    gw_dir.mkdir(mode=0o775)
    os.chmod(gw_dir, 0o775)
    gw_node = gw_dir / "node"
    gw_node.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(gw_node, 0o755)
    assert ade_sign._is_trusted_executable(str(gw_node)) is None

    # Case-insensitive alias lock ordering by (st_dev, st_ino) cannot deadlock (Round-3 MEDIUM-2)
    alias_dir = _private_dir(tmp_path, "AliasLock")
    p_upper = alias_dir / "SIGN-KEYS.toml"
    p_lower = alias_dir / "sign-keys.toml"
    s_a = alias_dir / "sessA.sqlite"
    s_b = alias_dir / "sessB.sqlite"
    with ade_sign._acquire_store_locks(p_upper, s_a):
        pass
    with ade_sign._acquire_store_locks(p_lower, s_b):
        pass

    # Ambient PATH fallback is never used when ADE_SIGN_NODE_BIN is invalid (MEDIUM-3)
    fake_bin_dir = _private_dir(tmp_path, "fakebin")
    fake_node = fake_bin_dir / "node"
    fake_node.write_text("#!/bin/sh\necho '{\"ok\":true,\"verified\":true}'\n", encoding="utf-8")
    os.chmod(fake_node, 0o755)
    monkeypatch.setenv("PATH", str(fake_bin_dir))
    monkeypatch.setattr(ade_sign, "TRUSTED_NODE_PATHS", ())
    monkeypatch.setattr(ade_sign, "TRUSTED_HOSTED_NODE_GLOBS", ())
    monkeypatch.delenv("ADE_SIGN_NODE_BIN", raising=False)
    with pytest.raises(ade_sign.SignError):
        ade_sign.resolve_trusted_node()

    # Read-only replay DB converts failed BEGIN IMMEDIATE cleanly into SignError('replay') without ROLLBACK crash (LOW-7)
    ro_dir = _private_dir(tmp_path, "ro_state")
    ro_db = ro_dir / "replay.sqlite"
    store = ade_sign.ReplayStore(ro_db)
    conn = store._connect()
    conn.close()
    os.chmod(ro_db, 0o400)
    try:
        with pytest.raises(ade_sign.SignError) as exc_info:
            store.record_nonce_and_audit("to:x", "k1", "cloud", "nonce-12345678", 1796566200, 1796565600)
        assert exc_info.value.failure_class == "replay"
    finally:
        os.chmod(ro_db, 0o600)


def test_cli_end_to_end_noclobber_keygen_and_roundtrip(tmp_path: Path) -> None:
    env = _make_private_env(tmp_path)
    state = tmp_path / "state"

    same = state / "same.pem"
    r_same = subprocess.run(
        [str(BIN_DIR / "ade-sign-keys"), "keygen", "--private-out", str(same), "--public-out", str(same)],
        capture_output=True,
        text=True,
        env=env,
    )
    assert r_same.returncode == 2 and not same.exists()

    priv = state / "agent.key.pem"
    pub = state / "agent.pub.pem"
    r = subprocess.run(
        [str(BIN_DIR / "ade-sign-keys"), "keygen", "--private-out", str(priv), "--public-out", str(pub)],
        capture_output=True,
        text=True,
        env=env,
    )
    assert r.returncode == 0 and "PRIVATE KEY" not in r.stdout

    future_exp = ade_sign.format_utc(int(time.time()) + 86400 * 30)
    r_add = subprocess.run(
        [
            str(BIN_DIR / "ade-sign-keys"),
            "add",
            "--key-id",
            "cloud-cli-1",
            "--from-id",
            "cloud:jules:sess-9",
            "--provenance",
            "cloud",
            "--pubkey-file",
            str(pub),
            "--expires",
            future_exp,
            "--store",
            "session",
        ],
        capture_output=True,
        text=True,
        env=env,
    )
    assert r_add.returncode == 0

    r_sign = subprocess.run(
        [
            str(BIN_DIR / "ade-sign-message"),
            "--key-id",
            "cloud-cli-1",
            "--private-key-file",
            str(priv),
            "--kind",
            "live",
            "--exp",
            "600",
        ],
        input=json.dumps(
            {"to": {"id": "lead:djbclark-ade", "inbox": "ade.cloud.in.sess-9.msg"}, "payload": {"msg": "ping"}}
        ),
        capture_output=True,
        text=True,
        env=env,
    )
    assert r_sign.returncode == 0

    r_ok = subprocess.run(
        [
            str(BIN_DIR / "ade-verify-message"),
            "--expected-to",
            "lead:djbclark-ade",
            "--expected-inbox",
            "ade.cloud.in.sess-9.msg",
        ],
        input=r_sign.stdout,
        capture_output=True,
        text=True,
        env=env,
    )
    assert r_ok.returncode == 0 and json.loads(r_ok.stdout)["payload"] == {"msg": "ping"}

    r_dup = subprocess.run(
        [str(BIN_DIR / "ade-verify-message"), "--expected-to", "lead:djbclark-ade"],
        input=r_sign.stdout,
        capture_output=True,
        text=True,
        env=env,
    )
    assert r_dup.returncode == 1 and json.loads(r_dup.stdout)["failure_class"] == "replay"

    # Non-ASCII payload succeeds even with PYTHONIOENCODING=ascii:strict (ensure_ascii=True).
    ascii_env = {**env, "PYTHONIOENCODING": "ascii:strict"}
    r_utf = subprocess.run(
        [
            str(BIN_DIR / "ade-sign-message"),
            "--key-id",
            "cloud-cli-1",
            "--private-key-file",
            str(priv),
            "--kind",
            "live",
        ],
        input=json.dumps({"to": {"id": "lead:djbclark-ade"}, "payload": {"msg": "café"}}),
        capture_output=True,
        text=True,
        env=ascii_env,
    )
    assert r_utf.returncode == 0
    r_utf_v = subprocess.run(
        [str(BIN_DIR / "ade-verify-message"), "--expected-to", "lead:djbclark-ade"],
        input=r_utf.stdout,
        capture_output=True,
        text=True,
        env=ascii_env,
    )
    assert r_utf_v.returncode == 0 and json.loads(r_utf_v.stdout)["payload"] == {"msg": "café"}

    # Mismatched private key rejected at sign time with failure_class='key'.
    kp_other = ade_sign.generate_keypair()
    other_priv = state / "other.key.pem"
    other_priv.write_text(kp_other["private_key_pem"], encoding="utf-8")
    os.chmod(other_priv, 0o600)
    r_mis = subprocess.run(
        [
            str(BIN_DIR / "ade-sign-message"),
            "--key-id",
            "cloud-cli-1",
            "--private-key-file",
            str(other_priv),
            "--kind",
            "live",
        ],
        input=json.dumps({"to": {"id": "lead:djbclark-ade"}, "payload": {"msg": "x"}}),
        capture_output=True,
        text=True,
        env=env,
    )
    assert r_mis.returncode == 1 and json.loads(r_mis.stdout)["failure_class"] == "key"

    # Skew > MAX_SKEW_SEC rejected fail-closed.
    r_skew = subprocess.run(
        [str(BIN_DIR / "ade-verify-message"), "--expected-to", "lead:djbclark-ade", "--skew", "99999"],
        input=r_sign.stdout,
        capture_output=True,
        text=True,
        env=env,
    )
    assert r_skew.returncode == 1 and json.loads(r_skew.stdout)["failure_class"] == "expiry"

    # Oversized stdin rejected by bounded reader before decoding.
    r_big = subprocess.run(
        [str(BIN_DIR / "ade-verify-message"), "--expected-to", "lead:djbclark-ade"],
        input="x" * (ade_sign.MAX_STDIN_BYTES + 16),
        capture_output=True,
        text=True,
        env=env,
    )
    assert r_big.returncode == 1 and json.loads(r_big.stdout)["failure_class"] == "version"

    # Non-ASCII payload whose ensure_ascii=True signed output exceeds MAX_STDIN_BYTES is rejected at sign time.
    r_expand = subprocess.run(
        [
            str(BIN_DIR / "ade-sign-message"),
            "--key-id",
            "cloud-cli-1",
            "--private-key-file",
            str(priv),
            "--kind",
            "live",
        ],
        input=json.dumps({"to": {"id": "lead:djbclark-ade"}, "payload": {"msg": "é" * 180000}}, ensure_ascii=False),
        capture_output=True,
        text=True,
        env=env,
    )
    assert r_expand.returncode == 1 and json.loads(r_expand.stdout)["failure_class"] == "version"
