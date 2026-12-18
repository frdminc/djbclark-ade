"""Tests for bin/ade-cloud-creds and lib/ade-cloud/nkeys.js (S9 Phase 2 Slice 1)."""
from __future__ import annotations

import base64
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "bin" / "ade-cloud-creds"
BRIDGE_JS = REPO / "lib" / "ade-cloud" / "creds-cli.js"
NKEYS_TEST = REPO / "lib" / "ade-cloud" / "test" / "nkeys.test.js"
NKEY_SEED_RE = re.compile(r"(?<![A-Z2-7])S[OAU][A-Z2-7]{56}(?![A-Z2-7])")


def _trusted_node() -> str | None:
    for cand in ("/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def _run(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = {**os.environ, **(env or {})}
    return subprocess.run(
        [sys.executable, "-I", "-B", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        env=merged,
        check=False,
        timeout=60,
    )


def _decode_jwt_claims(jwt_str: str) -> dict:
    seg = jwt_str.strip().split(".")[1]
    seg += "=" * ((4 - len(seg) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(seg).decode("utf-8"))


def test_node_nkeys_unit_suite_passes() -> None:
    node = _trusted_node()
    if node is None:
        pytest.skip("trusted node binary not found")
    r = subprocess.run([node, "--test", str(NKEYS_TEST)], capture_output=True, text=True, check=False, timeout=30)
    assert r.returncode == 0, f"stdout:\n{r.stdout}\nstderr:\n{r.stderr}"


def test_direct_bridge_refuses_secret_ops_without_private_fd() -> None:
    node = _trusted_node()
    if node is None:
        pytest.skip("trusted node binary not found")
    r = subprocess.run(
        [node, str(BRIDGE_JS), "init-hierarchy"],
        input="{}",
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert r.returncode == 1
    assert NKEY_SEED_RE.search(r.stdout + r.stderr) is None
    assert "ADE_CLOUD_SECRET_FD" in json.loads(r.stdout)["error"]


def test_init_hierarchy_mint_verify_and_revoke_roundtrip(tmp_path: Path) -> None:
    ceremony_dir = tmp_path / "ceremony"
    r_init = _run("init-hierarchy", "--out-dir", str(ceremony_dir))
    assert r_init.returncode == 0, f"stdout={r_init.stdout} stderr={r_init.stderr}"
    init = json.loads(r_init.stdout)
    assert init["ok"] is True
    assert init["operator_pub"].startswith("O")
    assert init["cloud_account_pub"].startswith("A")
    assert init["bridge_account_pub"].startswith("A")
    assert init["cloud_signing_pub"].startswith("A")

    # Zero private seeds leaked to stdout or stderr (check both pattern and exact generated seed values).
    combined_init = r_init.stdout + r_init.stderr
    assert "BEGIN USER NKEY SEED" not in combined_init
    assert NKEY_SEED_RE.search(combined_init) is None
    priv_dir = ceremony_dir / "private"
    assert stat.S_IMODE(priv_dir.stat().st_mode) == 0o700
    for nk_name in ("operator.nk", "sys-account.nk", "bridge-account.nk", "cloud-account.nk", "cloud-signing.nk"):
        seed_val = (priv_dir / nk_name).read_text(encoding="utf-8").strip()
        assert seed_val not in combined_init
        assert stat.S_IMODE((priv_dir / nk_name).stat().st_mode) == 0o600

    # CLOUD account JWT embeds JetStream limits flat in nats.limits (never nested under jetstream).
    cloud_claims = _decode_jwt_claims((ceremony_dir / "public" / "cloud.jwt").read_text(encoding="utf-8"))
    cloud_limits = cloud_claims["nats"]["limits"]
    assert "jetstream" not in cloud_limits
    assert cloud_limits["mem_storage"] == 64 * 1024 * 1024
    assert cloud_limits["disk_storage"] == 512 * 1024 * 1024
    assert cloud_limits["streams"] == 4
    assert cloud_limits["consumer"] == 128
    assert cloud_limits["max_ack_pending"] == 1024

    # BRIDGE and CLOUD exports are private (token_req: true) with signed account-bound Activation JWTs on imports.
    bridge_claims = _decode_jwt_claims((ceremony_dir / "public" / "bridge.jwt").read_text(encoding="utf-8"))
    assert all(e.get("token_req") is True for e in bridge_claims["nats"]["exports"])
    assert all(e.get("token_req") is True for e in cloud_claims["nats"]["exports"])
    assert any(e["subject"] == "ade.cloud.out.>" for e in bridge_claims["nats"]["exports"])
    for imp in bridge_claims["nats"]["imports"]:
        assert imp["account"] == init["cloud_account_pub"]
        act_claims = _decode_jwt_claims(imp["token"])
        assert act_claims["iss"] == init["cloud_account_pub"]
        assert act_claims["sub"] == init["bridge_account_pub"]
        assert act_claims["nats"]["type"] == "activation" and act_claims["nats"]["version"] == 2
        assert act_claims["nats"]["subject"] == imp["subject"]
    for imp in cloud_claims["nats"]["imports"]:
        assert imp["account"] == init["bridge_account_pub"]
        act_claims = _decode_jwt_claims(imp["token"])
        assert act_claims["iss"] == init["bridge_account_pub"]
        assert act_claims["sub"] == init["cloud_account_pub"]
        assert act_claims["nats"]["type"] == "activation" and act_claims["nats"]["version"] == 2

    # SYS and BRIDGE (mac-intake) users are STANDARD-only with explicit non-zero limits and proper issuers.
    sys_raw = (priv_dir / "sys-admin.creds").read_text(encoding="utf-8")
    sys_claims = _decode_jwt_claims([ln.strip() for ln in sys_raw.splitlines() if ln.count(".") == 2][0])
    assert sys_claims["iss"] == init["sys_account_pub"]
    assert sys_claims["nats"]["allowed_connection_types"] == ["STANDARD"]
    assert sys_claims["nats"]["subs"] == -1 and sys_claims["nats"]["payload"] == -1
    assert sys_claims["nats"]["bearer_token"] is False

    bridge_raw = (priv_dir / "mac-intake.creds").read_text(encoding="utf-8")
    intake_claims = _decode_jwt_claims([ln.strip() for ln in bridge_raw.splitlines() if ln.count(".") == 2][0])
    assert intake_claims["iss"] == init["bridge_account_pub"]
    assert intake_claims["nats"]["allowed_connection_types"] == ["STANDARD"]
    assert intake_claims["nats"]["subs"] == 128 and intake_claims["nats"]["payload"] == 1048576
    assert intake_claims["nats"]["bearer_token"] is False

    # Re-running init-hierarchy into same dir refuses to clobber.
    r_clobber = _run("init-hierarchy", "--out-dir", str(ceremony_dir))
    assert r_clobber.returncode == 2

    # Mint single-session CLOUD user creds using scoped CLOUD signing key.
    signing_seed_file = priv_dir / "cloud-signing.nk"
    op_seed_file = priv_dir / "operator.nk"
    creds_out = tmp_path / "sess" / "run_001.creds"
    state_file = tmp_path / "state" / "sessions.json"
    r_mint = _run(
        "mint",
        "--session-id",
        "sess_run_001",
        "--account-pub",
        init["cloud_account_pub"],
        "--ttl",
        "14400",
        "--creds-out",
        str(creds_out),
        "--seed-file",
        str(signing_seed_file),
        "--state-file",
        str(state_file),
    )
    assert r_mint.returncode == 0, f"stdout={r_mint.stdout} stderr={r_mint.stderr}"
    mint = json.loads(r_mint.stdout)
    assert mint["ok"] is True
    assert mint["allowed_connection_types"] == ["WEBSOCKET"]
    assert mint["limits"] == {"subs": 8, "data": 10 * 1024 * 1024, "payload": 256 * 1024}
    assert mint["advisory_limits"] == ["data"]
    assert mint["pub_allow"] == [
        "ade.cloud.in.sess_run_001.hello",
        "ade.cloud.in.sess_run_001.msg",
        "$JS.API.CONSUMER.INFO.ADE_CLOUD_OUT_V1.out_sess_run_001",
        "$JS.API.CONSUMER.MSG.NEXT.ADE_CLOUD_OUT_V1.out_sess_run_001",
        "$JS.ACK.ADE_CLOUD_OUT_V1.out_sess_run_001.>",
    ]
    assert mint["sub_allow"] == ["_INBOX.sess_run_001.*"]
    assert NKEY_SEED_RE.search(r_mint.stdout + r_mint.stderr) is None
    assert stat.S_IMODE(creds_out.stat().st_mode) == 0o600
    assert "-----BEGIN NATS USER JWT-----" in creds_out.read_text(encoding="utf-8")

    # Re-minting the SAME active session_id (even to a DIFFERENT output path) MUST be refused!
    creds_dup = tmp_path / "sess" / "run_001_dup.creds"
    r_dup = _run(
        "mint",
        "--session-id",
        "sess_run_001",
        "--account-pub",
        init["cloud_account_pub"],
        "--creds-out",
        str(creds_dup),
        "--seed-file",
        str(signing_seed_file),
        "--state-file",
        str(state_file),
    )
    assert r_dup.returncode == 2
    assert "active credential already exists" in json.loads(r_dup.stdout)["error"]
    assert not creds_dup.exists()

    # Verify passes at iat + 100 and fails once expired (exp) or before nbf - skew or for wrong session_id.
    iat = mint["iat"]
    exp = mint["exp"]
    r_ver = _run(
        "verify",
        "--jwt-file",
        str(creds_out),
        "--account-pub",
        init["cloud_account_pub"],
        "--signing-pub",
        init["cloud_signing_pub"],
        "--session-id",
        "sess_run_001",
        "--now",
        str(iat + 100),
    )
    assert r_ver.returncode == 0, r_ver.stdout
    assert json.loads(r_ver.stdout)["user_pub"] == mint["user_pub"]

    r_exp = _run(
        "verify",
        "--jwt-file",
        str(creds_out),
        "--account-pub",
        init["cloud_account_pub"],
        "--signing-pub",
        init["cloud_signing_pub"],
        "--session-id",
        "sess_run_001",
        "--now",
        str(exp),
    )
    assert r_exp.returncode == 1
    assert "expired" in json.loads(r_exp.stdout)["error"]

    r_wrong_sess = _run(
        "verify",
        "--jwt-file",
        str(creds_out),
        "--account-pub",
        init["cloud_account_pub"],
        "--signing-pub",
        init["cloud_signing_pub"],
        "--session-id",
        "sess_run_999",
        "--now",
        str(iat + 100),
    )
    assert r_wrong_sess.returncode == 1

    # Revoking against the WRONG account JWT (bridge.jwt instead of cloud.jwt) MUST be refused!
    bridge_jwt_in = ceremony_dir / "public" / "bridge.jwt"
    for selector_args in (["--session-id", "sess_run_001"], ["--user-pub", mint["user_pub"]]):
        r_wrong_acc = _run(
            "revoke",
            "--account-jwt-file",
            str(bridge_jwt_in),
            *selector_args,
            "--out-jwt",
            str(tmp_path / "wrong-acc.jwt"),
            "--operator-pub",
            init["operator_pub"],
            "--seed-file",
            str(op_seed_file),
            "--state-file",
            str(state_file),
        )
        assert r_wrong_acc.returncode == 1
        assert "account" in json.loads(r_wrong_acc.stdout)["error"].lower()

    # Revoke by session_id updates CLOUD account JWT revocations with cutoff >= iat + 1 and marks state revoked.
    cloud_jwt_in = ceremony_dir / "public" / "cloud.jwt"
    cloud_jwt_out = tmp_path / "cloud-revoked.jwt"
    r_rev = _run(
        "revoke",
        "--account-jwt-file",
        str(cloud_jwt_in),
        "--session-id",
        "sess_run_001",
        "--out-jwt",
        str(cloud_jwt_out),
        "--operator-pub",
        init["operator_pub"],
        "--seed-file",
        str(op_seed_file),
        "--state-file",
        str(state_file),
    )
    assert r_rev.returncode == 0, f"stdout={r_rev.stdout} stderr={r_rev.stderr}"
    rev = json.loads(r_rev.stdout)
    assert rev["revoked_user_pub"] == mint["user_pub"]
    assert rev["revoked_at"] >= iat + 1
    assert rev["revocation_count"] == 1
    assert rev["claims_update_subject"] == "$SYS.REQ.CLAIMS.UPDATE"
    updated_claims = _decode_jwt_claims(cloud_jwt_out.read_text(encoding="utf-8"))
    assert updated_claims["nats"]["revocations"][mint["user_pub"]] == rev["revoked_at"]
    state_data = json.loads(state_file.read_text(encoding="utf-8"))
    assert state_data["sessions"]["sess_run_001"]["revoked"] is True

    # Stale snapshot revocation MUST be refused BOTH for the same output path AND for a fresh distinct output path!
    for stale_out in (cloud_jwt_out, tmp_path / "fresh-distinct-fork.jwt"):
        r_stale = _run(
            "revoke",
            "--account-jwt-file",
            str(cloud_jwt_in),
            "--user-pub",
            mint["user_pub"],
            "--out-jwt",
            str(stale_out),
            "--operator-pub",
            init["operator_pub"],
            "--seed-file",
            str(op_seed_file),
            "--state-file",
            str(state_file),
        )
        assert r_stale.returncode == 1
        assert "stale" in json.loads(r_stale.stdout)["error"]
    assert not (tmp_path / "fresh-distinct-fork.jwt").exists()


def test_policy_refusals_ttl_cap_verify_strictness_and_symlinks(tmp_path: Path) -> None:
    ceremony_dir = tmp_path / "ceremony"
    r_init = _run("init-hierarchy", "--out-dir", str(ceremony_dir))
    assert r_init.returncode == 0
    init = json.loads(r_init.stdout)
    seed_file = ceremony_dir / "private" / "cloud-signing.nk"
    state_file = tmp_path / "sessions.json"

    for bad_sess in ("short", "sess.with.dot", "sess*wild", "sess>wild"):
        r = _run(
            "mint",
            "--session-id",
            bad_sess,
            "--creds-out",
            str(tmp_path / f"{abs(hash(bad_sess))}.creds"),
            "--seed-file",
            str(seed_file),
            "--state-file",
            str(state_file),
        )
        assert r.returncode == 2

    # TTL below 60s or above 43200s rejected.
    for bad_ttl in ("59", "43201"):
        out_p = tmp_path / f"ttl_{bad_ttl}.creds"
        r_ttl = _run(
            "mint",
            "--session-id",
            "sess_valid_0001",
            "--ttl",
            bad_ttl,
            "--account-pub",
            init["cloud_account_pub"],
            "--creds-out",
            str(out_p),
            "--seed-file",
            str(seed_file),
            "--state-file",
            str(state_file),
        )
        assert r_ttl.returncode == 2
        assert not out_p.exists()

    # Group/world readable seed file refused.
    loose_seed = tmp_path / "loose.nk"
    loose_seed.write_text(seed_file.read_text(encoding="utf-8"), encoding="utf-8")
    os.chmod(loose_seed, 0o644)
    r_loose = _run(
        "mint",
        "--session-id",
        "sess_valid_0002",
        "--creds-out",
        str(tmp_path / "loose.creds"),
        "--seed-file",
        str(loose_seed),
        "--state-file",
        str(state_file),
    )
    assert r_loose.returncode == 2
    assert "0600" in json.loads(r_loose.stdout)["error"]

    # Env-var seed path (sudo-secretspec runtime path) works and sequential revocations preserve earlier entries.
    signing_seed = seed_file.read_text(encoding="utf-8").strip()
    op_seed = (ceremony_dir / "private" / "operator.nk").read_text(encoding="utf-8").strip()
    c1 = tmp_path / "env1.creds"
    c2 = tmp_path / "env2.creds"
    r1 = _run(
        "mint",
        "--session-id",
        "sess_env_0001",
        "--account-pub",
        init["cloud_account_pub"],
        "--creds-out",
        str(c1),
        "--state-file",
        str(state_file),
        env={"ADE_NATS_CLOUD_ACCOUNT_SIGNING_SEED": signing_seed},
    )
    r2 = _run(
        "mint",
        "--session-id",
        "sess_env_0002",
        "--account-pub",
        init["cloud_account_pub"],
        "--creds-out",
        str(c2),
        "--state-file",
        str(state_file),
        env={"ADE_NATS_CLOUD_ACCOUNT_SIGNING_SEED": signing_seed},
    )
    assert r1.returncode == 0 and r2.returncode == 0
    u1, u2 = json.loads(r1.stdout)["user_pub"], json.loads(r2.stdout)["user_pub"]

    j_auth = tmp_path / "cloud-auth.jwt"
    rv1 = _run(
        "revoke",
        "--account-jwt-file",
        str(ceremony_dir / "public" / "cloud.jwt"),
        "--user-pub",
        u1,
        "--out-jwt",
        str(j_auth),
        "--state-file",
        str(state_file),
        env={"ADE_NATS_CLOUD_OPERATOR_SIGNING_SEED": op_seed},
    )
    rv2 = _run(
        "revoke",
        "--account-jwt-file",
        str(j_auth),
        "--user-pub",
        u2,
        "--out-jwt",
        str(j_auth),
        "--state-file",
        str(state_file),
        env={"ADE_NATS_CLOUD_OPERATOR_SIGNING_SEED": op_seed},
    )
    assert rv1.returncode == 0 and rv2.returncode == 0
    assert json.loads(rv2.stdout)["revocation_count"] == 2
    rev_claims = _decode_jwt_claims(j_auth.read_text(encoding="utf-8"))
    assert u1 in rev_claims["nats"]["revocations"] and u2 in rev_claims["nats"]["revocations"]

    # verify rejects validly signed JWTs carrying nats.resp, mixed-case "Resp" (Go JSON case-folding), or TTL < 60s.
    node = _trusted_node()
    if node is not None:
        for desc, extra_nats, ttl_s in (
            ("resp", {"resp": {"max": 1, "ttl": 1000}}, 300),
            ("mixed_case_Resp", {"Resp": {"max": 1, "ttl": 1000}}, 300),
            ("short_ttl", {}, 30),
        ):
            code = (
                "import { encodeJwt, generateKeyPair } from './lib/ade-cloud/nkeys.js';"
                "const u = generateKeyPair('user');"
                "const now = 1796565600;"
                "const s = 'sess_resp_0001';"
                f"const extra = {json.dumps(extra_nats)};"
                f"const ttl = {ttl_s};"
                "const res = encodeJwt({"
                "  iat: now, nbf: now, exp: now + ttl, sub: u.publicKey, name: 'cloud-' + s,"
                "  nats: { pub: { allow: [`ade.cloud.in.${s}.hello`, `ade.cloud.in.${s}.msg`,"
                "    `$JS.API.CONSUMER.INFO.ADE_CLOUD_OUT_V1.out_${s}`,"
                "    `$JS.API.CONSUMER.MSG.NEXT.ADE_CLOUD_OUT_V1.out_${s}`,"
                "    `$JS.ACK.ADE_CLOUD_OUT_V1.out_${s}.>`] },"
                "    sub: { allow: [`_INBOX.${s}.*`] }, subs: 8, data: 10485760, payload: 262144,"
                "    bearer_token: false, allowed_connection_types: ['WEBSOCKET'],"
                f"    issuer_account: {json.dumps(init['cloud_account_pub'])},"
                "    type: 'user', version: 2, ...extra }"
                "}, process.env.TEST_SIGN_SEED, 'account');"
                "process.stdout.write(res.jwt);"
            )
            bad_jwt = subprocess.check_output(
                [node, "--input-type=module", "-e", code],
                cwd=str(REPO),
                env={**os.environ, "TEST_SIGN_SEED": signing_seed},
                text=True,
            )
            jwt_file = tmp_path / f"bad_{desc}.jwt"
            jwt_file.write_text(bad_jwt, encoding="utf-8")
            r_bad = _run(
                "verify",
                "--jwt-file",
                str(jwt_file),
                "--account-pub",
                init["cloud_account_pub"],
                "--signing-pub",
                init["cloud_signing_pub"],
                "--session-id",
                "sess_resp_0001",
                "--now",
                "1796565610",
            )
            assert r_bad.returncode == 1, f"{desc} should fail verify: {r_bad.stdout}"

    # Symlink seed-file and symlink creds-out refused.
    sym_seed = tmp_path / "sym.nk"
    sym_seed.symlink_to(seed_file)
    r_sym = _run(
        "mint",
        "--session-id",
        "sess_valid_0003",
        "--creds-out",
        str(tmp_path / "sym.creds"),
        "--seed-file",
        str(sym_seed),
        "--state-file",
        str(state_file),
    )
    assert r_sym.returncode == 2

    sym_out = tmp_path / "sym_out.creds"
    sym_out.symlink_to(tmp_path / "target_does_not_exist")
    r_sym_out = _run(
        "mint",
        "--session-id",
        "sess_valid_0004",
        "--creds-out",
        str(sym_out),
        "--seed-file",
        str(seed_file),
        "--state-file",
        str(state_file),
    )
    assert r_sym_out.returncode == 2

    # Aliased paths between --creds-out/--state-file (mint) and --out-jwt/--state-file (revoke) refused.
    alias_path = tmp_path / "aliased.json"
    r_mint_alias = _run(
        "mint",
        "--session-id",
        "sess_alias_0001",
        "--creds-out",
        str(alias_path),
        "--seed-file",
        str(seed_file),
        "--state-file",
        str(alias_path),
    )
    assert r_mint_alias.returncode == 2
    assert not alias_path.exists()

    r_rev_alias = _run(
        "revoke",
        "--account-jwt-file",
        str(ceremony_dir / "public" / "cloud.jwt"),
        "--user-pub",
        u1,
        "--out-jwt",
        str(state_file),
        "--seed-file",
        str(ceremony_dir / "private" / "operator.nk"),
        "--state-file",
        str(state_file),
    )
    assert r_rev_alias.returncode == 2

    # Case-insensitive and Unicode NFC/NFD equivalent path aliases rejected before creating pending state.
    for creds_name, state_name in (
        ("CaseAlias.json", "casealias.json"),
        ("caf\u00e9.json", "cafe\u0301.json"),
    ):
        r_alias = _run(
            "mint",
            "--session-id",
            "sess_case_0001",
            "--creds-out",
            str(tmp_path / creds_name),
            "--seed-file",
            str(seed_file),
            "--state-file",
            str(tmp_path / state_name),
        )
        assert r_alias.returncode == 2
        assert not (tmp_path / state_name).exists()
        assert not (tmp_path / creds_name).exists()


def test_legacy_state_fail_closed_pending_recovery_and_size_bound(tmp_path: Path) -> None:
    ceremony_dir = tmp_path / "ceremony"
    r_init = _run("init-hierarchy", "--out-dir", str(ceremony_dir))
    assert r_init.returncode == 0
    init = json.loads(r_init.stdout)
    seed_file = ceremony_dir / "private" / "cloud-signing.nk"
    op_seed_file = ceremony_dir / "private" / "operator.nk"
    cloud_jwt_in = ceremony_dir / "public" / "cloud.jwt"

    # 1. Legacy v1 state (no "accounts" key or v != 2) fails closed unconditionally (no partial baseline).
    state_legacy = tmp_path / "legacy.json"
    c1 = tmp_path / "s1.creds"
    r1 = _run(
        "mint", "--session-id", "sess_leg_0001", "--account-pub", init["cloud_account_pub"],
        "--creds-out", str(c1), "--seed-file", str(seed_file), "--state-file", str(state_legacy),
    )
    assert r1.returncode == 0
    u1 = json.loads(r1.stdout)["user_pub"]
    st = json.loads(state_legacy.read_text(encoding="utf-8"))
    st.pop("accounts", None)
    st["v"] = 1
    state_legacy.write_text(json.dumps(st), encoding="utf-8")
    os.chmod(state_legacy, 0o600)

    r_leg_fail = _run(
        "revoke", "--account-jwt-file", str(cloud_jwt_in), "--session-id", "sess_leg_0001",
        "--out-jwt", str(tmp_path / "fresh-legacy.jwt"), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(state_legacy),
    )
    assert r_leg_fail.returncode == 1
    assert "legacy state file" in json.loads(r_leg_fail.stdout)["error"]
    assert not (tmp_path / "fresh-legacy.jwt").exists()

    # 2. Ambiguous pending mint (missing .creds on disk) fails closed rather than issuing a second credential;
    #    materialized pending mint with verified (user_pub, jti) promotes to active and also refuses remint.
    state_rec = tmp_path / "rec.json"
    c_pend = tmp_path / "missing_or_moved.creds"
    state_rec.write_text(
        json.dumps({
            "v": 2,
            "accounts": {},
            "sessions": {
                "sess_pend_0001": {
                    "session_id": "sess_pend_0001",
                    "user_pub": u1,
                    "account_pub": init["cloud_account_pub"],
                    "issuer_pub": init["cloud_signing_pub"],
                    "jti": "DUMMYJTI",
                    "iat": 1796565600,
                    "exp": 1796580000,
                    "creds_path": str(c_pend),
                    "revoked": False,
                    "status": "pending",
                }
            },
        }),
        encoding="utf-8",
    )
    os.chmod(state_rec, 0o600)
    r_ambig = _run(
        "mint", "--session-id", "sess_pend_0001", "--account-pub", init["cloud_account_pub"],
        "--creds-out", str(c_pend), "--seed-file", str(seed_file), "--state-file", str(state_rec),
    )
    assert r_ambig.returncode == 2
    assert "pending mint" in json.loads(r_ambig.stdout)["error"]
    assert not c_pend.exists()

    # 3. Pending write-ahead revocation blocks remint until published, rejects wrong path/target replay,
    #    and reconciles cleanly through Node cryptographic verification when retried with exact target + output.
    state_p = tmp_path / "pend_rev.json"
    c_pr = tmp_path / "pr.creds"
    r_pr = _run(
        "mint", "--session-id", "sess_prev_0001", "--account-pub", init["cloud_account_pub"],
        "--creds-out", str(c_pr), "--seed-file", str(seed_file), "--state-file", str(state_p),
    )
    assert r_pr.returncode == 0
    u_pr = json.loads(r_pr.stdout)["user_pub"]
    rev_out = tmp_path / "recovered-rev.jwt"
    r_rev_ok = _run(
        "revoke", "--account-jwt-file", str(cloud_jwt_in), "--session-id", "sess_prev_0001",
        "--out-jwt", str(rev_out), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(state_p),
    )
    assert r_rev_ok.returncode == 0
    rev_meta = json.loads(r_rev_ok.stdout)
    saved_jwt = rev_out.read_text(encoding="utf-8").strip()
    rev_out.unlink()

    # Simulate crash between write-ahead journal write and --out-jwt publication:
    st_p = json.loads(state_p.read_text(encoding="utf-8"))
    st_p["sessions"]["sess_prev_0001"]["revoked"] = False
    st_p["sessions"]["sess_prev_0001"]["revocation_pending"] = True
    st_p["accounts"][init["cloud_account_pub"]]["pending_revoke"] = {
        "user_pub": u_pr,
        "out_jwt_path": str(rev_out.resolve()),
        "jwt": saved_jwt,
        "iat": rev_meta["iat"],
        "revoked_at": rev_meta["revoked_at"],
    }
    state_p.write_text(json.dumps(st_p), encoding="utf-8")
    os.chmod(state_p, 0o600)

    # Reminting while revocation is pending MUST be refused!
    r_mint_blocked = _run(
        "mint", "--session-id", "sess_prev_0001", "--account-pub", init["cloud_account_pub"],
        "--creds-out", str(tmp_path / "blocked.creds"), "--seed-file", str(seed_file), "--state-file", str(state_p),
    )
    assert r_mint_blocked.returncode == 2
    assert "pending revocation" in json.loads(r_mint_blocked.stdout)["error"]
    assert not (tmp_path / "blocked.creds").exists()

    # Replaying pending_revoke to a DIFFERENT --out-jwt path MUST be refused!
    r_wrong_out = _run(
        "revoke", "--account-jwt-file", str(cloud_jwt_in), "--session-id", "sess_prev_0001",
        "--out-jwt", str(tmp_path / "different-out.jwt"), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(state_p),
    )
    assert r_wrong_out.returncode == 1
    assert not (tmp_path / "different-out.jwt").exists()

    # Replaying pending_revoke with a NEWER --account-jwt-file (carrying another revocation u_iso)
    # MUST monotonically rebase onto the union of BOTH revocations (u_pr + u_iso) with strictly higher iat,
    # never dropping u_iso and never forgetting the superseding baseline!
    newer_jwt_out = tmp_path / "newer-account.jwt"
    iso_state = tmp_path / "iso-state.json"
    r_m2 = _run(
        "mint", "--session-id", "sess_iso_0001", "--account-pub", init["cloud_account_pub"],
        "--creds-out", str(tmp_path / "iso.creds"), "--seed-file", str(seed_file), "--state-file", str(iso_state),
    )
    assert r_m2.returncode == 0
    u_iso = json.loads(r_m2.stdout)["user_pub"]
    r_newer = _run(
        "revoke", "--account-jwt-file", str(cloud_jwt_in), "--session-id", "sess_iso_0001",
        "--out-jwt", str(newer_jwt_out), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(iso_state),
    )
    assert r_newer.returncode == 0
    r_rebased = _run(
        "revoke", "--account-jwt-file", str(newer_jwt_out), "--session-id", "sess_prev_0001",
        "--out-jwt", str(rev_out), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(state_p),
    )
    assert r_rebased.returncode == 0, r_rebased.stdout
    reb = json.loads(r_rebased.stdout)
    assert reb.get("recovered_pending") is True and reb.get("rebased") is True
    assert reb["revocation_count"] == 2
    rebased_claims = _decode_jwt_claims(rev_out.read_text(encoding="utf-8"))
    assert u_pr in rebased_claims["nats"]["revocations"] and u_iso in rebased_claims["nats"]["revocations"]
    final_st = json.loads(state_p.read_text(encoding="utf-8"))
    assert "pending_revoke" not in final_st["accounts"][init["cloud_account_pub"]]
    assert u_iso in final_st["accounts"][init["cloud_account_pub"]]["revocations"]
    assert final_st["sessions"]["sess_prev_0001"]["revoked"] is True

    # Malformed pending_revoke metadata (missing iat / non-int) fails closed on load.
    state_bad_pend = tmp_path / "bad_pend.json"
    state_bad_pend.write_text(
        json.dumps({
            "v": 2,
            "accounts": {
                init["cloud_account_pub"]: {
                    "last_iat": rev_meta["iat"],
                    "revocations": {u_pr: rev_meta["revoked_at"]},
                    "pending_revoke": {
                        "user_pub": u_pr,
                        "out_jwt_path": str(rev_out.resolve()),
                        "jwt": saved_jwt,
                        "iat": "not-an-int",
                        "revoked_at": rev_meta["revoked_at"],
                    },
                }
            },
            "sessions": {},
        }),
        encoding="utf-8",
    )
    os.chmod(state_bad_pend, 0o600)
    r_bad_pend = _run(
        "revoke", "--account-jwt-file", str(cloud_jwt_in), "--user-pub", u_pr,
        "--out-jwt", str(rev_out), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(state_bad_pend),
    )
    assert r_bad_pend.returncode == 1
    assert "inconsistent pending_revoke" in json.loads(r_bad_pend.stdout)["error"]

    # Merging an older-iat input carrying an extra revocation into a NEWER-policy pending_revoke
    # MUST keep the newer policy (e.g., narrowed conn limit) rather than rolling back to older policy!
    node = _trusted_node()
    if node is not None:
        op_seed = op_seed_file.read_text(encoding="utf-8").strip()
        cloud_claims_base = _decode_jwt_claims(cloud_jwt_in.read_text(encoding="utf-8"))
        # Older input (iat = base + 5) has old conn=64 and extra revocation u_iso.
        older_input_claims = json.loads(json.dumps(cloud_claims_base))
        older_input_claims["iat"] = cloud_claims_base["iat"] + 5
        older_input_claims["nats"]["limits"]["conn"] = 64
        older_input_claims["nats"]["revocations"] = {u_iso: older_input_claims["iat"]}
        # Newer pending JWT (iat = base + 20) narrowed conn=16 and revokes u_pr.
        newer_pend_claims = json.loads(json.dumps(cloud_claims_base))
        newer_pend_claims["iat"] = cloud_claims_base["iat"] + 20
        newer_pend_claims["nats"]["limits"]["conn"] = 16
        newer_pend_claims["nats"]["revocations"] = {u_pr: newer_pend_claims["iat"]}
        sign_js = (
            "import { encodeJwt } from './lib/ade-cloud/nkeys.js';"
            f"const c1 = {json.dumps(older_input_claims)};"
            f"const c2 = {json.dumps(newer_pend_claims)};"
            "const seed = process.env.TEST_OP_SEED;"
            "process.stdout.write(JSON.stringify({j1: encodeJwt(c1, seed, 'operator').jwt, j2: encodeJwt(c2, seed, 'operator').jwt}));"
        )
        signed_pair = json.loads(
            subprocess.check_output(
                [node, "--input-type=module", "-e", sign_js],
                cwd=str(REPO),
                env={**os.environ, "TEST_OP_SEED": op_seed},
                text=True,
            )
        )
        older_jwt_f = tmp_path / "older_input_policy.jwt"
        older_jwt_f.write_text(signed_pair["j1"] + "\n", encoding="utf-8")
        pol_out = tmp_path / "rebased_policy.jwt"
        pol_state = tmp_path / "pol_state.json"
        pol_state.write_text(
            json.dumps({
                "v": 2,
                "accounts": {
                    init["cloud_account_pub"]: {
                        "last_iat": newer_pend_claims["iat"],
                        "revocations": {u_pr: newer_pend_claims["iat"]},
                        "pending_revoke": {
                            "user_pub": u_pr,
                            "out_jwt_path": str(pol_out.resolve()),
                            "jwt": signed_pair["j2"],
                            "iat": newer_pend_claims["iat"],
                            "revoked_at": newer_pend_claims["iat"],
                        },
                    }
                },
                "sessions": {},
            }),
            encoding="utf-8",
        )
        os.chmod(pol_state, 0o600)
        r_pol = _run(
            "revoke", "--account-jwt-file", str(older_jwt_f), "--user-pub", u_pr,
            "--out-jwt", str(pol_out), "--operator-pub", init["operator_pub"],
            "--seed-file", str(op_seed_file), "--state-file", str(pol_state),
        )
        assert r_pol.returncode == 0, r_pol.stdout
        merged_c = _decode_jwt_claims(pol_out.read_text(encoding="utf-8"))
        assert merged_c["nats"]["limits"]["conn"] == 16, "newer pending policy must not be rolled back to older input policy"
        assert u_pr in merged_c["nats"]["revocations"] and u_iso in merged_c["nats"]["revocations"]

        # Equal-iat, equal-revocation claims with conflicting policy MUST be refused even on the no-rebase path!
        eq_a = json.loads(json.dumps(newer_pend_claims))
        eq_b = json.loads(json.dumps(newer_pend_claims))
        eq_b["nats"]["limits"]["conn"] = 32  # same iat, same revocations, conflicting conn limit!
        sign_eq_js = (
            "import { encodeJwt } from './lib/ade-cloud/nkeys.js';"
            f"const a = {json.dumps(eq_a)};"
            f"const b = {json.dumps(eq_b)};"
            "const seed = process.env.TEST_OP_SEED;"
            "process.stdout.write(JSON.stringify({ja: encodeJwt(a, seed, 'operator').jwt, jb: encodeJwt(b, seed, 'operator').jwt}));"
        )
        eq_pair = json.loads(
            subprocess.check_output(
                [node, "--input-type=module", "-e", sign_eq_js],
                cwd=str(REPO),
                env={**os.environ, "TEST_OP_SEED": op_seed},
                text=True,
            )
        )
        eq_in = tmp_path / "eq_in.jwt"
        eq_in.write_text(eq_pair["jb"] + "\n", encoding="utf-8")
        eq_out = tmp_path / "eq_out.jwt"
        eq_state = tmp_path / "eq_state.json"
        eq_state.write_text(
            json.dumps({
                "v": 2,
                "accounts": {
                    init["cloud_account_pub"]: {
                        "last_iat": eq_a["iat"],
                        "revocations": {u_pr: eq_a["iat"]},
                        "pending_revoke": {
                            "user_pub": u_pr,
                            "out_jwt_path": str(eq_out.resolve()),
                            "jwt": eq_pair["ja"],
                            "iat": eq_a["iat"],
                            "revoked_at": eq_a["iat"],
                        },
                    }
                },
                "sessions": {},
            }),
            encoding="utf-8",
        )
        os.chmod(eq_state, 0o600)
        r_eq = _run(
            "revoke", "--account-jwt-file", str(eq_in), "--user-pub", u_pr,
            "--out-jwt", str(eq_out), "--operator-pub", init["operator_pub"],
            "--seed-file", str(op_seed_file), "--state-file", str(eq_state),
        )
        assert r_eq.returncode == 1
        assert "policy conflict" in json.loads(r_eq.stdout)["error"]
        assert not eq_out.exists()

        # Capacity refusal during rebase preserves the authenticated rebased JWT in a 0600 sidecar
        # file outside the 512 KiB registry cap so history cannot regress AND recovery succeeds once
        # space is freed — even when retrying with the OLDER baseline input!
        cap_out = tmp_path / "cap_out.jwt"
        cap_state = tmp_path / "cap_state.json"
        base_cap_obj = {
            "v": 2,
            "accounts": {
                init["cloud_account_pub"]: {
                    "last_iat": newer_pend_claims["iat"],
                    "revocations": {u_pr: newer_pend_claims["iat"]},
                    "pending_revoke": {
                        "user_pub": u_pr,
                        "out_jwt_path": str(cap_out.resolve()),
                        "jwt": signed_pair["j2"],
                        "iat": newer_pend_claims["iat"],
                        "revoked_at": newer_pend_claims["iat"],
                    },
                }
            },
            "sessions": {},
            "pad": "",
        }
        base_len = len(json.dumps(base_cap_obj, indent=2, sort_keys=True).encode("utf-8"))
        base_cap_obj["pad"] = "x" * max(0, (512 * 1024 - 16384) - base_len - 40)
        cap_state.write_text(json.dumps(base_cap_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(cap_state, 0o600)

        r_cap = _run(
            "revoke", "--account-jwt-file", str(older_jwt_f), "--user-pub", u_pr,
            "--out-jwt", str(cap_out), "--operator-pub", init["operator_pub"],
            "--seed-file", str(op_seed_file), "--state-file", str(cap_state),
        )
        assert r_cap.returncode == 1
        assert "capacity cap" in json.loads(r_cap.stdout)["error"]
        assert not cap_out.exists()
        sidecar_path = tmp_path / f".{cap_state.name}.{init['cloud_account_pub']}.recovery.jwt"
        assert sidecar_path.is_file() and stat.S_IMODE(sidecar_path.stat().st_mode) == 0o600

        # Free space in state file, then retry with the OLDER baseline cloud.jwt (which lacks BOTH u_pr and u_iso):
        # the authenticated recovery sidecar MUST prevent rollback to obsolete pending_revoke, preserve BOTH
        # u_pr and u_iso plus the newer conn=16 policy, publish cap_out, clear pending_revoke, and unlink sidecar!
        freed_st = json.loads(cap_state.read_text(encoding="utf-8"))
        freed_st.pop("pad", None)
        cap_state.write_text(json.dumps(freed_st), encoding="utf-8")
        os.chmod(cap_state, 0o600)

        r_recover = _run(
            "revoke", "--account-jwt-file", str(cloud_jwt_in), "--user-pub", u_pr,
            "--out-jwt", str(cap_out), "--operator-pub", init["operator_pub"],
            "--seed-file", str(op_seed_file), "--state-file", str(cap_state),
        )
        assert r_recover.returncode == 0, r_recover.stdout
        rec_meta = json.loads(r_recover.stdout)
        assert rec_meta.get("recovered_pending") is True and rec_meta.get("rebased") is True
        rec_claims = _decode_jwt_claims(cap_out.read_text(encoding="utf-8"))
        assert rec_claims["nats"]["limits"]["conn"] == 16
        assert u_pr in rec_claims["nats"]["revocations"] and u_iso in rec_claims["nats"]["revocations"]
        final_cap_st = json.loads(cap_state.read_text(encoding="utf-8"))
        assert "pending_revoke" not in final_cap_st["accounts"][init["cloud_account_pub"]]
        assert u_iso in final_cap_st["accounts"][init["cloud_account_pub"]]["revocations"]
        assert not sidecar_path.exists()

        # Post-commit interruption leaving an already-committed sidecar on disk:
        # ordinary revoke cleans up the redundant sidecar idempotently so future minting is unblocked.
        sidecar_path.write_text(cap_out.read_text(encoding="utf-8"), encoding="utf-8")
        os.chmod(sidecar_path, 0o600)
        r_cleanup = _run(
            "revoke", "--account-jwt-file", str(cap_out), "--user-pub", u_pr,
            "--out-jwt", str(cap_out), "--operator-pub", init["operator_pub"],
            "--seed-file", str(op_seed_file), "--state-file", str(cap_state),
        )
        assert r_cleanup.returncode == 0, r_cleanup.stdout
        assert not sidecar_path.exists()

    # Legacy unresolved pending_jwt journal in v2 state is rejected on mint (never unlocks duplicate minting).
    state_r4 = tmp_path / "r4_pending_jwt.json"
    state_r4.write_text(
        json.dumps({
            "v": 2,
            "accounts": {
                init["cloud_account_pub"]: {
                    "last_iat": rev_meta["iat"],
                    "revocations": {u_pr: rev_meta["revoked_at"]},
                    "pending_jwt": saved_jwt,
                }
            },
            "sessions": {
                "sess_prev_0001": {
                    "session_id": "sess_prev_0001",
                    "user_pub": u_pr,
                    "account_pub": init["cloud_account_pub"],
                    "revoked": True,
                }
            },
        }),
        encoding="utf-8",
    )
    os.chmod(state_r4, 0o600)
    r_r4_blocked = _run(
        "mint", "--session-id", "sess_prev_0001", "--account-pub", init["cloud_account_pub"],
        "--creds-out", str(tmp_path / "r4_blocked.creds"), "--seed-file", str(seed_file), "--state-file", str(state_r4),
    )
    assert r_r4_blocked.returncode == 1
    assert "pending_jwt" in json.loads(r_r4_blocked.stdout)["error"]
    assert not (tmp_path / "r4_blocked.creds").exists()

    # Pending mint file containing ONLY a bare JWT (missing matching seed) is NOT promoted to active.
    state_seedless = tmp_path / "seedless.json"
    jwt_only_file = tmp_path / "jwt_only.creds"
    r_seed_mint = _run(
        "mint", "--session-id", "sess_seed_0001", "--account-pub", init["cloud_account_pub"],
        "--creds-out", str(tmp_path / "full_real.creds"), "--seed-file", str(seed_file), "--state-file", str(state_seedless),
    )
    assert r_seed_mint.returncode == 0
    full_lines = (tmp_path / "full_real.creds").read_text(encoding="utf-8").splitlines()
    bare_jwt = [ln.strip() for ln in full_lines if ln.count(".") == 2][0]
    jwt_only_file.write_text(bare_jwt + "\n", encoding="utf-8")
    os.chmod(jwt_only_file, 0o600)
    st_sl = json.loads(state_seedless.read_text(encoding="utf-8"))
    st_sl["sessions"]["sess_seed_0001"]["status"] = "pending"
    st_sl["sessions"]["sess_seed_0001"]["creds_path"] = str(jwt_only_file)
    state_seedless.write_text(json.dumps(st_sl), encoding="utf-8")
    os.chmod(state_seedless, 0o600)
    r_no_prom = _run(
        "mint", "--session-id", "sess_seed_0001", "--account-pub", init["cloud_account_pub"],
        "--creds-out", str(tmp_path / "seedless_retry.creds"), "--seed-file", str(seed_file), "--state-file", str(state_seedless),
    )
    assert r_no_prom.returncode == 2
    assert json.loads(state_seedless.read_text(encoding="utf-8"))["sessions"]["sess_seed_0001"]["status"] == "pending"

    # Existing empty --out-dir is refused by init-hierarchy (atomic no-clobber).
    empty_dir = tmp_path / "already_empty"
    empty_dir.mkdir()
    r_empty = _run("init-hierarchy", "--out-dir", str(empty_dir))
    assert r_empty.returncode == 2
    assert not (empty_dir / "private").exists()

    # 4. State capacity cap refuses writes before overflowing the read limit (512 KiB).
    state_big = tmp_path / "big.json"
    huge_payload = {"v": 2, "accounts": {}, "sessions": {}, "pad": "x" * (497 * 1024)}
    state_big.write_text(json.dumps(huge_payload), encoding="utf-8")
    os.chmod(state_big, 0o600)
    c_big = tmp_path / "big.creds"
    r_big = _run(
        "mint", "--session-id", "sess_big_0001", "--account-pub", init["cloud_account_pub"],
        "--creds-out", str(c_big), "--seed-file", str(seed_file), "--state-file", str(state_big),
    )
    assert r_big.returncode == 1
    assert "capacity cap" in json.loads(r_big.stdout)["error"]
    assert not c_big.exists()


def test_overflow_seal_blocks_rollback_and_mint(tmp_path: Path) -> None:
    node = _trusted_node()
    if node is None:
        pytest.skip("trusted node binary not found")
    ceremony_dir = tmp_path / "ceremony"
    r_init = _run("init-hierarchy", "--out-dir", str(ceremony_dir))
    assert r_init.returncode == 0
    init = json.loads(r_init.stdout)
    seed_file = ceremony_dir / "private" / "cloud-signing.nk"
    op_seed_file = ceremony_dir / "private" / "operator.nk"
    cloud_jwt_path = ceremony_dir / "public" / "cloud.jwt"

    ovf_state = tmp_path / "ovf_state.json"
    ovf_creds = tmp_path / "ovf.creds"
    r_mint = _run(
        "mint", "--session-id", "sess_ovf_0001", "--account-pub", init["cloud_account_pub"],
        "--creds-out", str(ovf_creds), "--seed-file", str(seed_file), "--state-file", str(ovf_state),
    )
    assert r_mint.returncode == 0
    u_ovf = json.loads(r_mint.stdout)["user_pub"]
    ovf_out = tmp_path / "ovf_out.jwt"

    # Build two individually admissible (< 128 KiB) signed account JWTs whose disjoint revocation
    # union exceeds the 128 KiB ceiling (~850 + ~850 revocations => ~140 KiB merged JWT).
    nkeys_js = REPO / "lib" / "ade-cloud" / "nkeys.js"
    builder = """
    import fs from 'node:fs';
    import { pathToFileURL } from 'node:url';
    const { encodeJwt, generateKeyPair } = await import(pathToFileURL(process.env.NKEYS_JS).href);
    const baseJwt = fs.readFileSync(process.env.CLOUD_JWT, 'utf8').trim();
    const opSeed = fs.readFileSync(process.env.OP_SEED_FILE, 'utf8').trim();
    const baseClaims = JSON.parse(Buffer.from(baseJwt.split('.')[1], 'base64url').toString('utf8'));
    const uOvf = process.env.U_OVF;
    const revA = { [uOvf]: baseClaims.iat + 10 };
    const revB = {};
    for (let i = 0; i < 850; i++) {
      revA[generateKeyPair('user').publicKey] = baseClaims.iat + 10;
      revB[generateKeyPair('user').publicKey] = baseClaims.iat + 20;
    }
    const cA = { ...baseClaims, iat: baseClaims.iat + 10, nats: { ...baseClaims.nats, revocations: revA } };
    const cB = { ...baseClaims, iat: baseClaims.iat + 20, nats: { ...baseClaims.nats, revocations: revB } };
    const jwtA = encodeJwt(cA, opSeed, 'operator').jwt;
    const jwtB = encodeJwt(cB, opSeed, 'operator').jwt;
    process.stdout.write(JSON.stringify({
      jwtA, jwtB,
      iatA: cA.iat, revA,
      bytesA: Buffer.byteLength(jwtA) + 1,
      bytesB: Buffer.byteLength(jwtB) + 1,
    }));
    """
    r_build = subprocess.run(
        [node, "--input-type=module", "-e", builder],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
        env={
            **os.environ,
            "NKEYS_JS": str(nkeys_js),
            "CLOUD_JWT": str(cloud_jwt_path),
            "OP_SEED_FILE": str(op_seed_file),
            "U_OVF": u_ovf,
        },
    )
    built = json.loads(r_build.stdout)
    assert built["bytesA"] < 128 * 1024
    assert built["bytesB"] < 128 * 1024

    sup_jwt_path = tmp_path / "superseding_half.jwt"
    sup_jwt_path.write_text(built["jwtB"] + "\n", encoding="utf-8")

    # Install jwtA as an interrupted write-ahead pending_revoke in ovf_state.
    st = json.loads(ovf_state.read_text(encoding="utf-8"))
    st["accounts"][init["cloud_account_pub"]] = {
        "last_iat": built["iatA"],
        "revocations": built["revA"],
        "pending_revoke": {
            "user_pub": u_ovf,
            "out_jwt_path": str(ovf_out.resolve()),
            "jwt": built["jwtA"],
            "iat": built["iatA"],
            "revoked_at": built["iatA"],
        },
    }
    st["sessions"]["sess_ovf_0001"]["revocation_pending"] = True
    ovf_state.write_text(json.dumps(st), encoding="utf-8")
    os.chmod(ovf_state, 0o600)

    # Merging jwtA + superseding jwtB exceeds 128 KiB -> refuses publication AND persists 0600 signed overflow seal.
    r_ovf = _run(
        "revoke", "--account-jwt-file", str(sup_jwt_path), "--user-pub", u_ovf,
        "--out-jwt", str(ovf_out), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(ovf_state),
    )
    assert r_ovf.returncode == 1
    assert "overflow seal" in json.loads(r_ovf.stdout)["error"]
    assert not ovf_out.exists()

    seal_path = ovf_state.parent / f".{ovf_state.name}.{init['cloud_account_pub']}.overflow-seal.json"
    assert seal_path.exists()
    assert stat.S_IMODE(seal_path.stat().st_mode) == 0o600

    # Retrying with the older baseline MUST NOT replay pending jwtA (zero silent rollback).
    r_replay = _run(
        "revoke", "--account-jwt-file", str(cloud_jwt_path), "--user-pub", u_ovf,
        "--out-jwt", str(ovf_out), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(ovf_state),
    )
    assert r_replay.returncode == 1
    assert "overflow seal" in json.loads(r_replay.stdout)["error"]
    assert not ovf_out.exists()

    # Minting on the sealed account is refused (both via scoped signing key + --account-pub and via primary account key without --account-pub).
    acct_seed_file = ceremony_dir / "private" / "cloud-account.nk"
    for idx, (sf, extra) in enumerate([
        (seed_file, ["--account-pub", init["cloud_account_pub"]]),
        (acct_seed_file, []),
    ]):
        c_new = tmp_path / f"sealed_mint_{idx}.creds"
        r_m = _run(
            "mint", "--session-id", f"sess_sealed_{idx}", *extra,
            "--creds-out", str(c_new), "--seed-file", str(sf), "--state-file", str(ovf_state),
        )
        assert r_m.returncode == 2
        assert "overflow seal" in json.loads(r_m.stdout)["error"]
        assert not c_new.exists()

    # Tampering with the signed overflow seal fails closed.
    seal_obj = json.loads(seal_path.read_text(encoding="utf-8"))
    seal_obj["payload"]["revocation_count"] = 1
    seal_path.write_text(json.dumps(seal_obj) + "\n", encoding="utf-8")
    os.chmod(seal_path, 0o600)
    r_tamper = _run(
        "revoke", "--account-jwt-file", str(cloud_jwt_path), "--user-pub", u_ovf,
        "--out-jwt", str(ovf_out), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(ovf_state),
    )
    assert r_tamper.returncode == 1
    assert "signature" in json.loads(r_tamper.stdout)["error"]
    assert not ovf_out.exists()

    # A truncated empty (0-byte) overflow seal on disk MUST fail closed (never bypassed as absent).
    seal_path.write_bytes(b"")
    os.chmod(seal_path, 0o600)
    r_empty_seal = _run(
        "revoke", "--account-jwt-file", str(cloud_jwt_path), "--user-pub", u_ovf,
        "--out-jwt", str(ovf_out), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(ovf_state),
    )
    assert r_empty_seal.returncode == 1
    assert not ovf_out.exists()

    # Positive delayed recovery after policy compaction: an oversized claim caused by bulky policy
    # metadata (nats.description) triggers an overflow seal; after wall clock advances past the
    # original cutoff, supplying a newer compacted signed claim with the exact sealed revocations
    # publishes cleanly, updates state, and removes the overflow seal.
    import time as _time

    cmp_state = tmp_path / "cmp_state.json"
    cmp_creds = tmp_path / "cmp.creds"
    r_cm = _run(
        "mint", "--session-id", "sess_cmp_0001", "--account-pub", init["cloud_account_pub"],
        "--creds-out", str(cmp_creds), "--seed-file", str(seed_file), "--state-file", str(cmp_state),
    )
    assert r_cm.returncode == 0
    u_cmp = json.loads(r_cm.stdout)["user_pub"]
    cmp_out = tmp_path / "cmp_out.jwt"

    cmp_builder = """
    import fs from 'node:fs';
    import { pathToFileURL } from 'node:url';
    const { encodeJwt, generateKeyPair } = await import(pathToFileURL(process.env.NKEYS_JS).href);
    const baseJwt = fs.readFileSync(process.env.CLOUD_JWT, 'utf8').trim();
    const opSeed = fs.readFileSync(process.env.OP_SEED_FILE, 'utf8').trim();
    const baseClaims = JSON.parse(Buffer.from(baseJwt.split('.')[1], 'base64url').toString('utf8'));
    const uCmp = process.env.U_CMP;
    const uExtra = generateKeyPair('user').publicKey;
    const t0 = Math.floor(Date.now() / 1000) - 30;
    const revPend = { [uCmp]: t0 };
    for (let i = 0; i < 400; i++) {
      revPend[generateKeyPair('user').publicKey] = t0;
    }
    const revSupTs = t0 + 10;
    const revSup = { [uExtra]: revSupTs };
    const cPend = { ...baseClaims, iat: t0, nats: { ...baseClaims.nats, revocations: revPend } };
    const cBulky = {
      ...baseClaims,
      iat: t0 + 10,
      nats: { ...baseClaims.nats, description: 'D'.repeat(72 * 1024), revocations: revSup },
    };
    const cOlderPolicy = {
      ...baseClaims,
      iat: t0 + 5,
      nats: { ...baseClaims.nats, description: 'stale-older-policy', revocations: revSup },
    };
    const cCompact = {
      ...baseClaims,
      iat: t0 + 15,
      nats: { ...baseClaims.nats, description: 'compacted', revocations: revSup },
    };
    const jwtPend = encodeJwt(cPend, opSeed, 'operator').jwt;
    const jwtBulky = encodeJwt(cBulky, opSeed, 'operator').jwt;
    const jwtOlderPolicy = encodeJwt(cOlderPolicy, opSeed, 'operator').jwt;
    const jwtCompact = encodeJwt(cCompact, opSeed, 'operator').jwt;
    process.stdout.write(JSON.stringify({
      jwtPend, jwtBulky, jwtOlderPolicy, jwtCompact, uExtra, revSupTs, iatPend: cPend.iat, revPend,
      bytesPend: Buffer.byteLength(jwtPend) + 1,
      bytesBulky: Buffer.byteLength(jwtBulky) + 1,
      bytesOlderPolicy: Buffer.byteLength(jwtOlderPolicy) + 1,
      bytesCompact: Buffer.byteLength(jwtCompact) + 1,
    }));
    """
    r_cb = subprocess.run(
        [node, "--input-type=module", "-e", cmp_builder],
        capture_output=True, text=True, check=True, timeout=30,
        env={
            **os.environ,
            "NKEYS_JS": str(nkeys_js),
            "CLOUD_JWT": str(cloud_jwt_path),
            "OP_SEED_FILE": str(op_seed_file),
            "U_CMP": u_cmp,
        },
    )
    cb = json.loads(r_cb.stdout)
    assert cb["bytesPend"] < 128 * 1024
    assert cb["bytesBulky"] < 128 * 1024
    assert cb["bytesOlderPolicy"] < 128 * 1024
    assert cb["bytesCompact"] < 128 * 1024

    bulky_path = tmp_path / "bulky_sup.jwt"
    bulky_path.write_text(cb["jwtBulky"] + "\n", encoding="utf-8")
    older_policy_path = tmp_path / "older_policy_sup.jwt"
    older_policy_path.write_text(cb["jwtOlderPolicy"] + "\n", encoding="utf-8")
    compact_path = tmp_path / "compact_sup.jwt"
    compact_path.write_text(cb["jwtCompact"] + "\n", encoding="utf-8")

    st_cmp = json.loads(cmp_state.read_text(encoding="utf-8"))
    st_cmp["accounts"][init["cloud_account_pub"]] = {
        "last_iat": cb["iatPend"],
        "revocations": cb["revPend"],
        "pending_revoke": {
            "user_pub": u_cmp,
            "out_jwt_path": str(cmp_out.resolve()),
            "jwt": cb["jwtPend"],
            "iat": cb["iatPend"],
            "revoked_at": cb["iatPend"],
        },
    }
    st_cmp["sessions"]["sess_cmp_0001"]["revocation_pending"] = True
    cmp_state.write_text(json.dumps(st_cmp), encoding="utf-8")
    os.chmod(cmp_state, 0o600)

    r_bulky = _run(
        "revoke", "--account-jwt-file", str(bulky_path), "--user-pub", u_cmp,
        "--out-jwt", str(cmp_out), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(cmp_state),
    )
    assert r_bulky.returncode == 1
    assert "overflow seal" in json.loads(r_bulky.stdout)["error"]
    cmp_seal = cmp_state.parent / f".{cmp_state.name}.{init['cloud_account_pub']}.overflow-seal.json"
    assert cmp_seal.exists()
    assert not cmp_out.exists()
    sealed_payload = json.loads(cmp_seal.read_text(encoding="utf-8"))["payload"]
    assert sealed_payload["version"] == 2
    sealed_revoked_at = sealed_payload["revoked_at"]

    # Wait deterministically until wall clock strictly exceeds sealed_revoked_at (bounded wait <= 3s).
    deadline = _time.time() + 3.0
    while int(_time.time()) <= sealed_revoked_at and _time.time() < deadline:
        _time.sleep(0.1)
    assert int(_time.time()) > sealed_revoked_at

    # Policy rollback refusal: an older verified policy (iat < sealed policy_source_iat) MUST be refused
    # even when it carries all sealed revocations and fits under 128 KiB.
    r_policy_rb = _run(
        "revoke", "--account-jwt-file", str(older_policy_path), "--user-pub", u_cmp,
        "--out-jwt", str(cmp_out), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(cmp_state),
    )
    assert r_policy_rb.returncode == 1
    assert "policy rollback" in json.loads(r_policy_rb.stdout)["error"]
    assert not cmp_out.exists()
    assert cmp_seal.exists()

    # Compacted strictly newer policy succeeds, advances u_cmp cutoff strictly above sealed_revoked_at,
    # keeps uExtra cutoff intact, and removes the overflow seal.
    r_compact = _run(
        "revoke", "--account-jwt-file", str(compact_path), "--user-pub", u_cmp,
        "--out-jwt", str(cmp_out), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(cmp_state),
    )
    assert r_compact.returncode == 0, f"stdout={r_compact.stdout} stderr={r_compact.stderr}"
    assert cmp_out.exists()
    assert not cmp_seal.exists()
    recovered_claims = _decode_jwt_claims(cmp_out.read_text(encoding="utf-8"))
    assert recovered_claims["nats"]["description"] == "compacted"
    assert recovered_claims["nats"]["revocations"][u_cmp] > sealed_revoked_at
    assert recovered_claims["nats"]["revocations"][cb["uExtra"]] == cb["revSupTs"]

    # Authenticated legacy v1 seal transition (both 9-field and 11-field historical shapes):
    # refuses policy rollback (source iat <= seal.iat) and clears cleanly on a strictly newer
    # compacted policy even after wall-clock cutoff advancement.
    v1_builder = """
    import crypto from 'node:crypto';
    import fs from 'node:fs';
    import { pathToFileURL } from 'node:url';
    const { encodeJwt, fromSeed } = await import(pathToFileURL(process.env.NKEYS_JS).href);
    const baseJwt = fs.readFileSync(process.env.CLOUD_JWT, 'utf8').trim();
    const opSeed = fs.readFileSync(process.env.OP_SEED_FILE, 'utf8').trim();
    const op = fromSeed(opSeed, 'operator');
    const base = JSON.parse(Buffer.from(baseJwt.split('.')[1], 'base64url').toString('utf8'));
    const uCmp = process.env.U_CMP;
    const sealIat = Math.floor(Date.now() / 1000) - 20;
    const revMap = { [uCmp]: sealIat - 5 };
    const revHash = crypto.createHash('sha256').update(JSON.stringify(Object.entries(revMap).sort())).digest('hex');
    const p9 = {
      version: 1, type: 'ade-cloud-creds-overflow-seal', operator_pub: op.publicKey,
      account_pub: base.sub, iat: sealIat, revocation_count: 1, revocations_sha256: revHash,
      merged_jwt_bytes: 140000, max_jwt_bytes: 131072,
    };
    const p11 = {
      version: 1, type: 'ade-cloud-creds-overflow-seal', operator_pub: op.publicKey,
      account_pub: base.sub, iat: sealIat, revoked_user_pub: uCmp, revoked_at: sealIat - 5,
      revocation_count: 1, revocations_sha256: revHash, merged_jwt_bytes: 140000, max_jwt_bytes: 131072,
    };
    const signV1 = (p) => JSON.stringify({
      payload: p,
      sig_b64u: op.sign(Buffer.from('ade-cloud-creds-overflow-seal-v1\\n' + JSON.stringify(p), 'utf8')).toString('base64url'),
    });
    const staleJwt = encodeJwt({ ...base, iat: sealIat, nats: { ...base.nats, revocations: revMap } }, opSeed, 'operator').jwt;
    const freshJwt = encodeJwt({ ...base, iat: sealIat + 5, nats: { ...base.nats, description: 'v1-migrated', revocations: revMap } }, opSeed, 'operator').jwt;
    process.stdout.write(JSON.stringify({ seal9: signV1(p9), seal11: signV1(p11), staleJwt, freshJwt, sealIat }));
    """
    r_v1b = subprocess.run(
        [node, "--input-type=module", "-e", v1_builder],
        capture_output=True, text=True, check=True, timeout=30,
        env={
            **os.environ,
            "NKEYS_JS": str(nkeys_js),
            "CLOUD_JWT": str(cloud_jwt_path),
            "OP_SEED_FILE": str(op_seed_file),
            "U_CMP": u_cmp,
        },
    )
    v1 = json.loads(r_v1b.stdout)
    v1_stale_p = tmp_path / "v1_stale.jwt"
    v1_stale_p.write_text(v1["staleJwt"] + "\n", encoding="utf-8")
    v1_fresh_p = tmp_path / "v1_fresh.jwt"
    v1_fresh_p.write_text(v1["freshJwt"] + "\n", encoding="utf-8")

    for label, seal_str in (("9field", v1["seal9"]), ("11field", v1["seal11"])):
        v1_st = tmp_path / f"v1_{label}.json"
        v1_out = tmp_path / f"v1_{label}_out.jwt"
        v1_seal = v1_st.parent / f".{v1_st.name}.{init['cloud_account_pub']}.overflow-seal.json"
        v1_seal.write_text(seal_str + "\n", encoding="utf-8")
        os.chmod(v1_seal, 0o600)
        r_v1_stale = _run(
            "revoke", "--account-jwt-file", str(v1_stale_p), "--user-pub", u_cmp,
            "--out-jwt", str(v1_out), "--operator-pub", init["operator_pub"],
            "--seed-file", str(op_seed_file), "--state-file", str(v1_st),
        )
        assert r_v1_stale.returncode == 1
        assert "policy rollback" in json.loads(r_v1_stale.stdout)["error"]
        assert not v1_out.exists()
        r_v1_ok = _run(
            "revoke", "--account-jwt-file", str(v1_fresh_p), "--user-pub", u_cmp,
            "--out-jwt", str(v1_out), "--operator-pub", init["operator_pub"],
            "--seed-file", str(op_seed_file), "--state-file", str(v1_st),
        )
        assert r_v1_ok.returncode == 0, f"{label}: stdout={r_v1_ok.stdout} stderr={r_v1_ok.stderr}"
        assert v1_out.exists() and not v1_seal.exists()
        assert _decode_jwt_claims(v1_out.read_text(encoding="utf-8"))["nats"]["revocations"][u_cmp] > v1["sealIat"]

    # Interrupted 9-field v1 migration recovery: when the bridge returns migrated_v2_seal and Python
    # persists both the upgraded v2 seal and pending_revoke before crashing (before --out-jwt exists),
    # a subsequent retry recovers cleanly and unlinks the seal.
    r_mig_bridge = subprocess.run(
        [node, str(BRIDGE_JS), "revoke-user"],
        input=json.dumps({
            "account_jwt": v1["freshJwt"],
            "user_pub": u_cmp,
            "operator_pub": init["operator_pub"],
            "overflow_seal": v1["seal9"],
            "max_jwt_bytes": 128 * 1024,
        }),
        capture_output=True, text=True, check=True, timeout=30,
        env={**os.environ, "ADE_CLOUD_SIGNING_SEED": op_seed_file.read_text(encoding="utf-8").strip()},
    )
    mig_res = json.loads(r_mig_bridge.stdout)
    assert mig_res["ok"] is True and mig_res.get("migrated_v2_seal")
    intr_st = tmp_path / "v1_interrupted.json"
    intr_out = tmp_path / "v1_interrupted_out.jwt"
    intr_seal = intr_st.parent / f".{intr_st.name}.{init['cloud_account_pub']}.overflow-seal.json"
    intr_seal.write_text(mig_res["migrated_v2_seal"] + "\n", encoding="utf-8")
    os.chmod(intr_seal, 0o600)
    intr_st.write_text(json.dumps({
        "v": 2,
        "accounts": {
            init["cloud_account_pub"]: {
                "last_iat": mig_res["iat"],
                "revocations": mig_res["all_revocations"],
                "pending_revoke": {
                    "user_pub": u_cmp,
                    "out_jwt_path": str(intr_out.resolve()),
                    "jwt": mig_res["account_jwt"],
                    "iat": mig_res["iat"],
                    "revoked_at": mig_res["revoked_at"],
                },
            }
        },
        "sessions": {},
    }), encoding="utf-8")
    os.chmod(intr_st, 0o600)
    r_intr = _run(
        "revoke", "--account-jwt-file", str(v1_fresh_p), "--user-pub", u_cmp,
        "--out-jwt", str(intr_out), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(intr_st),
    )
    assert r_intr.returncode == 0, f"stdout={r_intr.stdout} stderr={r_intr.stderr}"
    assert intr_out.exists() and not intr_seal.exists()

    # Account JWT with non-integer (e.g. string) iat is rejected at verifyJwt before freshness/signing.
    bad_iat_builder = """
    import fs from 'node:fs';
    import { pathToFileURL } from 'node:url';
    const { fromSeed } = await import(pathToFileURL(process.env.NKEYS_JS).href);
    const baseJwt = fs.readFileSync(process.env.CLOUD_JWT, 'utf8').trim();
    const op = fromSeed(fs.readFileSync(process.env.OP_SEED_FILE, 'utf8').trim(), 'operator');
    const [seg0, seg1] = baseJwt.split('.');
    const claims = JSON.parse(Buffer.from(seg1, 'base64url').toString('utf8'));
    claims.iat = 'not-a-timestamp';
    const newSeg1 = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
    const sig = op.sign(Buffer.from(`${seg0}.${newSeg1}`, 'ascii')).toString('base64url');
    process.stdout.write(`${seg0}.${newSeg1}.${sig}`);
    """
    bad_iat_jwt = subprocess.run(
        [node, "--input-type=module", "-e", bad_iat_builder],
        capture_output=True, text=True, check=True, timeout=30,
        env={**os.environ, "NKEYS_JS": str(nkeys_js), "CLOUD_JWT": str(cloud_jwt_path), "OP_SEED_FILE": str(op_seed_file)},
    ).stdout.strip()
    bad_iat_file = tmp_path / "bad_iat.jwt"
    bad_iat_file.write_text(bad_iat_jwt + "\n", encoding="utf-8")
    r_bad_iat = _run(
        "revoke", "--account-jwt-file", str(bad_iat_file), "--user-pub", u_cmp,
        "--out-jwt", str(tmp_path / "bad_iat_out.jwt"), "--operator-pub", init["operator_pub"],
        "--seed-file", str(op_seed_file), "--state-file", str(tmp_path / "bad_iat_st.json"),
    )
    assert r_bad_iat.returncode == 1
    assert "positive safe integer" in json.loads(r_bad_iat.stdout)["error"]

    # Bridge stdin cap error reports the configured 4 MiB byte limit (not hardcoded 1 MiB).
    r_stdin = subprocess.run(
        [node, str(BRIDGE_JS), "verify-user"],
        input="x" * (4 * 1024 * 1024 + 16),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert r_stdin.returncode == 1
    assert "4194304 byte limit" in json.loads(r_stdin.stdout)["error"]
