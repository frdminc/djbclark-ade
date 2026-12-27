"""OpenCode Go cost policy (bin/go_model_policy.py) and the router rows that consume it.

The acp-run / acp-dispatch enforcement tests left with those shims (Wave 6 deletion, 2026-11-14)."""

import importlib.util
from pathlib import Path
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("go_model_policy", ROOT / "bin/go_model_policy.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


def test_economical_luna_is_not_gated_just_for_a_lower_monthly_allotment():
    assert policy.classification("opencode-go/gpt-6-luna") == "routine"
    assert policy.refusal("opencode-go/gpt-6-luna", timeout=1800) is None


def test_high_allowance_go_workhorses_are_routine():
    for model in ("hy4-flash", "hy4", "glm-5.3", "glm-5.3-flash", "mimo-v2.6-flash"):
        assert policy.classification("opencode-go/" + model) == "routine"
        assert policy.refusal("opencode-go/" + model, timeout=1800) is None


@pytest.mark.parametrize(
    "model",
    [
        "kimi-k3",
        "kimi-k3.1-pro",
        "deepseek-v4-pro",
        "kimi-k2.7-code",
        "minimax-m4",
        "glm-5.4",
        "qwen4-max",
        "step-5",
        "gemini-4-argon",
        "mimo-v2.6-pro",
        "hy4-preview",
    ],
)
def test_known_costly_models_require_explicit_advice(model):
    assert "advisory-only" in policy.refusal("opencode-go/" + model, timeout=600)


def test_unknown_go_is_not_implicitly_cheap_or_an_advisor():
    assert "unclassified" in policy.refusal("opencode-go/new-model", advisory=True,
                                             timeout=600, perm="read-only")
    assert policy.classification("opencode/deepseek-v4-pro") is None
    assert policy.classification("sipb/deepseek-v4-pro") is None


def test_grok_is_outside_the_go_advisory_allowlist():
    assert "unclassified" in policy.refusal(
        "opencode-go/grok-4.7", advisory=True, timeout=600, perm="read-only",
    )


@pytest.mark.parametrize("timeout", [0, -1, 601, float("nan"), float("inf")])
def test_advisory_deadline_cannot_be_unbounded(timeout):
    assert "timeout" in policy.refusal("opencode-go/kimi-k3", advisory=True,
                                        timeout=timeout, perm="read-only")


def test_advice_requires_read_only_and_small_requested_context():
    assert "read-only" in policy.refusal("opencode-go/kimi-k3", advisory=True, timeout=600)
    assert policy.refusal("opencode-go/kimi-k3", advisory=True, timeout=600,
                          perm="read-only", context="64k") is None
    assert "context" in policy.refusal("opencode-go/kimi-k3", advisory=True, timeout=600,
                                        perm="read-only", context="1m")


def test_curated_go_default_routes_use_only_routine_models():
    import tomllib
    data = tomllib.loads((ROOT / "config/ade.toml").read_text())
    go = next(s for s in data["service"] if s["name"] == "opencode-go")
    assert go["billing"] == "subscription"
    assert all(policy.classification(m.split()[0]) == "routine" for m in go["models"].values())


def test_routine_router_refuses_a_costly_config_regression():
    sys.path.insert(0, str(ROOT / "bin"))
    import route_agent
    from dataclasses import replace
    svc = replace(route_agent.BY_NAME["opencode-go"], models={"code": "opencode-go/kimi-k3"})
    with pytest.raises(ValueError, match="routine Go routing"):
        route_agent.suggest_model(svc, "code", {})


def _join(*parts: str) -> str:
    return "".join(parts)


def _assert_redacted_and_idempotent(raw: str, forbidden: tuple[str, ...]) -> str:
    once = policy._sanitize_diagnostic(raw, max_len=4096)
    twice = policy._sanitize_diagnostic(once, max_len=4096)
    assert twice == once
    for needle in forbidden:
        assert needle not in once
    return once


def test_python310_ast_and_no_swallowed_keyboard_interrupt(monkeypatch):
    import ast

    source = (ROOT / "bin/go_model_policy.py").read_text(encoding="utf-8")
    ast.parse(source, feature_version=(3, 10))

    def boom(_path):
        raise KeyboardInterrupt

    monkeypatch.setattr(policy, "_read_regular_utf8", boom)
    with pytest.raises(KeyboardInterrupt):
        policy.policy()


def test_safe_io_rejects_symlink_fifo_dir_oversize_and_invalid_utf8(tmp_path, monkeypatch):
    import os

    valid = tmp_path / "policy.json"
    valid.write_text('{"routine_models":["a"],"advisory_models":["b"]}', encoding="utf-8")
    monkeypatch.setattr(policy, "POLICY_PATH", valid)
    assert policy.policy()["routine_models"] == ["a"]

    link = tmp_path / "link.json"
    link.symlink_to(valid)
    monkeypatch.setattr(policy, "POLICY_PATH", link)
    with pytest.raises(ValueError, match="symlink"):
        policy.policy()

    monkeypatch.setattr(policy, "POLICY_PATH", tmp_path)
    with pytest.raises(ValueError, match="regular file"):
        policy.policy()

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "fifo.json"
        os.mkfifo(fifo)
        monkeypatch.setattr(policy, "POLICY_PATH", fifo)
        with pytest.raises(ValueError, match="regular file"):
            policy.policy()

    big = tmp_path / "big.json"
    big.write_bytes(b" " * (policy.MAX_POLICY_BYTES + 1))
    monkeypatch.setattr(policy, "POLICY_PATH", big)
    with pytest.raises(ValueError, match="exceeds"):
        policy.policy()

    bad_utf8 = tmp_path / "bad.json"
    bad_utf8.write_bytes(b'{"routine_models":["\xff"],"advisory_models":[]}')
    monkeypatch.setattr(policy, "POLICY_PATH", bad_utf8)
    with pytest.raises(UnicodeDecodeError):
        policy.policy()


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "a" * (policy.MAX_PATH_LEN + 1),
        "\u00e9" * (policy.MAX_PATH_LEN // 2 + 1),
        "cfg\x00.json",
        "cfg\n.json",
        "cfg\x1b.json",
        "cfg\u202e.json",
        "cfg\ud800.json",
        "cfg\udfff.json",
    ],
)
def test_safe_io_rejects_unsafe_paths(bad_path):
    with pytest.raises(ValueError, match="invalid policy path"):
        policy._read_regular_utf8(bad_path)


@pytest.mark.parametrize(
    "payload",
    [
        '{"routine_models":["a"],"routine_models":["b"],"advisory_models":[]}',
        '{"routine_models":[],"advisory_models":[],"advisory_timeout_seconds":' + ("9" * 1001) + "}",
        '{"routine_models":[],"advisory_models":[],"advisory_timeout_seconds":1e500}',
        '{"routine_models":[],"advisory_models":[],"advisory_timeout_seconds":NaN}',
        '{"routine_models":[],"advisory_models":[],"advisory_timeout_seconds":Infinity}',
        '{"routine_models":[],"advisory_models":[],"advisory_timeout_seconds":true}',
        '{"routine_models":[],"advisory_models":[],"advisory_context_tokens":false}',
        '{"routine_models":[],"advisory_models":[],"advisory_context_tokens":1.5}',
        '{"routine_models":["a"],"advisory_models":["A"]}',
        '{"routine_models":["a\\u0000"],"advisory_models":[]}',
        '{"routine_models":["a\\u202e"],"advisory_models":[]}',
        '{"routine_models":[123],"advisory_models":[]}',
        '{"routine_models":[{"k":"v"}],"advisory_models":[]}',
        '{"routine_models":[],"advisory_models":[],"routine_context":{"warn":true}}',
        "[" * 2000 + "]" * 2000,
        " " * (policy.MAX_POLICY_BYTES + 1),
        "[]",
        '{"bad\\ud800key":1,"routine_models":[],"advisory_models":[]}',
    ],
)
def test_strict_json_and_policy_validation_reject_bad_inputs(payload):
    with pytest.raises(ValueError):
        data = policy._load_json_strict(payload)
        policy._validate_policy_data(data)


def test_model_context_timeout_and_perm_validation():
    for dirty in (
        "opencode-go/hy4-flash\x00",
        "opencode-go/hy4-flash\n",
        "opencode-go/hy4-flash\x1b[31m",
        "opencode-go/\u202ehy4-flash",
        "opencode-go/\ud800hy4-flash",
        "opencode-go/\udfffhy4-flash",
        "opencode-go/\u212aimi-k3",
        "opencode-go/" + "x" * policy.MAX_MODEL_LEN,
    ):
        assert policy.classification(dirty) == "unclassified"
        msg = policy.refusal(dirty)
        assert "unclassified" in msg
        assert "\x1b" not in msg
        assert "\u202e" not in msg
        assert "\x00" not in msg

    assert policy.classification("opencode-go/hy4-flash") == "routine"
    assert policy.classification("OpenCode-Go/HY4-Flash") == "routine"
    assert policy.classification(123) is None
    assert policy.classification("opencode/hy4-flash") is None

    for bad_ctx in (True, False, -1, float("nan"), float("inf"), 10**400, "64k\n", "٦٤k", "1" * 65, object()):
        assert policy.context_tokens(bad_ctx) is None
    assert policy.context_tokens(64000) == 64000.0
    assert policy.context_tokens("64k") == 64000.0
    assert policy.context_tokens("0.5m") == 500000.0

    assert "advisory-only" in policy.refusal("opencode-go/kimi-k3", advisory="yes", timeout=60, perm="read-only")
    assert "timeout" in policy.refusal("opencode-go/kimi-k3", advisory=True, timeout=True, perm="read-only")
    assert "timeout" in policy.refusal("opencode-go/kimi-k3", advisory=True, timeout="60", perm="read-only")
    assert "read-only" in policy.refusal("opencode-go/kimi-k3", advisory=True, timeout=60, perm=123)


def test_refusal_sanitizes_embedded_secrets_and_truncates_safely():
    fake_gh = _join("gh", "p_", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "UvWx", "Yz01", "2345", "6789")
    dirty = _join("opencode-go/", "\x1b]0;spoof\x07", "\x1b[31m", "\u202e", fake_gh, "\ud800")
    msg = policy.refusal(dirty)
    assert fake_gh not in msg
    assert "\x1b" not in msg
    assert "\u202e" not in msg
    assert "[REDACTED]" in msg

    combined = "e\u0301" * 20
    trunc = policy._truncate_safe(combined, 9)
    assert len(trunc) <= 9
    assert not trunc.endswith("\u0301...") or trunc.endswith("e\u0301...")
    assert policy._truncate_safe("abcd[REDACTED]ef", 10) == "abcd..."
    assert len(policy._truncate_safe("\u00e9" * 20, 20, max_bytes=10).encode("utf-8")) <= 10


def test_diagnostic_sanitizer_controls_and_all_secret_classes():
    ctrl = _join("ok", "\x1b]0;title\x07", "\x1b]1;st\x1b\\", "\x1b[31;1m", "\x9b0m", "\x1b(B", "\u202e", "\u200b", "\ud800", "\x00", "end")
    assert _assert_redacted_and_idempotent(ctrl, ("\x1b", "\x9b", "\u202e", "\u200b", "\ud800", "\x00", "title", "st")) == "okend"

    # PPK with \r, headerless PPK, and bad_tail PPK.
    ppk_body = _join("AAAA", "BBBB", "CCCC", "DDDD", "1111")
    ppk_mac = _join("dead", "beef", "0123", "4567", "89ab", "cdef")
    ppk_cr = _join(
        "Pu", "TTY-User-", "Key-File-2: ssh-ed25519\r",
        "Encryp", "tion: none\r",
        "Comment: test\r",
        "Public-", "Lines: 1\r", ppk_body, "\r",
        "Private-", "Lines: 1\r", ppk_body, "\r",
        "Private-", "MAC: ", ppk_mac,
    )
    _assert_redacted_and_idempotent(ppk_cr, (ppk_body, ppk_mac))

    ppk_headerless = _join("Private-", "Lines: 1\r\n", ppk_body, "\r\n", "Private-", "MAC: ", ppk_mac)
    _assert_redacted_and_idempotent(ppk_headerless, (ppk_body, ppk_mac))

    bad_tail = _join("bad_tail_", "sec", "ret_999")
    bad_mac = _join("bad_tail_", "ma", "c")
    ppk_bad_tail = _join(
        "Pu", "TTY-User-", "Key-File-3: ssh-ed25519\r",
        "Key-", "Derivation: Argon2id\r",
        "Private-", "Lines: 1\r", ppk_body, "\r",
        bad_tail, "!\r",
        "Private-", "MAC: !!!", bad_mac, "!!!",
    )
    _assert_redacted_and_idempotent(ppk_bad_tail, (ppk_body, bad_tail, bad_mac))

    # PEM block.
    pem_val = _join("ZXhh", "bXBs", "ZS1w", "ZW0t", "Ym9keQ==")
    pem = _join("-" * 5, "BE", "GIN PRIVATE ", "KEY", "-" * 5, "\n", pem_val, "\n", "-" * 5, "E", "ND PRIVATE ", "KEY", "-" * 5)
    _assert_redacted_and_idempotent(pem, (pem_val,))

    # DER base64 PKCS#8 (80+ chars) immediately after `=`.
    der_val = _join("M", "II", "EvQIB", "ADANB", "gkqhk", "iG9w0", "BAQEF", "AASCB", "Kcwgg", "SjAgE", "AAoIB", "AQC", "9" * 40, "==")
    _assert_redacted_and_idempotent("blob=" + der_val, (der_val,))

    # age, slack, gov slack, discord, relative discord, GitHub PAT, AWS key.
    age_val = _join(
        "AGE-", "SEC", "RET-", "KEY-1",
        "QPZRY9", "X8GF2T", "VDW0S3", "JN54KH", "CE6MUA", "7LQPZR",
        "Y9X8GF", "2TVDW0", "S3JN54", "KHCE",
    )
    _assert_redacted_and_idempotent(age_val, (age_val,))

    slack_tok = _join("xo", "xb-", "123456-", "789012-", "abc", "defXYZ")
    _assert_redacted_and_idempotent(slack_tok, (slack_tok,))

    slack_wh_short = _join("https://", "hoo", "ks.", "sla", "ck.com/", "ser", "vices/T1/B2/ab3")
    _assert_redacted_and_idempotent(slack_wh_short, ("T1/B2/ab3",))

    slack_gov = _join("https://", "hoo", "ks.", "sla", "ck-g", "ov.com/", "ser", "vices/T123/B456/govXYZ")
    _assert_redacted_and_idempotent(slack_gov, ("govXYZ",))

    disc_tok = _join("tok", "ABC", "def", "123")
    rel_tok = _join("rel", "ABC", "def", "123")
    disc_full = _join("https://", "dis", "cord.com/api/", "web", "hooks/123456789/", disc_tok)
    disc_rel = _join("/api/", "web", "hooks/123456789/", rel_tok)
    _assert_redacted_and_idempotent(disc_full, (disc_tok,))
    _assert_redacted_and_idempotent(disc_rel, (rel_tok,))

    gh_val = _join("gh", "p_", "12345", "67890", "abcde", "fghij", "KLMNO", "PQRST")
    aws_val = _join("AK", "IA", "IOSF", "ODNN", "7EXA", "MPLE")
    _assert_redacted_and_idempotent(gh_val, (gh_val,))
    _assert_redacted_and_idempotent(aws_val, (aws_val,))

    # digest, digest_standalone, dbl_bracket_digest.
    dig_resp = _join("abcdef", "012345", "6789")
    hdr_dig = _join("Authori", "zation: Di", "gest user", "name=\"alice\", re", "alm=\"r\", respo", "nse=\"", dig_resp, "\"")
    _assert_redacted_and_idempotent(hdr_dig, (dig_resp, "alice"))
    stand_dig = _join("Di", "gest user", "name=\"bob\", respo", "nse=\"", dig_resp, "\"")
    _assert_redacted_and_idempotent(stand_dig, (dig_resp, "bob"))
    dbl_dig = _join("[[Di", "gest user", "name=carol, respo", "nse=", dig_resp, "]]")
    out_dbl = _assert_redacted_and_idempotent(dbl_dig, (dig_resp, "carol"))
    assert "[[" not in out_dbl

    # env_tok, env_export_tok, quoted export, yaml_pw, json_tok, json_pw, json_esc_kv.
    sec_a = _join("val", "_9988_", "xyz")
    _assert_redacted_and_idempotent(_join("MY_", "TO", "KEN=", sec_a), (sec_a,))
    _assert_redacted_and_idempotent(_join("export MY_", "TO", "KEN=", sec_a), (sec_a,))
    _assert_redacted_and_idempotent(_join("export \"MY_", "TO", "KEN=", sec_a, "\""), (sec_a,))
    _assert_redacted_and_idempotent(_join("export 'MY_", "TO", "KEN=", sec_a, "'"), (sec_a,))
    _assert_redacted_and_idempotent(_join("model=foo MY_", "TO", "KEN=", sec_a), (sec_a,))
    _assert_redacted_and_idempotent(_join("db_", "pass", "word: ", sec_a), (sec_a,))
    _assert_redacted_and_idempotent(_join("{\"", "to", "ken\":\"", sec_a, "\"}"), (sec_a,))
    _assert_redacted_and_idempotent(_join("{\"", "data", "base_", "pass", "word\":\"", sec_a, "\"}"), (sec_a,))
    _assert_redacted_and_idempotent(_join("{\\\"", "api_", "key", "\\\":\\\"", sec_a, "\\\"}"), (sec_a,))

    # cli_u, cli_u_spaced, cli_u_quoted.
    cli_sec = _join("s3cr", "3t_cli")
    _assert_redacted_and_idempotent(_join("cmd ", "-u ", "alice", ":", cli_sec), (cli_sec,))
    _assert_redacted_and_idempotent(_join("cmd ", "-u  ", "alice", " : ", cli_sec), (cli_sec,))
    _assert_redacted_and_idempotent(_join("cmd ", "-u ", "\"alice", ":", cli_sec, " extra\""), (cli_sec,))
    _assert_redacted_and_idempotent(_join("cmd ", "-u", "'alice", ":", cli_sec, "'"), (cli_sec,))
    _assert_redacted_and_idempotent(_join("cmd --user=\"alice", ":", cli_sec, "\""), (cli_sec,))

    # crlf_hdr, OVH headers, hdr_x_auth_token_nocolon, prose_bearer, prose_tok.
    ovh_sec = _join("ovh", "_9988_", "sig")
    crlf = _join("ok\r\nAuthori", "zation: Bea", "rer ", sec_a, "\r\nnext")
    _assert_redacted_and_idempotent(crlf, (sec_a,))
    crlf_enc = _join("ok%0d%0aAuthori", "zation:%20Bea", "rer%20", sec_a, "%0d%0anext")
    _assert_redacted_and_idempotent(crlf_enc, (sec_a,))
    for ovh_name in ("Appli" + "cation", "Consu" + "mer", "Signa" + "ture"):
        _assert_redacted_and_idempotent(_join("X-Ovh-", ovh_name, ": ", ovh_sec), (ovh_sec,))
    _assert_redacted_and_idempotent(_join("X-Auth-", "Token ", sec_a), (sec_a,))
    _assert_redacted_and_idempotent(_join("sent bea", "rer ", sec_a), (sec_a,))
    _assert_redacted_and_idempotent(_join("using to", "ken is ", sec_a), (sec_a,))
    assert policy._sanitize_diagnostic(_join("to", "ken is expired")) == _join("to", "ken is expired")

    # trail_q_dot_space, dbl_slash_eq_red_sp, red_at_bare_tok, https_sp_at,
    # enc2_userinfo_pw/_upper, slash_only_pw_bare, at_slash_bare*.
    ui_pw = _join("pw", "9988", "zz")
    q_res = _assert_redacted_and_idempotent(
        _join("https://user:", ui_pw, "@example.com/p?", "to", "ken=", sec_a, ". Next"),
        (ui_pw, sec_a),
    )
    assert ". Next" in q_res
    _assert_redacted_and_idempotent(_join("https://=[REDACTED] ", ui_pw, "@example.com/"), (ui_pw,))
    _assert_redacted_and_idempotent(_join("[REDACTED]@", ui_pw, "@example.com/"), (ui_pw,))
    _assert_redacted_and_idempotent(_join("https:// user:", ui_pw, "@example.com/"), (ui_pw,))
    _assert_redacted_and_idempotent(_join("https://user: ", ui_pw, "@example.com/"), (ui_pw,))
    _assert_redacted_and_idempotent(_join("https%253a%252f%252fuser%253a", ui_pw, "%2540example.com"), (ui_pw,))
    _assert_redacted_and_idempotent(_join("https%253A%252F%252Fuser%253A", ui_pw, "%2540example.com"), (ui_pw,))
    _assert_redacted_and_idempotent(_join("//", ui_pw, "@example.com/"), (ui_pw,))
    _assert_redacted_and_idempotent(_join("/:", ui_pw, "@example.com/"), (ui_pw,))
    _assert_redacted_and_idempotent(_join(ui_pw, "@/bare"), (ui_pw,))
    _assert_redacted_and_idempotent(_join("https://", ui_pw, "@/bare"), (ui_pw,))
    assert policy._sanitize_diagnostic("see https://example.com and email alice@example.com") == (
        "see https://example.com and email alice@example.com"
    )
    assert policy._sanitize_diagnostic("https://[REDACTED]@example.com") == "https://[REDACTED]@example.com"


def test_diagnostic_sanitizer_wave2_regressions_and_trail_cli():
    sec = _join("SeCr", "3t_W2_", "9988Zz")
    ppk_b = _join("AAAA", "BBBB", "CCCC", "DDDD", "1111", "2222")
    ppk_b2 = _join("EEEE", "FFFF", "GGGG", "HHHH", "3333", "4444")
    ppk_m = _join("dead", "beef", "0123", "4567", "89ab", "cdef")
    scheme = _join("ht", "tps://")

    # Headerless escaped PPK fragments + MAC-only escaped fragment + JSON quote preservation.
    _assert_redacted_and_idempotent(_join("Private-", "Lines: 1\\n", ppk_b), (ppk_b,))
    _assert_redacted_and_idempotent(
        _join("Encryp", "tion: none\\nPublic-", "Lines: 1\\n", ppk_b, "\\nPrivate-", "Lines: 1\\n", ppk_b2),
        (ppk_b, ppk_b2),
    )
    json_ppk = _assert_redacted_and_idempotent(
        _join('{"k":"Private-', "Lines: 1\\n", ppk_b, '","ok":1}'),
        (ppk_b,),
    )
    assert json_ppk == '{"k":"[REDACTED]","ok":1}'
    _assert_redacted_and_idempotent(
        _join(
            "Encryp", "tion: none\\nPublic-", "Lines: 1\\n", ppk_b,
            "\\nPrivate-", "Lines: 1\\n", ppk_b2,
            "\\nbad_tail_", sec, "!\\nPrivate-", "MAC: ", ppk_m,
        ),
        (ppk_b, ppk_b2, sec, ppk_m),
    )
    _assert_redacted_and_idempotent(
        _join(
            "Key-", "Derivation: Argon2id\\rArgon2-Memory: 8192\\rArgon2-Passes: 13\\r",
            "Argon2-Parallelism: 1\\rArgon2-Salt: ", ppk_m,
            "\\rPrivate-", "Lines: 1\\r", ppk_b2, "\\rPrivate-", "MAC: ", ppk_m,
        ),
        (ppk_b2, ppk_m),
    )
    _assert_redacted_and_idempotent(
        _join("Key-", "Derivation: Argon2id\\rArgon2-Salt: ", sec, "\\rPrivate-", "MAC: ", ppk_m),
        (sec, ppk_m),
    )
    _assert_redacted_and_idempotent(_join("prefix\\rPrivate-", "MAC: ", ppk_m, "\\r"), (ppk_m,))

    # 79-char DER PKCS#8 fragments.
    der79 = _join("M", "II", "A" * 76)
    _assert_redacted_and_idempotent("blob=" + der79, (der79,))

    # OVH consumer key (env, JSON, escaped JSON, YAML, header).
    _assert_redacted_and_idempotent(_join("OVH_CONSU", "MER_KEY=", sec), (sec,))
    _assert_redacted_and_idempotent(_join('{"consu', 'merKey":"', sec, '"}'), (sec,))
    _assert_redacted_and_idempotent(_join('{\\"consu', 'merKey\\":\\"', sec, '\\"}'), (sec,))
    _assert_redacted_and_idempotent(_join("consu", "merKey: ", sec), (sec,))
    _assert_redacted_and_idempotent(_join("X-", "Ovh-Consu", "mer-Key: ", sec), (sec,))

    # [REDACTED] smuggling, double-slash, bare slash/at-slash, CLI bearer, and spaced userinfo.
    for sample in (
        _join(scheme, "[REDACTED]@/", sec, "@example.com/p"),
        _join("[REDACTED]@/", sec, "@example.com/p"),
        _join(scheme, "[REDACTED]/", sec, "@example.com/p"),
        _join("[REDACTED]/", sec, "@example.com/p"),
        _join(scheme, "[REDACTED]%2f", sec, "%40example.com/p"),
        _join("[REDACTED] ", sec, "@example.com/p"),
        _join(scheme, "[REDACTED] ", sec, "@example.com/p"),
        _join(scheme, sec, " [REDACTED]@example.com/p"),
        _join("Authori", "zation: Bea", "rer [REDACTED] ", sec),
        _join("Bea", "rer [REDACTED] ", sec),
        _join("to", "ken [REDACTED] ", sec),
        _join("to", "ken=[REDACTED] ", sec),
        _join("to", "ken: [REDACTED] ", sec),
        _join(scheme, "example.com/p?to", "ken=[REDACTED] ", sec),
        _join(scheme, "x=[REDACTED] ", sec, "@example.com/p"),
        _join("x=//[REDACTED][REDACTED] ", sec, "@example.com/p"),
        _join("x=//[REDACTED] [REDACTED] ", sec, "@example.com/p"),
        _join("to", "ken=//[REDACTED] [REDACTED] ", sec),
        _join("/", sec, "@example.com/p"),
        _join("/: ", sec, "@example.com/p"),
        _join("/ ", sec, "@example.com/p"),
        _join(scheme, "@/", sec, "@example.com/p"),
        _join(scheme, "@%2f", sec, "%40example.com/p"),
        _join("@/", sec, "@example.com/p"),
        _join("a.", sec, "@/p"),
        _join("cmd --bea", "rer //[REDACTED] [REDACTED] ", sec),
        _join("cmd --oauth2-bea", "rer //[REDACTED] [REDACTED] ", sec),
        _join("cmd --bea", "rer //[REDACTED] [REDACTED]", sec),
        _join("Bea", "rer //[REDACTED] [REDACTED] ", sec),
        _join("[REDACTED]", sec, "@example.com/p"),
        _join(sec, "[REDACTED]@example.com/p"),
        _join(sec, "@[REDACTED]@example.com/p"),
        _join("[REDACTED]@ ", sec, "@example.com/p"),
        _join("[REDACTED]@", sec, " @example.com/p"),
        _join("to", "ken=[REDACTED]@", sec),
        _join("Bea", "rer [REDACTED]@", sec),
        _join("to", "ken: [REDACTED]@", sec),
        _join(scheme, "a ", sec, "@example.com/p"),
        _join(scheme, " ", sec, " @example.com/p"),
        _join(scheme, "user : ", sec, "@example.com/p"),
        _join(scheme, "user: ", sec, " @example.com/p"),
    ):
        _assert_redacted_and_idempotent(sample, (sec,))

    # trail_cli 7/7 punctuation preservation + idempotency.
    trail_cases = (
        (_join("(cmd ", "-u ", "alice:", sec, ")"), "(cmd -u [REDACTED])"),
        (_join("cmd ", "-u ", "alice:", sec, ", next"), "cmd -u [REDACTED], next"),
        (_join("cmd ", "-u ", "alice:", sec, "; echo hi"), "cmd -u [REDACTED]; echo hi"),
        (_join("cmd ", "-u ", "alice:", sec, "."), "cmd -u [REDACTED]."),
        (_join('"cmd ', "-u ", "alice:", sec, '"'), '"cmd -u [REDACTED]"'),
        (_join("'cmd ", "-u ", "alice:", sec, "'"), "'cmd -u [REDACTED]'"),
        (_join("[cmd ", "-u ", "alice:", sec, "]"), "[cmd -u [REDACTED]]"),
    )
    for raw, expected in trail_cases:
        assert _assert_redacted_and_idempotent(raw, (sec,)) == expected

    # Preservation & CRLF/env/bearer idempotency checks.
    for safe in (
        _join("bea", "rer of good news arrived"),
        _join("the to", "ken count is 42 items"),
        _join("to", "ken_ttl=3600"),
        "git push -u origin main",
        _join(scheme, "example.com:8080 and alice@example.com"),
        "mailto:alice@example.com",
    ):
        assert policy._sanitize_diagnostic(safe, max_len=4096) == safe

    crlf_xnext = _assert_redacted_and_idempotent(
        _join("Authori", "zation: Bea", "rer ", sec, "\r\nX-Next: ok"),
        (sec,),
    )
    assert "X-Next: ok" in crlf_xnext
    env_email = _assert_redacted_and_idempotent(
        _join("MY_TO", "KEN=", sec, " alice@example.com"),
        (sec,),
    )
    assert "alice@example.com" in env_email
    bearer_url = _assert_redacted_and_idempotent(
        _join("cmd --bea", "rer ", sec, " ", scheme, "example.com"),
        (sec,),
    )
    assert _join(scheme, "example.com") in bearer_url


def test_diagnostic_sanitizer_50k_linear_timings():
    import time

    n = 50_000
    scheme = _join("ht", "tps://")
    cases = {
        "open_brackets": "[" * n,
        "brackets_red": "[" * (n // 2) + "[REDACTED]" + "]" * (n // 2 - 10),
        "at_runs": ("a@" * (n // 2)),
        "p40_runs": ("a%40" * (n // 4)),
        "p2540_runs": ("a%2540" * (n // 6)),
        "dbl_slash": ("//" * (n // 2)),
        "https_sp": scheme + "a" + (" " * n),
        "https_bare_at": (scheme + "@") * (n // 9),
        "https_ats_sp": scheme + ("@ " * (n // 2)),
        "enc2_https_rep_at": _join("ht", "tps%253a%252f%252fa%2540") * 2000,
        "backslashes": "\\" * n,
        "esc_quotes": '\\"' * (n // 2),
        "osc_unterm": "\x1b]a" * (n // 3),
        "csi_runs": "\x1b[31m" * (n // 5),
        "der_prefix": _join("=M", "II", "A" * 75) * (n // 79),
        "mii_runs": _join("M", "II") * (n // 3),
        "digest_spam": _join("Di", "gest ") * (n // 7),
        "ppk_spam": _join("Pu", "TTY-User-", "Key-File-2:\r") * (n // 22),
        "ppk_esc_spam": _join("Pu", "TTY-User-", "Key-File-2:\\r") * (n // 23),
        "pem_spam": _join("-" * 5, "BE", "GIN ") * (n // 11),
        "kv_spam": '{"a":1},' * (n // 8),
        "eq_spam": "model=x " * (n // 8),
        "cli_u_spam": "-u a " * (n // 5),
        "quote_open": _join("to", 'ken="') + ("a" * n),
        "tok_lbrack": _join("to", "ken ") + ("[" * n),
    }
    for name, sample in cases.items():
        trials = []
        out = ""
        for _ in range(3):
            t0 = time.perf_counter()
            out = policy._sanitize_diagnostic(sample, max_len=policy.MAX_DIAGNOSTIC_LEN)
            trials.append(time.perf_counter() - t0)
        trials.sort()
        assert trials[1] < 0.25, f"{name} median took {trials[1]:.4f}s"
        assert policy._sanitize_diagnostic(out, max_len=policy.MAX_DIAGNOSTIC_LEN) == out
