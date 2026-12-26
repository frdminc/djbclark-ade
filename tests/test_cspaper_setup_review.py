"""Unit tests for skills/cspaper-review/scripts/setup-review.py hardening."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
from pathlib import Path
import signal
import statistics
import subprocess
import sys
import time
from uuid import uuid4

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "skills/cspaper-review/scripts/setup-review.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("cspaper_setup_review", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = _load_module()


def _join(*parts: str) -> str:
    return "".join(parts)


def _assert_redacted(name: str, raw: str, forbidden: list[str]) -> str:
    once = mod.sanitize_diagnostic(raw, max_len=None)
    twice = mod.sanitize_diagnostic(once, max_len=None)
    for needle in forbidden:
        assert needle not in once, f"{name}: leaked {needle!r} in {once!r}"
    assert once == twice, f"{name}: not idempotent: {once!r} != {twice!r}"
    assert "]]" not in once, f"{name}: double closing bracket in {once!r}"
    return once


def test_python310_ast_future_annotations_and_no_prod_assert():
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, feature_version=(3, 10))
    assert any(
        isinstance(node, ast.ImportFrom)
        and node.module == "__future__"
        and any(alias.name == "annotations" for alias in node.names)
        for node in tree.body
    )
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))


def test_keyboard_interrupt_returns_130_and_helpers_propagate(monkeypatch):
    def boom(_raw, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(mod, "_safe_home", lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
    monkeypatch.setattr(sys, "stdin", type("Tty", (), {"isatty": lambda self: True})())
    monkeypatch.setattr(mod, "_resolve_executable", lambda _name: "/usr/bin/true")
    assert mod.main([]) == 130

    monkeypatch.setattr(mod, "_validate_path_str", boom)
    with pytest.raises(KeyboardInterrupt):
        mod._read_regular_bytes("/tmp/unused")


def test_safe_io_and_home_validation(tmp_path, monkeypatch):
    good = tmp_path / "collector.py"
    good.write_bytes(b"print('ok')\n")
    assert mod._read_regular_bytes(good) == b"print('ok')\n"
    assert mod._verify_regular_file(good) == good

    link = tmp_path / "link.py"
    link.symlink_to(good)
    with pytest.raises(ValueError, match="symlink"):
        mod._read_regular_bytes(link)
    with pytest.raises(ValueError, match="symlink"):
        mod._verify_regular_file(link)

    with pytest.raises(ValueError, match="regular file"):
        mod._read_regular_bytes(tmp_path)
    with pytest.raises(ValueError, match="regular file"):
        mod._verify_regular_file(tmp_path)

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe.py"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="regular file"):
            mod._read_regular_bytes(fifo)
        with pytest.raises(ValueError, match="regular file"):
            mod._verify_regular_file(fifo)

    big = tmp_path / "big.py"
    big.write_bytes(b"x" * 128)
    with pytest.raises(ValueError, match="exceeds"):
        mod._read_regular_bytes(big, max_bytes=64)
    with pytest.raises(ValueError, match="exceeds"):
        mod._verify_regular_file(big, max_bytes=64)

    monkeypatch.setattr(os, "environ", {"HOME": str(tmp_path)})
    assert mod._safe_home() == tmp_path

    for bad_home in (
        None,
        "",
        "relative/home",
        "-leading",
        str(tmp_path / "a" / ".." / "b"),
        "/" + "a" * mod.MAX_HOME_LEN,
        "/" + "\u00e9" * (mod.MAX_HOME_LEN // 2 + 1),
        "/tmp/bad\x00dir",
        "/tmp/bad\ndir",
        "/tmp/bad\x1bdir",
        "/tmp/bad\u202edir",
        "/tmp/bad\ud800dir",
        "/tmp/bad\udfffdir",
    ):
        env = {} if bad_home is None else {"HOME": bad_home}
        monkeypatch.setattr(os, "environ", env)
        with pytest.raises(ValueError):
            mod._safe_home()


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "-broker",
        "a/../b",
        "a" * (mod.MAX_PATH_LEN + 1),
        "\u00e9" * (mod.MAX_PATH_LEN // 2 + 1),
        "p\x00q",
        "p\nq",
        "p\u202eq",
        "p\ud800q",
        "p\udfffq",
    ],
)
def test_validate_path_str_rejects_unsafe(bad_path):
    with pytest.raises(ValueError):
        mod._validate_path_str(bad_path, label="path")


@pytest.mark.parametrize(
    "payload",
    [
        '{"a":1,"a":2}',
        '{"n":' + ("9" * (mod.MAX_JSON_INT_DIGITS + 1)) + "}",
        '{"n":1e500}',
        '{"n":NaN}',
        '{"n":Infinity}',
        '{"n":-Infinity}',
        "[" * 2000 + "]" * 2000,
        " " * (mod.MAX_JSON_BYTES + 1),
        '{"bad\\u0000key":1}',
        '{"bad\\u202ekey":1}',
        '{"bad\\ud800key":1}',
    ],
)
def test_load_json_strict_rejects_bad_payloads(payload):
    with pytest.raises(ValueError):
        mod._load_json_strict(payload)


def test_strict_int_rejects_bool():
    assert mod._is_strict_int(1) is True
    assert mod._is_strict_int(0) is True
    assert mod._is_strict_int(True) is False
    assert mod._is_strict_int(False) is False


def test_subprocess_guards_timeout_reap_devnull_truncation_and_replace(tmp_path):
    with pytest.raises(ValueError):
        mod._run_subprocess([sys.executable, "-c", "pass"], timeout=0)
    with pytest.raises(ValueError):
        mod._run_subprocess([sys.executable, "-c", "pass"], timeout=float("nan"))

    # Child reading stdin sees immediate EOF (DEVNULL), emits invalid UTF-8.
    rc, out, err, trunc = mod._run_subprocess(
        [
            sys.executable,
            "-c",
            "import sys; d = sys.stdin.read(); sys.stdout.buffer.write(b'ok:' + d.encode() + b'\\xff'); "
            "sys.stderr.buffer.write(b'e\\xfe')",
        ],
        timeout=5.0,
        capture_stdout=True,
        capture_stderr=True,
    )
    assert rc == 0
    assert out == "ok:\ufffd"
    assert err == "e\ufffd"
    assert trunc is False

    # Bounded output capture sets truncated=True.
    rc, out, _err, trunc = mod._run_subprocess(
        [sys.executable, "-c", "print('a' * 2048)"],
        timeout=5.0,
        capture_stdout=True,
        max_output_bytes=128,
    )
    assert rc == 0
    assert trunc is True
    assert len(out) <= 129

    # Timeout reaps entire process group including background grandchild.
    pid_file = tmp_path / "grandchild.pid"
    child_code = (
        "import subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"open({str(pid_file)!r}, 'w', encoding='utf-8').write(str(p.pid)); "
        "time.sleep(30)"
    )
    with pytest.raises(subprocess.TimeoutExpired):
        mod._run_subprocess([sys.executable, "-c", child_code], timeout=0.5)
    assert pid_file.exists()
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 2.0
    alive = True
    while time.monotonic() < deadline:
        try:
            os.kill(grandchild_pid, 0)
        except ProcessLookupError:
            alive = False
            break
        time.sleep(0.05)
    if alive:
        try:
            os.kill(grandchild_pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    assert not alive, f"grandchild pid {grandchild_pid} survived killpg reap"


def test_main_links_nontty_and_sanitized_uuid_error(capsys):
    assert mod.main(["--links"]) == 0
    out = capsys.readouterr().out
    for line in mod.URLS:
        assert line in out

    with pytest.raises(SystemExit) as exc:
        mod.main(["--notify-agent", "bad\x1b[31m" + _join("to", "ken=zz99secret")])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert "zz99secret" not in err


def test_main_full_enrollment_and_notify_receipts(tmp_path, monkeypatch, capsys):
    agent_id = str(uuid4())
    successor_id = str(uuid4())
    collector = tmp_path / mod.COLLECTOR_RELPATH
    collector.parent.mkdir(parents=True)
    collector.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")

    broker = tmp_path / "broker"
    broker.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    broker.chmod(0o755)
    paseo = tmp_path / "paseo"
    paseo.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    paseo.chmod(0o755)

    env_map = {
        "HOME": str(tmp_path),
        "PATH": str(tmp_path),
        "PASEO_AGENT_ID": "caller-id",
        "PASEO_AGENT_CWD": "/tmp/caller",
        "PASEO_WORKSPACE_ID": "ws-id",
        mod.SECRET: _join("csp_live_", "should_be_stripped_123"),
    }
    monkeypatch.setattr(os, "environ", env_map)
    monkeypatch.setattr(sys, "stdin", type("Tty", (), {"isatty": lambda self: True})())
    monkeypatch.setattr(
        mod,
        "_resolve_executable",
        lambda name: str(broker) if name == "sudo-secretspec" else (str(paseo) if name == "paseo" else None),
    )

    calls: list[tuple[list[str], dict[str, str] | None]] = []
    verify_results = iter([1, 0])
    receipt_payload = json.dumps(
        {
            "agentId": successor_id,
            "status": "queued",
            "note": _join("ok \x1b[31m", "to", "ken=leak99val"),
        }
    )

    def fake_run(cmd, *, env=None, timeout=0, capture_stdout=False, capture_stderr=False, interactive=False, max_output_bytes=0):
        calls.append((cmd, env))
        if cmd[0] == str(broker):
            assert env is not None and mod.SECRET not in env
            assert not interactive
            return next(verify_results), "", "", False
        if len(cmd) > 2 and cmd[2] == str(collector):
            assert interactive is True
            assert env is not None and mod.SECRET not in env
            return 0, "", "", False
        assert cmd[0] == str(paseo)
        assert env is not None
        for stripped in mod._STRIPPED_PASEO_ENV:
            assert stripped not in env
        assert not interactive
        return 5, receipt_payload, _join("warn \x1b[32m", "Bea", "rer z9sec88tok"), False

    monkeypatch.setattr(mod, "_run_subprocess", fake_run)
    rc = mod.main(["--notify-agent", agent_id])
    assert rc == 0
    captured = capsys.readouterr()
    assert "\x1b" not in captured.out
    assert "\x1b" not in captured.err
    assert "leak99val" not in captured.out
    assert "z9sec88tok" not in captured.err
    assert successor_id in captured.out
    assert len(calls) == 4


def test_validate_receipt_edge_cases():
    uid = str(uuid4())
    ok, disp = mod._validate_receipt(json.dumps({"agentId": uid, "status": "sent"}), truncated=False)
    assert ok is True
    assert uid in disp

    sec = _join("Zz", "Secret", "99Val")
    ok, disp = mod._validate_receipt(
        json.dumps({"agentId": uid, "status": "queued", _join("api_", "key"): sec}),
        truncated=False,
    )
    assert ok is True
    assert sec not in disp

    for raw, trunc in (
        (json.dumps({"agentId": uid, "status": "sent"}), True),
        ('{"agentId":"' + uid + '","status":"sent","agentId":"' + uid + '"}', False),
        ('{"agentId":"not-a-uuid","status":"sent"}', False),
        (json.dumps({"agentId": uid, "status": "failed"}), False),
        (json.dumps({"agentId": uid, "status": True}), False),
        ("not-json \x1b[31m" + _join("to", "ken=", sec), False),
        ("[]", False),
    ):
        ok, disp = mod._validate_receipt(raw, truncated=trunc)
        assert ok is False
        assert "\x1b" not in disp
        assert sec not in disp


def test_verified_rejects_unsafe_broker_and_sanitizes_stderr(monkeypatch, capsys):
    with pytest.raises(ValueError):
        mod.verified("-bad-broker")

    monkeypatch.setattr(
        mod,
        "_run_subprocess",
        lambda *a, **kw: (1, "", _join("err \x1b[31m", "csp_live_", "abc123def456"), False),
    )
    assert mod.verified("/usr/bin/true") is False
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert "abc123def456" not in err

    monkeypatch.setattr(
        mod,
        "_run_subprocess",
        lambda *a, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(["x"], 1)),
    )
    assert mod.verified("/usr/bin/true") is False
    assert "Timed out" in capsys.readouterr().err


def test_redacts_all_secret_classes_and_is_idempotent():
    red = "[REDACTED]"
    sec = _join("S3cr", "etVal", "987654")
    sec2 = _join("AltS", "ecret", "445566")
    cases = [
        ("pem_rsa", _join("-----BE", "GIN RSA PRIVATE KEY-----\nabc123\n-----E", "ND RSA PRIVATE KEY-----"), ["abc123"]),
        ("pem_openssh", _join("-----BE", "GIN OPENSSH PRIVATE KEY-----\nxyz987\n-----E", "ND OPENSSH PRIVATE KEY-----"), ["xyz987"]),
        ("pem_trunc", _join("-----BE", "GIN PRIVATE KEY-----\n", sec), [sec]),
        ("ppk_r_only", _join("PuTTY-User-", "Key-File-3: ssh-ed25519\rEncryption: none\rComment: ", sec, "\rPrivate-", "Lines: 1\r", sec2, "\rPrivate-", "MAC: deadbeef0123"), [sec, sec2, "deadbeef0123"]),
        ("ppk_partial_hdrless", _join("Public-", "Lines: 1\\nAAAAC3Nza\\nPrivate-", "Lines: 1\\n", sec), [sec]),
        ("ppk_bad_tail_hdrless", _join("Private-", "Lines: 1\\n", sec, "\\nPrivate-", "MAC: deadbeefXYZ"), [sec, "deadbeefXYZ"]),
        (
            "ppk_v3_r_only_hdrless",
            _join(
                "Encryption: none\\rComment: ", sec,
                "\\rPublic-", "Lines: 1\\rAAAAC3\\rPrivate-", "Lines: 1\\r", sec2,
                "\\rPrivate-", "MAC: cafe0123",
            ),
            [sec, sec2, "cafe0123"],
        ),
        ("ppk_v3_r_only_mac", _join("AAAA", sec, "\\rPrivate-", "MAC: deadbeef0123"), [sec, "deadbeef0123"]),
        ("ppk_v3_r_only_mac_hash", _join("AAAA", sec, "\\rPrivate-", "Hash: deadbeef0123"), [sec, "deadbeef0123"]),
        ("ppk_json_escaped", _join('{"k":"Private-', "Lines: 1\\n", sec, "\\nPrivate-", 'MAC: deadbeefXYZ\\"}'), [sec, "deadbeefXYZ"]),
        ("der_b64_pkcs8_80", _join("key=", "MIIE", "AAAA", "A" * 72), ["MIIE"]),
        ("der_b64_mc4", _join("k=", "MC4", "CAQAw", "B" * 52), ["MC4CAQAw"]),
        ("age_secret_41", _join("AGE-", "SEC", "RET-", "KEY-1", "Q" * 25), ["Q" * 20]),
        ("age_secret_59", _join("AGE-", "SEC", "RET-", "KEY-1", "P" * 59), ["P" * 20]),
        ("age_secret_lower", _join("age-", "sec", "ret-", "key-1", "z" * 41), ["z" * 20]),
        ("slack_xoxb", _join("xo", "xb-123456-abcdef99"), ["123456-abcdef99"]),
        ("slack_wh_short", _join("https://hoo", "ks.sla", "ck.com/ser", "vices/T1/B2/abc"), ["T1/B2/abc"]),
        ("slack_gov", _join("https://hoo", "ks.sla", "ck-gov.com/ser", "vices/T123/B456/", sec), [sec]),
        ("discord_full", _join("https://dis", "cord.com/api/web", "hooks/1234567890/", sec), [sec, "1234567890"]),
        ("discord_rel", _join("/api/web", "hooks/123456789012345678/", sec), [sec, "123456789012345678"]),
        ("discord_rel_v9", _join("/api/v9/web", "hooks/123456789012345678/", sec), [sec, "123456789012345678"]),
        ("discord_rel_short", _join("/api/web", "hooks/12/AbCd12"), ["AbCd12", "12"]),
        ("discord_rel_pct", _join("%2fapi%2fv10%2fweb", "hooks%2f12345%2f", sec), [sec, "12345"]),
        ("gh_pat", _join("g", "hp_", "A" * 20), ["A" * 16]),
        ("aws_akia", _join("A", "KIA", "0123456789ABCDEF"), ["0123456789ABCDEF"]),
        ("csp_live", _join("csp_", "live_", sec), [sec]),
        ("jwt", _join("ey", "Jabcdefghij", ".", "klmnopqrstu", ".", "vwxyz123456"), ["klmnopqrstu"]),
        ("digest", _join("Authori", "zation: Di", "gest user", 'name="alice", res', 'ponse="', sec, '"'), [sec, "alice"]),
        ("digest_standalone", _join("Di", "gest user", 'name="alice", no', 'nce="', sec, '"'), [sec, "alice"]),
        ("dbl_bracket_digest", _join("Di", "gest [", red, "] ", sec), [sec]),
        ("dbl_bracket_digest_only", _join("Di", "gest [", red, "]"), []),
        ("env_tok", _join("API_TO", "KEN=", sec), [sec]),
        ("env_export_tok", _join("export TO", "KEN=", sec), [sec]),
        ("env_export_quoted", _join('export "TO', "KEN=", sec, '"'), [sec]),
        ("yaml_pw", _join("pass", "word: ", sec), [sec]),
        ("json_tok", _join('{"to', 'ken":"', sec, '"}'), [sec]),
        ("json_pw", _join('{"pass', 'word":"', sec, '"}'), [sec]),
        ("json_esc_kv", _join('{\\"to', 'ken\\":\\"', sec, '\\"}'), [sec]),
        ("json_esc_kv_dbl", _join('{\\\\"to', 'ken\\\\":\\\\"', sec, '\\\\"}'), [sec]),
        ("cli_u", _join("cu", "rl -", "u alice:", sec), ["alice", sec]),
        ("cli_u_spaced", _join("cu", "rl -", "u alice : ", sec), ["alice", sec]),
        ("cli_u_quoted", _join("cu", "rl -", 'u "alice:', sec, '"'), ["alice", sec]),
        ("crlf_hdr", _join("ok\r\nX-API-", "Key: ", sec, "\r\nX-Other: fine"), [sec]),
        ("crlf_hdr_esc", _join("ok\\r\\nX-Auth-", "Token: ", sec, "\\r\\nX-Other: fine"), [sec]),
        ("hdr_x_auth_token_nocolon", _join("X-Auth-", "Token ", sec), [sec]),
        ("ovh_app", _join("X-OVH-", "Application: ", sec), [sec]),
        ("ovh_consumer", _join("X-OVH-", "Consumer ", sec), [sec]),
        ("ovh_sig", _join("X-OVH-", "Signature: ", sec), [sec]),
        ("ovh_tok", _join("X-OVH-", "Token: ", sec), [sec]),
        ("prose_bearer", _join("Bea", "rer ", sec), [sec]),
        ("prose_tok", _join("access to", "ken is ", sec), [sec]),
        ("trail_q_dot_space", _join("https://example.com?to", "ken=", sec, ". Done"), [sec]),
        ("dbl_slash_eq_red_sp", _join("//=", red, " ", sec, "@example.com"), [sec]),
        ("dbl_slash_eq_sp_red_sp", _join("//= ", red, " ", sec, "@example.com/p"), [sec]),
        ("dbl_slash_eq_tab_red_sp", _join("//=\t", red, " ", sec, "@example.com/p"), [sec]),
        ("dbl_slash_eq_sp_red_sp_noat", _join("//= ", red, " ", sec), [sec]),
        ("dbl_slash_eq_red_sp_noat", _join("//=", red, " ", sec), [sec]),
        ("dbl_slash_eq_sp_red_red_sp", _join("url=//= ", red, " ", red, " ", sec, "@example.com/p"), [sec]),
        ("dbl_slash_eq_sp_red_mid_sp", _join("url=//= ", red, " ", sec, " ", red, "@example.com/p"), [sec]),
        ("dbl_slash_eq_red_mid_sp", _join("url=//=", red, " ", sec, " ", red, "@example.com/p"), [sec]),
        ("dbl_slash_eq_sp_red_only", _join("//= ", red), []),
        ("red_smug_pct_slash", _join("https://", red, "%2f", sec, "@example.com/p"), [sec]),
        ("red_smug_pct_slash_kv", _join("to", "ken=", red, "%2f", sec), [sec]),
        ("red_smug_at_slash_sp", _join("https://", red, "@ /", sec, "@example.com/p"), [sec]),
        ("red_smug_at_slash_pct", _join("https://", red, "%2f@/", sec, "@example.com/p"), [sec]),
        ("red_smug_at_slash_pct2", _join("https://", red, "%252f%2540", sec), [sec]),
        ("red_smug_at_slash_kv", _join("to", "ken=", red, "@/", sec), [sec]),
        ("red_smug_at_slash_rev", _join(sec, " @/ ", red), [sec]),
        ("red_at_bare_tok_tight", _join(red, "@", sec), [sec]),
        ("red_at_bare_tok_pct", _join(red, "%40", sec), [sec]),
        ("red_at_bare_tok_trail_sp", _join(red, " ", sec, " @"), [sec]),
        ("red_at_bare_tok_chain", _join(red, " @ ", sec, " @example.com"), [sec]),
        ("https_sp_at_colon_sp", _join("https://alice: ", sec, "@example.com"), ["alice", sec]),
        ("https_sp_at_colon_both_sp", _join("https://alice: ", sec, " @example.com"), ["alice", sec]),
        ("https_sp_at_two_tok", _join("https://alice ", sec, "@example.com"), ["alice", sec]),
        ("enc1_userinfo_pw", _join("https%3a%2f%2falice%3a", sec, "%40example.com"), ["alice", sec]),
        ("enc1_userinfo_pw_upper", _join("https%3A%2F%2Falice%3A", sec, "%40example.com"), ["alice", sec]),
        ("enc2_userinfo_pw", _join("https%253a%252f%252falice%253a", sec, "%2540example.com"), ["alice", sec]),
        ("enc2_userinfo_pw_upper", _join("https%253A%252F%252Falice%253A", sec, "%2540example.com"), ["alice", sec]),
        ("slash_only_pw_bare_spcol", _join("alice :/@db"), ["alice"]),
        ("slash_only_pw_bare_dblcol", _join("alice:://@example.com"), ["alice"]),
        ("slash_only_pw_bare_sp_sl", _join("alice: / @db"), ["alice"]),
        ("slash_only_pw_bare_sec", _join("alice:/@", sec), ["alice", sec]),
        ("at_slash_bare_uri_noslash", _join("https://@", sec, "/"), [sec]),
        ("at_slash_bare_uri_sp", _join("https://@ / ", sec), [sec]),
        ("at_slash_bare_uri_path", _join("https://example.com/", sec, "@/"), [sec]),
        ("at_slash_bare_pct_uri_noslash", _join("https%3a%2f%2f%40", sec, "%2f"), [sec]),
        ("at_slash_bare_raw_slash", _join("/", sec, "@/"), [sec]),
        ("at_slash_bare_raw_sp", _join(sec, " @/"), [sec]),
        ("at_slash_bare_raw_aftsp", _join(sec, "@ /"), [sec]),
        ("at_slash_bare_raw_pct", _join(sec, "%40%2f"), [sec]),
        ("cookie_hdr", _join("Coo", "kie: sess=", sec, "; other=1"), [sec]),
        ("set_cookie_hdr", _join("Set-Coo", "kie: sid=", sec, "; Path=/; HttpOnly"), [sec]),
        ("set_cookie_quoted", _join("Set-Coo", 'kie: sid="', sec, '"; Path=/; HttpOnly'), [sec]),
        ("cookie_crlf", _join("ok\r\nCoo", "kie: sess=", sec, "; a=1\r\nX-Ok: 1"), [sec]),
        ("cookie_crlf_esc", _join("ok\\r\\nSet-Coo", "kie: sid=", sec, "; Path=/\\r\\nX-Ok: 1"), [sec]),
        ("cookie_pct_crlf", _join("Coo", "kie:%20sid=", sec, ";a=1%0d%0aX-Ok:%201"), [sec]),
        ("cookie_crlf_next_sens", _join("ok\r\nCoo", "kie: sess=", sec, "\r\nX-API-K", "ey: ", sec2), [sec, sec2]),
        ("cookie_comma", _join("Set-Coo", "kie: sid=", sec, ", other=2"), [sec]),
        ("cookie_smug_after_red", _join("Coo", "kie: ", red, "; sid=", sec), [sec]),
        ("cookie_json", _join('{"Coo', 'kie":"sess=', sec, '"}'), [sec]),
        ("cookie_pydict", _join("headers={'Coo", "kie': 'sess=", sec, "'}"), [sec]),
        ("cookie_curl_h", _join('-H "Coo', "kie: sid=", sec, '; x=1"'), [sec]),
        ("ovh_consumer_key", _join("OVH_CONSU", "MER_KEY=", sec), [sec]),
        ("ovh_cons_key_q", _join('{"consu', 'merKey":"', sec, '"}'), [sec]),
        ("ovh_cons_key_esc", _join('{\\"consu', 'merKey\\":\\"', sec, '\\"}'), [sec]),
        ("ovh_cons_key_yaml", _join("consu", "merKey: ", sec), [sec]),
        ("ovh_cons_key_query", _join("https://example.com?consu", "mer_key=", sec), [sec]),
        ("ovh_app_key", _join("OVH_APPLI", "CATION_KEY=", sec), [sec]),
        ("ovh_app_key_q", _join('{"appli', 'cationKey":"', sec, '"}'), [sec]),
        ("ovh_app_key_esc", _join('{\\"appli', 'cationKey\\":\\"', sec, '\\"}'), [sec]),
        ("ovh_app_key_yaml_ovh", _join("ovh_appli", "cation_key: ", sec), [sec]),
        ("ovh_app_key_query_ovh", _join("https://example.com?ovh_appli", "cation_key=", sec), [sec]),
        ("red_smug_at_slash_nosl", _join("https://", red, "@", sec, "/p"), [sec]),
        ("red_smug_at_slash_pct40", _join("https://", red, "%40", sec, "/p"), [sec]),
        ("red_smug_at_slash_hdr", _join("https://", red, "@ /", sec), [sec]),
        ("red_smug_slash_mid", _join("https://", red, "/", sec, "/x@example.com/p"), [sec]),
        ("red_smug_slash_host", _join("https://", red, "/", sec, "@example.com/p"), [sec]),
        ("red_smug_slash_dbl_red", _join("https://", red, "/", sec, "/", red, "@example.com/p"), [sec]),
        ("red_smug_slash_bare", _join(red, "/", sec, "@example.com/p"), [sec]),
        ("red_smug_tok_sp", _join("to", "ken=", red, " ", sec), [sec]),
        ("red_smug_tok_sp_yaml", _join("to", "ken: ", red, " ", sec), [sec]),
        ("red_smug_tok_sp_apikey", _join("api_k", "ey=", red, " ", sec), [sec]),
        ("red_smug_tok_sp_bearer", _join("Bea", "rer ", red, " ", sec), [sec]),
        ("red_smug_tok_sp_chain", _join("to", "ken=", red, " ", red, " ", sec, " --verbose"), [sec]),
        ("red_smug_tok_sp_uri", _join("https://example.com?to", "ken=", red, " ", sec), [sec]),
        ("red_smug_tok_sp_uri_pct", _join("https://example.com?to", "ken=", red, "%20", sec), [sec]),
        ("red_smug_tok_sp_uri_amp", _join("https://example.com?to", "ken=", red, "%20", sec, "&ok=1"), [sec]),
        ("red_smug_stop_no_swallow", _join("to", "ken=", red, " is to", "ken=", sec), [sec]),
        ("red_smug_stop_hdr_no_swallow", _join("to", "ken=", red, " X-API-K", "ey: ", sec), [sec]),
        ("eq_dbl_slash_red_red_sp", _join("url=//", red, " ", red, " ", sec, "@example.com/p"), [sec]),
        ("eq_dbl_slash_red_red_sp_bare", _join("=//", red, " ", red, " ", sec, "@example.com/p"), [sec]),
        ("eq_dbl_slash_red_red_sp_sl", _join("=//", red, "/", red, " ", sec, "@example.com/p"), [sec]),
        ("eq_dbl_slash_red_red_sp_mid", _join("url=//", red, " ", sec, " ", red, "@example.com/p"), [sec]),
        ("eq_dbl_slash_red_red_sp_noat", _join("=//", red, " ", red, " ", sec), [sec]),
        ("eq_dbl_slash_red_red_only", _join("=//", red, " ", red), []),
        ("slash_only_pw_bare_colon1", _join("https://alice:/", sec, "@example.com/p"), ["alice", sec]),
        ("slash_only_pw_bare_colon1_bare", _join("alice:/", sec, "@example.com/p"), ["alice", sec]),
        ("slash_only_pw_bare_colon2", _join("https://alice: /", sec, "@example.com/p"), ["alice", sec]),
        ("slash_only_pw_bare_colon2_bare", _join("alice::/", sec, "@example.com/p"), ["alice", sec]),
        ("slash_only_pw_bare", _join("/", sec, "@example.com/p"), [sec]),
        ("slash_only_pw_bare_sp", _join("foo /", sec, "@example.com/p"), [sec]),
        ("slash_only_pw_bare_triple", _join("https:///", sec, "@example.com/p"), [sec]),
        ("cli_bearer_dbl_slash_red_red", _join("--oauth2-bea", "rer //", red, " ", red, " ", sec, "@example.com"), [sec]),
        ("cli_bearer_dbl_slash_red_red_sp", _join("--bea", "rer ", red, "//", red, " ", sec), [sec]),
        ("cli_bearer_dbl_slash_red_red_eq", _join("--oauth2-bea", "rer=//", red, " ", red, " ", sec), [sec]),
        ("cli_bearer_dbl_slash_prose", _join("Bea", "rer //", red, " ", red, " ", sec), [sec]),
        ("cli_bearer_dbl_slash_hdr", _join("Authori", "zation: Bea", "rer //", red, " ", red, " ", sec, "@example.com"), [sec]),
        ("ppk_mac_only_32", _join("Private-", "MAC: ", "01234567", "89abcdef", "01234567", "89abcdef"), [_join("01234567", "89abcdef", "01234567", "89abcdef")]),
        ("ppk_mac_only_64", _join("Private-", "MAC: ", "01234567", "89abcdef" * 3, "fedcba98", "76543210" * 3), [_join("01234567", "89abcdef" * 3, "fedcba98", "76543210" * 3)]),
        ("ppk_mac_prefix_64", _join("err Private-", "MAC: ", "01234567", "89abcdef" * 7), [_join("01234567", "89abcdef" * 7)]),
        ("ppk_mac_json_32", _join('{"Private-', 'MAC":"', "01234567", "89abcdef" * 3, '"}'), [_join("01234567", "89abcdef" * 3)]),
        ("ppk_mac_eq_64", _join("Private-", "MAC=", "01234567", "89abcdef" * 7), [_join("01234567", "89abcdef" * 7)]),
        ("ppk_mac_us_yaml_32", _join("private_", "mac: ", "01234567", "89abcdef" * 3), [_join("01234567", "89abcdef" * 3)]),
        ("ppk_mac_sp_32", _join("Private-", "MAC ", "01234567", "89abcdef" * 3), [_join("01234567", "89abcdef" * 3)]),
        ("ppk_mac_nl_64", _join("Private-", "MAC:\n", "01234567", "89abcdef" * 7), [_join("01234567", "89abcdef" * 7)]),
        ("ppk_mac_pct1_64", _join("Private-", "MAC%3A%20", "01234567", "89abcdef" * 7), [_join("01234567", "89abcdef" * 7)]),
        ("ppk_hash_only_32", _join("Private-", "Hash: ", "fedcba98", "76543210" * 3), [_join("fedcba98", "76543210" * 3)]),
        ("ppk_hash_only_64", _join("Private-", "Hash: ", "fedcba98", "76543210" * 7), [_join("fedcba98", "76543210" * 7)]),
        ("ppk_hash_prefix_64", _join("err Private-", "Hash: ", "fedcba98", "76543210" * 7), [_join("fedcba98", "76543210" * 7)]),
        ("ppk_hash_json_64", _join('{"Private-', 'Hash":"', "fedcba98", "76543210" * 7, '"}'), [_join("fedcba98", "76543210" * 7)]),
        ("ppk_hash_eq_32", _join("Private-", "Hash=", "fedcba98", "76543210" * 3), [_join("fedcba98", "76543210" * 3)]),
        ("ppk_hash_sp_64", _join("Private-", "Hash ", "fedcba98", "76543210" * 7), [_join("fedcba98", "76543210" * 7)]),
        ("ppk_hash_nl_32", _join("Private-", "Hash:\n", "fedcba98", "76543210" * 3), [_join("fedcba98", "76543210" * 3)]),
        ("ppk_hash_pct2_32", _join("Private-", "Hash%253A%2520", "fedcba98", "76543210" * 3), [_join("fedcba98", "76543210" * 3)]),
        ("slash_only_pw_bare_colon2_u", _join("u:", sec, "/x@example.com/p"), ["u:", sec]),
        ("slash_only_pw_bare_colon2_sp", _join("u: ", sec, "/x@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon2_dblsl", _join("u:", sec, "//x@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon2_2seg", _join("u:", sec, "/a/b@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon2_pfx", _join("err u:", sec, "/x@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon2_https", _join("https://u:", sec, "/x@example.com/p"), [sec]),
        ("enc1_tok", _join("to", "ken%3D", sec), [sec]),
        ("enc1_tok_amp", _join("to", "ken%3D", sec, "%26ok=1"), [sec]),
        ("enc1_tok_colon", _join("to", "ken%3A%20", sec), [sec]),
        ("enc1_tok_json", _join("%22to", "ken%22%3A%22", sec, "%22"), [sec]),
        ("enc1_tok_paren", _join("%28to", "ken%3D", sec, "%29"), [sec]),
        ("enc1_tok_brack", _join("%5Bto", "ken%3D", sec, "%5D"), [sec]),
        ("enc1_tok_smug", _join("to", "ken%3D", red, "%20", sec), [sec]),
        ("enc1_tok_stop_next", _join("to", "ken%3D", red, "%20is%20to", "ken%3D", sec), [sec]),
        ("enc2_tok", _join("to", "ken%253D", sec), [sec]),
        ("enc2_tok_q", _join("https://example.com%3fto", "ken%253d", sec), [sec]),
        ("enc2_tok_q2", _join("https://example.com%253fto", "ken%253D", sec), [sec]),
        ("enc2_tok_amp", _join("a=1%2526to", "ken%253D", sec), [sec]),
        ("enc2_tok_colon", _join("to", "ken%253A%2520", sec), [sec]),
        ("enc2_tok_json", _join("%2522to", "ken%2522%253A%2522", sec, "%2522"), [sec]),
        ("enc2_tok_smug", _join("to", "ken%253D", red, "%2520", sec), [sec]),
        ("enc2_tok_stop_next", _join("to", "ken%253D", red, "%2520is%2520to", "ken%253D", sec), [sec]),
        ("enc1_bearer", _join("Authori", "zation%3A%20Bea", "rer%20", sec), [sec]),
        ("enc1_bearer_bare", _join("Bea", "rer%20", sec), [sec]),
        ("enc1_bearer_crlf", _join("Authori", "zation%3A%20Bea", "rer%20", sec, "%0D%0AX-Ok%3A%201"), [sec]),
        ("enc1_bearer_nocolon", _join("Authori", "zation%20Bea", "rer%20", sec), [sec]),
        ("enc1_bearer_smug", _join("Bea", "rer%20", red, "%20", sec), [sec]),
        ("enc1_digest_hdr", _join("Authori", "zation%3A%20Di", "gest%20user", "name%3D%22alice%22%2C%20res", "ponse%3D%22", sec, "%22"), [sec, "alice"]),
        ("enc2_bearer", _join("Authori", "zation%253A%2520Bea", "rer%2520", sec), [sec]),
        ("enc2_bearer_bare", _join("Bea", "rer%2520", sec), [sec]),
        ("enc2_bearer_crlf", _join("Authori", "zation%253A%2520Bea", "rer%2520", sec, "%250D%250AX-Ok%253A%25201"), [sec]),
        ("enc2_bearer_nocolon", _join("Authori", "zation%2520Bea", "rer%2520", sec), [sec]),
        ("enc2_bearer_smug", _join("Bea", "rer%2520", red, "%2520", sec), [sec]),
        ("enc2_digest_hdr", _join("Authori", "zation%253A%2520Di", "gest%2520user", "name%253D%2522alice%2522%252C%2520res", "ponse%253D%2522", sec, "%2522"), [sec, "alice"]),
        ("enc1_cookie", _join("Coo", "kie%3A%20sid%3D", sec), [sec]),
        ("enc1_cookie_set", _join("Set-Coo", "kie%3A%20sid%3D", sec, "%3B%20Path%3D%2F"), [sec]),
        ("enc1_cookie_crlf", _join("Coo", "kie%3A%20sid%3D", sec, "%0D%0AX-Ok%3A%201"), [sec]),
        ("enc1_cookie_crlf_sens", _join("Coo", "kie%3A%20sid%3D", sec, "%0D%0AX-API-K", "ey%3A%20", sec2), [sec, sec2]),
        ("enc1_cookie_json", _join("%22Coo", "kie%22%3A%22sid%3D", sec, "%22"), [sec]),
        ("enc1_cookie_smug", _join("Coo", "kie%3A%20", red, "%3B%20sid%3D", sec), [sec]),
        ("enc2_cookie", _join("Coo", "kie%253A%2520sid%253D", sec), [sec]),
        ("enc2_cookie_set", _join("Set-Coo", "kie%253A%2520sid%253D", sec, "%253B%2520Path%253D%252F"), [sec]),
    ]
    for name, raw, forbidden in cases:
        _assert_redacted(name, raw, forbidden)

    # Pass-2 idempotency preserves trailing path for at_slash_bare_* forms.
    for name, raw, expected in (
        ("at_slash_bare_uri", _join("https://example.com/", sec, "@/p"), f"https://example.com/{red}@/p"),
        ("at_slash_bare_pct_uri", _join("https://example.com/", sec, "%40%2fp"), f"https://example.com/{red}%40%2fp"),
        ("at_slash_bare_raw", _join(sec, "@/p"), f"{red}@/p"),
        ("at_slash_bare_raw_leading_slash", _join("/", sec, "@/p"), f"/{red}@/p"),
        ("at_slash_bare_uri_host", _join("https://@", sec, "/p"), f"https://@{red}/p"),
    ):
        once = mod.sanitize_diagnostic(raw, max_len=None)
        twice = mod.sanitize_diagnostic(once, max_len=None)
        assert sec not in once, f"{name}: leaked {sec!r} in {once!r}"
        assert once == expected, f"{name}: {once!r} != {expected!r}"
        assert twice == expected, f"{name}: not idempotent: {once!r} != {twice!r}"

    # Trailing delimiters preserved on CLI user flags (7/7 + bare curl -u).
    for name, raw, expected in (
        ("tc_comma", _join("cu", "rl -u alice:", sec, ", ok"), f"curl -u {red}, ok"),
        ("tc_semi", _join("cu", "rl -u alice:", sec, "; ok"), f"curl -u {red}; ok"),
        ("tc_dot", _join("cu", "rl -u alice:", sec, ". ok"), f"curl -u {red}. ok"),
        ("tc_paren", _join("(cu", "rl -u alice:", sec, ")"), f"(curl -u {red})"),
        ("tc_dq", _join("cu", 'rl -u "alice:', sec, '"'), f'curl -u "{red}"'),
        ("tc_sq", _join("cu", "rl -u 'alice:", sec, "'"), f"curl -u '{red}'"),
        ("tc_brack", _join("[cu", "rl -u alice:", sec, "]"), f"[curl -u {red}]"),
        ("tc_bare_comma", _join("cu", "rl -u ", sec, ", ok"), f"curl -u {red}, ok"),
        ("tc_bare_semi", _join("cu", "rl -u ", sec, "; ok"), f"curl -u {red}; ok"),
        ("tc_bare_dot", _join("cu", "rl -u ", sec, ". ok"), f"curl -u {red}. ok"),
    ):
        once = mod.sanitize_diagnostic(raw, max_len=None)
        twice = mod.sanitize_diagnostic(once, max_len=None)
        assert once == expected, f"{name}: {once!r} != {expected!r}"
        assert twice == expected, f"{name}: not idempotent: {once!r} != {twice!r}"

    # Anchored prefix_redacted_start must NOT swallow harmless text between an earlier [REDACTED] and %2f.
    anchored_inp = _join(red, " harmless https://", red, "%2f", sec, "@example.com/p")
    anchored_out = mod.sanitize_diagnostic(anchored_inp, max_len=None)
    assert "harmless" in anchored_out
    assert sec not in anchored_out
    assert mod.sanitize_diagnostic(anchored_out, max_len=None) == anchored_out

    # DER PKCS#8 length boundary: 79 chars preserved, 80 chars redacted.
    assert "MIIE" in mod.sanitize_diagnostic(_join("key=", "MIIE", "AAAA", "A" * 71), max_len=None)
    assert "MIIE" not in mod.sanitize_diagnostic(_join("key=", "MIIE", "AAAA", "A" * 72), max_len=None)

    # Bracketed CLI/scheme forms preserve outer unmatched closing bracket idempotently.
    for inp, expected in (
        (_join("[cu", "rl -", "u ", red, "]"), _join("[cu", "rl -", "u ", red, "]")),
        (_join("[cu", "rl -", "u alice:", sec, "]"), _join("[cu", "rl -", "u ", red, "]")),
        (_join("[cu", "rl -", "u ", sec, "]"), _join("[cu", "rl -", "u ", red, "]")),
        (_join("[Bea", "rer ", red, "]"), _join("[Bea", "rer ", red, "]")),
        (_join("[Author", "ization: Bea", "rer ", red, "]"), _join("[Author", "ization: Bea", "rer ", red, "]")),
        (_join("cu", "rl -", "u ", red, "]"), _join("cu", "rl -", "u ", red, "]")),
        (_join("[https://example.com?to", "ken=", sec, "]"), _join("[https://example.com?to", "ken=", red, "]")),
    ):
        once = mod.sanitize_diagnostic(inp, max_len=None)
        twice = mod.sanitize_diagnostic(once, max_len=None)
        assert once == expected, f"bracket form {inp!r} -> {once!r} != {expected!r}"
        assert twice == expected, f"bracket form not idempotent: {once!r} != {twice!r}"


def test_load_json_strict_handles_recursion_error(monkeypatch):
    def boom(*_args, **_kwargs):
        raise RecursionError("too deep")

    monkeypatch.setattr(json, "loads", boom)
    with pytest.raises(ValueError, match="nesting depth"):
        mod._load_json_strict("{}")


def test_ansi_controls_surrogates_truncation_and_preservation():
    red = "[REDACTED]"
    dirty = (
        "\x1b]0;evil\x07\x1bP1;dcs\x1b\\\x1b[31m\x1b(B"
        + "\u061c\u202e\u2066\u200b\ufeff\ud800\udfff\x00\x07\x7f\x9b31m"
        + "hello"
    )
    assert mod.sanitize_diagnostic(dirty, max_len=None) == "hello"

    for safe in (
        "https://example.com/docs/@alice/guide?page=2",
        "https://example.com:8443/@alice/post",
        "https://example.com/users/alice@example.com/profile",
        "contact alice@example.com for details",
        "see https://example.com contact alice@example.com",
        "email:alice@example.com",
        "mailto:alice@example.com",
        "python -u app.py && sort -u items.txt",
        "git push -u origin main",
        "git@github.com:org/repo.git",
        '{"a":["' + red + '"]}',
        _join("X-Auth-", "Token is missing"),
        _join("X-Ovh-", "Timestamp: 1700000000"),
        _join("Coo", "kie: is missing"),
        _join("the to", "ken / key is missing"),
        _join("the to", "ken count is 42 items"),
        _join("to", "ken=", red, " --verbose"),
        _join("to", "ken_count=42"),
        _join("to", "ken_ttl=3600"),
        _join("my-to", "ken-name=keep"),
        _join("Bea", "rer ", red, " good news arrived"),
        _join("the to", "ken ", red, " is 42 items"),
        "Encryption: AES-256\\nComment: benign note",
        "https://@example.com/path",
        "https://" + red + "@example.com/path",
        _join("OVH_APPLI", "CATION_KEY_NAME=keep"),
        _join("//= ", red, " --verbose"),
        _join("//= ", red, " ok"),
        "https://example.com:8443/users/alice@example.com/profile",
        "http://localhost:3000/users/alice@example.com/profile",
        "error: docs/alice@example.com",
        _join("to", "ken_count%3D42"),
        _join("to", "ken%3A%20missing"),
        _join("Coo", "kie%3A%20is%20missing"),
        _join("error Private-", "MAC: is missing"),
    ):
        assert mod.sanitize_diagnostic(safe, max_len=None) == safe

    assert "keep" not in mod.sanitize_diagnostic(_join("my-to", "ken=keep"), max_len=None)

    # Truncation must never split [REDACTED] or combining sequences.
    cut_red = mod._truncate_safe("ab " + red + " cd", 8)
    assert "[R" not in cut_red and cut_red.endswith("...")
    cut_comb = mod._truncate_safe("ae\u0301e\u0301x", 5)
    assert cut_comb == "a..."
    cut_full_comb = mod._truncate_safe("e\u0301e\u0301e\u0301", 5)
    assert cut_full_comb == "e\u0301..."


def _median_sanitize_time(payload: str) -> float:
    samples = []
    for _ in range(3):
        t0 = time.perf_counter()
        mod.sanitize_diagnostic(payload, max_len=None)
        samples.append(time.perf_counter() - t0)
    return statistics.median(samples)


def test_sanitizer_50k_timings_and_linear_scaling():
    probes = {
        "plain": "a" * 50000,
        "lbrackets": "[" * 50000,
        "lrbrackets": "[" * 25000 + "]" * 25000,
        "ats": "@" * 50000,
        "at_sp": "@ " * 25000,
        "dbl_slash": "//" * 25000,
        "scheme_only": "://" * 16600,
        "pct40": "%40" * 16600,
        "pct2f": "%2f" * 16600,
        "esc_q": '\\"' * 25000,
        "colons": ":" * 50000,
        "equals": "=" * 50000,
        "dashes": "-" * 50000,
        "tok_sp": _join("to", "ken ") * 8300,
        "bearer_sp": _join("Bea", "rer ") * 7100,
        "digest_sp": _join("Di", "gest ") * 7100,
        "curl_u_sp": _join("cu", "rl -u ") * 6200,
        "cli_u_100k": _join("cu", "rl -u ") * 12500,
        "pub_lines": _join("Public-", "Lines: 1\n") * 3300,
        "priv_mac": _join("Private-", "MAC: ") * 3800,
        "one_at": "x" * 25000 + "@" + "y" * 25000,
        "csi": "\x1b[" * 25000,
        "osc": "\x1b]" * 25000,
        "surrogate": "\ud800" * 50000,
        "red_rep": "[REDACTED]" * 5000,
        "red_at": "[REDACTED]@" * 4500,
        "red_pct2f": "[REDACTED]%2f" * 3800,
        "https_rep": "https://" * 6200,
        "https_ats_sp": "https://@ " * 5000,
        "https_bare_at": "https://a" * 5555 + "@",
        "enc2_https_rep": "https%253A%252F%252F" * 2630,
        "pct_mixed": "%25%2f%40%3a" * 4166,
        "tok_lbrack": _join("to", "ken=[") * 7142,
        "qs_rep": "a=1&" * 12500,
        "dbl_slash_tok": "//a " * 12500 + "@",
        "cookie_rep": _join("Coo", "kie: a=1; b=2\r\n") * 2777,
        "cookie_q_rep": _join("Coo", 'kie: "') * 5555,
        "eq_dbl_red": "=//[REDACTED] [REDACTED] " * 2000,
        "red_smug_sp": _join("to", "ken=[REDACTED] ") + "[REDACTED] " * 4500,
        "red_slash_at": "[REDACTED]/a/" * 3800 + "@",
        "pct_mac_inline": _join("x Private-", "MAC: ") * 3500,
        "pct_auth_hdr": _join("Authori", "zation%3A%20Bea", "rer%20a%0d%0a") * 1500,
        "pct2_auth_hdr": _join("Authori", "zation%253A%2520Bea", "rer%2520a%250d%250a") * 1100,
        "pct_cookie_rep": _join("Coo", "kie%3A%20a%3D1%3B%20b%3D2%0d%0a") * 1600,
        "pct2_cookie_rep": _join("Coo", "kie%253A%2520a%253D1%253B%2520b%253D2%250d%250a") * 1200,
        "pct_smug_sp": _join("to", "ken%253d[REDACTED]%2520") + "[REDACTED]%2520" * 3000,
        "slash_colon_at": "u:a/b/c/d/e/f/g@" * 3125,
    }
    slow: list[str] = []
    for name, payload in probes.items():
        med = _median_sanitize_time(payload)
        if med >= 0.30:
            med = _median_sanitize_time(payload)
        if med >= 0.30:
            slow.append(f"{name}={med:.4f}s")
    assert not slow, f"50k probes exceeded 0.30s: {', '.join(slow)}"

    scaling_probes = [
        ("https_ats_sp", "https://@ ", 1250, 5000),
        ("https_bare_at", "https://a", 1388, 5555),
        ("cookie_rep", _join("Coo", "kie: a=1; b=2\r\n"), 694, 2777),
        ("eq_dbl_red", "=//[REDACTED] [REDACTED] ", 500, 2000),
        ("cli_u", _join("cu", "rl -u "), 3125, 12500),
        ("pct_mac_inline", _join("x Private-", "MAC: "), 875, 3500),
        ("pct2_auth_hdr", _join("Authori", "zation%253A%2520Bea", "rer%2520a%250d%250a"), 275, 1100),
    ]
    nonlinear: list[str] = []
    for name, unit, n_lo, n_hi in scaling_probes:
        t_lo = _median_sanitize_time(unit * n_lo)
        t_hi = _median_sanitize_time(unit * n_hi)
        ratio = t_hi / max(t_lo, 0.005)
        if ratio >= 7.5:
            t_lo = _median_sanitize_time(unit * n_lo)
            t_hi = _median_sanitize_time(unit * n_hi)
            ratio = t_hi / max(t_lo, 0.005)
        if ratio >= 7.5:
            nonlinear.append(f"{name}={t_lo:.4f}s->{t_hi:.4f}s({ratio:.2f}x)")
    assert not nonlinear, f"probes scaled nonlinearly for 4x input: {', '.join(nonlinear)}"
