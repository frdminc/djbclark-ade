"""Security hardening tests for skills/research/scripts/research_check.py."""
from __future__ import annotations

import ast
import functools
import http.server
import importlib.util
import os
import socketserver
import ssl
import stat
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "research" / "scripts" / "research_check.py"


def _join(*parts: str) -> str:
    return "".join(parts)


@functools.lru_cache(maxsize=1)
def _load():
    spec = importlib.util.spec_from_file_location("research_check_hardened", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _build_core_probes() -> list[tuple[str, str, list[str]]]:
    sk_val = _join("sk", "-", "proj-", "AbCdEfGhIjKlMnOpQrStUvWx")
    aiza_val = _join("AI", "za", "SyAbCdEfGhIjKlMnOpQrStUvWxYz12345")
    gl_val = _join("gl", "pat", "-", "a1b2c3d4e5f6g7h8i9j0")
    hf_val = _join("hf", "_", "AbCdEfGhIjKlMnOpQrStUvWxYz123456")
    jwt_val = _join(
        "eyJ", "hbGciOiJIUzI1NiJ9", ".",
        "eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0", ".",
        "sIgNaTuReVaLuE987654321",
    )
    cookie_sec = _join("sessionid", "=", "supersecretvalue999")
    pem_body = _join("MII", "EowIBAAKCAQEA", "0123456789abcdef" * 4)
    pem_val = _join(
        "-----BEGIN ", "RSA PRIVATE KEY", "-----\n",
        pem_body, "\n",
        "-----END ", "RSA PRIVATE KEY", "-----",
    )
    pgp_val = _join(
        "-----BEGIN ", "PGP PRIVATE KEY BLOCK", "-----\n",
        "lQOYBFtestbody9999\n",
        "-----END ", "PGP PRIVATE KEY BLOCK", "-----",
    )
    ppk_hash_sec = _join("deadbeef", "cafebabe", "11223344", "55667788")
    ppk_hash_val = _join(
        "PuTTY-User-Key-File-2: ssh-rsa\n",
        "Encryption: none\nComment: test\n",
        "Private-Hash: ", ppk_hash_sec,
    )
    ppk_esc_body = _join("AAAABBBBCCCCDDDD", "EEEEFFFFGGGGHHHH")
    ppk_esc_mac = _join("aabbccdd", "eeff0011", "22334455", "66778899")
    ppk_esc_val = _join(
        "Private-Lines: 2", "\\n", ppk_esc_body, "\\n",
        "Private-MAC: ", ppk_esc_mac,
    )
    ppk_mac_only_sec = _join("99887766", "55443322", "1100aabb", "ccddeeff")
    ppk_mac_only = _join("wrap", "\\n", "Private-MAC: ", ppk_mac_only_sec)
    age_sec = _join("1abcde", "fghijk", "lmnopq", "rstuvwx")
    age_val = _join("age", "-sec", "ret-key-", age_sec)
    der_val = _join("MII", "EvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC", "X" * 45)
    userinfo_pct_sec = _join("my", "p%40ss", "word")
    userinfo_pct_uri = _join("https://", "alice:", userinfo_pct_sec, "@example.com/resource")
    at_slash_sec = _join("bare", "tok", "999")
    at_slash_uri = _join(at_slash_sec, "%40", "/internal/path")
    enc1_sec = _join("enc", "one", "pass")
    enc1_uri = _join("https%3A%2F%2F", "bob%3A", enc1_sec, "%40example.com%2Fdocs")
    enc2_sec = _join("enc", "two", "pass")
    enc2_uri = _join("https%253A%252F%252F", "carol%253A", enc2_sec, "%2540example.com")
    enc2_mix_a_sec = _join("mix", "alpha", "pw")
    enc2_mix_a = _join("dave%253A", enc2_mix_a_sec, "%40example.com")
    enc2_mix_b_sec = _join("mix", "beta", "pw")
    enc2_mix_b = _join("eve:", enc2_mix_b_sec, "%2540example.com")
    digest_nonce = _join("dcd98b71", "02dd2f0e")
    digest_resp = _join("6629fae4", "9393a053")
    digest_hdr = _join(
        "Authorization", ": ", "Digest ",
        'username="mufasa", realm="test@host", nonce="', digest_nonce,
        '", response="', digest_resp, '"',
    )
    return [
        ("openai_sk", sk_val, [sk_val]),
        ("google_aiza", aiza_val, [aiza_val]),
        ("gitlab_pat", gl_val, [gl_val]),
        ("hf_tok", hf_val, [hf_val]),
        ("jwt", jwt_val, [jwt_val, "sIgNaTuReVaLuE987654321"]),
        ("cookie_hdr", _join("Cookie", ": ", cookie_sec), ["supersecretvalue999"]),
        ("set_cookie_hdr", _join("Set-Cookie", ": ", cookie_sec, "; HttpOnly"), ["supersecretvalue999"]),
        ("pem_key", pem_val, [pem_body, "RSA PRIVATE KEY"]),
        ("pgp_key", pgp_val, ["lQOYBFtestbody9999", "PGP PRIVATE KEY BLOCK"]),
        ("ppk_hash_only", ppk_hash_val, [ppk_hash_sec]),
        ("ppk_headerless_escaped", ppk_esc_val, [ppk_esc_body, ppk_esc_mac]),
        ("ppk_mac_only", ppk_mac_only, [ppk_mac_only_sec]),
        ("age_secret", age_val, ["abcdefghijklmnopqrstuvwx"]),
        ("der_pkcs8_80", der_val, ["EvQIBADANBgkqhkiG9w0"]),
        ("http_userinfo_pct", userinfo_pct_uri, ["p%40ss", "alice:"]),
        ("at_slash_bare_pct_uri", at_slash_uri, [at_slash_sec]),
        ("enc1", enc1_uri, [enc1_sec]),
        ("enc2", enc2_uri, [enc2_sec]),
        ("enc2_mixed_colon_at_a", enc2_mix_a, [enc2_mix_a_sec]),
        ("enc2_mixed_colon_at_b", enc2_mix_b, [enc2_mix_b_sec]),
        ("digest", digest_hdr, [digest_nonce, digest_resp, "mufasa"]),
    ]


def _build_webhook_probes() -> list[tuple[str, str, list[str]]]:
    d_short_tok = _join("disc", "Short", "Tok123")
    d_long_tok = _join("disc", "Long", "Tok456")
    d_short = _join("https://", "discord.com", "/api/webhooks/", "12345", "/", d_short_tok)
    d_long = _join("https://", "canary.discordapp.com", "/api/v10/webhooks/", "1" * 22, "/", d_long_tok)
    s_short_tok = _join("S", "hort", "Tok9")
    s_short = _join("https://", "hooks.slack.com", "/services/", "T1", "/", "B2", "/", s_short_tok)
    s_gov_tok = _join("G", "ov", "Tok88")
    s_gov = _join("https://", "hooks.slack-gov.com", "/services/", "T01", "/", "B02", "/", s_gov_tok)
    t_tok = _join("teams", "Hook", "Sec77")
    t_outlook = _join(
        "https://", "outlook.office.com", "/webhook/",
        "11111111-1111-1111-1111-111111111111", "@",
        "22222222-2222-2222-2222-222222222222",
        "/IncomingWebhook/", t_tok, "/33333333-3333-3333-3333-333333333333",
    )
    t_b2 = _join(
        "https://", "contoso.webhook.office.com", "/webhookb2/",
        "11111111-1111-1111-1111-111111111111", "@",
        "22222222-2222-2222-2222-222222222222",
        "/IncomingWebhook/", t_tok, "/33333333-3333-3333-3333-333333333333",
    )
    t_rel = _join(
        "/webhookb2/", "11111111-1111-1111-1111-111111111111", "@",
        "22222222-2222-2222-2222-222222222222",
        "/IncomingWebhook/", t_tok, "/33333333",
    )
    t_logic = _join(
        "https://", "prod-00.westus.logic.azure.com:443", "/workflows/",
        t_tok, "/triggers/manual/paths/invoke?api-version=2016-06-01&sig=", t_tok,
    )
    t_power = _join(
        "https://", "default.environment.api.powerplatform.com",
        "/powerautomate/automations/direct/workflows/",
        t_tok, "/triggers/manual/paths/invoke?api-version=1&sig=", t_tok,
    )
    tg_tok = _join("A" * 18, "B" * 17)
    tg_url = _join("https://api.telegram.org/", "bot", "123456789:", tg_tok)
    return [
        ("discord_short_id", d_short, [d_short_tok]),
        ("discord_22_id", d_long, [d_long_tok]),
        ("slack_short", s_short, [s_short_tok]),
        ("slack_gov", s_gov, [s_gov_tok]),
        ("teams_outlook", t_outlook, [t_tok]),
        ("teams_webhookb2", t_b2, [t_tok]),
        ("teams_rel", t_rel, [t_tok]),
        ("teams_logic_azure", t_logic, [t_tok]),
        ("teams_powerplatform", t_power, [t_tok]),
        ("telegram_bot", tg_url, [tg_tok]),
    ]


def _build_ovh_probes() -> list[tuple[str, str, list[str]]]:
    ck = _join("ovhck", "secret999")
    cq = _join("ovhcq", "secret888")
    ak = _join("ovhak", "secret777")
    hdr = _join("ovhhdr", "secret666")
    return [
        ("ovh_consumer_key", _join("ovh_consumer_key", "=", ck), [ck]),
        ("ovh_cons_key_q", _join("https://api.ovh.com/1.0/me?ovh_cons_key", "=", cq, "&ok=1"), [cq]),
        ("ovh_cons_key_quoted", _join("ovh_cons_key", "='", cq, "'"), [cq]),
        ("ovh_app_key", _join("ovh_app_key", ": ", ak), [ak]),
        ("ovh_app_key_eq", _join("OVH_APP_KEY", "=", ak), [ak]),
        ("ovh_header", _join("X-Ovh-Consumer", ": ", hdr), [hdr]),
    ]


def _build_extra_probes() -> list[tuple[str, str, list[str]]]:
    sec = _join("smug", "Secret", "42")
    sig = _join("dead", "beef", "01020304")
    return [
        ("red_smug_colon", _join("https://", "[REDACTED]:", sec, "@example.com/p"), [sec]),
        ("red_smug_at", _join("https://", "[REDACTED]@", sec, "@example.com/p"), [sec]),
        ("red_smug_at_slash", _join("https://", "[REDACTED]@/", sec, "@example.com/p"), [sec]),
        ("red_smug_space", _join("https://", "[REDACTED] ", sec, "@example.com/p"), [sec]),
        ("red_smug_slash", _join("https://", "[REDACTED]/", sec, "@example.com/p"), [sec]),
        ("red_smug_tok_sp_uri", _join("https://", "[REDACTED] ", sec), [sec]),
        ("red_smug_tok_sp_uri_path", _join("https://", "[REDACTED] ", sec, "/p"), [sec]),
        ("red_smug_tok_sp_double_colon", _join("https://", "[REDACTED]:", "[REDACTED] ", sec), [sec]),
        ("red_smug_tok_sp_bare", _join("//", "[REDACTED] ", sec), [sec]),
        ("red_smug_tok_sp_tok", _join("tok=", "[REDACTED] ", sec), [sec]),
        ("red_smug_tok_sp_token", _join("token=", "[REDACTED] ", sec, " ok"), [sec]),
        ("red_smug_tok_sp_bearer", _join("Bearer ", "[REDACTED] ", sec), [sec]),
        ("red_smug_tok_sp_auth", _join("Authorization: Bearer ", "[REDACTED] ", sec), [sec]),
        ("red_smug_tok_sp_cli", _join("cli --token=", "[REDACTED] ", sec), [sec]),
        ("eq_dbl_slash_red_red_sp", _join("u=//", "[REDACTED] ", "[REDACTED] ", sec), [sec]),
        ("dbl_slash_eq_red_sp", _join("u=//=", "[REDACTED] ", sec), [sec]),
        ("dbl_slash_key_eq_red_sp", _join("u=//k=", "[REDACTED] ", sec), [sec]),
        ("slash_only_pw_bare_u_p", _join("u/", sec, "@example.com/p"), [sec]),
        ("slash_only_pw_bare_u", _join("u/", sec, "@example.com"), [sec]),
        ("slash_only_pw_bare_lead", _join("/", sec, "@example.com/p"), [sec]),
        ("slash_only_pw_bare_triple", _join("///", sec, "@example.com"), [sec]),
        ("slash_only_pw_bare", _join("///:", sec, "@example.com"), [sec]),
        ("slash_only_pw_bare_single", _join("/:", sec, "@example.com"), [sec]),
        ("slash_only_pw_bare_colon1_red", _join("u/", sec, ":[REDACTED]@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon1_empty", _join("u/", sec, ":@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon1_sl", _join("u/:", sec, "@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon1_foo", _join("foo/:", sec, "@example.com"), [sec]),
        ("slash_only_pw_bare_colon2_x", _join("u:", sec, "/x@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon2_red", _join("u:", sec, "/[REDACTED]@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon2_host", _join("u:", sec, "/[REDACTED]@host"), [sec]),
        ("slash_only_pw_bare_colon2_sl", _join("/:", sec, "/x@example.com"), [sec]),
        ("cli_u_attached_lower", _join("cu", "rl ", "-u", "ali", "ce:", sec, " https://example.com"), [sec]),
        ("cli_u_attached_upper", _join("cu", "rl ", "-U", "ali", "ce:", sec, " https://example.com"), [sec]),
        ("cli_u_attached_sq", _join("cu", "rl ", "-u'", "ali", "ce:", sec, "' https://example.com"), [sec]),
        ("cli_u_attached_dq", _join("cu", "rl ", '-u"', "ali", "ce:", sec, '" https://example.com'), [sec]),
        ("cli_u_attached_red", _join("cu", "rl ", "-u", "[REDACTED]:", sec), [sec]),
        ("cli_u_attached_red_dot", _join("cu", "rl ", "-u", "[REDACTED]:", sec, "."), [sec]),
        ("sc_auth_enc1_bearer_red_sp", _join("Authorization%3A%20Bearer%20", "[REDACTED] ", sec), [sec]),
        ("sc_auth_enc1_bearer_red_pct_sp", _join("Authorization%3A%20Bearer%20", "[REDACTED]%20", sec), [sec]),
        ("at_slash_bare_raw", _join("@", sec, "/host"), [sec]),
        ("at_slash_bare_pct", _join("%40", sec, "%2Fhost"), [sec]),
        ("at_slash_bare_u", _join("u@", sec, "/example.com/p"), [sec]),
        ("at_slash_bare_u_pct", _join("u%40", sec, "%2Fexample.com/p"), [sec]),
        ("at_slash_bare_x", _join("x@", sec, "/y"), [sec]),
        ("at_slash_bare_https_pct", _join("https://", sec, "%40example.invalid"), [sec]),
        ("at_slash_bare_red_host", _join("https://", "[REDACTED]@", sec, "/host"), [sec]),
        ("at_slash_bare_u_at_host", _join("u@", sec, "@example.com/p"), [sec]),
        ("red_at_bare_tok", _join("https://", "[REDACTED]@", sec), [sec]),
        ("json_esc_kv", _join(r'{\"', "password", r'\":\"', sec, r'\"}'), [sec]),
        ("json_esc_url", _join(r"https:\/\/alice:", sec, r"@example.com\/x"), [sec]),
        ("json_esc_u00", _join(r"https\u003a\u002f\u002falice\u003a", sec, r"\u0040example.com"), [sec]),
        ("query_sig", _join("https://example.com/f?sig=", sig, "&ok=1"), [sig]),
        ("prose_auth_pw", _join("authenticated with ", "password", " ", sec), [sec]),
    ]


def _build_trail_cli_probes() -> list[tuple[str, str, str]]:
    sec = _join("cli", "Secret", "77")
    return [
        ("token_sp", _join("tool ", "--tok", "en ", sec), sec),
        ("token_eq", _join("tool ", "--tok", "en=", sec), sec),
        ("password_sp", _join("tool ", "--pass", "word ", sec), sec),
        ("api_key_quoted", _join("tool ", "--api", '-key "', sec, ' spaced"'), sec),
        ("secret_sp", _join("tool ", "--sec", "ret ", sec), sec),
        ("user_colon", _join("tool ", "-u ", "alice:", sec), sec),
        ("cookie_eq", _join("tool ", "--coo", "kie sid=", sec), sec),
    ]


def _build_ansi_probes() -> list[tuple[str, str, list[str]]]:
    return [
        ("sgr_red", "a\x1b[31mred\x1b[0mb", ["\x1b"]),
        ("csi_cursor", "a\x1b[2J\x1b[1;1Hb", ["\x1b"]),
        ("csi_private", "a\x1b[?25lb", ["\x1b"]),
        ("c1_csi", "a\x9b31mb", ["\x9b"]),
        ("osc_bel", "a\x1b]0;title\x07b", ["\x1b", "\x07", "title"]),
        ("osc_st", "a\x1b]8;;https://x\x1b\\link\x1b]8;;\x1b\\b", ["\x1b"]),
        ("osc_unterm", "a\x1b]0;hidden", ["\x1b", "hidden"]),
        ("c1_osc", "a\x9d0;title\x9cb", ["\x9d", "\x9c", "title"]),
        ("dcs", "a\x1bPqdata\x1b\\b", ["\x1b", "qdata"]),
        ("sos", "a\x1bXdata\x1b\\b", ["\x1b"]),
        ("pm", "a\x1b^data\x1b\\b", ["\x1b"]),
        ("apc", "a\x1b_data\x1b\\b", ["\x1b"]),
        ("c1_dcs", "a\x90data\x9cb", ["\x90", "\x9c"]),
        ("iso2022_mb", "a\x1b$Btext\x1b(B", ["\x1b"]),
        ("iso2022_g0", "a\x1b$(Ctext\x1b)0", ["\x1b"]),
        ("esc_ss", "a\x1bNb\x1bOc", ["\x1b"]),
        ("esc_fp", "a\x1b7\x1b8\x1b=\x1b>b", ["\x1b"]),
        ("zwsp", "a\u200bb", ["\u200b"]),
        ("zwnj_zwj", "a\u200c\u200db", ["\u200c", "\u200d"]),
        ("bidi_alm", "a\u061cb", ["\u061c"]),
        ("bidi_rlo", "a\u202eexe.txt\u202cb", ["\u202e", "\u202c"]),
        ("bidi_isolate", "a\u2066x\u2069b", ["\u2066", "\u2069"]),
        ("bom_shy", "a\ufeff\u00adb", ["\ufeff", "\u00ad"]),
        ("tag_chars", "a\U000e0001\U000e0041b", ["\U000e0001", "\U000e0041"]),
        ("line_sep", "a\r\nb\x85c\u2028d\u2029e", ["\r", "\n", "\x85", "\u2028", "\u2029"]),
        ("lone_surrogate", "a\ud800b\udfffc", ["\ud800", "\udfff"]),
    ]


def _build_pres_probes() -> list[tuple[str, str]]:
    return [
        ("hf_helper", "credential helper hf_helper failed"),
        ("prose_bearer", "missing Bearer token in request header"),
        ("prose_tok", "token expired before refresh"),
        ("token_ttl", "token_ttl=3600"),
        ("git_push_u", "git push -u origin main"),
        ("plain_url", "https://example.org/path/page?page=2&limit=50"),
        ("plain_email", "contact alice@example.org for access"),
        ("git_ssh_url", "git@github.com:org/repo.git"),
        ("public_cert", "-----BEGIN CERTIFICATE----- MIItest -----END CERTIFICATE-----"),
    ]


def test_sanitize_diagnostic_probes_and_idempotency() -> None:
    mod = _load()
    san = mod.sanitize_diagnostic
    for name, raw, forbidden in _build_core_probes():
        out = san(raw)
        for bad in forbidden:
            assert bad not in out, f"core probe {name} leaked {bad!r}: {out!r}"
        assert san(out) == out, f"core probe {name} not idempotent: {out!r} -> {san(out)!r}"
    for name, raw, forbidden in _build_webhook_probes():
        out = san(raw)
        for bad in forbidden:
            assert bad not in out, f"webhook probe {name} leaked {bad!r}: {out!r}"
        assert san(out) == out, f"webhook probe {name} not idempotent"
    for name, raw, forbidden in _build_ovh_probes():
        out = san(raw)
        for bad in forbidden:
            assert bad not in out, f"ovh probe {name} leaked {bad!r}: {out!r}"
        assert san(out) == out, f"ovh probe {name} not idempotent"
    for name, raw, forbidden in _build_extra_probes():
        out = san(raw)
        for bad in forbidden:
            assert bad not in out, f"extra probe {name} leaked {bad!r}: {out!r}"
        assert san(out) == out, f"extra probe {name} not idempotent: {out!r} -> {san(out)!r}"
    for name, raw, secret in _build_trail_cli_probes():
        out = san(raw)
        assert secret not in out, f"trail_cli probe {name} leaked {secret!r}: {out!r}"
        assert san(out) == out, f"trail_cli probe {name} not idempotent"
    for name, raw, forbidden in _build_ansi_probes():
        out = san(raw)
        for bad in forbidden:
            assert bad not in out, f"ansi probe {name} leaked {bad!r}: {out!r}"
        out.encode("utf-8")
        assert san(out) == out, f"ansi probe {name} not idempotent"
    for name, raw in _build_pres_probes():
        out = san(raw)
        assert out == raw, f"pres probe {name} mutated: {raw!r} -> {out!r}"
        assert san(out) == out
    # Split secret across ANSI escape must still redact after stripping.
    split_sk = _join("sk", "-", "\x1b[31m", "proj-", "\u200b", "AbCdEfGhIjKlMnOpQrStUvWx")
    assert "AbCdEfGhIjKlMnOpQrStUvWx" not in san(split_sk)


def test_sanitize_diagnostic_linear_timing_and_scaling() -> None:
    mod = _load()
    san = mod.sanitize_diagnostic
    adversarial = [
        "https://" + "/" * 50000,
        "/" * 50000 + "@example.com",
        "a" * 50000 + " error",
        "x" * 20000 + ":" + "y" * 20000,
        "%25" * 17000,
        "\x1b]" * 25000,
        "tok=[REDACTED] " * 3333,
        "://[REDACTED]:[REDACTED]/" * 2000,
        "[REDACTED]@/" * 4166,
        "a%20[REDACTED] " * 3333,
        "Authorization: a " * 3000,
        "Authorization: a X-Ok: b " * 2000,
    ]
    for s in adversarial:
        times = []
        for _ in range(3):
            t0 = time.perf_counter()
            san(s)
            times.append(time.perf_counter() - t0)
        assert statistics.median(times) < 0.25, f"slow sanitize ({statistics.median(times):.4f}s) on len={len(s)}"

    def _med(payload: str) -> float:
        vals = []
        for _ in range(3):
            t0 = time.perf_counter()
            san(payload)
            vals.append(time.perf_counter() - t0)
        return statistics.median(vals)

    t1 = _med("https://" + "/" * 20000)
    t4 = _med("https://" + "/" * 80000)
    assert t4 < 0.05
    assert t4 <= max(t1 * 8.0, 0.015), f"non-linear scaling: t1={t1:.5f}s t4={t4:.5f}s"

    u1 = _med("/" * 20000 + "@example.com")
    u4 = _med("/" * 80000 + "@example.com")
    assert u4 < 0.05
    assert u4 <= max(u1 * 8.0, 0.015), f"non-linear scaling: u1={u1:.5f}s u4={u4:.5f}s"

    h1 = _med("Authorization: a " * 1000)
    h4 = _med("Authorization: a " * 4000)
    assert h4 < 0.5
    assert h4 <= max(h1 * 8.0, 0.05), f"non-linear header scaling: h1={h1:.5f}s h4={h4:.5f}s"


def test_crlf_header_boundary_and_curl_u_preservation() -> None:
    mod = _load()
    san = mod.sanitize_diagnostic
    sec = _join("hdr", "Cli", "Sec99")

    crlf_cases = [
        (_join("Authorization: Bearer ", sec, "\r\nX-Ok: 1"), "Authorization: Bearer [REDACTED] X-Ok: 1"),
        (_join("Cookie: sid=", sec, "\r\nX-Ok: 1"), "Cookie: [REDACTED] X-Ok: 1"),
        (_join("X-Api-Key: ", sec, "\r\nX-Ok: 1"), "X-Api-Key: [REDACTED] X-Ok: 1"),
        (_join('Authorization: Digest username="u", nonce="', sec, '"\r\nX-Ok: 1'), "Authorization: Digest [REDACTED] X-Ok: 1"),
        (_join('Digest username="u", nonce="', sec, '"\r\nX-Ok: 1'), "Digest [REDACTED] X-Ok: 1"),
        (_join("Authorization: Bearer ", sec, " X-Api-Key: ", sec, " X-Ok: 1"), "Authorization: Bearer [REDACTED] X-Api-Key: [REDACTED] X-Ok: 1"),
        (_join("X-Ok: 1 Authorization: Bearer ", sec), "X-Ok: 1 Authorization: Bearer [REDACTED]"),
    ]
    for raw, expected in crlf_cases:
        out = san(raw)
        assert out == expected, f"crlf mismatch: {raw!r} -> {out!r} != {expected!r}"
        assert san(out) == out, f"crlf not idempotent: {out!r} -> {san(out)!r}"

    sc_hdr = san(_join("Authorization%3A%20Bearer%20", "[REDACTED] X-Ok: 1"))
    assert "X-Ok: 1" in sc_hdr
    assert san(sc_hdr) == sc_hdr

    cmd = _join("cu", "rl", " -u ")
    usr = _join("ali", "ce", ":")
    tc_cases = [
        (_join(cmd, usr, sec, " ok"), _join(cmd, "[REDACTED] ok")),
        (_join(cmd, usr, sec, ", ok"), _join(cmd, "[REDACTED], ok")),
        (_join(cmd, usr, sec, "; ok"), _join(cmd, "[REDACTED]; ok")),
        (_join(cmd, usr, sec, ". ok"), _join(cmd, "[REDACTED]. ok")),
        (_join(cmd, usr, sec, ") ok"), _join(cmd, "[REDACTED]) ok")),
        (_join(cmd, '"', usr, sec, '" ok'), _join(cmd, '"[REDACTED]" ok')),
        (_join(cmd, "'", usr, sec, "' ok"), _join(cmd, "'[REDACTED]' ok")),
    ]
    for raw, expected in tc_cases:
        out = san(raw)
        assert sec not in out
        assert out == expected, f"curl -u mismatch: {raw!r} -> {out!r} != {expected!r}"
        assert san(out) == out, f"curl -u not idempotent: {out!r} -> {san(out)!r}"

    preserved = [
        "https://example.com/users/alice@example.com",
        "GET /users/:id/profile",
        "pkg/:id@v2",
        "tool -url=https://example.com/p",
        "https://[REDACTED]:8443/path",
        "[REDACTED]@/internal/path",
        "alice@example.org/docs",
        "https://[REDACTED] https://other.example/p",
        "cli --token=[REDACTED] ok",
    ]
    for raw in preserved:
        assert san(raw) == raw, f"preservation mutated: {raw!r} -> {san(raw)!r}"


def test_file_io_symlinks_fifo_atomic_and_json_guards(tmp_path: Path) -> None:
    mod = _load()
    target = tmp_path / "secret.txt"
    target.write_text('{"id":"E0001","quote":"secret"}\n', encoding="utf-8")
    run = tmp_path / "run"
    run.mkdir()
    ev_link = run / "evidence.jsonl"
    ev_link.symlink_to(target)
    with pytest.raises(SystemExit) as exc:
        mod.load_evidence(run)
    assert exc.value.code == 2

    ev_link.unlink()
    os.mkfifo(str(ev_link))
    with pytest.raises(SystemExit) as exc:
        mod.load_evidence(run)
    assert exc.value.code == 2
    ev_link.unlink()

    # Reject NaN / Infinity and non-object rows.
    for bad in ('{"id":"E1","x":NaN}\n', '{"id":"E1","x":Infinity}\n', '["not","dict"]\n', '{"id":123}\n'):
        ev_link.write_text(bad, encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            mod.load_evidence(run)
        assert exc.value.code == 2

    # Atomic save enforces 0o600 and refuses symlink overwrite.
    mod.save_evidence(run, [{"id": "E0001", "quote": "ok", "_line": 1}])
    assert stat.S_IMODE(ev_link.stat().st_mode) == 0o600
    assert "_line" not in ev_link.read_text(encoding="utf-8")
    ev_link.unlink()
    ev_link.symlink_to(target)
    with pytest.raises(SystemExit) as exc:
        mod.save_evidence(run, [{"id": "E0001", "quote": "overwrite"}])
    assert exc.value.code == 2
    assert "secret" in target.read_text(encoding="utf-8")

    # source_id traversal in evidence.jsonl must not read outside sources/.
    sources = run / "sources"
    sources.mkdir()
    outside = run / "outside.txt"
    outside.write_text("leaked quote text\n", encoding="utf-8")
    assert mod._read_source_text(run, "../outside") is None
    assert mod._read_source_text(run, "..") is None
    assert mod._read_source_text(run, ".") is None
    assert not mod._validate_source_id("../x")
    assert not mod._validate_source_id("a/b")


def test_http_url_redirect_tls_and_bounded_read_guards() -> None:
    mod = _load()
    ctx = mod._tls_context()
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2

    bad_urls = [
        "",
        "file:///etc/hosts",
        "ftp://example.com/a",
        "javascript:alert(1)",
        _join("https://", "user:pw", "@example.com/a"),
        "https://example.com/\r\nX-Evil: 1",
        r"https://good.example\@evil.example/",
        "https://example.com/has space",
        "https://:80/missinghost",
    ]
    for u in bad_urls:
        with pytest.raises(ValueError):
            mod._validate_http_url(u)

    handler = mod._SafeRedirectHandler(max_redirects=2)
    req = urllib.request.Request(
        "https://origin.example/start",
        headers={
            _join("Author", "ization"): _join("Bearer ", "tok123"),
            "X-Api-Key": "k1",
            "X-Safe": "keep",
        },
    )
    # Refuse non-http(s) redirect.
    with pytest.raises(urllib.error.URLError):
        handler.redirect_request(req, None, 302, "Found", {}, "file:///etc/hosts")
    # Refuse credentialed redirect.
    with pytest.raises(urllib.error.URLError):
        handler.redirect_request(req, None, 302, "Found", {}, _join("https://", "u:p", "@other.example/x"))
    # Refuse HTTPS -> HTTP downgrade.
    with pytest.raises(urllib.error.URLError):
        handler.redirect_request(req, None, 302, "Found", {}, "http://origin.example/down")
    # Cross-origin redirect strips sensitive headers.
    handler2 = mod._SafeRedirectHandler(max_redirects=2)
    new_req = handler2.redirect_request(req, None, 302, "Found", {}, "https://other.example/next")
    assert new_req is not None
    low_keys = {k.lower() for k in new_req.headers} | {k.lower() for k in new_req.unredirected_hdrs}
    assert "authorization" not in low_keys
    assert "x-api-key" not in low_keys
    assert "x-safe" in low_keys
    # Exhausting max redirects raises HTTPError.
    handler2.redirect_request(new_req, None, 302, "Found", {}, "https://other.example/hop2")
    with pytest.raises(urllib.error.HTTPError):
        handler2.redirect_request(new_req, None, 302, "Found", {}, "https://other.example/hop3")

    # Bounded read against local loopback HTTP server.
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/big":
                body = b"x" * 4096
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/redir-cred":
                self.send_response(302)
                self.send_header("Location", _join("http://", "u:p", "@127.0.0.1/x"))
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args) -> None:
            return

    class _ReusableTCP(socketserver.TCPServer):
        allow_reuse_address = True

    with _ReusableTCP(("127.0.0.1", 0), _Handler) as srv:
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            data, ctype, status, _ = mod.http_get(f"http://127.0.0.1:{port}/ok", max_bytes=128)
            assert status == 200 and data == b"ok" and ctype == "text/plain"
            with pytest.raises(urllib.error.URLError):
                mod.http_get(f"http://127.0.0.1:{port}/big", max_bytes=128)
            with pytest.raises(urllib.error.URLError):
                mod.http_get(f"http://127.0.0.1:{port}/redir-cred", max_bytes=128)
        finally:
            srv.shutdown()
            t.join(timeout=2)


def test_http_json_and_ref_validation_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load()
    monkeypatch.setattr(mod, "http_get", lambda *a, **k: (b'{"ok": NaN}', "application/json", 200, "https://x"))
    assert mod.http_json("https://x") is None
    monkeypatch.setattr(mod, "http_get", lambda *a, **k: (b"[1,2,3]", "application/json", 200, "https://x"))
    assert mod.http_json("https://x") is None
    assert mod.resolve_doi("../etc/passwd") == (False, "")
    assert mod.resolve_pmid("123&extra=1") == (False, "")
    assert mod.resolve_arxiv("../../x") == (False, "")


def test_subprocess_pdftotext_uses_devnull_timeout_and_bounded_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load()
    captured: dict[str, object] = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        Path(cmd[-1]).write_text("extracted pdf text", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    out = mod._extract_pdf_text(b"%PDF-1.4 sample", "/usr/bin/pdftotext")
    assert out == "extracted pdf text"
    kw = captured["kwargs"]
    assert isinstance(kw, dict)
    assert kw["stdin"] == subprocess.DEVNULL
    assert kw["stdout"] == subprocess.DEVNULL
    assert kw["check"] is False
    assert kw["close_fds"] is True
    assert kw["timeout"] == mod.PDFTOTEXT_TIMEOUT_SECONDS


def test_cli_guards_probe_validation_and_keyboard_interrupt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load()
    # Unknown flag and bad --min-rows rejected.
    with pytest.raises(SystemExit) as exc:
        mod.main(["research_check.py", "quotes", str(tmp_path), "--bogus"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        mod.main(["research_check.py", "gate", str(tmp_path), "--min-rows=-1"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        mod.main(["research_check.py", "gate", str(tmp_path), "--min-rows=abc"])
    assert exc.value.code == 2
    # probe refuses credentialed URL spoofing rfc-editor.org.
    pf = tmp_path / "probe.txt"
    pf.write_text(_join("PROBE-OK https://", "evil:pw", "@rfc-editor.org/rfc/rfc9110 | HTTP Semantics\n"), encoding="utf-8")
    assert mod.cmd_probe([str(pf)]) == 1
    # KeyboardInterrupt maps to exit 130.
    monkeypatch.setattr(mod, "_run_cli", mock.Mock(side_effect=KeyboardInterrupt))
    assert mod.main(["research_check.py", "probe", "--brief"]) == 130
    # Strict Python 3.10 AST compatibility and executable bit.
    ast.parse(SCRIPT.read_text(encoding="utf-8"), filename=str(SCRIPT), feature_version=(3, 10))
    assert SCRIPT.stat().st_mode & 0o111
    # Fetch header injection sanitized.
    with mock.patch.dict(mod.os.environ, {}, clear=False):
        mod.os.environ.pop("RESEARCH_EZPROXY_PREFIX", None)
        mod.os.environ.pop("RESEARCH_PROXY_URL", None)
        monkeypatch.setattr(
            mod,
            "http_get",
            lambda *a, **k: (b"hello world " * 10, "text/plain\r\n# via_proxy: true", 200, "https://example.org/p"),
        )
        assert mod.cmd_fetch("hdr1", "https://example.org/p", tmp_path) == 0
    saved = (tmp_path / "sources" / "hdr1.txt").read_text(encoding="utf-8")
    via_lines = [ln for ln in saved.splitlines() if ln.startswith("# via_proxy:")]
    assert via_lines == ["# via_proxy: false"]
    assert stat.S_IMODE((tmp_path / "sources" / "hdr1.txt").stat().st_mode) == 0o600
    assert sys.executable
