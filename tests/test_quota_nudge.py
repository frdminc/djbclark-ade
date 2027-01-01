"""Hardening tests for bin/quota_nudge.py: safe I/O, JSON/TOML pre-parse, validation, and O(N) sanitizer."""
from __future__ import annotations

import errno
import json
import os
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "bin") not in sys.path:
    sys.path.insert(0, str(ROOT / "bin"))

import quota_nudge as nudge  # noqa: E402


def _join(*parts: str) -> str:
    return "".join(parts)


class _SubStr(str):
    pass


class _SubInt(int):
    pass


class _SubFloat(float):
    pass


def _secret_tok(tag: str = "a") -> str:
    return _join("zK", "9m", tag, "Q7", "xL", "4p", "R2", "vN", "8w")


def _build_sanitizer_cases() -> list[tuple[str, str, str]]:
    """Return (case_id, input_text, leaked_substring_that_must_not_appear) tuples."""
    tok = _secret_tok("1")
    tok2 = _secret_tok("2")
    pw = _join("Pw", "9x", "K2", "mQ", "7z", "R4")
    user = "acctusr"
    host = "svc.example.com"
    pem_hdr = _join("-----BEG", "IN ", "PRI", "VATE ", "KEY-----")
    pem_body = _join("MI", "IE", "vgIB", "ADAN", "Bgkq", "hkiG", "9w0B", "AQEF")
    pem_ftr = _join("-----EN", "D ", "PRI", "VATE ", "KEY-----")
    sigv4_cred = _join("AK", "IA", "ABCD", "EFGH", "IJKL", "MNOP", "/20261221/us-east-1/s3/aws4_request")
    sigv4_sig = _join("ab12", "cd34", "ef56", "7890", "ab12", "cd34", "ef56", "7890")
    jwt = _join(
        "eyJ", "hbGc", "iOiJ", "IUzI", "1NiJ", "9.",
        "eyJ", "zdWI", "iOiI", "xMjM", "0NTY", "ifQ.",
        "Sfl", "KxwR", "JSMe", "KKF2", "QT4f", "wpMe", "Jf36", "POk6", "yJV_adQ",
    )
    slack_hook = _join(
        "https://", "hooks.", "slack.", "com/",
        "services/", "T01", "AAA/", "B02", "BBB/", "abc", "DEF", "123", "456",
    )
    ghp = _join("gh", "p_", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "1234", "5678")
    ghpat = _join("git", "hub_pat_", "11AA", "BBCC", "DDEE", "FFGG", "HHII", "JJKK", "LLMM")
    sk_proj = _join("sk-", "proj-", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "1234")
    sk_ant = _join("sk-", "ant-", "api03-", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt")
    sk_live = _join("sk_", "live_", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "1234")
    xai = _join("xa", "i-", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "1234")
    glpat = _join("gl", "pat-", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "1234")
    ya29 = _join("ya", "29.", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "1234")
    hf = _join("hf", "_", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "1234")
    npm = _join("np", "m_", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "1234")
    discord = _join(
        "MT", "IzND", "U2Nz", "g5MG", "EyMz", "Q1Nj", "c4.",
        "AbCd", "Ef.",
        "GhIj", "KlMn", "OpQr", "StUv", "WxYz", "0123", "4567", "89",
    )
    xoxb = _join("xo", "xb-", "1234", "5678", "-", "abcd", "EFGH", "9012")
    akia = _join("AK", "IA", "0123", "4567", "89AB", "CDEF")
    asia = _join("AS", "IA", "FEDC", "BA98", "7654", "3210")

    return [
        # ANSI / C1 / controls
        ("ansi_csi", _join("\x1b[31m", "hello", "\x1b[0m"), "\x1b"),
        ("ansi_osc", _join("\x1b]0;title\x07", "body"), "\x1b]0"),
        ("ansi_c1", _join("\x9b31m", "msg", "\x85", "\u202e", "\u200b", "\x00"), "\x9b"),
        # PEM full & truncated
        ("pem_full", _join("err ", pem_hdr, "\n", pem_body, "\n", pem_ftr, " end"), pem_body),
        ("pem_trunc", _join("err ", pem_hdr, "\n", pem_body), pem_body),
        # Auth headers & schemes
        ("auth_bearer", _join("Authorization: ", "Bea", "rer ", tok), tok),
        ("auth_basic", _join("Authorization: ", "Bas", "ic ", tok), tok),
        ("auth_digest", _join("Authorization: ", "Dig", "est ", 'username="u", nonce="n", response="', tok, '"'), tok),
        ("auth_hawk", _join("Authorization: ", "Ha", "wk ", 'id="', tok, '", ts="1", nonce="n", mac="', tok2, '"'), tok),
        ("st_hawk", _join("Ha", "wk ", 'id="', tok, '", ts="1", nonce="n", mac="', tok2, '"'), tok),
        ("auth_custom", _join("Authorization: ", "MyScheme ", tok), tok),
        ("auth_quoted", _join('{"Authorization": "', "Bea", "rer ", tok, '"}'), tok),
        ("auth_json_esc", _join('{\\"Authorization\\": \\"', "Bea", "rer ", tok, '\\"}'), tok),
        ("hdr_cookie", _join("Cookie: sid=", tok, "; theme=dark"), tok),
        ("hdr_set_cookie", _join("Set-Cookie: sid=", tok, "; HttpOnly"), tok),
        ("hdr_x_api_key", _join("X-API-Key: ", tok), tok),
        ("hdr_x_auth_token", _join("X-Auth-Token: ", tok), tok),
        ("hdr_private_token", _join("private-token: ", tok), tok),
        ("hdr_amz_sec", _join("x-amz-security-token: ", tok), tok),
        ("standalone_sigv4", _join("AWS4-HMAC-SHA256 ", "Credential=", sigv4_cred, ", SignedHeaders=host, Signature=", sigv4_sig), sigv4_sig),
        ("sigv4_cred_only", _join("Credential=", sigv4_cred), "MNOP"),
        # YAML & JSON secrets
        ("yaml_secret", _join("secret: ", tok), tok),
        ("yaml_client_secret", _join("client_secret: '", tok, "'"), tok),
        ("yaml_pw", _join("password: ", pw), pw),
        ("yaml_passphrase", _join("passphrase: ", pw), pw),
        ("json_token", _join('{"token": "', tok, '"}'), tok),
        ("json_access_token", _join('{"access_token": "', tok, '"}'), tok),
        ("json_apikey", _join('{"api_key": "', tok, '"}'), tok),
        ("json_pw", _join('{"password": "', pw, '"}'), pw),
        ("json_esc_token", _join('{\\"token\\": \\"', tok, '\\"}'), tok),
        ("json_esc_pw", _join('{\\"password\\": \\"', pw, '\\"}'), pw),
        # Query / fragment / matrix / encoded
        ("q_key", _join("https://", host, "/api?key=", tok, "&ok=1"), tok),
        ("q_code", _join("https://", host, "/cb?code=", tok, "&page=1"), tok),
        ("uri_q_sig", _join("https://", host, "/obj?sig=", tok, "&X-Amz-Signature=", tok2), tok),
        ("q_next_pct1", _join("https://", host, "/login?next=https%3A%2F%2F", host, "%2Fcb%3Fcode%3D", tok, "%26ok%3D1"), tok),
        ("q_next_pct2", _join("https://", host, "/login?next=https%253A%252F%252F", host, "%252Fcb%253Fcode%253D", tok, "%2526ok%253D1"), tok),
        ("bare_q_enc_1", _join("api_key%3D", tok, "%26ok%3D1"), tok),
        ("bare_q_acc_pct", _join("access_token%3D", tok), tok),
        ("bare_q_acc_pct2", _join("access_token%253D", tok), tok),
        ("matrix_jsess", _join("https://", host, "/app;jsessionid=", tok, "?foo=bar"), tok),
        ("matrix_jsess_pct", _join("%3Bjsessionid%3D", tok), tok),
        ("bare_pct23", _join("frag%23access_token%3D", tok), tok),
        ("bare_pct2523", _join("frag%2523access_token%253D", tok), tok),
        # URI userinfo & edge cases
        ("slash_only_pw", _join("https://", user, ":/@", host, "/p"), user),
        ("empty_user_slash_pw", _join("https://:/@", host, "/p"), ":/@"),
        ("empty_user_pw", _join("https://:", pw, "@", host, "/p"), pw),
        ("slash_in_pw", _join("https://", user, ":", "pa/ss", tok, "@", host, "/p"), tok),
        ("at_slash_bare", _join("https://", user, ":", pw, "@/secret"), pw),
        ("at_slash_no_colon", _join("https://", tok, "@/secret"), tok),
        ("bare_u_p_host", _join(user, ":", pw, "@", host), pw),
        ("bare_u_p_slash_host", _join(user, ":", "pa/ss", tok, "@", host), tok),
        ("uri_proto_rel", _join("//", user, ":", pw, "@", host, "/p"), pw),
        ("eq_dbl_slash_raw", _join("next=//", user, ":", pw, "@", host, "/p"), pw),
        ("eq_dbl_slash_pct1", _join("next%3D%2F%2F", user, "%3A", pw, "%40", host), pw),
        ("eq_dbl_slash_pct2", _join("next%253D%252F%252F", user, "%253A", pw, "%2540", host), pw),
        ("enc_uri_pct1", _join("https%3A%2F%2F", user, "%3A", pw, "%40", host), pw),
        ("enc_uri_pct2", _join("https%253A%252F%252F", user, "%253A", pw, "%2540", host), pw),
        ("enc_uri_slash_pw", _join("https%3A%2F%2F", user, "%3Apa%2F", pw, "%40", host), pw),
        ("bare_u_p_pct1", _join(user, "%3A", pw, "%40", host), pw),
        ("bare_u_p_pct2", _join(user, "%253A", pw, "%2540", host), pw),
        # Prefix tokens
        ("pfx_ghp", _join("err ", ghp), ghp),
        ("pfx_ghpat", _join("err ", ghpat), ghpat),
        ("pfx_sk_proj", _join("err ", sk_proj), sk_proj),
        ("pfx_sk_ant", _join("err ", sk_ant), sk_ant),
        ("st_sk_live", _join("err ", sk_live), sk_live),
        ("pfx_xai", _join("err ", xai), xai),
        ("pfx_glpat", _join("err ", glpat), glpat),
        ("pfx_ya29", _join("err ", ya29), ya29),
        ("pfx_hf", _join("err ", hf), hf),
        ("pfx_npm", _join("err ", npm), npm),
        ("pfx_discord", _join("err ", discord), discord),
        ("pfx_xoxb", _join("err ", xoxb), xoxb),
        ("pfx_akia", _join("err ", akia), akia),
        ("pfx_asia", _join("err ", asia), asia),
        ("jwt_tok", _join("err ", jwt), jwt),
        ("slk_hook_st", _join("err ", slack_hook), "T01AAA"),
        # CLI flags & Bearer variants
        ("cli_token_flag", _join("cmd ", "--to", "ken ", tok), tok),
        ("cli_token_eq", _join("cmd ", "--to", "ken=", tok), tok),
        ("cli_api_key_flag", _join("cmd ", "--api-", "key ", tok), tok),
        ("cli_api_key_eq", _join("cmd ", "--api-", "key=", tok), tok),
        ("cli_password_flag", _join("cmd ", "--pass", "word ", pw), pw),
        ("cli_password_eq", _join("cmd ", "--pass", "word=", pw), pw),
        ("cli_u_pw", _join("cu", "rl ", "-u ", user, ":", pw, " https://", host), pw),
        ("bearer_dquote_tok", _join("Bea", 'rer "', tok, '"'), tok),
        ("bearer_nl_folded", _join("Bea", "rer\n", tok), tok),
        # Smuggling & double-bracket & obs-fold / multiline / CRLF headers
        ("red_smug_userinfo", _join("https://[REDACTED]:", pw, "@", host), pw),
        ("red_smug_at_slash", _join("https://[REDACTED]:", pw, "@/p"), pw),
        ("red_smug_bearer", _join("Bea", "rer [REDACTED]", tok), tok),
        ("red_smug_eq", _join("token=[REDACTED]", tok), tok),
        ("dbl_slash_red_sp", _join("url=//[REDACTED] :", pw, "@", host), pw),
        ("dbl_brack_tok", _join("token=[[", tok, "]]"), tok),
        ("dbl_brack_red", _join("[[REDACTED]", tok, "]"), tok),
        ("obs_fold_auth", _join("Authorization: ", "Bea", "rer ", tok, "\r\n ", tok2, "\r\nX-Ok: 1"), tok2),
        ("obs_fold_cookie", _join("Cookie: a=", tok, ";\r\n b=", tok2, "\r\nX-Ok: 1"), tok2),
        ("multiline_hdr", _join("X-API-Key:\n  ", tok, "\nX-Ok: 1"), tok),
        ("crlf_hdr", _join("Authorization: ", "Bea", "rer ", tok, "\r\nX-Ok: 1"), tok),
        ("standalone_bearer_smug", _join("Bea", "rer [[", tok, "]]"), tok),
        ("standalone_basic_tok", _join("Bas", "ic ", tok), tok),
        ("standalone_digest_tok", _join("Dig", "est ", 'username="u", response="', tok, '"'), tok),
        ("hdr_quoted_single", _join("{'Authorization': '", "Bea", "rer ", tok, "'}"), tok),
        ("hdr_x_amz_sig", _join("x-amz-signature: ", sigv4_sig), sigv4_sig),
        ("yaml_secret_dq", _join('api_secret: "', tok, '"'), tok),
        ("q_next_pct1_key", _join("next=https%3A%2F%2F", host, "%2F%3Fapi_key%3D", tok), tok),
        ("q_next_pct2_tok", _join("next=https%253A%252F%252F", host, "%252F%253Faccess_token%253D", tok), tok),
        ("eq_dbl_slash_red_sp", _join("next=//[REDACTED] ", pw, "@", host), pw),
        ("json_refresh_tok", _join('{"refresh_token": "', tok, '"}'), tok),
        ("hdr_api_key_bare", _join("api-key: ", tok), tok),
        ("hdr_bearer_folded_nl", _join("Authorization:\r\n  ", "Bea", "rer ", tok), tok),
        ("auth_dq_bearer", _join('Authorization: "', "Bea", "rer ", tok, '"'), tok),
        ("obs_fold_3", _join("Authorization: ", "Bea", "rer ", tok, "\r\n ", tok2, "\r\n\t", "tailX", "\r\nX-Ok: 1"), "tailX"),
        ("obs_fold_cookie_3", _join("Cookie: a=1;\r\n b=", tok, ";\r\n\tc=", tok2, "\r\nX-Ok: 1"), tok2),
        ("multiline_auth_no_sp", _join("Authorization:\n", "Bea", "rer ", tok, "\nX-Ok: 1"), tok),
        ("auth_json_esc_hawk", _join('{\\"Authorization\\": \\"', "Ha", 'wk id=\\\\\\"', tok, '\\\\\\", mac=\\\\\\"', tok2, '\\\\\\"\\"}'), tok2),
        ("auth_json_esc_key", _join('{\\"x-api-key\\": \\"', tok, '\\"}'), tok),
        ("auth_json_esc_cookie", _join('{\\"cookie\\": \\"sid=', tok, '\\"}'), tok),
        ("bare_slash_only", _join(user, ":/@", host), user),
        ("bare_empty_user_slash", _join(":/@", host), ":/@"),
        ("eq_dbl_slash_slash_only", _join("next=//", user, ":/@", host), user),
        ("eq_dbl_slash_empty_slash", _join("next=//:/@", host), ":/@"),
        ("eq_dbl_slash_in_pw", _join("next=//", user, ":a/b", tok, "@", host), tok),
        ("bare_at_slash", _join(user, ":", tok, "@/secret"), tok),
        ("proto_rel_at_slash", _join("//", user, ":", tok, "@/secret"), tok),
        ("red_smug_no_colon_uri", _join("https://[REDACTED]", tok, "@", host), tok),
        ("red_smug_at_slash_nocolon", _join("https://[REDACTED]", tok, "@/secret"), tok),
        ("red_smug_hdr", _join("Authorization: [REDACTED]", tok, "\r\nX-Ok: 1"), tok),
        ("red_smug_standalone", _join("[REDACTED]", tok), tok),
        ("auth_dbl_brack", _join("Authorization: [[", tok, "]]"), tok),
        ("json_dbl_brack", _join('{"token": [[', tok, "]]}"), tok),
        ("bearer_dquote_esc", _join("Bea", 'rer \\"', tok, '\\"'), tok),
        ("bare_pct23_code", _join("%23code%3D", tok), tok),
        ("bare_pct2523_key", _join("%2523key%253D", tok), tok),
        ("bare_q_tok_pct1", _join("token%3D", tok), tok),
        ("bare_q_sig_pct1", _join("sig%3D", tok), tok),
        ("bare_q_pw_pct1", _join("password%3D", tok), tok),
        ("cli_u_pw_eq", _join("cmd --user=", user, ":", tok), tok),
        ("cli_u_pw_quoted", _join('cmd -u "', user, ":", tok, '"'), tok),
        ("cli_passphrase", _join("cmd --passphrase ", tok), tok),
        ("x_amz_sec_eq", _join("x-amz-security-token=", tok), tok),
        ("slk_hook_pct1", _join("hooks.", "slack.", "com%2F", "services%2F", "T01%2F", "B02%2F", tok), tok),
        ("slk_hook_pct2", _join("hooks.", "slack.", "com%252F", "services%252F", "T01%252F", "B02%252F", tok), tok),
        ("pfx_sk_svcacct", _join("sk-", "svcacct-", tok), tok),
        ("pfx_gho", _join("gh", "o_", tok, "12345"), tok),
        ("pfx_xapp", _join("xa", "pp-", tok, "12345"), tok),
        ("red_smug_colon_bare", _join("[REDACTED]:", tok, "@", host), tok),
        # Wave 2 core regressions (user-only URI, X-Goog keys, YAML block scalars, --bearer)
        ("uri_user_only_at_https", _join("https://", tok, "@", host, "/p"), tok),
        ("uri_user_only_at_https_bare", _join("https://", tok, "@", host), tok),
        ("uri_user_only_at_http", _join("http://", tok, "@", host, "/p"), tok),
        ("uri_user_only_at_proto", _join("//", tok, "@", host, "/p"), tok),
        ("uri_user_only_at_pct1", _join("https%3A%2F%2F", tok, "%40", host), tok),
        ("uri_user_only_at_pct2", _join("https%253A%252F%252F", tok, "%2540", host), tok),
        ("uri_user_only_at_ssh_tok", _join("ssh://", tok, "@", host, "/org/repo.git"), tok),
        ("uri_user_only_at_https_git", _join("https://", "gi", "t@", host, "/org/repo.git"), "git@"),
        ("hdr_x_goog_key", _join("X-Goog-", "Api-Key: ", tok), tok),
        ("hdr_x_goog_key_short", _join("X-Goog-", "Key: ", tok), tok),
        ("hdr_x_goog_key_json", _join('{"X-Goog-', 'Api-Key": "', tok, '"}'), tok),
        ("hdr_x_goog_key_json_esc", _join('{\\"X-Goog-', 'Api-Key\\": \\"', tok, '\\"}'), tok),
        ("hdr_x_goog_auth_tok", _join("X-Goog-", "Auth-Token: ", tok), tok),
        ("yaml_block_secret", _join("sec", "ret: |\n  ", tok, "\nnext: ok"), tok),
        ("yaml_block_secret_dash", _join("sec", "ret: |-\n  ", tok, "\n  ", tok2, "\nnext: ok"), tok),
        ("yaml_block_secret_fold", _join("to", "ken: >-\n  ", tok, "\nnext: ok"), tok),
        ("yaml_block_secret_indent_num", _join("api_", "key: |2-\n  ", tok, "\nnext: ok"), tok),
        ("yaml_block_secret_nested", _join("auth:\n  sec", "ret: |\n    ", tok, "\n  next: ok"), tok),
        ("yaml_block_secret_blank_mid", _join("sec", "ret: |\n  ", tok, "\n\n  ", tok2, "\nnext: ok"), tok),
        ("yaml_block_secret_crlf", _join("sec", "ret: |\r\n  ", tok, "\r\nnext: ok"), tok),
        ("yaml_block_secret_list", _join("- sec", "ret: |\n    ", tok, "\n  next: ok"), tok),
        ("yaml_block_secret_space_key", _join("API ", "Key: |\n  ", tok, "\nnext: ok"), tok),
        ("cli_bearer_flag", _join("cmd ", "--bea", "rer ", tok), tok),
        ("cli_bearer_eq", _join("cmd ", "--bea", "rer=", tok), tok),
        ("cli_bearer_quoted", _join("cmd ", "--bea", 'rer "', tok, '"'), tok),
        ("cli_oauth_token_flag", _join("cmd ", "--oauth-", "token ", tok), tok),
        # Wave 2 extra regressions (red_smug, --proxy-user, otp, hmac, space-separated headers)
        ("red_smug_at_slash_sl", _join("https://[REDACTED]/", pw, "@/p"), pw),
        ("red_smug_at_slash_colon_sp", _join("https://[REDACTED]: ", pw, "@/p"), pw),
        ("red_smug_at_slash_pct20", _join("https://[REDACTED]%20", pw, "@/p"), pw),
        ("red_smug_at_slash_pct2f", _join("https://[REDACTED]%2F", pw, "@/p"), pw),
        ("red_smug_at_slash_semi", _join("https://[REDACTED];", pw, "@/p"), pw),
        ("red_smug_at_slash_comma", _join("https://[REDACTED],", pw, "@/p"), pw),
        ("red_smug_at_slash_u_sp", _join("https://u:[REDACTED] ", pw, "@/p"), pw),
        ("red_smug_at_slash_bare_sp", _join("[REDACTED] ", pw, "@/p"), pw),
        ("red_smug_at_slash_bare_sl", _join("[REDACTED]/", pw, "@/p"), pw),
        ("red_smug_at_slash_bare_colon_sp", _join("[REDACTED]: ", pw, "@/p"), pw),
        ("red_smug_pct_at_raw_sl", _join("https://[REDACTED]/", pw, "%40", host), pw),
        ("red_smug_pct_at_raw_pct20_sl", _join("https://[REDACTED]%20", pw, "%40/p"), pw),
        ("red_smug_pct_at_enc1_sp", _join("https%3A%2F%2F[REDACTED]%20", pw, "%40", host), pw),
        ("red_smug_pct_at_enc1_col_sp", _join("https%3A%2F%2F[REDACTED]%3A ", pw, "%40", host), pw),
        ("red_smug_pct_at_enc1_sl", _join("https%3A%2F%2F[REDACTED]%2F", pw, "%40%2Fp"), pw),
        ("red_smug_pct_at_enc2_sl", _join("https%253A%252F%252F[REDACTED]%252F", pw, "%2540", host), pw),
        ("red_smug_pct_at_bare_sp", _join("[REDACTED] ", pw, "%40", host), pw),
        ("red_smug_pct_at_bare_sl", _join("[REDACTED]/", pw, "%40", host), pw),
        ("red_smug_pct_at_bare_pct20", _join("[REDACTED]%20", pw, "%40", host), pw),
        ("cli_proxy_user_pw", _join("cu", "rl ", "--proxy-", "user ", user, ":", pw, " https://", host), pw),
        ("cli_proxy_user_eq", _join("cu", "rl ", "--proxy-", "user=", user, ":", pw, " https://", host), pw),
        ("cli_proxy_user_U", _join("cu", "rl ", "-U ", user, ":", pw, " https://", host), pw),
        ("cli_proxy_user_q", _join("cu", "rl ", "--proxy-", 'user "', user, ":", pw, '" https://', host), pw),
        ("uri_q_otp", _join("https://", host, "/v?o", "tp=", tok, "&ok=1"), tok),
        ("uri_q_totp", _join("https://", host, "/v?to", "tp=", tok, "&ok=1"), tok),
        ("uri_q_hmac", _join("https://", host, "/v?hm", "ac=", tok, "&ok=1"), tok),
        ("uri_q_hmac_sig", _join("https://", host, "/v?hm", "ac_sig=", tok, "&ok=1"), tok),
        ("hdr_api_key_sp", _join("API ", "Key: ", tok), tok),
        ("hdr_api_key_sp_eq", _join("API ", "Key=", tok), tok),
        ("hdr_api_key_sp_json", _join('{"API ', 'Key": "', tok, '"}'), tok),
        ("hdr_api_key_sp_json_esc", _join('{\\"API ', 'Key\\": \\"', tok, '\\"}'), tok),
        ("hdr_x_api_key_sp", _join("X API ", "Key: ", tok), tok),
        ("hdr_x_dash_api_key_sp", _join("X-API ", "Key: ", tok), tok),
        ("hdr_secret_key_sp", _join("Secret ", "Key: ", tok), tok),
        ("eq_uri_q_otp", _join("o", "tp=", tok), tok),
        ("eq_uri_q_otp_next", _join("next=https://", host, "/v?o", "tp=", tok, "&ok=1"), tok),
        ("eq_uri_q_otp_pct1", _join("next=https%3A%2F%2F", host, "%2Fv%3Fo", "tp%3D", tok, "%26ok%3D1"), tok),
        ("eq_uri_q_otp_pct2", _join("next%3Dhttps%253A%252F%252F", host, "%252Fv%253Fo", "tp%253D", tok), tok),
        # Wave 3 regressions (--oauth2-bearer, @/ smuggling, Discord webhook & 19-char p1, PuTTY PPK)
        ("cli_oauth2_bearer_flag", _join("cu", "rl --oauth2-", "bearer ", tok, " https://", host), tok),
        ("cli_oauth2_bearer_eq", _join("cu", "rl --oauth2-", "bearer=", tok, " https://", host), tok),
        ("cli_oauth2_bearer_quoted", _join("cu", "rl --oauth2-", 'bearer "', tok, '" https://', host), tok),
        ("red_smug_at_slash_chain", _join("https://[REDACTED]@/", tok, "@", host, "/a"), tok),
        ("red_smug_at_slash_dbl", _join("https://[REDACTED]@//", tok, "@", host, "/a"), tok),
        ("red_smug_at_slash_u_pw", _join("https://", user, ":", pw, "@/", tok, "@", host, "/a"), tok),
        ("red_smug_at_slash_pct1", _join("https%3A%2F%2F[REDACTED]%40%2F", tok, "%40", host, "%2Fa"), tok),
        ("red_smug_at_slash_pct2", _join("https%253A%252F%252F[REDACTED]%2540%252F", tok, "%2540", host, "%252Fa"), tok),
        ("red_smug_at_slash_bare", _join("[REDACTED]@/", tok, "@", host, "/a"), tok),
        ("red_smug_at_slash_bare_pct1", _join("[REDACTED]%40%2F", tok, "%40", host), tok),
        ("red_smug_at_slash_bare_pct2", _join("[REDACTED]%2540%252F", tok, "%2540", host), tok),
        ("red_smug_at_slash_mid", _join("https://[REDACTED]@/", tok, "@/other@", host, "/a"), tok),
        ("pfx_disc_wh", _join("https://", "discord.", "com/api/", "webhooks/", "123456789012345678/", tok, "12345"), tok),
        ("pfx_disc_wh_v10", _join("https://", "ptb.discord.", "com/api/v10/", "webhooks/", "123456789012345678/", tok, "12345"), tok),
        ("pfx_disc_wh_pct1", _join("https%3A%2F%2F", "discordapp.", "com%2Fapi%2F", "webhooks%2F", "123456789012345678%2F", tok, "12345"), tok),
        ("pfx_disc_wh_pct2", _join("https%253A%252F%252F", "canary.discord.", "com%252Fapi%252F", "webhooks%252F", "123456789012345678%252F", tok, "12345"), tok),
        ("putty_ppk_full", _join("PuTTY-User-Key-", "File-3: ssh-rsa\nEncryption: none\nPrivate-Lines: 1\n", tok, "\nPrivate-MAC: deadbeef\nnext: ok"), tok),
        ("putty_ppk_crlf", _join("PuTTY-User-Key-", "File-3: ssh-rsa\r\nPrivate-Lines: 1\r\n", tok, "\r\nPrivate-MAC: deadbeef\r\nnext: ok"), tok),
        ("putty_ppk_trunc", _join("PuTTY-User-Key-", "File-2: ssh-rsa\nPrivate-Lines: 1\n", tok), tok),
        ("pfx_discord_p1_19", _join("err ", "MT", "IzND", "U2Nz", "g5MG", "EyMz", "Q.", "AbCd", "Ef.", "GhIj", "KlMn", "OpQr", "StUv", "WxYz", "0123", "4567", "89ab"), "GhIjKlMnOpQr"),
        ("pfx_discord_p1_26_O", _join("err ", "OT", "IzND", "U2Nz", "g5MG", "EyMz", "Q1Nj", "c4OT", ".", "AbCd", "Ef.", "GhIj", "KlMn", "OpQr", "StUv", "WxYz", "0123", "456"), "GhIjKlMnOpQr"),
    ]


def test_sanitizer_all_core_and_extra_classes_and_idempotency():
    cases = _build_sanitizer_cases()
    assert len(cases) >= 100
    for case_id, raw, secret in cases:
        once = nudge.sanitize_diagnostic(raw)
        assert secret not in once, f"{case_id}: leaked secret in {once!r}"
        assert "[REDACTED]" in once or case_id.startswith("ansi_"), f"{case_id}: missing [REDACTED] in {once!r}"
        assert "[[" not in once, f"{case_id}: double bracket in {once!r}"
        if case_id in ("obs_fold_3", "obs_fold_cookie_3", "multiline_auth_no_sp", "crlf_hdr", "red_smug_hdr"):
            assert "X-Ok: 1" in once, f"{case_id}: dropped trailing header in {once!r}"
        if case_id.startswith("yaml_block_secret") or case_id in ("putty_ppk_full", "putty_ppk_crlf"):
            assert "next: ok" in once, f"{case_id}: dropped trailing YAML key in {once!r}"
        if case_id == "uri_user_only_at_pct1":
            assert once.startswith("https%3A%2F%2F[REDACTED]%40"), once
        if case_id == "uri_user_only_at_pct2":
            assert once.startswith("https%253A%252F%252F[REDACTED]%2540"), once
        twice = nudge.sanitize_diagnostic(once)
        assert twice == once, f"{case_id}: not idempotent: {once!r} != {twice!r}"


def test_sanitizer_preserves_clean_values():
    preserved = [
        ("git_ssh", "git@github.com:org/repo.git"),
        ("https_clean", "https://example.com/path?foo=bar"),
        ("redacted_upper", "[REDACTED]"),
        ("auth_redacted", "Authorization: [REDACTED]"),
        ("email", "max@example.com"),
        ("mailto", "mailto:user@example.com"),
        ("ssh_url", "ssh://git@github.com/org/repo.git"),
        ("git_ssh_url", "git+ssh://git@github.com/org/repo.git"),
        ("at_handle", "https://example.com/@alice/post"),
        ("red_at_handle", "https://[REDACTED]/@alice/post"),
        ("red_at_slash_email", "https://[REDACTED]@/p max@example.com"),
        ("oauth2_bearer_red", _join("cu", "rl --oauth2-", "bearer [REDACTED] https://example.com")),
        ("exit_code", "exit code=0 status=ok"),
        ("adb_user", "adb --user 0 shell id"),
        ("proxy_user_only", _join("cu", "rl --proxy-", "user alice https://example.com")),
        ("auth_red_email", "Authorization: [REDACTED] max@example.com"),
        ("url_red_email", "https://example.com/[REDACTED] max@example.com"),
        ("basic_prose", "Basic usage: run --help"),
        ("status_line", "claude: ok (85% left) [max@example.com; binding Claude Code weekly; lines 5/15 (floor_percent)]"),
    ]
    for label, text in preserved:
        assert nudge.sanitize_diagnostic(text) == text, label


def test_sanitizer_linear_performance_on_large_probes():
    probes = [
        ("raw_uri_50k", "https://" + "a" * 50_000),
        ("raw_slashes_50k", "//" * 25_000),
        ("raw_slashes_at_50k", "//" * 25_000 + "@"),
        ("pct1_uri_50k", "https%3A%2F%2F" + "a%2F" * 12_500),
        ("pct2_uri_100k", "https%253A%252F%252F" + "a%252F" * 16_000),
        ("query_50k", "?" + "foo=bar&" * 6_250),
        ("query_pct1_50k", "%3F" + "foo%3Dbar%26" * 4_160),
        ("query_pct2_100k", "%253F" + "foo%253Dbar%2526" * 6_250),
        ("query_pct1_eq_50k", "%3F" + "a%3D" * 12_500),
        ("eq_50k", "=" * 50_000),
        ("colon_50k", ":" * 50_000),
        ("colon_a_50k", "a:" * 25_000),
        ("at_50k", "@" * 50_000),
        ("colon_at_50k", ":" + "@" * 50_000),
        ("pct2_eq_100k", "%253D" * 20_000),
        ("pct2_colon_100k", "%253A" * 20_000),
        ("auth_unclosed_50k", '"Authorization": "' * 3_000),
        ("token_unclosed_50k", '"token": "' * 5_000),
        ("bearer_50k", _join("Bea", "rer ") * 7_000),
        ("bearer_long_100k", _join("Bea", "rer ", "a" * 100_000)),
        ("auth_long_100k", "Authorization: " + "a" * 100_000),
        ("aws4_50k", "/" * 50_000 + "/aws4_request"),
        ("red_100k", "[REDACTED]" * 10_000),
        ("ansi_50k", "\x1b[" + "0" * 50_000),
        ("dbl_slash_red_50k", "//[REDACTED] " * 4_000),
        ("pem_open_50k", _join("-----BEG", "IN ") * 4_500),
        ("putty_open_50k", _join("PuTTY-User-Key-", "File-") * 2_500),
        ("disc_wh_50k", _join("discord.", "com/api/", "webhooks/") * 2_000),
        ("ws_100k", " " * 100_000),
    ]
    for label, payload in probes:
        t0 = time.perf_counter()
        nudge.sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.06, f"{label} took {elapsed:.4f}s (>= 0.06s)"


def test_sanitizer_linear_scaling_uri_redos_probes():
    pairs = [
        ("https_bare_at", "https://@" * (50_000 // 9), "https://@" * (100_000 // 9)),
        ("https_bare_at_red", "https://[REDACTED]@" * (50_000 // 19), "https://[REDACTED]@" * (100_000 // 19)),
        ("https_a_at", "https://a@" * 5_000, "https://a@" * 10_000),
        ("https_ats", "https://" + "@" * 50_000, "https://" + "@" * 100_000),
        ("https_ats_up_4k_8k", "https://u:p@" * 4_000, "https://u:p@" * 8_000),
        ("http_ats_up_4k_8k", "http://u:p@" * 4_000, "http://u:p@" * 8_000),
        ("enc_https_bare_at", "https%3A%2F%2F%40" * (50_000 // 17), "https%3A%2F%2F%40" * (100_000 // 17)),
        ("enc_https_bare_at_red", "https%3A%2F%2F[REDACTED]%40" * (50_000 // 27), "https%3A%2F%2F[REDACTED]%40" * (100_000 // 27)),
        ("enc2_https_bare_at", "https%253A%252F%252F%2540" * (50_000 // 25), "https%253A%252F%252F%2540" * (100_000 // 25)),
        ("enc2_https_bare_at_red", "https%253A%252F%252F[REDACTED]%2540" * (50_000 // 35), "https%253A%252F%252F[REDACTED]%2540" * (100_000 // 35)),
        ("https_red_ws_slash", "https://[REDACTED]" * 1_000 + "a[REDACTED] " * 1_000, "https://[REDACTED]" * 2_000 + "a[REDACTED] " * 2_000),
        ("https_red_at_ws_slash", "https://[REDACTED]@" * 1_000 + "a[REDACTED] " * 1_000, "https://[REDACTED]@" * 2_000 + "a[REDACTED] " * 2_000),
        ("https_red_at_slash_a", "https://[REDACTED]@/a" * 2_500, "https://[REDACTED]@/a" * 5_000),
        ("api_spaces_50k", "api" + " " * 50_000 + ":", "api" + " " * 100_000 + ":"),
        ("yaml_pipe_50k", _join("sec", "ret: |\n") * 5_000, _join("sec", "ret: |\n") * 10_000),
    ]
    for label, p1, p2 in pairs:
        t0 = time.perf_counter()
        nudge.sanitize_diagnostic(p1)
        t1 = time.perf_counter() - t0
        t0 = time.perf_counter()
        nudge.sanitize_diagnostic(p2)
        t2 = time.perf_counter() - t0
        assert t1 < 0.25, f"{label} t1={t1:.4f}s (>= 0.25s)"
        assert t2 < 0.50, f"{label} t2={t2:.4f}s (>= 0.50s)"
        if t1 >= 0.005:
            ratio = t2 / t1
            assert ratio < 3.0, f"{label} superlinear: t1={t1:.4f}s t2={t2:.4f}s ratio={ratio:.2f}x"


def test_sanitizer_ansi_controls_stripped_and_limit_preserves_marker():
    raw = _join("prefix ", "\x1b[31m", "token=", _secret_tok("lim"), "\x1b[0m", " suffix")
    out = nudge.sanitize_diagnostic(raw)
    assert "\x1b" not in out
    assert _secret_tok("lim") not in out
    assert "[REDACTED]" in out
    clipped = nudge.sanitize_diagnostic(raw, limit=18)
    assert len(clipped) <= 18
    assert clipped.endswith("...")
    assert "[REDA" not in clipped
    assert nudge.sanitize_diagnostic(12345) == ""


def test_home_validation_rejects_bad_values(monkeypatch):
    bad_homes = [
        None,
        "",
        "relative/path",
        os.path.join(os.sep, "tmp", "a", "..", "b"),
        os.path.join(os.sep, "tmp", "a\x00b"),
        os.path.join(os.sep, "tmp", "a\x1b[31mb"),
        os.path.join(os.sep, "tmp", "a\u202eb"),
        os.path.join(os.sep, "tmp", "a\u2028b"),
        os.path.join(os.sep, "tmp", "a\ud800b"),
        _SubStr(os.path.join(os.sep, "tmp", "valid")),
    ]
    for bad in bad_homes:
        fake_env: dict[str, object] = {} if bad is None else {"HOME": bad}
        monkeypatch.setattr(nudge.os, "environ", fake_env)
        with pytest.raises(ValueError):
            nudge.state_path()
        assert nudge.load_profiles() == {}

    valid_home = os.path.join(os.sep, "var", "tmp", "ade-user")
    monkeypatch.setenv("HOME", valid_home)
    assert nudge.state_path() == Path(valid_home) / ".local/state/ade/spending-profiles.json"


def test_exact_type_and_control_validation(tmp_path):
    profiles_file = tmp_path / "profiles.json"
    with pytest.raises(ValueError):
        nudge.parse_until(_SubStr("2099-01-01T00:00:00Z"))
    with pytest.raises(ValueError):
        nudge.parse_until("2099-01-01T00:00:00Z\x00")
    with pytest.raises(ValueError):
        nudge.parse_until("2099-01-01T00:00:00")
    with pytest.raises(ValueError):
        nudge.save_profile(_SubStr("pool"), "ok", "2099-01-01T00:00:00Z", profiles_file)
    with pytest.raises(ValueError):
        nudge.save_profile("pool", _SubStr("ok"), "2099-01-01T00:00:00Z", profiles_file)
    with pytest.raises(ValueError):
        nudge.save_profile("pool", "bad\u200bname", "2099-01-01T00:00:00Z", profiles_file)
    with pytest.raises(ValueError):
        nudge.save_profile("pool", "bad\x1b[31m", "2099-01-01T00:00:00Z", profiles_file)
    with pytest.raises(ValueError):
        nudge.save_profile("..", "ok", "2099-01-01T00:00:00Z", profiles_file)
    assert not nudge._num(_SubInt(5))
    assert not nudge._num(_SubFloat(5.0))
    assert not nudge._num(True)
    assert not nudge._num(float("inf"))
    assert nudge._num(5) and nudge._num(5.5)


def test_safe_io_symlink_fifo_oversize_and_bad_utf8(tmp_path):
    real = tmp_path / "real.json"
    real.write_text(json.dumps({"openai": {"name": "keep", "until": "2099-01-01T00:00:00Z"}}), encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    assert nudge.load_profiles(link) == {}
    with pytest.raises(ValueError):
        nudge.save_profile("openai", "new", "2099-01-01T00:00:00Z", link)

    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    assert nudge.load_profiles(fifo) == {}
    with pytest.raises(ValueError):
        nudge.save_profile("openai", "new", "2099-01-01T00:00:00Z", fifo)

    big = tmp_path / "big.json"
    big.write_bytes(b" " * (nudge.MAX_PROFILES_BYTES + 10))
    assert nudge.load_profiles(big) == {}

    bad_utf8 = tmp_path / "bad-utf8.json"
    bad_utf8.write_bytes(b'{"a": "\xff"}')
    assert nudge.load_profiles(bad_utf8) == {}

    # Symlinked config refused by report
    cfg_link = tmp_path / "cfg.toml"
    cfg_link.symlink_to(nudge.CONFIG)
    with pytest.raises(OSError):
        nudge.report({}, config=cfg_link, profiles={})


def test_atomic_write_mode_0600_and_dir_fsync_errno(tmp_path, monkeypatch):
    target = tmp_path / "state" / "profiles.json"
    nudge.save_profile("openai", "ok", "2099-01-01T00:00:00Z", target)
    mode = stat.S_IMODE(target.stat().st_mode)
    assert mode == 0o600
    assert list(target.parent.glob("profiles.json.*")) == []

    real_fsync = os.fsync
    # Ignored dir fsync errnos succeed
    for ign in (errno.EINVAL, errno.EROFS, errno.EBADF, errno.ENOTSUP, errno.EOPNOTSUPP):
        calls = {"n": 0}

        def fake_fsync_ign(fd, _ign=ign, _calls=calls):
            _calls["n"] += 1
            if _calls["n"] == 2:
                raise OSError(_ign, "ignored")
            return real_fsync(fd)

        monkeypatch.setattr(nudge.os, "fsync", fake_fsync_ign)
        nudge.save_profile("openai", "ok", "2099-01-01T00:00:00Z", target)

    # Fatal dir fsync errnos (EIO, ENOSPC) re-raise
    for fatal in (errno.EIO, errno.ENOSPC):
        calls = {"n": 0}

        def fake_fsync_fatal(fd, _fatal=fatal, _calls=calls):
            _calls["n"] += 1
            if _calls["n"] == 2:
                raise OSError(_fatal, "fatal")
            return real_fsync(fd)

        monkeypatch.setattr(nudge.os, "fsync", fake_fsync_fatal)
        with pytest.raises(OSError) as exc_info:
            nudge.save_profile("openai", "ok", "2099-01-01T00:00:00Z", target)
        assert exc_info.value.errno == fatal


def test_json_preparse_guards(tmp_path):
    now = datetime(2026, 12, 21, tzinfo=timezone.utc)
    # Duplicate key rejected
    dup = b'{"openai":{"name":"a","until":"2099-01-01T00:00:00Z"},"openai":{"name":"b","until":"2099-01-01T00:00:00Z"}}'
    with pytest.raises(ValueError, match="duplicate"):
        nudge._load_json_strict(dup)
    # Depth overflow rejected without RecursionError
    deep = ("[" * 40 + "]" * 40).encode("utf-8")
    with pytest.raises(ValueError, match="depth"):
        nudge._load_json_strict(deep)
    # Node limit rejected
    with pytest.raises(ValueError, match="node"):
        nudge._load_json_strict(b"[1,2,3,4,5]", max_nodes=3)
    # Size limit rejected
    with pytest.raises(ValueError, match="size"):
        nudge._load_json_strict(b'{"a":1}', max_bytes=4)
    # Non-finite floats & overflow rejected
    for bad in (b'{"a": NaN}', b'{"a": Infinity}', b'{"a": -Infinity}', b'{"a": 1e9999}'):
        with pytest.raises(ValueError):
            nudge._load_json_strict(bad)
    # Lone surrogates rejected; valid surrogate pair accepted
    for bad in (b'{"a": "\\uD800"}', b'{"a": "\\uDC00"}', b'{"a": "\\uD800\\u0041"}'):
        with pytest.raises(ValueError, match="surrogate"):
            nudge._load_json_strict(bad)
    assert nudge._load_json_strict(b'{"emoji": "\\uD83D\\uDE00"}') == {"emoji": "\U0001f600"}
    # load_profiles fails closed on duplicate key JSON
    p = tmp_path / "dup.json"
    p.write_bytes(dup)
    assert nudge.load_profiles(p, now=now) == {}


def test_toml_preparse_guards(tmp_path):
    # Duplicate key rejected
    with pytest.raises(ValueError):
        nudge._load_toml_strict(b"[thresholds]\ncritical_left = 10\ncritical_left = 20\n")
    # Non-finite floats rejected (nan, inf, -inf, overflow)
    for bad in (
        b"[thresholds]\ncritical_left = nan\n",
        b"[thresholds]\ncritical_left = inf\n",
        b"[thresholds]\ncritical_left = -inf\n",
        b"[thresholds]\ncritical_left = 1e9999\n",
    ):
        with pytest.raises(ValueError):
            nudge._load_toml_strict(bad)
    # Depth overflow rejected
    deep_arr = ("a = " + "[" * 40 + "]" * 40 + "\n").encode("utf-8")
    with pytest.raises(ValueError, match="depth"):
        nudge._load_toml_strict(deep_arr)
    # Lone surrogate escape rejected
    with pytest.raises(ValueError, match="surrogate"):
        nudge._load_toml_strict(b'a = "\\uD800"\n')
    # Node limit rejected
    with pytest.raises(ValueError, match="node"):
        nudge._load_toml_strict(b"a = 1\nb = 2\nc = 3\n", max_nodes=3)
    # Size limit rejected
    with pytest.raises(ValueError, match="size"):
        nudge._load_toml_strict(b"a = 1\n", max_bytes=3)
    # report() rejects bad TOML config
    bad_cfg = tmp_path / "bad.toml"
    bad_cfg.write_bytes(b"[thresholds]\ncritical_left = nan\nconserve_left = 30\nmax_age_seconds = 60\n")
    with pytest.raises(ValueError):
        nudge.report({}, config=bad_cfg, profiles={})


def test_print_reminder_and_reset_sanitize_untrusted_fields(monkeypatch, capsys):
    tok = _secret_tok("prt")
    monkeypatch.setattr(nudge, "load_profiles", lambda: {
        "claude": {"name": _join("token=", tok), "until": "2099-01-01T00:00:00Z"},
    })
    quota = {
        "claude": {
            "remaining": 15,
            "age_s": 5,
            "account": _join("acct\x1b[31m", " ", "Bea", "rer ", tok),
            "windows": {_join("win ", "api_key=", tok): 15},
            "other_accounts": [{"account": _join("user:", tok, "@host"), "remaining": 50, "binding_window": "wk"}],
        },
    }
    nudge.print_reminder(quota)
    out = capsys.readouterr().out
    assert tok not in out
    assert "\x1b" not in out
    assert "[REDACTED]" in out

    import route_agent
    monkeypatch.setattr(route_agent, "hours_to_reset", lambda resets, now=None: 0.0)
    nudge.print_reset_reminder({"claude": {"resets_at": _join("2026-01-01T00:00:00Z ", "token=", tok)}})
    reset_out = capsys.readouterr().out
    assert tok not in reset_out
    assert "[REDACTED]" in reset_out


def test_save_profile_fails_closed_on_corrupt_oversize_or_non_object(tmp_path):
    for label, payload in (
        ("corrupt", b"{bad-json"),
        ("non_object", b'["not", "a", "dict"]'),
        ("oversize", b" " * (nudge.MAX_PROFILES_BYTES + 10)),
    ):
        target = tmp_path / f"{label}.json"
        target.write_bytes(payload)
        with pytest.raises(ValueError):
            nudge.save_profile("openai", "ok", "2099-01-01T00:00:00Z", target)
        assert target.read_bytes() == payload
