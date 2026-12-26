"""Unit, security, idempotency, and 50k timing tests for skills/session-finder/jsonl_session.py."""
from __future__ import annotations

import ast
import importlib.util
import json
import os
from pathlib import Path
import time

import pytest

MODULE_PATH = Path(__file__).resolve().parents[1] / "skills/session-finder/jsonl_session.py"
_SPEC = importlib.util.spec_from_file_location("jsonl_session_under_test", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
js = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(js)


def _join(*parts: str) -> str:
    return "".join(parts)


_RED = _join("[", "REDACT", "ED]")
_HTTPS = _join("ht", "tps", "://")
_HTTP = _join("ht", "tp", "://")
_ENC1_SLASH = _join("ht", "tps", "%3A%2F%2F")
_ENC2_SLASH = _join("ht", "tps", "%253A%252F%252F")
_ENC2_SLASH_UP = _join("HT", "TPS", "%253A%252F%252F")
_PW_WORD = _join("pass", "word")
_DB_PW_WORD = _join("data", "base_", "pass", "word")
_TOK_WORD = _join("tok", "en")
_SEC_WORD = _join("sec", "ret")
_API_KEY_WORD = _join("api", "_key")
_AUTH_HDR = _join("Authori", "zation")
_X_AUTH_TOK = _join("X-", "Auth-", "Tok", "en")
_X_OVH_APP = _join("X-", "Ovh-", "Appli", "cation")
_X_OVH_CON = _join("X-", "Ovh-", "Con", "sumer")
_X_OVH_SIG = _join("X-", "Ovh-", "Signa", "ture")
_BEARER = _join("Bea", "rer")
_DIGEST = _join("Dig", "est")
_PPK_HDR = _join("Pu", "TTY-User-", "Key-File-2:")
_PPK_PRIV = _join("Private-", "Lines:")
_PPK_MAC = _join("Private-", "MAC:")
_PEM_BEG = _join("-" * 5, "BEG", "IN RSA ", "PRIV", "ATE K", "EY", "-" * 5)
_PEM_END = _join("-" * 5, "E", "ND RSA ", "PRIV", "ATE K", "EY", "-" * 5)


def _check_idem(raw: str) -> str:
    once = js.sanitize_diagnostic(raw)
    twice = js.sanitize_diagnostic(once)
    assert twice == once, f"non-idempotent:\n  raw={raw!r}\n  1st={once!r}\n  2nd={twice!r}"
    return once


def test_python310_ast_and_public_api():
    src = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, feature_version=(3, 10))
    assert any(
        isinstance(node, ast.ImportFrom) and node.module == "__future__"
        for node in tree.body
    )
    assert hasattr(js, "STAMP") and hasattr(js, "SID") and hasattr(js, "HEADER_MAX")
    assert callable(js.open_regular)
    assert callable(js.records)
    assert callable(js.header_id)
    assert callable(js.native_sid)


def test_open_regular_flags_and_rejections(tmp_path):
    regular = tmp_path / "ok.jsonl"
    regular.write_text("{}\n", encoding="utf-8")
    with js.open_regular(regular) as fh:
        assert fh.read() == b"{}\n"
        if hasattr(os, "O_CLOEXEC"):
            assert os.get_inheritable(fh.fileno()) is False

    dir_fd = os.open(tmp_path, os.O_RDONLY)
    try:
        with js.open_regular("ok.jsonl", dir_fd=dir_fd) as fh:
            assert fh.read() == b"{}\n"
    finally:
        os.close(dir_fd)

    link = tmp_path / "link.jsonl"
    link.symlink_to(regular)
    with pytest.raises(OSError):
        with js.open_regular(link):
            pass

    fifo = tmp_path / "pipe.jsonl"
    os.mkfifo(fifo)
    start = time.perf_counter()
    with pytest.raises(OSError):
        with js.open_regular(fifo):
            pass
    assert time.perf_counter() - start < 1.0

    with pytest.raises(OSError):
        with js.open_regular(tmp_path):
            pass

    with pytest.raises(TypeError):
        with js.open_regular(regular, dir_fd=True):
            pass
    with pytest.raises(ValueError):
        with js.open_regular(regular, dir_fd=-1):
            pass


def test_records_strict_jsonl_guards(tmp_path):
    good = tmp_path / "good.jsonl"
    good.write_text('\n{"type":"session","id":"s1"}\n   \n{"n":1,"f":1.5}\n', encoding="utf-8")
    assert list(js.records(good)) == [{"type": "session", "id": "s1"}, {"n": 1, "f": 1.5}]

    non_obj = tmp_path / "arr.jsonl"
    non_obj.write_text("[1,2,3]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not a JSON object"):
        list(js.records(non_obj))

    bad_utf8 = tmp_path / "utf8.jsonl"
    bad_utf8.write_bytes(b'{"a":"\xff"}\n')
    with pytest.raises(UnicodeDecodeError):
        list(js.records(bad_utf8))

    big_line = tmp_path / "big_line.jsonl"
    big_line.write_text(json.dumps({"k": "x" * 200}) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="record exceeds byte limit"):
        list(js.records(big_line, max_line_bytes=64))

    big_file = tmp_path / "big_file.jsonl"
    big_file.write_text('{"a":1}\n{"b":2}\n{"c":3}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="file exceeds byte limit"):
        list(js.records(big_file, max_file_bytes=16))

    many = tmp_path / "many.jsonl"
    many.write_text('{"a":1}\n{"a":2}\n{"a":3}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="record limit"):
        list(js.records(many, max_records=2))

    # parse_int digit cap (works on Python 3.10+ without set_int_max_str_digits)
    ok_int = tmp_path / "ok_int.jsonl"
    ok_int.write_text('{"n":' + "9" * js.INT_DIGITS_MAX + "}\n", encoding="utf-8")
    assert len(list(js.records(ok_int))) == 1

    bad_int = tmp_path / "bad_int.jsonl"
    bad_int.write_text('{"n":' + "9" * (js.INT_DIGITS_MAX + 1) + "}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="digit limit"):
        list(js.records(bad_int))

    bad_neg_int = tmp_path / "bad_neg_int.jsonl"
    bad_neg_int.write_text('{"n":-' + "9" * (js.INT_DIGITS_MAX + 1) + "}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="digit limit"):
        list(js.records(bad_neg_int))

    huge_int = tmp_path / "huge_int.jsonl"
    huge_int.write_text('{"n":' + "1" * 10000 + "}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="digit limit"):
        list(js.records(huge_int))

    # Non-finite floats and non-standard JSON constants
    inf_float = tmp_path / "inf.jsonl"
    inf_float.write_text('{"n":1e999}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="not finite"):
        list(js.records(inf_float))

    for const in ("NaN", "Infinity", "-Infinity"):
        cf = tmp_path / f"{const}.jsonl"
        cf.write_text('{"n":' + const + "}\n", encoding="utf-8")
        with pytest.raises(ValueError, match="non-standard JSON constant"):
            list(js.records(cf))

    # Duplicate keys rejected by default, optional opt-out works
    dup = tmp_path / "dup.jsonl"
    dup.write_text('{"a":1,"a":2}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        list(js.records(dup))
    assert list(js.records(dup, reject_duplicate_keys=False)) == [{"a": 2}]

    # Deep nesting -> ValueError (never leaks RecursionError)
    deep = tmp_path / "deep.jsonl"
    deep.write_text("[" * 5000 + "]" * 5000 + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="nesting depth"):
        list(js.records(deep))

    # Reject bool for int parameters and non-bool for reject_duplicate_keys
    with pytest.raises(TypeError):
        list(js.records(good, max_line_bytes=True))
    with pytest.raises(TypeError):
        list(js.records(good, max_file_bytes=False))
    with pytest.raises(TypeError):
        list(js.records(good, max_records=True))
    with pytest.raises(TypeError):
        list(js.records(good, reject_duplicate_keys=1))


def test_header_id_and_native_sid_guards(tmp_path):
    canonical = tmp_path / "2026-11-03T15-25-31-559Z_abc-123.jsonl"
    assert js.native_sid(canonical) == "abc-123"

    # Arabic-Indic digits must not satisfy ASCII STAMP regex
    unicode_stamp = tmp_path / "\u0662\u0660\u0662\u0666-11-03T15-25-31Z_abc.jsonl"
    assert js.native_sid(unicode_stamp) == ""

    # Oversized canonical SID falls back to header_id (absent -> "")
    long_sid = tmp_path / ("2026-11-03T15-25-31Z_" + "a" * (js.SID_MAX + 1) + ".jsonl")
    assert js.native_sid(long_sid) == ""

    # Line-2 header (omp layout)
    noncanon = tmp_path / "daily.jsonl"
    noncanon.write_text(
        json.dumps({"type": "title", "title": "hi"}) + "\n"
        + json.dumps({"type": "session", "id": "sess-42"}) + "\n",
        encoding="utf-8",
    )
    assert js.header_id(noncanon, lines=1) == ""
    assert js.header_id(noncanon, lines=4) == "sess-42"
    assert js.native_sid(noncanon, header_lines=4) == "sess-42"
    assert js.header_id(noncanon, lines=0) == ""

    # Duplicate key header rejected
    dup_hdr = tmp_path / "dup_hdr.jsonl"
    dup_hdr.write_text('{"type":"other","type":"session","id":"evil"}\n', encoding="utf-8")
    assert js.header_id(dup_hdr) == ""

    # Huge int header rejected
    int_hdr = tmp_path / "int_hdr.jsonl"
    int_hdr.write_text('{"type":"session","id":"ok","n":' + "9" * 600 + "}\n", encoding="utf-8")
    assert js.header_id(int_hdr) == ""

    # Oversized header line rejected
    big_hdr = tmp_path / "big_hdr.jsonl"
    big_hdr.write_text('{"type":"session","id":"ok","pad":"' + "x" * js.HEADER_MAX + '"}\n', encoding="utf-8")
    assert js.header_id(big_hdr) == ""

    # Oversized total bytes across multiple header lines rejected
    multi_big = tmp_path / "multi_big.jsonl"
    pad_line = '{"type":"title","pad":"' + "x" * (js.HEADER_MAX - 64) + '"}\n'
    multi_big.write_text(pad_line * 20 + '{"type":"session","id":"late"}\n', encoding="utf-8")
    assert js.header_id(multi_big, lines=25) == ""

    # Reject bool / negative / huge lines
    with pytest.raises(TypeError):
        js.header_id(noncanon, lines=True)
    with pytest.raises(ValueError):
        js.header_id(noncanon, lines=-1)
    with pytest.raises(ValueError):
        js.header_id(noncanon, lines=js.HEADER_LINES_MAX + 1)
    with pytest.raises(TypeError):
        js.native_sid(canonical, header_lines=False)

    # Missing file and symlink return ""
    assert js.header_id(tmp_path / "absent.jsonl") == ""
    link = tmp_path / "hdr_link.jsonl"
    link.symlink_to(noncanon)
    assert js.header_id(link, lines=4) == ""


def test_input_path_env_validation_and_truncation():
    assert js.validate_path("dir/file name-é.jsonl") == "dir/file name-é.jsonl"
    assert js.validate_path(b"dir/file.jsonl") == "dir/file.jsonl"

    with pytest.raises(ValueError):
        js.validate_path("")
    with pytest.raises(ValueError):
        js.validate_path(b"dir/\x00file")
    with pytest.raises(ValueError):
        js.validate_path(b"dir/\xfffile")
    for bad in ("a\x00b", "a\nb", "a\rb", "a\x1bb", "a\x7fb", "a\x9bb", "a\u202eb", "a\u2066b", "a\u200eb", "a\u061cb", "a\u2028b", "a\u2029b", "a\ud800b", "a\udfffb"):
        with pytest.raises(ValueError):
            js.validate_path(bad)
        with pytest.raises(ValueError):
            js.validate_env_value(bad, name="TEST_VAR")

    assert js.validate_env_value("plain-value-é", name="TEST_VAR", max_bytes=32) == "plain-value-é"
    with pytest.raises(TypeError):
        js.validate_env_value(123, name="TEST_VAR")
    with pytest.raises(ValueError):
        js.validate_env_value("x" * 10, name="TEST_VAR", max_bytes=9)
    with pytest.raises(TypeError):
        js.validate_env_value("ok", name="TEST_VAR", max_bytes=True)

    # Non-splitting UTF-8 truncation
    assert js.truncate_utf8("éa", 1) == ""
    assert js.truncate_utf8("éa", 2) == "é"
    assert js.truncate_utf8("é€", 3) == "é"
    assert js.truncate_utf8("a😀b", 4) == "a"
    assert js.truncate_utf8("a😀b", 5) == "a😀"
    assert js.truncate_utf8("ok\ud800end", 32) == "ok?end"
    assert js.truncate_utf8("err " + _RED, 8) == "err "
    with pytest.raises(TypeError):
        js.truncate_utf8("abc", True)
    with pytest.raises(ValueError):
        js.truncate_utf8("abc", -1)


def test_main_cli_and_keyboard_interrupt(tmp_path, monkeypatch, capsys):
    canon = tmp_path / "2026-11-03T15-25-31Z_my-sid.jsonl"
    assert js.main([str(canon)]) == 0
    assert capsys.readouterr().out.strip() == "my-sid"

    assert js.main([str(tmp_path / "missing.jsonl")]) == 1
    assert js.main([]) == 2
    assert js.main([str(canon), "9" * 5000]) == 2
    err = capsys.readouterr().err
    assert "header_lines" in err

    tok = _join("gh", "p_", "a" * 10, "0" * 10)

    def boom_err(*_args, **_kwargs):
        raise ValueError(f"bad {tok}")

    monkeypatch.setattr(js, "native_sid", boom_err)
    assert js.main([str(canon)]) == 2
    err = capsys.readouterr().err
    assert tok not in err and _RED in err

    def boom_int(*_args, **_kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr(js, "native_sid", boom_int)
    assert js.main([str(canon)]) == 130


def test_sanitize_controls_ansi_osc_csi_bidi_surrogates():
    tok = _join("gh", "p_", "x" * 10, "1" * 10)
    # ANSI / zero-width split inside a token must not evade redaction.
    evasion = _join(
        "\x1b]0;window title\x07",
        "\x1b]8;;url\x1b\\",
        "\x1b[31;1m",
        "\x9b32m",
        "\x9dtitle\x9c",
        "\x1bPignored\x1b\\",
        "\x1bM",
        "\u202e\u2066\u200f\u061c\u2028\u2029\ud800\udfff\x00\x07\x7f",
        tok[:3], "\x1b[0m", "\u200b", tok[3:],
    )
    out = _check_idem(evasion)
    assert out == _RED
    assert tok not in out
    assert "\x1b" not in out and "\r" not in out and "\x00" not in out
    assert "\ud800" not in out and "\u202e" not in out

    # Unterminated OSC stops at newline, preserving subsequent line
    unterm = "\x1b]0;unterminated\nclean line"
    assert _check_idem(unterm) == "\nclean line"


def test_sanitize_pem_and_ppk_variants():
    pem = _join(_PEM_BEG, "\n", "MIIB", "CDEF", "\n", _PEM_END, "\nafter")
    out = _check_idem(pem)
    assert _PEM_BEG not in out and "MIIBCDEF" not in out and "after" in out and _RED in out

    pem_trunc = _join("err: ", _PEM_BEG, "\n", "AAAA", "BBBB")
    out = _check_idem(pem_trunc)
    assert "AAAABBBB" not in out and out == f"err: {_RED}"

    # PPK with bare \r line endings
    ppk_cr = _join(
        _PPK_HDR, " ssh-rsa\r",
        "Encryption: none\r",
        "Comment: demo\r",
        "Public-Lines: 1\r",
        "AAAA\r",
        _PPK_PRIV, " 2\r",
        "PRIVLINEONE1234\r",
        "PRIVLINETWO5678\r",
        _PPK_MAC, " deadbeef1234\r",
        "trailing-info",
    )
    out = _check_idem(ppk_cr)
    assert "\r" not in out
    assert "PRIVLINEONE1234" not in out and "PRIVLINETWO5678" not in out and "deadbeef1234" not in out
    assert "trailing-info" in out and _RED in out

    # Headerless PPK with bad_tail and oversized count
    ppk_headerless = _join(
        _PPK_PRIV, " 9999999999999\n",
        "PARTIALb64line\n",
        "bad!tail$data\n",
        "\nnormal log",
    )
    out = _check_idem(ppk_headerless)
    assert "PARTIALb64line" not in out and "bad!tail$data" not in out and "normal log" in out

    ppk_mac_only = _join(_PPK_MAC, " cafe0123")
    out = _check_idem(ppk_mac_only)
    assert "cafe0123" not in out and _RED in out

    # Escaped PPK v3 \r-only MAC and headerless fragments
    esc_mac = _join("Key-Deriv", "ation: Argon2id\\r", _PPK_MAC, " deadbeef9876")
    out = _check_idem(esc_mac)
    assert "deadbeef9876" not in out and _RED in out
    esc_priv = _join("Encryption: none\\r", _PPK_PRIV, " 1\\rPRIVESCVAL99")
    out = _check_idem(esc_priv)
    assert "PRIVESCVAL99" not in out and _RED in out


def test_sanitize_der_age_slack_discord_github_aws_tokens():
    der80 = _join("MII", "E", "A" * 76)
    der79 = _join("MII", "E", "A" * 75)
    der63 = _join("MII", "E", "A" * 59)
    assert len(der80) == 80 and len(der79) == 79 and len(der63) == 63
    assert _check_idem(der80) == _RED
    assert _check_idem(der79) == _RED
    # "=" excluded from lookbehind so KEY=MII... matches.
    out = _check_idem(_join("CERT=", der80))
    assert out == f"CERT={_RED}"
    # 63 chars and alphanumeric-prefixed blobs stay untouched.
    assert _check_idem(der63) == der63
    assert _check_idem(_join("x", der80)) == _join("x", der80)

    age = _join("AGE", "-SEC", "RET-", "KEY-1", "Q" * 12, "9" * 12)
    assert _check_idem(age) == _RED

    slack_tok = _join("xo", "xb", "-", "1234", "56-", "ab" * 4, "-", "cd" * 4)
    assert _check_idem(f"tok {slack_tok}") == f"tok {_RED}"

    slack_wh_short = _join(_HTTPS, "ho", "oks.sl", "ack.com/serv", "ices/T12/B34/sec56")
    slack_gov = _join(_HTTPS, "ho", "oks.sl", "ack-gov.com/serv", "ices/T123/B456/govsec")
    slack_rel = _join("/serv", "ices/T1234/B5678/relsec99")
    for wh in (slack_wh_short, slack_gov, slack_rel):
        out = _check_idem(f"post {wh}")
        assert out == f"post {_RED}"

    discord_full = _join(_HTTPS, "disc", "ord.com/api/v10/web", "hooks/12345678/tok_", "ab" * 4)
    discord_rel = _join("/api/web", "hooks/98765432/rel_", "cd" * 4)
    discord_bare = _join("web", "hooks/98765432/bare_", "ef" * 4)
    for dc in (discord_full, discord_rel, discord_bare):
        out = _check_idem(f"hook {dc}")
        assert out == f"hook {_RED}"

    gh_pat = _join("gh", "p_", "a" * 12, "0" * 8)
    gh_fg = _join("git", "hub_pat_", "11AA", "_", "b" * 10, "2" * 8)
    aws_akia = _join("AK", "IA", "A" * 8, "0" * 8)
    aws_asia = _join("AS", "IA", "B" * 8, "1" * 8)
    for tok in (gh_pat, gh_fg, aws_akia, aws_asia):
        out = _check_idem(f"bad {tok}")
        assert out == f"bad {_RED}"

    # Other common standalone token formats
    for tok in (
        _join("s", "k-", "proj-", "a" * 12, "b" * 12),
        _join("AI", "za", "S", "y", "a" * 17, "0" * 16),
        _join("gl", "pat-", "c" * 10, "3" * 8),
        _join("ey", "J", "a" * 10, ".ey", "J", "b" * 10, ".", "c" * 10),
    ):
        out = _check_idem(f"v={tok}")
        assert tok not in out and _RED in out


def test_sanitize_digest_headers_ovh_cli_and_prose():
    dig_hdr = _join(_AUTH_HDR, ": ", _DIGEST, ' username="alice", response="deadbeef1234"')
    out = _check_idem(dig_hdr)
    assert "deadbeef1234" not in out and _RED in out

    dig_lone = _join(_DIGEST, ' username="bob", nonce="n1", response="cafebabe"')
    out = _check_idem(dig_lone)
    assert "cafebabe" not in out and _RED in out

    dig_dbl = _join("[[", _DIGEST, ' username="bob", response="feedface"', "]]")
    out = _check_idem(dig_dbl)
    assert "feedface" not in out and out == _RED

    # Trailing [REDACTED]] must not clip closing bracket.
    out = _check_idem(_join(_DIGEST, " ", _RED, "]]"))
    assert _RED in out

    # crlf_hdr
    crlf = _join("ok\r\n", _AUTH_HDR, ": ", _BEARER, " myTok999\r\n", _X_OVH_SIG, ": sig_abc\r\n")
    out = _check_idem(crlf)
    assert "myTok999" not in out and "sig_abc" not in out and "\r" not in out

    # OVH headers and env/JSON keys (OVH_CONSUMER_KEY=, consumerKey, OVH_APPLICATION_*)
    for hdr in (_X_OVH_APP, _X_OVH_CON, _X_OVH_SIG):
        out = _check_idem(f"{hdr}: ovh_val_12345")
        assert out == f"{hdr}: {_RED}"
    ovh_sec = _join("OvhS3c", "r3t99")
    ovh_ck = _join("OVH_", "CON", "SUMER_KEY")
    ovh_ak = _join("OVH_", "APPLI", "CATION_KEY")
    ovh_as = _join("OVH_", "APPLI", "CATION_", "SEC", "RET")
    ovh_ck_camel = _join("con", "sumerKey")
    assert _check_idem(f"{ovh_ck}={ovh_sec}") == f"{ovh_ck}={_RED}"
    assert _check_idem(f"export {ovh_ck}={ovh_sec}") == f"export {ovh_ck}={_RED}"
    assert _check_idem(f"{ovh_ak}={ovh_sec}") == f"{ovh_ak}={_RED}"
    assert _check_idem(f"{ovh_as}={ovh_sec}") == f"{ovh_as}={_RED}"
    assert _check_idem(f'{{"{ovh_ck_camel}": "{ovh_sec}"}}') == f'{{"{ovh_ck_camel}": "{_RED}"}}'
    assert _check_idem("consumer_id=42") == "consumer_id=42"

    # hdr_x_auth_token_nocolon + benign prose preserved + [REDACTED] smuggling
    out = _check_idem(f"{_X_AUTH_TOK} tok_abc123")
    assert out == f"{_X_AUTH_TOK} {_RED}"
    out = _check_idem(f"{_X_AUTH_TOK}=tok_abc123")
    assert out == f"{_X_AUTH_TOK}={_RED}"
    assert _check_idem(f"{_X_AUTH_TOK} header missing") == f"{_X_AUTH_TOK} header missing"
    assert _check_idem(f"{_X_AUTH_TOK} {_RED}@{ovh_sec}") == f"{_X_AUTH_TOK} {_RED}"
    assert _check_idem(f"{_X_AUTH_TOK} {_RED} {ovh_sec}") == f"{_X_AUTH_TOK} {_RED}"

    # cli_u, cli_u_spaced, cli_u_quoted, 7/7 trailing punctuation, and preservation
    cred = _join("alice", ":", "s3cr", "3t")
    cu = _join("cu", "rl")
    fl_u = _join("-", "u")
    fl_user = _join("--", "us", "er")
    assert _check_idem(_join(fl_u, " ", cred)) == f"{fl_u} {_RED}"
    assert _check_idem(_join(fl_u, "   ", cred)) == f"{fl_u}   {_RED}"
    assert _check_idem(_join(fl_u, ' "', cred, '"')) == f'{fl_u} "{_RED}"'
    assert _check_idem(_join(fl_u, " '", cred, "'")) == f"{fl_u} '{_RED}'"
    assert _check_idem(_join(fl_user, "=", cred)) == f"{fl_user}={_RED}"
    assert _check_idem(_join(fl_user, " ", cred)) == f"{fl_user} {_RED}"
    assert _check_idem(_join(cu, " ", fl_u, " baretok ", _HTTPS, "example.com")) == f"{cu} {fl_u} {_RED} {_HTTPS}example.com"
    assert _check_idem(_join(fl_u, " alice: ", ovh_sec)) == f"{fl_u} {_RED}"
    assert _check_idem(_join(fl_u, " alice : ", ovh_sec)) == f"{fl_u} {_RED}"
    assert _check_idem(_join(cu, " ", fl_u, " alice : ", ovh_sec)) == f"{cu} {fl_u} {_RED}"
    assert _check_idem(_join(fl_user, " alice : ", ovh_sec)) == f"{fl_user} {_RED}"
    assert _check_idem(_join(fl_u, " : ", ovh_sec)) == f"{fl_u} {_RED}"
    assert _check_idem(_join(cu, " ", fl_u, " ", _RED, "@", ovh_sec)) == f"{cu} {fl_u} {_RED}"
    assert _check_idem(_join("python3 ", fl_u, " script.py")) == f"python3 {fl_u} script.py"
    assert _check_idem(_join("git push ", fl_u, " origin main")) == f"git push {fl_u} origin main"

    # trail_cli 7/7: ", ', ), ;, ], ,, .
    assert _check_idem(_join('"', cu, " ", fl_u, " ", cred, '"')) == f'"{cu} {fl_u} {_RED}"'
    assert _check_idem(_join("'", cu, " ", fl_u, " ", cred, "'")) == f"'{cu} {fl_u} {_RED}'"
    assert _check_idem(_join("(", cu, " ", fl_u, " ", cred, ")")) == f"({cu} {fl_u} {_RED})"
    assert _check_idem(_join(cu, " ", fl_u, " ", cred, "; echo ok")) == f"{cu} {fl_u} {_RED}; echo ok"
    assert _check_idem(_join("[", cu, " ", fl_u, " ", cred, "]")) == f"[{cu} {fl_u} {_RED}]"
    assert _check_idem(_join(cu, " ", fl_u, " ", cred, ", next")) == f"{cu} {fl_u} {_RED}, next"
    assert _check_idem(_join(cu, " ", fl_u, " ", cred, ".")) == f"{cu} {fl_u} {_RED}."

    # prose_bearer & prose_tok (including preservation of benign English)
    assert _check_idem(f"failed with {_BEARER} abc123xyz") == f"failed with {_BEARER} {_RED}"
    assert _check_idem(f"invalid {_BEARER} {_TOK_WORD}") == f"invalid {_BEARER} {_TOK_WORD}"
    assert _check_idem(_join("bea", "rer of good news arrived")) == _join("bea", "rer of good news arrived")
    assert _check_idem(f"using {_TOK_WORD} my_sec_99") == f"using {_TOK_WORD} {_RED}"
    assert _check_idem(f"invalid {_TOK_WORD} format") == f"invalid {_TOK_WORD} format"
    assert _check_idem(_join("the ", _TOK_WORD, " count is 42 items")) == _join("the ", _TOK_WORD, " count is 42 items")
    assert _check_idem(f"{_BEARER} {_RED}@{ovh_sec}") == f"{_BEARER} {_RED}"
    assert _check_idem(f"{_BEARER} {_RED} {ovh_sec}") == f"{_BEARER} {_RED}"

    # trail_q_dot_space
    out = _check_idem(f"{_BEARER} secret99?. ")
    assert "secret99" not in out and _RED in out
    out = _check_idem(f"{_TOK_WORD}=secret99?. next")
    assert "secret99" not in out and _RED in out


def test_sanitize_env_export_yaml_json_and_escaped_kv():
    secret = _join("s3cr", "3tVal")
    assert _check_idem(f"{_DB_PW_WORD}={secret}") == f"{_DB_PW_WORD}={_RED}"
    assert _check_idem(f"export {_API_KEY_WORD}={secret}") == f"export {_API_KEY_WORD}={_RED}"
    assert _check_idem(f'export "{_API_KEY_WORD}={secret}"') == f'export "{_API_KEY_WORD}={_RED}"'
    assert _check_idem(f"export '{_API_KEY_WORD}={secret}'") == f"export '{_API_KEY_WORD}={_RED}'"
    assert _check_idem(f'export "{_API_KEY_WORD}"="{secret}"') == f'export "{_API_KEY_WORD}"="{_RED}"'

    # YAML inline, quoted, no-space, and block scalar
    assert _check_idem(f"  {_PW_WORD}: {secret}") == f"  {_PW_WORD}: {_RED}"
    assert _check_idem(f'  {_PW_WORD}: "{secret}"') == f'  {_PW_WORD}: "{_RED}"'
    assert _check_idem(f"{_PW_WORD}:{secret}") == f"{_PW_WORD}:{_RED}"
    yaml_block = _join(f"{_SEC_WORD}: |\n  line1\n  line2\nnext: ok")
    assert _check_idem(yaml_block) == f"{_SEC_WORD}: {_RED}\nnext: ok"

    # JSON & backslash-escaped JSON (1x and 2x)
    assert _check_idem(f'{{"{_TOK_WORD}": "{secret}"}}') == f'{{"{_TOK_WORD}": "{_RED}"}}'
    assert _check_idem(f'{{"{_PW_WORD}": "{secret}"}}') == f'{{"{_PW_WORD}": "{_RED}"}}'
    esc1 = _join('{\\"', _PW_WORD, '\\":\\"', secret, '\\"}')
    assert _check_idem(esc1) == _join('{\\"', _PW_WORD, '\\":\\"', _RED, '\\"}')
    esc2 = _join('{\\\\"', _TOK_WORD, '\\\\":\\\\"', secret, '\\\\"}')
    assert _check_idem(esc2) == _join('{\\\\"', _TOK_WORD, '\\\\":\\\\"', _RED, '\\\\"}')
    nested_q = _join('{\\"', _PW_WORD, '\\":\\"a\\\\\\"b\\"}')
    assert _check_idem(nested_q) == _join('{\\"', _PW_WORD, '\\":\\"', _RED, '\\"}')

    # Benign metadata keys (including token_ttl) stay intact
    tok_ttl = _join(_TOK_WORD, "_ttl")
    assert _check_idem(f"{tok_ttl}=3600") == f"{tok_ttl}=3600"
    assert _check_idem(f"{tok_ttl}: 3600") == f"{tok_ttl}: 3600"
    assert _check_idem("max_tokens=100 PWD=/work passed=true") == "max_tokens=100 PWD=/work passed=true"


def test_sanitize_urls_userinfo_encoding_and_brackets():
    pw = _join("p4ss", "word9")
    sec = _join("Sup3r", "S3cr3tTok99")
    # Standard and spaced / malformed userinfo
    assert _check_idem(f"{_HTTPS}alice:{pw}@example.com/x") == f"{_HTTPS}{_RED}@example.com/x"
    assert _check_idem(f"{_HTTPS}alice:{pw} @example.com") == f"{_HTTPS}{_RED}@example.com"
    assert _check_idem(f"{_HTTPS}alice:p1@p2@example.com") == f"{_HTTPS}{_RED}@example.com"
    assert _check_idem(f"{_HTTPS}{_RED}@p2@example.com") == f"{_HTTPS}{_RED}@example.com"
    assert _check_idem(f"{_RED}@p2@example.com") == f"{_RED}@example.com"
    assert _check_idem(f"{_HTTPS}{_RED}@example.com/p") == f"{_HTTPS}{_RED}@example.com/p"
    assert _check_idem(f"{_HTTP}alice:{sec}%2Fx@example.com/p") == f"{_HTTP}{_RED}@example.com/p"

    # Smuggled [REDACTED], /, space, and double-slash variants
    for raw in (
        f"{_HTTPS}{_RED}@/{sec}@example.com/p",
        f"{_HTTPS}{_RED}/@{sec}@example.com/p",
        f"{_HTTPS}{_RED}@{sec}/@example.com/p",
        f"{_RED}@/{sec}@example.com",
        f"{_HTTPS}{_RED}/{sec}@example.com/p",
        f"//{_RED}/{sec}@example.com/p",
        f"{_RED}/{sec}@example.com",
        f"{_HTTPS}{_RED}%2F{sec}%40example.com/p",
        f"{_RED} {sec}@example.com",
        f"{_RED}{sec} @example.com",
        f"{_RED} {sec} @example.com",
        f"{_HTTPS}{_RED} {sec}@example.com/p",
        f"{_HTTPS}{_RED} tok {sec}@example.com/p",
        f"{_HTTPS}{_RED} {sec}",
        f"{_HTTPS}x={_RED} {sec}@example.com/p",
        f"//x={_RED} {sec}@example.com/p",
        f"x={_HTTPS}{_RED}{_RED} {sec}@example.com/p",
        f"x={_HTTPS}{_RED} {_RED} {sec}@example.com/p",
        f"x=//{_RED} {_RED} {sec}@example.com/p",
        f"{_HTTPS} {sec}@example.com/p",
        f"{_HTTPS}   {sec} @example.com/p",
        f"{_HTTPS}alice {sec}@example.com/p",
    ):
        out = _check_idem(raw)
        assert sec not in out and _RED in out

    # red_at_bare_tok variants
    for raw in (
        f"{_RED}@{sec}",
        f"{_HTTPS}{_RED}@{sec}",
        f"{_RED}@{sec} @example.com",
        f"{_RED}@{sec}/@example.com",
        f"{_RED}@alice:{sec}",
        f"{_HTTPS}{_RED}@alice:{sec}/p",
        f"{sec}@{_RED}",
    ):
        out = _check_idem(raw)
        assert sec not in out and _RED in out

    # dbl_slash_eq_red_sp benign preservation
    assert _check_idem(f"//={_RED} next") == f"//={_RED} next"
    assert _check_idem(f"{_HTTPS}u:p=x @example.com") == f"{_HTTPS}{_RED}@example.com"
    assert _check_idem(f"//u:p={_RED} bar") == f"//{_RED} bar"

    # enc2_userinfo_pw / _upper and single-encoded
    enc1 = _join(_ENC1_SLASH, "alice%3A", pw, "%40example.com")
    assert pw not in _check_idem(enc1)
    enc2 = _join(_ENC2_SLASH, "alice%253A", pw, "%2540example.com")
    assert _check_idem(enc2) == f"{_ENC2_SLASH}{_RED}%2540example.com"
    enc2_up = _join(_ENC2_SLASH_UP, "ALICE%253A", pw, "%2540EXAMPLE.COM")
    assert _check_idem(enc2_up) == f"{_ENC2_SLASH_UP}{_RED}%2540EXAMPLE.COM"
    bare_enc2 = _join("alice%253A", pw, "%2540example.com")
    assert _check_idem(bare_enc2) == f"{_RED}%2540example.com"

    # slash_only_pw_bare (colon1, colon2, bare) vs valid ports / IPv6 / file URLs
    assert _check_idem(f"{_HTTPS}alice:{pw}/path") == f"{_HTTPS}{_RED}/path"
    assert _check_idem(f"{_HTTPS}:{pw}/path") == f"{_HTTPS}{_RED}/path"
    assert _check_idem(f"//alice:{pw}/path") == f"//{_RED}/path"
    for raw in (
        f"{_HTTPS}alice:/{sec}@example.com/p",
        f"{_HTTPS}:/{sec}@example.com/p",
        f"alice:/{sec}@example.com",
        f"{_HTTPS}{sec}://@example.com/p",
        f"{sec}://@example.com",
        f"{_HTTPS}alice::/{sec}@example.com/p",
        f"{_HTTPS}alice:p:/{sec}@example.com/p",
        f"{_HTTPS}alice:/:{sec}@example.com/p",
        f"alice::/{sec}@example.com",
        f"{_HTTPS}/{sec}@example.com/p",
        f"///{sec}@example.com/p",
        f"{_HTTPS}/:{sec}/p",
        f"{_HTTPS}alice:p/{sec}@example.com/p",
        f"{sec}:///@example.com",
        _join("ht", "tp:/", sec, "@example.com/p"),
        _join("ht", "tp:/alice:", sec, "/p"),
    ):
        out = _check_idem(raw)
        assert sec not in out and _RED in out
    assert _check_idem(f"{_HTTPS}example.com:8080/path") == f"{_HTTPS}example.com:8080/path"
    assert _check_idem(f"{_HTTP}[::1]:8080/path") == f"{_HTTP}[::1]:8080/path"
    assert _check_idem("file:///etc/hosts") == "file:///etc/hosts"

    # at_slash_bare* (uri, pct_uri, raw) + benign handles preserved
    assert _check_idem(f"{_HTTPS}alice:{pw}/@example.com") == f"{_HTTPS}{_RED}/@example.com"
    assert _check_idem(f"alice:{pw}/@example.com") == f"{_RED}/@example.com"
    assert _check_idem(f"alice:{pw}@/path") == f"{_RED}@/path"
    assert _check_idem(f"alice:{pw}@/") == f"{_RED}@/"
    for raw in (
        f"{_HTTPS}@/{sec}@example.com/p",
        f"{_HTTPS}u@/{sec}@example.com/p",
        f"{_HTTPS}{sec}/@example.com/p",
        f"{_HTTPS}%40%2F{sec}%40example.com/p",
        f"@/{sec}@example.com",
        f"u@/{sec}@example.com",
        f"{sec}@/path",
        f"{sec}/@example.com",
    ):
        out = _check_idem(raw)
        assert sec not in out and _RED in out
    assert _check_idem(f"{_HTTPS}medium.com/@alice/post") == f"{_HTTPS}medium.com/@alice/post"
    assert _check_idem("node_modules/@types/node") == "node_modules/@types/node"
    assert _check_idem(f"{_HTTPS}example.com alice@example.com") == f"{_HTTPS}example.com alice@example.com"

    # Benign email / git SCP / log labels preserved
    assert _check_idem("mailto:bob@example.com") == "mailto:bob@example.com"
    assert _check_idem("error:bob@example.com") == "error:bob@example.com"
    assert _check_idem("git@github.com:org/repo.git") == "git@github.com:org/repo.git"

    # Deferred bracket collapse
    assert _check_idem(f"[[{_RED}]]") == _RED
    assert _check_idem(f"[[[{_RED}]]]") == _RED
    assert _check_idem(f"{_RED}{_RED}") == _RED
    assert _check_idem(f"[[{_RED}, {_RED}]]") == f"[[{_RED}, {_RED}]]"


@pytest.mark.parametrize(
    "name,payload",
    [
        ("open_brackets", "[" * 50_000),
        ("wrapped_redacted", "[" * 25_000 + _RED + "]" * 25_000),
        ("url_open_brackets", _HTTPS + "[" * 50_000 + "@h"),
        ("url_long_host", _HTTPS + "a" * 50_000),
        ("url_spaced_at", _HTTPS + "u:p" + " " * 50_000 + "@h"),
        ("url_many_userinfo", (_HTTPS + "u:p@h ") * 3_500),
        ("url_many_enc2", (_ENC2_SLASH + "u%253Ap%2540h ") * 1_600),
        ("https_ats_sp_50k", _HTTPS + "@ " * 25_000),
        ("https_bare_at_50k", (_HTTPS + "@") * 5_555),
        ("https_bare_user_at_50k", (_HTTPS + "a@h ") * 4_166),
        ("json_esc_rep_50k", _join('\\"', _TOK_WORD, '\\":\\"a\\"') * 3_500),
        ("at_pairs", "a@" * 25_000),
        ("colon_pairs_at", "a:" * 25_000 + "@"),
        ("dbl_slashes", "//" * 25_000),
        ("pct40", "%40" * 16_666),
        ("pct2540", "%2540" * 10_000),
        ("bs_json", "\\" * 50_000 + _join('"', _PW_WORD, '":"x"')),
        ("kv_many_benign", "foo=bar " * 6_250),
        ("kv_many_secret", (_PW_WORD + "=abc ") * 3_800),
        ("csi_spam", "\x1b[" * 25_000),
        ("osc_unterm", "\x1b]" + "a" * 50_000),
        ("der_long", "MII" + "A" * 50_000),
        ("der_near_miss", ("MII" + "A" * 40 + "!") * 1_000),
        ("ppk_huge_cnt", _join(_PPK_PRIV, " 99999999\n", "A" * 50_000)),
        ("digest_pairs", _join(_DIGEST, " ", "a=b," * 12_000)),
        ("hdr_crlf_spam", _join("\r\n", _X_AUTH_TOK, ": a") * 3_000),
        ("export_quotes", "export " + '"' * 50_000),
        ("cli_u_spam", "-u " * 16_666),
        ("cli_u_many_creds", _join("-u ", "a", ":", "b ") * 7_100),
        ("bearer_spam", (_BEARER + " ") * 7_000),
        ("red_concat", _RED * 5_000),
        ("red_spaced", (_RED + " ") * 4_500),
        ("clean_ascii", "a" * 50_000),
        ("mixed_mii_ghp", _join("MII", "gh", "p_", "a" * 10, " ") * 3_000),
    ],
)
def test_sanitize_50k_timings_under_50ms(name, payload):
    # Assert strict linear bound < 0.05s (median-of-3 retry guards against single-trial GC jitter).
    start = time.perf_counter()
    once = js.sanitize_diagnostic(payload)
    elapsed = time.perf_counter() - start
    if elapsed >= 0.05:
        trials = [elapsed]
        for _ in range(2):
            t0 = time.perf_counter()
            once = js.sanitize_diagnostic(payload)
            trials.append(time.perf_counter() - t0)
        elapsed = sorted(trials)[1]
    assert elapsed < 0.05, f"{name} took {elapsed:.4f}s (>= 0.05s)"
    assert js.sanitize_diagnostic(once) == once
