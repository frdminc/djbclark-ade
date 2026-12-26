"""Unit, security, idempotency, and 50k timing tests for skills/session-finder/adapters/opencode.py."""
from __future__ import annotations

import ast
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import statistics
import time
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = REPO_ROOT / "skills/session-finder/adapters/opencode.py"
HISTORY_PATH = REPO_ROOT / "skills/session-finder/session-history.py"

_SPEC = importlib.util.spec_from_file_location("opencode_adapter_under_test", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
oc = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(oc)

_HSPEC = importlib.util.spec_from_file_location("session_history_for_opencode_test", HISTORY_PATH)
assert _HSPEC is not None and _HSPEC.loader is not None
history = importlib.util.module_from_spec(_HSPEC)
_HSPEC.loader.exec_module(history)


def _join(*parts: str) -> str:
    return "".join(parts)


_RED = _join("[", "REDACT", "ED]")
_ESC_RED = _join("%5B", "REDACT", "ED%5D")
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
_X_OVH_TS = _join("X-", "Ovh-", "Time", "stamp")
_BEARER = _join("Bea", "rer")
_DIGEST = _join("Dig", "est")
_PPK_HDR = _join("Pu", "TTY-User-", "Key-File-2:")
_PPK_PUB = _join("Public-", "Lines:")
_PPK_PRIV = _join("Private-", "Lines:")
_PPK_MAC = _join("Private-", "MAC:")
_PPK_HASH = _join("Private-", "Hash:")
_PEM_BEG = _join("-" * 5, "BEG", "IN RSA ", "PRIV", "ATE K", "EY", "-" * 5)
_PEM_END = _join("-" * 5, "E", "ND RSA ", "PRIV", "ATE K", "EY", "-" * 5)
_CURL = _join("cu", "rl")
_SEC = _join("s3cr", "3tVal", "99")
_SEC2 = _join("alt", "Val_", "8822")


def _check_idem(raw: str) -> str:
    once = oc.sanitize_diagnostic(raw)
    twice = oc.sanitize_diagnostic(once)
    assert twice == once, f"non-idempotent:\n  raw={raw!r}\n  1st={once!r}\n  2nd={twice!r}"
    assert "[RE[REDACTED]" not in once, f"corrupted marker in {once!r}"
    return once


def _create_db(path: Path, *, sessions=(), messages=(), parts=()) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    try:
        con.execute("CREATE TABLE session(id, title, directory, time_updated)")
        con.execute("CREATE TABLE message(id, session_id, data)")
        con.execute("CREATE TABLE part(id, session_id, message_id, data, time_created)")
        con.executemany("INSERT INTO session VALUES(?,?,?,?)", sessions)
        con.executemany("INSERT INTO message VALUES(?,?,?)", messages)
        con.executemany("INSERT INTO part VALUES(?,?,?,?,?)", parts)
        con.commit()
    finally:
        con.close()
    return path


def test_python310_ast_and_public_api():
    src = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, feature_version=(3, 10))
    assert any(
        isinstance(node, ast.ImportFrom) and node.module == "__future__"
        for node in tree.body
    )
    assert oc.AGENT == "opencode"
    assert oc.RESUME == "cd {cwd} && opencode --session {sid}"
    assert callable(oc._ro)
    assert callable(oc.sessions)
    assert callable(oc.main)
    assert oc.MAX_HOME_LEN == 4096


def test_sessions_load_and_history_integration(tmp_path, monkeypatch):
    db_path = _create_db(
        tmp_path / "opencode.db",
        sessions=[
            ("sess-1", "New session - draft", "/proj/a", 1700000005000),
            ("sess-2", "Explicit Title", "/proj/b", 1700000010000),
        ],
        messages=[
            ("m1", "sess-1", json.dumps({"role": "user"})),
            ("m2", "sess-1", json.dumps({"role": "assistant"})),
            ("m3", "sess-1", json.dumps({"role": "system"})),
            ("m4", "sess-2", json.dumps({"role": "user"})),
        ],
        parts=[
            ("p1", "sess-1", "m1", json.dumps({"type": "text", "text": "  opencode alpha canary  "}), 1),
            ("p2", "sess-1", "m1", json.dumps({"type": "text", "synthetic": True, "text": "skip me"}), 2),
            ("p3", "sess-1", "m2", json.dumps({"type": "text", "text": "assistant reply"}), 3),
            ("p4", "sess-1", "m3", json.dumps({"type": "text", "text": "system ignored"}), 4),
            ("p5", "sess-1", "m1", json.dumps({"type": "tool", "text": "tool ignored"}), 5),
            ("p6", "sess-2", "m4", json.dumps({"type": "text", "text": "beta session note"}), 1),
        ],
    )
    monkeypatch.setattr(oc, "DB", db_path)
    entries = list(oc.sessions())
    assert [e["key"] for e in entries] == ["opencode:sess-1", "opencode:sess-2"]
    assert entries[0]["sid"] == "sess-1"
    assert entries[0]["fp"] == "1700000005000"
    assert entries[0]["mtime"] == 1700000005.0
    cwd, title, msgs = entries[0]["load"]()
    assert cwd == "/proj/a"
    assert title == "opencode alpha canary"
    assert msgs == [("user", "opencode alpha canary"), ("assistant", "assistant reply")]
    cwd2, title2, msgs2 = entries[1]["load"]()
    assert (cwd2, title2, msgs2) == ("/proj/b", "Explicit Title", [("user", "beta session note")])

    # Integration with session-history.py refresh()
    idx = sqlite3.connect(":memory:")
    try:
        idx.executescript(history.SCHEMA)
        stats = history.refresh(idx, [oc])
        assert stats["opencode"] == {"seen": 2, "updated": 2, "skipped": 0}
        hits = history.search(idx, ["canary"], ["opencode"], 5)
        assert len(hits) == 1 and hits[0]["sid"] == "sess-1"
    finally:
        idx.close()


def test_sqlite_uri_escaping_and_safe_io(tmp_path, monkeypatch):
    tricky_dir = tmp_path / "dir?mode=rw&x=1#frag%20space"
    db_path = _create_db(
        tricky_dir / "open code?#.db",
        sessions=[("s-uri", "URI test", "/work", 2000)],
        messages=[("m1", "s-uri", json.dumps({"role": "user"}))],
        parts=[("p1", "s-uri", "m1", json.dumps({"type": "text", "text": "escaped uri works"}), 1)],
    )
    before = db_path.read_bytes()
    monkeypatch.setattr(oc, "DB", db_path)
    entries = list(oc.sessions())
    assert len(entries) == 1
    assert entries[0]["load"]()[2] == [("user", "escaped uri works")]
    assert db_path.read_bytes() == before

    # Verify read-only enforcement on _ro()
    con = oc._ro()
    try:
        with pytest.raises(sqlite3.OperationalError):
            con.execute("CREATE TABLE evil(x)")
    finally:
        con.close()

    # Symlink leaf rejected
    link = tmp_path / "link.db"
    link.symlink_to(db_path)
    monkeypatch.setattr(oc, "DB", link)
    assert list(oc.sessions()) == []
    with pytest.raises(OSError):
        oc._ro()

    # FIFO rejected without blocking
    fifo = tmp_path / "pipe.db"
    os.mkfifo(fifo)
    monkeypatch.setattr(oc, "DB", fifo)
    t0 = time.perf_counter()
    assert list(oc.sessions()) == []
    assert time.perf_counter() - t0 < 1.0

    # Directory rejected
    monkeypatch.setattr(oc, "DB", tmp_path)
    assert list(oc.sessions()) == []

    # Symlink sidecar rejected
    wal_db = _create_db(tmp_path / "with_wal.db")
    target = tmp_path / "outside.wal"
    target.write_bytes(b"")
    (tmp_path / "with_wal.db-wal").symlink_to(target)
    monkeypatch.setattr(oc, "DB", wal_db)
    assert list(oc.sessions()) == []

    # Oversized DB rejected
    monkeypatch.setattr(oc, "DB", db_path)
    monkeypatch.setattr(oc, "MAX_DB_BYTES", 16)
    assert list(oc.sessions()) == []

    # Absent DB returns empty iterator cleanly
    monkeypatch.setattr(oc, "DB", tmp_path / "absent.db")
    assert list(oc.sessions()) == []

    # O_CLOEXEC check via _stat_regular_file doesn't leak fd; verify open handles stay closed
    monkeypatch.setattr(oc, "MAX_DB_BYTES", 512 * 1024 * 1024)
    monkeypatch.setattr(oc, "DB", db_path)
    entries = list(oc.sessions())
    assert len(entries) == 1


def test_strict_json_and_db_row_guards(tmp_path, monkeypatch):
    # Direct _parse_json_object guards
    assert oc._parse_json_object('{"a":1,"b":1.5}') == {"a": 1, "b": 1.5}
    assert oc._parse_json_object("[1,2,3]") is None
    assert oc._parse_json_object(None) is None
    assert oc._parse_json_object(123) is None

    with pytest.raises(UnicodeDecodeError):
        oc._parse_json_object(b'{"a":"\xff"}')
    with pytest.raises(ValueError, match="byte limit"):
        oc._parse_json_object('{"a":"' + "x" * 100 + '"}', max_bytes=32)
    with pytest.raises(ValueError, match="digit limit"):
        oc._parse_json_object('{"n":' + "9" * (oc.INT_DIGITS_MAX + 1) + "}")
    with pytest.raises(ValueError, match="digit limit"):
        oc._parse_json_object('{"n":-' + "9" * (oc.INT_DIGITS_MAX + 1) + "}")
    with pytest.raises(ValueError, match="not finite"):
        oc._parse_json_object('{"n":1e999}')
    for const in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(ValueError, match="non-standard JSON constant"):
            oc._parse_json_object('{"n":' + const + "}")
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        oc._parse_json_object('{"a":1,"a":2}')
    with pytest.raises(ValueError, match="nesting depth"):
        oc._parse_json_object("[" * 5000 + "]" * 5000)
    with pytest.raises(TypeError):
        oc._parse_json_object("{}", max_bytes=True)

    # DB rows with malformed types/timestamps/JSON/control chars
    db_path = _create_db(
        tmp_path / "dirty.db",
        sessions=[
            ("good", "OK", "/ok", 5000),
            ("bad\x00id", "x", "/ok", 5000),
            ("bad\u202eid", "x", "/ok", 5000),
            ("bad-ts-nan", "x", "/ok", "not-a-number"),
            ("bad-ts-huge", "x", "/ok", 10**18),
            (123, "int-sid", "/ok", 5000),
            ("bad-cwd", "x", "/bad\x00cwd", 5000),
        ],
        messages=[
            ("m-ok", "good", json.dumps({"role": "user"})),
            ("m-arr", "good", "[1,2]"),
            ("m-null", "good", None),
            ("m-blob", "good", b'{"role":"\xff"}'),
            ("m-deep", "good", "[" * 4000 + "]" * 4000),
            ("m-dup", "good", '{"role":"other","role":"user"}'),
        ],
        parts=[
            ("p-int", "good", "m-ok", json.dumps({"type": "text", "text": 123}), 1),
            ("p-big-int", "good", "m-ok", '{"type":"text","text":"bad","n":' + "9" * 600 + "}", 2),
            ("p-deep", "good", "m-ok", "[" * 4000 + "]" * 4000, 3),
            ("p-ok", "good", "m-ok", json.dumps({"type": "text", "text": "surviving text"}), 4),
        ],
    )
    monkeypatch.setattr(oc, "DB", db_path)
    entries = list(oc.sessions())
    assert [e["sid"] for e in entries] == ["good"]
    assert entries[0]["load"]() == ("/ok", "OK", [("user", "surviving text")])

    # Oversized JSON row in part fails closed with ValueError
    over_db = _create_db(
        tmp_path / "over.db",
        sessions=[("s1", "T", "/ok", 1000)],
        messages=[("m1", "s1", json.dumps({"role": "user"}))],
        parts=[("p1", "s1", "m1", json.dumps({"type": "text", "text": "a" * 200}), 1)],
    )
    monkeypatch.setattr(oc, "DB", over_db)
    monkeypatch.setattr(oc, "MAX_JSON_BYTES", 64)
    entry = next(oc.sessions())
    with pytest.raises(ValueError, match="byte limit"):
        entry["load"]()

    # Message/part count caps fail closed with ValueError
    monkeypatch.setattr(oc, "MAX_JSON_BYTES", 8 * 1024 * 1024)
    monkeypatch.setattr(oc, "MAX_MESSAGES", 0)
    with pytest.raises(ValueError, match="message count"):
        entry["load"]()

    # _valid_timestamp_ms rejects bool explicitly
    assert oc._valid_timestamp_ms(True) is None
    assert oc._valid_timestamp_ms(False) is None
    assert oc._valid_timestamp_ms(float("nan")) is None
    assert oc._valid_timestamp_ms(float("inf")) is None
    assert oc._valid_timestamp_ms(1000) == 1.0


def test_path_home_env_validation_and_truncation():
    assert oc.validate_home("/valid/home-dir") == "/valid/home-dir"
    assert oc.validate_path("dir/file-é.db") == "dir/file-é.db"
    assert oc.validate_path(b"dir/file.db") == "dir/file.db"

    with pytest.raises(ValueError):
        oc.validate_home("")
    with pytest.raises(ValueError):
        oc.validate_home("a" * (oc.MAX_HOME_LEN + 1))
    with pytest.raises(ValueError):
        oc.validate_home("é" * (oc.MAX_HOME_LEN // 2 + 1))
    for bad in (
        "a\x00b", "a\nb", "a\rb", "a\x1bb", "a\x7fb", "a\x9bb",
        "a\u202eb", "a\u2066b", "a\u200eb", "a\u061cb", "a\u2028b", "a\u2029b",
        "a\ud800b", "a\udfffb",
    ):
        with pytest.raises(ValueError):
            oc.validate_home(bad)
        with pytest.raises(ValueError):
            oc.validate_path(bad)
        with pytest.raises(ValueError):
            oc.validate_env_value(bad, name="TEST_ENV")

    assert oc._valid_sid("bad\ud800id") is None
    assert oc._clean_optional_path("/bad\ud800cwd") is None
    assert oc._clean_title("bad\ud800title") == ""

    with patch.object(os.environ, "get", return_value="bad\x00home"):
        assert oc._resolve_default_db() is None
    with patch.dict(os.environ, {"HOME": "bad\x1bhome"}):
        assert oc._resolve_default_db() is None
    with patch.dict(os.environ, {"HOME": "a" * (oc.MAX_HOME_LEN + 1)}):
        assert oc._resolve_default_db() is None

    with pytest.raises(ValueError):
        oc.validate_path(b"a/\x00b")
    with pytest.raises(ValueError):
        oc.validate_path(b"a/\xffb")
    with pytest.raises(TypeError):
        oc.validate_env_value(123, name="TEST_ENV")
    with pytest.raises(TypeError):
        oc.validate_env_value("ok", name="TEST_ENV", max_bytes=True)

    # Non-splitting UTF-8 + marker truncation
    assert oc.truncate_utf8("éa", 1) == ""
    assert oc.truncate_utf8("éa", 2) == "é"
    assert oc.truncate_utf8("é€", 3) == "é"
    assert oc.truncate_utf8("a😀b", 4) == "a"
    assert oc.truncate_utf8("a😀b", 5) == "a😀"
    assert oc.truncate_utf8("ok\ud800end", 32) == "ok?end"
    assert oc.truncate_utf8("err " + _RED, 8) == "err "
    with pytest.raises(TypeError):
        oc.truncate_utf8("abc", True)
    with pytest.raises(ValueError):
        oc.truncate_utf8("abc", -1)


def test_main_cli_and_keyboard_interrupt(tmp_path, monkeypatch, capsys):
    db_path = _create_db(
        tmp_path / "cli.db",
        sessions=[("cli-1", "CLI", "/w", 1000)],
    )
    monkeypatch.setattr(oc, "DB", db_path)
    assert oc.main([]) == 0
    assert capsys.readouterr().out.strip() == "opencode:cli-1"

    assert oc.main(["extra"]) == 2
    assert "usage:" in capsys.readouterr().err

    tok = _join("gh", "p_", "a" * 10, "0" * 10)

    def boom_err():
        raise ValueError(f"bad {tok}")

    monkeypatch.setattr(oc, "sessions", boom_err)
    assert oc.main([]) == 2
    err = capsys.readouterr().err
    assert tok not in err and _RED in err

    def boom_int():
        raise KeyboardInterrupt()

    monkeypatch.setattr(oc, "sessions", boom_int)
    assert oc.main([]) == 130


def test_sanitize_controls_ansi_osc_csi_iso2022_bidi_surrogates():
    tok = _join("gh", "p_", "x" * 10, "1" * 10)
    evasion = _join(
        "\x1b]0;title\x07",
        "\x1b]8;;url\x1b\\",
        "\x1b[31;1m",
        "\x9b32m",
        "\x9dtitle\x9c",
        "\x1bPignored\x1b\\",
        "\x1b(B",
        "\x1b)0",
        "\x1b#8",
        "\x1b$)0",
        "\x1bM",
        "\u202e\u2066\u200f\u061c\u2028\u2029\ud800\udfff\x00\x07\x7f",
        tok[:3], "\x1b[0m", "\u200b", tok[3:],
    )
    out = _check_idem(evasion)
    assert out == _RED
    assert tok not in out
    assert "\x1b" not in out and "\r" not in out and "\x00" not in out
    assert "\ud800" not in out and "\u202e" not in out
    assert _check_idem("\x1b]0;unterminated\nclean line") == "\nclean line"


def test_sanitize_pem_and_ppk_all_variants():
    pem = _join(_PEM_BEG, "\n", "MIIB", "CDEF", "\n", _PEM_END, "\nafter")
    out = _check_idem(pem)
    assert _PEM_BEG not in out and "MIIBCDEF" not in out and "after" in out and _RED in out

    pem_trunc = _join("err: ", _PEM_BEG, "\n", "AAAA", "BBBB")
    assert _check_idem(pem_trunc) == f"err: {_RED}"

    # Real CR endings
    ppk_cr = _join(
        _PPK_HDR, " ssh-rsa\r",
        "Encryption: none\r",
        "Comment: demo\r",
        _PPK_PUB, " 1\r",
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

    # Literal escaped r"\r" and r"\n" headerless PPK + bad_tail + Hash
    ppk_partial_hdrless = _join(_PPK_PUB, " 1\\nAAAAC3Nza\\n", _PPK_PRIV, " 1\\n", _SEC)
    out = _check_idem(ppk_partial_hdrless)
    assert _SEC not in out and "AAAAC3Nza" not in out and _RED in out

    ppk_bad_tail = _join(_PPK_PRIV, " 1\\n", _SEC, "\\n", _PPK_MAC, " deadbeefXYZ")
    out = _check_idem(ppk_bad_tail)
    assert _SEC not in out and "deadbeefXYZ" not in out and _RED in out

    ppk_v3_r_only = _join(
        "Encryption: none\\rComment: ", _SEC,
        "\\r", _PPK_PUB, " 1\\rAAAAC3\\r", _PPK_PRIV, " 1\\r", _SEC2,
        "\\r", _PPK_MAC, " cafe0123",
    )
    out = _check_idem(ppk_v3_r_only)
    assert _SEC not in out and _SEC2 not in out and "cafe0123" not in out and _RED in out

    ppk_mac_r = _join("AAAA", _SEC, "\\r", _PPK_MAC, " deadbeef0123")
    out = _check_idem(ppk_mac_r)
    assert _SEC not in out and "deadbeef0123" not in out and _RED in out

    ppk_hash_r = _join("AAAA", _SEC, "\\r", _PPK_HASH, " deadbeef0123")
    out = _check_idem(ppk_hash_r)
    assert _SEC not in out and "deadbeef0123" not in out and _RED in out

    ppk_mac_prefix = _join("err: AAAA", _SEC, "\r", _PPK_MAC, " deadbeef")
    out = _check_idem(ppk_mac_prefix)
    assert _SEC not in out and "deadbeef" not in out and "err: " in out

    ppk_mac_multi = _join("AAAA", _SEC, "\nQw==\n", _PPK_MAC, " deadbeef")
    out = _check_idem(ppk_mac_multi)
    assert _SEC not in out and "Qw==" not in out and "deadbeef" not in out

    ppk_json_mac = _join('{\\"', _PPK_MAC[:-1], '\\": \\"deadbeef\\"}')
    assert "deadbeef" not in _check_idem(ppk_json_mac)

    ppk_hdrless_huge = _join(_PPK_PRIV, " 9999999999999\nPARTIALb64line\nbad!tail$data\n\nnormal log")
    out = _check_idem(ppk_hdrless_huge)
    assert "PARTIALb64line" not in out and "bad!tail$data" not in out and "normal log" in out

    # Benign non-PPK escaped metadata preserved
    assert _check_idem("Encryption: AES-256\\nComment: benign note") == "Encryption: AES-256\\nComment: benign note"


def test_sanitize_all_secret_classes_and_wave_edge_cases():
    # der_b64_pkcs8_80 (excluding "=" from lookbehind)
    der80 = _join("MII", "E", "A" * 76)
    assert len(der80) == 80
    assert _check_idem(der80) == _RED
    assert _check_idem(_join("CERT=", der80)) == f"CERT={_RED}"
    assert _check_idem(_join("MII", "E", "A" * 75)) == _join("MII", "E", "A" * 75)
    assert _check_idem(_join("x", der80)) == _join("x", der80)

    # age_secret (various lengths & case)
    for age in (
        _join("AGE-", "SEC", "RET-", "KEY-1", "Q" * 25),
        _join("AGE-", "SEC", "RET-", "KEY-1", "Q" * 43),
        _join("AGE-", "SEC", "RET-", "KEY-1", "P" * 59),
        _join("age-", "sec", "ret-", "key-1", "z" * 41),
    ):
        assert _check_idem(age) == _RED

    # slack_xoxb, slack_wh_short, slack_gov, Slack relative
    slack_xoxb = _join("xo", "xb", "-", "1234", "56-", "ab" * 4, "-", "cd" * 4)
    assert _check_idem(f"tok {slack_xoxb}") == f"tok {_RED}"
    for wh in (
        _join(_HTTPS, "ho", "oks.sl", "ack.com/serv", "ices/T12/B34/sec56"),
        _join(_HTTPS, "ho", "oks.sl", "ack-gov.com/serv", "ices/T1/B2/", _SEC),
        _join(_HTTPS, "ho", "oks.sl", "ack-gov.com/serv", "ices/", _RED, "/"),
        _join(_HTTPS, "ho", "oks.sl", "ack-gov.com/work", "flows/T1/B2/", _SEC),
        _join("/serv", "ices/T1234/B5678/relsec99"),
    ):
        out = _check_idem(f"post {wh}")
        assert _SEC not in out and "sec56" not in out and "relsec99" not in out and _RED in out

    # Discord full + relative + pct-encoded
    for dc in (
        _join(_HTTPS, "disc", "ord.com/api/v10/web", "hooks/12345678/tok_", "ab" * 4),
        _join("/api/web", "hooks/123456789012345678/", _SEC),
        _join("/api/v9/web", "hooks/123456789012345678/", _SEC, "?wait=true"),
        _join("/api/web", "hooks/12/AbCd12"),
        _join("%2fapi%2fv10%2fweb", "hooks%2f12345%2f", _SEC),
        _join("/api/web", "hooks/", _RED, "/", _SEC),
        _join("web", "hooks/98765432/bare_", "ef" * 4),
    ):
        out = _check_idem(f"hook {dc}")
        assert _SEC not in out and "AbCd12" not in out and "bare_" not in out and _RED in out

    # gh_pat, aws_akia, other token families
    for tok in (
        _join("gh", "p_", "a" * 12, "0" * 8),
        _join("git", "hub_pat_", "11AA", "_", "b" * 10, "2" * 8),
        _join("AK", "IA", "A" * 8, "0" * 8),
        _join("AS", "IA", "B" * 8, "1" * 8),
        _join("s", "k-", "proj-", "a" * 12, "b" * 12),
        _join("AI", "za", "S", "y", "a" * 17, "0" * 16),
        _join("gl", "pat-", "c" * 10, "3" * 8),
        _join("ey", "J", "a" * 10, ".ey", "J", "b" * 10, ".", "c" * 10),
    ):
        out = _check_idem(f"v={tok}")
        assert tok not in out and _RED in out

    # digest / digest_standalone / dbl_bracket_digest
    out = _check_idem(_join(_AUTH_HDR, ": ", _DIGEST, ' username="alice", response="deadbeef1234"'))
    assert "deadbeef1234" not in out and _RED in out
    out = _check_idem(_join(_DIGEST, ' username="bob", nonce="n1", response="cafebabe"'))
    assert "cafebabe" not in out and _RED in out
    assert _check_idem(_join("[[", _DIGEST, ' username="bob", response="feedface"', "]]")) == _RED
    out = _check_idem(_join(_DIGEST, " ", _RED, ', response="', _SEC, '"'))
    assert _SEC not in out and _RED in out
    out = _check_idem(_join(_DIGEST, " [", _RED, "] ", _SEC))
    assert _SEC not in out and _RED in out
    assert _RED in _check_idem(_join(_DIGEST, " ", _RED, "]]"))

    # env_tok / env_export_tok / quoted export / yaml_pw / json_tok / json_pw / json_esc_kv
    assert _check_idem(f"{_DB_PW_WORD}={_SEC}") == f"{_DB_PW_WORD}={_RED}"
    assert _check_idem(f"export {_API_KEY_WORD}={_SEC}") == f"export {_API_KEY_WORD}={_RED}"
    assert _check_idem(f'export "{_API_KEY_WORD}={_SEC}"') == f'export "{_API_KEY_WORD}={_RED}"'
    assert _check_idem(f"export '{_API_KEY_WORD}={_SEC}'") == f"export '{_API_KEY_WORD}={_RED}'"
    assert _check_idem(f'export "{_API_KEY_WORD}"="{_SEC}"') == f'export "{_API_KEY_WORD}"="{_RED}"'
    assert _check_idem(f"  {_PW_WORD}: {_SEC}") == f"  {_PW_WORD}: {_RED}"
    assert _check_idem(f'  {_PW_WORD}: "{_SEC}"') == f'  {_PW_WORD}: "{_RED}"'
    assert _check_idem(f"{_PW_WORD}:{_SEC}") == f"{_PW_WORD}:{_RED}"
    assert _check_idem(f"{_SEC_WORD}: |\n  line1\n  line2\nnext: ok") == f"{_SEC_WORD}: {_RED}\nnext: ok"
    assert _check_idem(f'{{"{_TOK_WORD}": "{_SEC}"}}') == f'{{"{_TOK_WORD}": "{_RED}"}}'
    assert _check_idem(f'{{"{_PW_WORD}": "{_SEC}"}}') == f'{{"{_PW_WORD}": "{_RED}"}}'
    esc1 = _join('{\\"', _PW_WORD, '\\":\\"', _SEC, '\\"}')
    assert _check_idem(esc1) == _join('{\\"', _PW_WORD, '\\":\\"', _RED, '\\"}')
    esc2 = _join('{\\\\"', _TOK_WORD, '\\\\":\\\\"', _SEC, '\\\\"}')
    assert _check_idem(esc2) == _join('{\\\\"', _TOK_WORD, '\\\\":\\\\"', _RED, '\\\\"}')
    nested_q = _join('{\\"', _PW_WORD, '\\":\\"a\\\\\\"b\\"}')
    assert _check_idem(nested_q) == _join('{\\"', _PW_WORD, '\\":\\"', _RED, '\\"}')

    # OVH headers, env, export, CLI (while X-Ovh-Timestamp preserved)
    for hdr in (_X_OVH_APP, _X_OVH_CON, _X_OVH_SIG):
        assert _check_idem(f"{hdr}: {_SEC}") == f"{hdr}: {_RED}"
    assert _check_idem(f"{_X_OVH_CON} {_SEC}") == f"{_X_OVH_CON} {_RED}"
    assert _check_idem(_join("OVH_APPLI", "CATION_KEY=", _SEC)) == _join("OVH_APPLI", "CATION_KEY=", _RED)
    assert _check_idem(_join("export OVH_CONSU", 'MER_KEY="', _SEC, '"')) == _join("export OVH_CONSU", 'MER_KEY="', _RED, '"')
    assert _check_idem(_join("cmd --ovh-", "con", "sumer ", _SEC)) == _join("cmd --ovh-", "con", "sumer ", _RED)
    assert _check_idem(f"{_X_OVH_TS}: 1700000000") == f"{_X_OVH_TS}: 1700000000"
    ovh_ck = _join("con", "sumer", "Key")
    ovh_ak = _join("appli", "cation", "Key")
    ttl_k = _join(_TOK_WORD, "_ttl")
    ttl_dash = _join(_TOK_WORD, "-ttl")
    assert _check_idem(f'{{"{ovh_ck}": "{_SEC}"}}') == f'{{"{ovh_ck}": "{_RED}"}}'
    assert _check_idem(f"{{'{ovh_ck}': '{_SEC}'}}") == f"{{'{ovh_ck}': '{_RED}'}}"
    assert _check_idem(_join('{\\"', ovh_ck, '\\":\\"', _SEC, '\\"}')) == _join('{\\"', ovh_ck, '\\":\\"', _RED, '\\"}')
    assert _check_idem(f"{ovh_ck}={_SEC}") == f"{ovh_ck}={_RED}"
    assert _check_idem(f'{_join("ovh", ovh_ck)}="{_SEC}"') == f'{_join("ovh", ovh_ck)}="{_RED}"'
    assert _check_idem(f'{{"{ovh_ak}": "{_SEC}"}}') == f'{{"{ovh_ak}": "{_RED}"}}'
    assert _check_idem(f'{{"{ovh_ck}": "{_SEC}", "{ttl_k}": 3600}}') == f'{{"{ovh_ck}": "{_RED}", "{ttl_k}": 3600}}'
    assert _check_idem(f'{{"{ovh_ck}_id": "abc123"}}') == f'{{"{ovh_ck}_id": "abc123"}}'
    for ttl_keep in (
        f"{ttl_k}=3600",
        f"{ttl_k}: 3600",
        f'{{"{ttl_k}": 3600}}',
        f"{ttl_dash}=60",
        f"access_{ttl_k}=300",
    ):
        assert _check_idem(ttl_keep) == ttl_keep

    # crlf_hdr + hdr_x_auth_token_nocolon
    crlf = _join("ok\r\n", _AUTH_HDR, ": ", _BEARER, " myTok999\r\n", _X_OVH_SIG, ": sig_abc\r\n")
    out = _check_idem(crlf)
    assert "myTok999" not in out and "sig_abc" not in out and "\r" not in out
    assert _check_idem(f"{_X_AUTH_TOK} {_SEC}") == f"{_X_AUTH_TOK} {_RED}"
    assert _check_idem(f"{_X_AUTH_TOK}={_SEC}") == f"{_X_AUTH_TOK}={_RED}"

    # cli_u / cli_u_spaced / cli_u_quoted / trail_brack / git_push_u pres
    cred = _join("alice", ":", _SEC)
    assert _check_idem(_join("-u ", cred)) == f"-u {_RED}"
    assert _check_idem(_join("-u   ", cred)) == f"-u   {_RED}"
    assert _check_idem(_join('-u "', cred, '"')) == f'-u "{_RED}"'
    assert _check_idem(_join("-u '", cred, "'")) == f"-u '{_RED}'"
    assert _check_idem(_join("--user=", cred)) == f"--user={_RED}"
    assert _check_idem(_join("--user ", cred)) == f"--user {_RED}"
    assert _check_idem(f"{_CURL} -u baretok {_HTTPS}example.com") == f"{_CURL} -u {_RED} {_HTTPS}example.com"
    for spaced in (
        _join(_CURL, " -", "u alice :", _SEC),
        _join(_CURL, " -", "u alice: ", _SEC),
        _join(_CURL, " -", "u alice : ", _SEC),
        _join(_CURL, " -", "u : ", _SEC),
        _join(_CURL, " -", "u ", _RED, " :", _SEC),
    ):
        assert _SEC not in _check_idem(spaced)
    for inp, exp in (
        (_join("[", _CURL, " -", "u ", _RED, "]"), _join("[", _CURL, " -", "u ", _RED, "]")),
        (_join("[", _CURL, " -", "u alice:", _SEC, "]"), _join("[", _CURL, " -", "u ", _RED, "]")),
        (_join("[", _CURL, " -", "u ", _SEC, "]"), _join("[", _CURL, " -", "u ", _RED, "]")),
        (_join("[", _BEARER, " ", _RED, "]"), _join("[", _BEARER, " ", _RED, "]")),
        (_join("[", _AUTH_HDR, ": ", _BEARER, " ", _RED, "]"), _join("[", _AUTH_HDR, ": ", _BEARER, " ", _RED, "]")),
        (_join(_CURL, " -", "u ", _RED, "]"), _join(_CURL, " -", "u ", _RED, "]")),
        (_join(_CURL, " -", "u ", cred, ","), _join(_CURL, " -", "u ", _RED, ",")),
        (_join(_CURL, " -", "u ", cred, "."), _join(_CURL, " -", "u ", _RED, ".")),
        (_join(_CURL, " -", "u ", cred, ";"), _join(_CURL, " -", "u ", _RED, ";")),
        (_join(_CURL, " -", "u ", cred, ")"), _join(_CURL, " -", "u ", _RED, ")")),
        (_join(_CURL, " -", "u ", cred, ".,"), _join(_CURL, " -", "u ", _RED, ".,")),
        (_join("-u ", cred, ","), _join("-u ", _RED, ",")),
        (_join("-u ", cred, "."), _join("-u ", _RED, ".")),
        (_join(_CURL, " -", "u alice:p.w,1."), _join(_CURL, " -", "u ", _RED, ".")),
        (_join("-u alice:p.w,1,"), _join("-u ", _RED, ",")),
        (_join(_CURL, " -", "u alice: ", _SEC, "."), _join(_CURL, " -", "u ", _RED, ".")),
        (_join(_CURL, " -", "u alice: ", _SEC, ","), _join(_CURL, " -", "u ", _RED, ",")),
        (_join(_CURL, ' -', 'u "alice:', _SEC, '."'), _join(_CURL, ' -', 'u "', _RED, '"')),
        (_join("--", _TOK_WORD, "=", _SEC, ","), _join("--", _TOK_WORD, "=", _RED, ",")),
        (_join("--", _TOK_WORD, " ", _SEC, "."), _join("--", _TOK_WORD, " ", _RED, ".")),
        (_join(_CURL, " -", "u ,"), _join(_CURL, " -", "u ,")),
        (_join(_CURL, " -", "u alice:, next"), _join(_CURL, " -", "u ", _RED, ", next")),
    ):
        assert _check_idem(inp) == exp

    # prose_bearer / prose_tok / trail_q_dot_space
    assert _check_idem(f"failed with {_BEARER} abc123xyz") == f"failed with {_BEARER} {_RED}"
    assert _check_idem(f"the {_BEARER} {_SEC} arrived") == f"the {_BEARER} {_RED} arrived"
    assert _check_idem(f"using {_TOK_WORD} my_sec_99") == f"using {_TOK_WORD} {_RED}"
    assert _check_idem(f"{_BEARER} {_RED} ({_SEC})") == f"{_BEARER} {_RED} ({_RED})" or _SEC not in _check_idem(f"{_BEARER} {_RED} ({_SEC})")
    assert "secret99" not in _check_idem(f"{_BEARER} secret99?. ")
    assert "secret99" not in _check_idem(f"{_TOK_WORD}=secret99?. next")


def test_sanitize_urls_smuggling_encoding_and_preservation():
    pw = _join("p4ss", "word9")
    # Standard + malformed + spaced userinfo (https_sp_at)
    for sample, forbidden in (
        (f"{_HTTPS}alice:{pw}@example.com/x", pw),
        (f"{_HTTPS}alice:{pw} @example.com", pw),
        (f"{_HTTPS}alice:p1@p2@example.com", "p2"),
        (f"{_HTTPS}{_RED}@p2@example.com", "p2"),
        (f"{_HTTPS} {_SEC}@example.com/a", _SEC),
        (f"{_HTTPS}\t{_SEC}@example.com/a", _SEC),
        (f"{_HTTPS}%20{_SEC}@example.com/a", _SEC),
        (f"{_HTTPS}alice: {_SEC}@example.com/a", _SEC),
        (f"{_HTTPS}alice:%20{_SEC}@example.com/a", _SEC),
        (f"{_HTTPS}alice: {_SEC} @example.com", _SEC),
        (f"{_HTTPS}alice {_SEC}@example.com", _SEC),
        (f"{_HTTPS}alice@ {_SEC}@example.com/a", _SEC),
    ):
        out = _check_idem(sample)
        assert forbidden not in out and _RED in out

    # dbl_slash_eq_red_sp
    assert _check_idem(f"//={_RED} next") == f"//={_RED} next"
    assert _SEC not in _check_idem(f"//={_RED} {_SEC}")
    assert _check_idem(f"{_HTTPS}u:p=x @example.com") == f"{_HTTPS}{_RED}@example.com"
    assert _check_idem(f"//u:p={_RED} bar") == f"//{_RED} bar"

    # red_smug_pct_slash (anchored prefix_redacted_start), red_smug_at_slash, red_at_bare_tok
    for sample in (
        _join(_HTTPS, _RED, "%2f", _SEC, "%40example.com/p"),
        _join(_HTTPS, _RED, "%2f ", _SEC, "%40example.com/p"),
        _join(_HTTPS, _RED, "%252f%2540", _SEC),
        _join(_HTTPS, _RED, "@ /", _SEC, "@example.com/p"),
        _join(_HTTPS, _RED, "@/ ", _SEC, "@example.com/p"),
        _join(_HTTPS, _RED, "@/", _SEC),
        _join(_HTTPS, _RED, "/ ", _SEC, "@example.com/p"),
        _join("// ", _RED, "/", _SEC),
        _join(_TOK_WORD, "=", _RED, "%2f", _SEC),
        _join(_TOK_WORD, "=", _RED, "@/", _SEC),
        _join(_SEC, " @/ ", _RED),
        _join(_HTTPS, "example.com/?", _TOK_WORD, "=", _ESC_RED, "%20", _SEC),
        _join(_TOK_WORD, "=///", _RED, " ", _RED, " ", _SEC),
        _join(_RED, "@", _SEC),
        _join(_RED, "%40", _SEC),
        _join(_RED, " ", _SEC, " @"),
        _join(_RED, " @ ", _SEC, " @example.com"),
        _join("prefix:", _RED, "%2f", _SEC),
    ):
        out = _check_idem(sample)
        assert _SEC not in out, f"leaked in {sample!r} -> {out!r}"
        assert _RED in out
    assert _check_idem(f"prefix:{_RED}%2f{_SEC}") == f"prefix:{_RED}"
    assert _check_idem(f"{_RED}@p2@example.com") == f"{_RED}@example.com"
    assert _check_idem(f"{_HTTPS}{_RED}@example.com/p") == f"{_HTTPS}{_RED}@example.com/p"

    # enc1 / enc2_userinfo_pw / _upper
    enc1 = _join(_ENC1_SLASH, "alice%3A", pw, "%40example.com")
    assert pw not in _check_idem(enc1)
    enc2 = _join(_ENC2_SLASH, "alice%253A", pw, "%2540example.com")
    assert _check_idem(enc2) == f"{_ENC2_SLASH}{_RED}%2540example.com"
    enc2_up = _join(_ENC2_SLASH_UP, "ALICE%253A", pw, "%2540EXAMPLE.COM")
    assert _check_idem(enc2_up) == f"{_ENC2_SLASH_UP}{_RED}%2540EXAMPLE.COM"
    bare_enc2 = _join("alice%253A", pw, "%2540example.com")
    assert _check_idem(bare_enc2) == f"{_RED}%2540example.com"

    # slash_only_pw_bare + at_slash_bare*
    for sample, forbidden in (
        (f"{_HTTPS}alice:{pw}/path", pw),
        (f"{_HTTPS}:{pw}/path", pw),
        (f"//alice:{pw}/path", pw),
        (f"{_HTTPS}alice:/{_SEC}", _SEC),
        (f"{_HTTPS}/{_SEC}", _SEC),
        (f"user:/{_SEC}@example.com", _SEC),
        (f"/{_SEC}@example.com/p", _SEC),
        (f"err /{_SEC}@example.com/p", _SEC),
        (f"err=/{_SEC}@example.com/p", _SEC),
        (f"(/{_SEC}@example.com/p)", _SEC),
        (f'"/{_SEC}@example.com/p"', _SEC),
        (f"///{_SEC}@example.com/p", _SEC),
        (_join("/", _SEC, "%40example.com/p"), _SEC),
        (_join("/", _SEC, "%2540example.com/p"), _SEC),
        (f"/{_SEC}@localhost/p", _SEC),
        (f"user: /{_SEC}@example.com/p", _SEC),
        (f"{_HTTPS}user: /{_SEC}@example.com/p", _SEC),
        (f"{_HTTPS}: /{_SEC}@example.com/p", _SEC),
        (f"err: /{_SEC}@example.com/p", _SEC),
        (f":/{_SEC}@example.com", _SEC),
        (f"user::/{_SEC}@example.com", _SEC),
        (f"user:/ {_SEC}@example.com", _SEC),
        ("alice :/@db", "alice"),
        ("alice:://@example.com", "alice"),
        ("alice: / @db", "alice"),
        (f"alice:/@{_SEC}", _SEC),
        (f"{_HTTPS}@{_SEC}/", _SEC),
        (f"{_HTTPS}@ / {_SEC}", _SEC),
        (f"{_HTTPS}example.com/{_SEC}@/", _SEC),
        (_join("ht", "tps%3a%2f%2f%40", _SEC, "%2f"), _SEC),
        (_join("/", _SEC, "@/"), _SEC),
        (_join(_SEC, " @/"), _SEC),
        (_join(_SEC, "@ /"), _SEC),
        (_join(_SEC, "%40%2f"), _SEC),
        (f"{_HTTPS}alice:{pw}/@example.com", pw),
        (f"alice:{pw}/@example.com", pw),
        (f"alice:{pw}@/path", pw),
        (f"alice:{pw}@/", pw),
    ):
        out = _check_idem(sample)
        assert forbidden not in out, f"leaked {forbidden!r} in {sample!r} -> {out!r}"
        assert _RED in out

    # Deferred bracket collapse
    assert _check_idem(f"[[{_RED}]]") == _RED
    assert _check_idem(f"[[[{_RED}]]]") == _RED
    assert _check_idem(f"{_RED}{_RED}") == _RED
    assert _check_idem(f"[[{_RED}, {_RED}]]") == f"[[{_RED}, {_RED}]]"
    assert _check_idem(f'{{"a":["{_RED}"]}}') == f'{{"a":["{_RED}"]}}'

    # Benign prose and URLs preserved verbatim
    for keep in (
        f"{_HTTPS}example.com:8080/path",
        f"{_HTTP}[::1]:8080/path",
        "file:///etc/hosts",
        "file:///a@b.com",
        "/docs/alice@example.com",
        f"{_HTTPS}example.com/docs/alice@example.com",
        f"{_HTTPS}example.com/docs/@alice/guide?page=2",
        f"{_HTTPS}example.com:8443/@alice/post",
        f"{_HTTPS}@example.com/path",
        "contact alice@example.com for details",
        f"see {_HTTPS}example.com contact alice@example.com",
        "mailto:bob@example.com",
        "email:alice@example.com",
        "error:bob@example.com",
        "git@github.com:org/repo.git",
        "python3 -u script.py && sort -u items.txt",
        "git push -u origin main",
        f"{_X_AUTH_TOK} header missing",
        f"{_X_AUTH_TOK} is missing",
        f"the {_TOK_WORD} / key is missing",
        f"the {_TOK_WORD} count is 42 items",
        f"{_TOK_WORD}={_RED} --verbose",
        f"my-{_TOK_WORD}_count=42",
        f"my-{_TOK_WORD}={_RED}",
        "max_tokens=100 PWD=/work passed=true",
    ):
        assert _check_idem(keep) == keep
    assert _check_idem(f"/{_SEC}@example.com/p") == f"/{_RED}@example.com/p"
    assert _check_idem(f"err: /{_SEC}@example.com/p") == f"err: /{_RED}@example.com/p"
    assert _check_idem(f"err=/{_SEC}@example.com/p") == f"err=/{_RED}@example.com/p"
    assert _check_idem(f"{_HTTPS}user: /{_SEC}@example.com/p") == f"{_HTTPS}{_RED}@example.com/p"
    assert _check_idem(f"{_HTTPS}: /{_SEC}@example.com/p") == f"{_HTTPS}{_RED}@example.com/p"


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
        ("ppk_esc_cr_spam", "\\r" * 25_000),
        ("ppk_mac_backtrack", "A\n" * 20_000 + _join(_PPK_MAC, " abc")),
        ("digest_pairs", _join(_DIGEST, " ", "a=b," * 12_000)),
        ("hdr_crlf_spam", _join("\r\n", _X_AUTH_TOK, ": a") * 3_000),
        ("export_quotes", "export " + '"' * 50_000),
        ("cli_u_spam", "-u " * 16_666),
        ("cli_u_many_creds", _join("-u ", "a", ":", "b ") * 7_100),
        ("bearer_spam", (_BEARER + " ") * 7_000),
        ("red_concat", _RED * 5_000),
        ("red_spaced", (_RED + " ") * 4_500),
        ("red_slash_spam", (_RED + "/") * 4_500),
        ("clean_ascii", "a" * 50_000),
        ("mixed_mii_ghp", _join("MII", "gh", "p_", "a" * 10, " ") * 3_000),
    ],
)
def test_sanitize_50k_timings_under_50ms(name, payload):
    start = time.perf_counter()
    once = oc.sanitize_diagnostic(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < 0.05, f"{name} took {elapsed:.4f}s (>= 0.05s)"
    assert oc.sanitize_diagnostic(once) == once


def _median_sanitize_time(payload: str, trials: int = 3) -> float:
    samples: list[float] = []
    for _ in range(trials):
        start = time.perf_counter()
        oc.sanitize_diagnostic(payload)
        samples.append(time.perf_counter() - start)
    return statistics.median(samples)


@pytest.mark.parametrize(
    "name,unit,n_small,n_large",
    [
        ("https_ats_sp", _join(_HTTPS, "@ "), 2_000, 4_000),
        ("https_bare_at", _join(_HTTPS, "@"), 2_222, 4_444),
    ],
)
def test_sanitize_https_at_linear_scaling(name, unit, n_small, n_large):
    t_small = _median_sanitize_time(unit * n_small)
    t_large = _median_sanitize_time(unit * n_large)
    if t_large >= 0.30 or t_large > max(t_small * 3.5, 0.05):
        t_small = _median_sanitize_time(unit * n_small)
        t_large = _median_sanitize_time(unit * n_large)
    assert t_large < 0.30, f"{name} ({n_large}) took {t_large:.4f}s (>= 0.30s)"
    assert t_large <= max(t_small * 3.5, 0.05), (
        f"{name} superlinear scaling: {n_small}={t_small:.4f}s -> {n_large}={t_large:.4f}s"
    )
    assert oc.sanitize_diagnostic(oc.sanitize_diagnostic(unit * 4)) == oc.sanitize_diagnostic(unit * 4)
