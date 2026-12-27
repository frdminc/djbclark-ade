"""Unit, security, delegation, and standalone-fallback tests for skills/session-finder/adapters/opencode.py."""
from __future__ import annotations

import ast
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
ADAPTER_DIR = REPO_ROOT / "skills/session-finder"
MODULE_PATH = ADAPTER_DIR / "adapters/opencode.py"
HISTORY_PATH = ADAPTER_DIR / "session-history.py"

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
_HTTPS = _join("ht", "tps", "://")
_PW_WORD = _join("pass", "word")
_TOK_WORD = _join("tok", "en")
_SEC_WORD = _join("sec", "ret")
_API_KEY_WORD = _join("api", "_key")
_BEARER = _join("Bea", "rer")
_CURL = _join("cu", "rl")
_CLI_U = _join("-", "u")
_CLI_USER = _join("--", "us", "er")
_GHP = _join("gh", "p_")
_SK = _join("s", "k-")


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

    tok = _join(_GHP, "a" * 10, "0" * 10)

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


def test_sanitize_diagnostic_delegates_to_shared_redactor(monkeypatch):
    import ade_diag_redact

    assert oc._shared_sanitize_diagnostic is ade_diag_redact.sanitize_diagnostic
    assert oc._shared_sanitize_diagnostic.__code__.co_filename == ade_diag_redact.__file__

    calls: list[tuple[object, dict[str, object]]] = []

    def _spy(value: object, **kwargs: object) -> str:
        calls.append((value, kwargs))
        return f"spy:{value}"

    monkeypatch.setattr(oc, "_shared_sanitize_diagnostic", _spy)
    assert oc.sanitize_diagnostic("hello", max_bytes=32) == "spy:hello"
    assert calls == [("hello", {"max_len": None, "max_bytes": 32, "single_line": True})]
    monkeypatch.undo()

    # Smoke integration with shared redactor using low-entropy split fixtures
    tok = _join(_GHP, "a" * 10, "0" * 10)
    sk_tok = _join(_SK, "a" * 10, "0" * 10)
    cmd = _join(_CURL, " ", _CLI_U, " alice:", "val001", " ", _CLI_USER, " bob:", "val002")
    for raw, forbidden in (
        (_join("\x1b[31m", tok, "\x1b[0m\u202e"), tok),
        (sk_tok, sk_tok),
        (_join(_HTTPS, "alice:", "val003", "@example.invalid/x"), "val003"),
        (_join(_BEARER, " val004"), "val004"),
        (_join(_API_KEY_WORD, '="val005"'), "val005"),
        (cmd, "val001"),
        (cmd, "val002"),
    ):
        out = oc.sanitize_diagnostic(raw)
        assert forbidden not in out and _RED in out
        assert "\x1b" not in out and "\u202e" not in out
        assert oc.sanitize_diagnostic(out) == out

    # max_bytes forwarding
    assert len(oc.sanitize_diagnostic("x" * 100, max_bytes=12).encode("utf-8")) <= 12
    assert oc.sanitize_diagnostic("x", max_bytes=0) == ""


def test_copied_skill_install_runs_standalone_and_with_skill_everywhere_marker(tmp_path):
    db_path = _create_db(
        tmp_path / "isolated.db",
        sessions=[("iso-1", "Iso", "/w", 1000)],
        messages=[("m1", "iso-1", json.dumps({"role": "user"}))],
        parts=[("p1", "iso-1", "m1", json.dumps({"type": "text", "text": "hello iso"}), 1)],
    )
    base_env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path)}

    # 1. Isolated copy with no lib/ade_diag_redact.py uses O(N) fallback and handles quoted secrets
    iso_skill = tmp_path / "workflows" / "ade-session-finder-iso"
    shutil.copytree(ADAPTER_DIR, iso_skill)
    iso_adapter = iso_skill / "adapters" / "opencode.py"
    iso_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util\n"
                "from pathlib import Path\n"
                f"sp = importlib.util.spec_from_file_location('oc_fb', {str(iso_adapter)!r})\n"
                "m = importlib.util.module_from_spec(sp)\n"
                "sp.loader.exec_module(m)\n"
                "assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic\n"
                "assert 'aaaa0000' not in m.sanitize_diagnostic('ht' + 'tps://alice:' + 'aaaa0000' + '@example.invalid')\n"
                "assert 'bbbb0000' not in m.sanitize_diagnostic('gh' + 'p_' + 'b' * 10 + '0' * 10)\n"
                "assert 'cccc0000' not in m.sanitize_diagnostic('api_' + 'key=\"' + 'cccc0000' + '\"')\n"
                "assert 'dddd0000' not in m.sanitize_diagnostic('pass' + \"word='\" + 'dddd0000' + \"'\")\n"
                "assert 'eeee0000' not in m.sanitize_diagnostic('api_' + 'key=\\\"' + 'eeee0000' + '\\\"')\n"
                "assert 'ffff0000' not in m.sanitize_diagnostic('{\"api_' + 'key\": \"' + 'ffff0000' + '\"}')\n"
                "assert 'gggg0000' not in m.sanitize_diagnostic('api_' + 'key=\"' + 'gggg0000')\n"
                "assert 'hhhh0000' not in m.sanitize_diagnostic('Bea' + 'rer \"' + 'hhhh0000' + '\"')\n"
                "assert 'iiii0000' not in m.sanitize_diagnostic('Bea' + \"rer '\" + 'iiii0000' + \"'\")\n"
                "assert 'jjjj0000' not in m.sanitize_diagnostic('Bea' + 'rer \\\"' + 'jjjj0000' + '\\\"')\n"
                "assert 'kkkk0000' not in m.sanitize_diagnostic('Bea' + 'rer \"' + 'kkkk0000')\n"
                "assert '\\x1b' not in m.sanitize_diagnostic('\\x1b[31mok\\x1b[0m')\n"
                "assert m.sanitize_diagnostic(None) == '' and m.sanitize_diagnostic('x', max_bytes=0) == ''\n"
                f"m.DB = Path({str(db_path)!r})\n"
                "entries = list(m.sessions())\n"
                "assert len(entries) == 1 and entries[0]['sid'] == 'iso-1'\n"
                "assert entries[0]['load']()[2] == [('user', 'hello iso')]\n"
                "print('FALLBACK_OK')\n"
            ),
        ],
        cwd=tmp_path,
        env=base_env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert iso_probe.returncode == 0, iso_probe.stderr
    assert "ModuleNotFoundError" not in iso_probe.stderr
    assert "FALLBACK_OK" in iso_probe.stdout

    # 2. Relative .skill-everywhere marker falls back safely (even if CWD has a sibling lib/ade_diag_redact.py)
    decoy_lib = tmp_path / "djbclark-ade" / "lib"
    decoy_lib.mkdir(parents=True)
    (decoy_lib / "ade_diag_redact.py").write_text(
        "def sanitize_diagnostic(value, **_kw): return 'DECOY'\n",
        encoding="utf-8",
    )
    rel_skill = tmp_path / "workflows" / "ade-session-finder-rel"
    shutil.copytree(ADAPTER_DIR, rel_skill)
    (rel_skill / ".skill-everywhere").write_text(
        "source=djbclark-ade/skills/session-finder\nmanaged-by=bin/skill-everywhere\n",
        encoding="utf-8",
    )
    rel_adapter = rel_skill / "adapters" / "opencode.py"
    rel_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util\n"
                f"sp = importlib.util.spec_from_file_location('oc_rel', {str(rel_adapter)!r})\n"
                "m = importlib.util.module_from_spec(sp)\n"
                "sp.loader.exec_module(m)\n"
                "assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic\n"
                "assert 'rval0001' not in m.sanitize_diagnostic('Bea' + 'rer \"' + 'rval0001')\n"
                "print('REL_MARKER_FALLBACK_OK')\n"
            ),
        ],
        cwd=tmp_path,
        env=base_env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert rel_probe.returncode == 0, rel_probe.stderr
    assert "REL_MARKER_FALLBACK_OK" in rel_probe.stdout

    # 3. .skill-everywhere pointing to source skill dir loads shared ade_diag_redact
    marked_skill = tmp_path / "workflows" / "ade-session-finder-marked"
    shutil.copytree(ADAPTER_DIR, marked_skill)
    (marked_skill / ".skill-everywhere").write_text(
        f"source={ADAPTER_DIR}\nmanaged-by=test\n",
        encoding="utf-8",
    )
    marked_adapter = marked_skill / "adapters" / "opencode.py"
    marked_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util\n"
                f"sp = importlib.util.spec_from_file_location('oc_mk', {str(marked_adapter)!r})\n"
                "m = importlib.util.module_from_spec(sp)\n"
                "sp.loader.exec_module(m)\n"
                "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic\n"
                "assert 'ade_diag_redact.py' in m._shared_sanitize_diagnostic.__code__.co_filename\n"
                "print('MARKER_SHARED_OK')\n"
            ),
        ],
        cwd=tmp_path,
        env=base_env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert marked_probe.returncode == 0, marked_probe.stderr
    assert "MARKER_SHARED_OK" in marked_probe.stdout

    # 4. ADE_ROOT fallback loads shared ade_diag_redact
    env_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util\n"
                f"sp = importlib.util.spec_from_file_location('oc_env', {str(iso_adapter)!r})\n"
                "m = importlib.util.module_from_spec(sp)\n"
                "sp.loader.exec_module(m)\n"
                "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic\n"
                "assert 'ade_diag_redact.py' in m._shared_sanitize_diagnostic.__code__.co_filename\n"
                "print('ADE_ROOT_SHARED_OK')\n"
            ),
        ],
        cwd=tmp_path,
        env={**base_env, "ADE_ROOT": str(REPO_ROOT)},
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert env_probe.returncode == 0, env_probe.stderr
    assert "ADE_ROOT_SHARED_OK" in env_probe.stdout


def test_fallback_sanitize_diagnostic_quoted_secrets_and_linear_time():
    import ade_diag_redact

    fb = oc._fallback_sanitize_diagnostic
    shared = ade_diag_redact.sanitize_diagnostic

    v1 = _join("val_", "0001")
    v2 = _join("val_", "0002")
    kv_cases = [
        (_join(_API_KEY_WORD, '="', v1, '"'), v1),
        (_join(_PW_WORD, "='", v1, "'"), v1),
        (_join(_TOK_WORD, '="', v1, " ", v2, '"'), v1),
        (_join(_SEC_WORD, '="', v1, '\\"', v2, '"'), v2),
        (_join(_PW_WORD, "='", v1, "\\'", v2, "'"), v2),
        (_join(_API_KEY_WORD, '="', v1, '\\\\" next=ok'), v1),
        (_join(_API_KEY_WORD, '=\\"', v1, '\\"'), v1),
        (_join(_API_KEY_WORD, '=\\"', v1, '\\\\\\"', v2, '\\"'), v2),
        (_join(_TOK_WORD, '="', v1), v1),
        (_join(_API_KEY_WORD, "='", v1, "\ntail"), v1),
        (_join('{"', _API_KEY_WORD, '": "', v1, '", "', _PW_WORD, '": "', v2, '"}'), v1),
        (_join(_API_KEY_WORD, "=", v1, ", other=ok"), v1),
        (_join(_API_KEY_WORD, '="', v1, '" ', _PW_WORD, "='", v2, "'"), v2),
        (_join(_API_KEY_WORD, '="', _TOK_WORD, "=", v1, '"'), v1),
        (_join("auth_", _TOK_WORD, '="', v1, '"'), v1),
    ]
    for inp, marker in kv_cases:
        out = fb(inp, max_len=None, single_line=True)
        expected = shared(inp, max_len=None, single_line=True)
        assert marker not in out, (inp, out)
        assert out == expected, (inp, out, expected)
        assert fb(out, max_len=None, single_line=True) == out

    # Quoted, JSON-quoted, escaped, and unclosed Bearer values (fallback handles all)
    bearer_cases = [
        (_join(_BEARER, " ", v1), v1, f"{_BEARER} {_RED}"),
        (_join(_BEARER, ' "', v1, '"'), v1, f'{_BEARER} "{_RED}"'),
        (_join(_BEARER, " '", v1, "'"), v1, f"{_BEARER} '{_RED}'"),
        (_join(_BEARER, ' "', v1, " ", v2, '"'), v2, f'{_BEARER} "{_RED}"'),
        (_join(_BEARER, ' "', v1, '\\"', v2, '"'), v2, f'{_BEARER} "{_RED}"'),
        (_join(_BEARER, ' \\"', v1, '\\"'), v1, f'{_BEARER} \\"{_RED}\\"'),
        (_join(_BEARER, ' \\"', v1, '\\\\\\"', v2, '\\"'), v2, f'{_BEARER} \\"{_RED}\\"'),
        (_join(_BEARER, ' "', v1), v1, f'{_BEARER} "{_RED}"'),
        (_join(_BEARER, " '", v1, "\ntail"), v1, f"{_BEARER} '{_RED}' tail"),
    ]
    for inp, marker, expected in bearer_cases:
        out = fb(inp, max_len=None, single_line=True)
        assert marker not in out, (inp, out)
        assert out == expected, (inp, out, expected)
        assert fb(out, max_len=None, single_line=True) == out

    # Empty quotes and placeholders remain unchanged and idempotent
    for safe in (
        _join(_API_KEY_WORD, '=""'),
        _join(_PW_WORD, "=''"),
        _join(_API_KEY_WORD, '="', _RED, '"'),
        _join(_BEARER, ' ""'),
        _join(_BEARER, ' "', _RED, '"'),
        _join(_TOK_WORD, "_count=42"),
    ):
        assert fb(safe, max_len=None, single_line=True) == safe

    # Multi-line mode does not synthesize a closing quote on unterminated input
    unterm_kv = _join(_API_KEY_WORD, '="', v1)
    assert fb(unterm_kv, max_len=None, single_line=False) == shared(unterm_kv, max_len=None, single_line=False)
    assert fb(_join(_BEARER, ' "', v1), max_len=None, single_line=False) == _join(_BEARER, ' "', _RED)

    # Type/bounds checks on fallback max_len and max_bytes
    with pytest.raises(TypeError):
        fb("ok", max_len=True)
    with pytest.raises(TypeError):
        fb("ok", max_bytes=True)
    assert fb("ok", max_len=0) == ""
    assert fb("ok", max_bytes=0) == ""
    assert fb(None) == ""
    assert fb("err " + _RED, max_bytes=10) == "err ..."
    assert fb("é€", max_bytes=2) == "é"

    # Linear-time (no ReDoS) behavior on pathological unterminated quoted inputs
    for label, payload, expected in (
        ("kv_bs", _join(_API_KEY_WORD, '="', "a\\" * 10_000, "z"), _join(_API_KEY_WORD, '="', _RED, '"')),
        ("bearer_bs", _join(_BEARER, ' "', "a\\" * 10_000, "z"), _join(_BEARER, ' "', _RED, '"')),
    ):
        t0 = time.perf_counter()
        out = fb(payload, max_len=None, single_line=True)
        assert time.perf_counter() - t0 < 0.2, f"{label} took too long"
        assert "z" not in out and out == expected
    for label, payload in (
        ("kv_unclosed_many", _join(_API_KEY_WORD, '="') * 2_000),
        ("bearer_unclosed_many", _join(_BEARER, ' "') * 2_000),
        ("alpha_50k", "a" * 50_000),
        ("url_long_host_50k", _join(_HTTPS, "a" * 50_000)),
        ("url_no_at_50k", _join("a" * 25_000, "://", "b" * 25_000)),
        ("url_at_far_50k", _join("a" * 25_000, "://", "b" * 25_000, "@h")),
    ):
        t0 = time.perf_counter()
        fb(payload, max_len=None, single_line=True)
        assert time.perf_counter() - t0 < 0.2, f"{label} took too long"
