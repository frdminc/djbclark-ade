"""Hardening tests for skills/session-finder/session-history.py."""
from __future__ import annotations

import ast
import errno
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "skills/session-finder/session-history.py"
SPEC = importlib.util.spec_from_file_location("session_history_hardening", SCRIPT)
history = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(history)


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


def _make_db(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.executescript(history.SCHEMA)
    db.execute(
        "INSERT INTO files VALUES(?,?,?,?,?,?,?)",
        ("pi:one", "pi", "one", "fp1", "/proj", "sample title", 1.0),
    )
    db.execute(
        "INSERT INTO msgs VALUES(?,?,?)",
        ("pi:one", "user", "retained hardening needle"),
    )
    db.commit()
    return db


def test_python310_ast_and_no_forbidden_markers():
    source = SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source, feature_version=(3, 10))
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))
    assert _join("# ty", "pe: ignore") not in source
    assert _join("# no", "sec") not in source
    assert _join("adversary", "-verdict") not in source
    assert "from __future__ import annotations" in source


def test_home_and_session_index_dir_validation(tmp_path):
    good_dots = tmp_path / "a..b"
    good_dots.mkdir()
    with mock.patch.dict(os.environ, {"HOME": str(good_dots)}, clear=False):
        os.environ.pop("SESSION_INDEX_DIR", None)
        assert history.database_path() == good_dots.resolve() / ".local/state/session-index/history.v2.sqlite"

    with mock.patch.dict(os.environ, {"SESSION_INDEX_DIR": str(good_dots)}, clear=False):
        assert history.database_path() == good_dots.resolve() / "history.v2.sqlite"

    with mock.patch.dict(os.environ, {"HOME": str(tmp_path), "SESSION_INDEX_DIR": "~/idx"}, clear=False):
        assert history.database_path() == tmp_path.resolve() / "idx/history.v2.sqlite"

    bad_values = [
        "",
        "relative/dir",
        f" {tmp_path}",
        f"{tmp_path} ",
        f"{tmp_path}/../escape",
        f"{tmp_path}/a\\..\\b",
        f"{tmp_path}/a\x00b",
        f"{tmp_path}/a\tb",
        f"{tmp_path}/a\nb",
        f"{tmp_path}/a\rb",
        f"{tmp_path}/a\x1b[31mb",
        f"{tmp_path}/a\x7fb",
        f"{tmp_path}/a\x85b",
        f"{tmp_path}/a\x9bb",
        f"{tmp_path}/a\u200bb",
        f"{tmp_path}/a\u2028b",
        f"{tmp_path}/a\u2029b",
        f"{tmp_path}/a\ud800b",
    ]
    for bad in bad_values:
        fake_env = dict(os.environ)
        fake_env.pop("SESSION_INDEX_DIR", None)
        fake_env["HOME"] = bad
        with mock.patch.object(os, "environ", fake_env):
            with pytest.raises(ValueError):
                history.database_path()
            assert history.main(["needle"]) == 2

    for bad in (*bad_values[1:], "~other/idx"):
        fake_env = dict(os.environ)
        fake_env["SESSION_INDEX_DIR"] = bad
        with mock.patch.object(os, "environ", fake_env):
            with pytest.raises(ValueError):
                history.database_path()
            assert history.main(["needle"]) == 2

    # Subclass str rejected by exact type check.
    with pytest.raises(ValueError):
        history._validate_home_path(_StrSub(str(tmp_path)))


def test_symlink_and_fifo_targets_rejected(tmp_path):
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real_db = real_dir / "history.v2.sqlite"
    db = _make_db(real_db)
    db.close()
    original = real_db.read_bytes()

    # Symlink index directory.
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir, target_is_directory=True)
    with mock.patch.dict(os.environ, {"SESSION_INDEX_DIR": str(link_dir)}, clear=False):
        assert history.main(["needle"]) == 2
        assert history.main(["--status"]) == 2
        assert history.main(["--check"]) == 2
        assert history.main(["--update-only"]) == 2

    # Symlink DB file.
    sym_dir = tmp_path / "sym_db"
    sym_dir.mkdir()
    (sym_dir / "history.v2.sqlite").symlink_to(real_db)
    with mock.patch.dict(os.environ, {"SESSION_INDEX_DIR": str(sym_dir)}, clear=False):
        assert history.main(["needle"]) == 2
        assert history.main(["--status"]) == 2
        assert history.main(["--update-only"]) == 2
    assert real_db.read_bytes() == original

    # Symlink sidecar file.
    wal_dir = tmp_path / "sym_wal"
    wal_dir.mkdir()
    wal_db = _make_db(wal_dir / "history.v2.sqlite")
    wal_db.close()
    target = tmp_path / "outside.wal"
    target.write_bytes(b"outside")
    (wal_dir / "history.v2.sqlite-wal").symlink_to(target)
    with mock.patch.dict(os.environ, {"SESSION_INDEX_DIR": str(wal_dir)}, clear=False):
        assert history.main(["needle"]) == 2
        assert history.main(["--update-only"]) == 2
    assert target.read_bytes() == b"outside"

    # FIFO DB target rejected without blocking.
    if hasattr(os, "mkfifo"):
        fifo_dir = tmp_path / "fifo_db"
        fifo_dir.mkdir()
        os.mkfifo(fifo_dir / "history.v2.sqlite")
        with mock.patch.dict(os.environ, {"SESSION_INDEX_DIR": str(fifo_dir)}, clear=False):
            t0 = time.monotonic()
            assert history.main(["needle"]) == 2
            assert history.main(["--update-only"]) == 2
            assert time.monotonic() - t0 < 2.0

    # Hardlinked DB file, sidecar file, and Claude private index rejected (st_nlink != 1).
    hl_dir = tmp_path / "hardlink_db"
    hl_dir.mkdir(mode=0o700)
    hl_db = hl_dir / "history.v2.sqlite"
    os.link(real_db, hl_db)
    try:
        with mock.patch.dict(os.environ, {"SESSION_INDEX_DIR": str(hl_dir)}, clear=False):
            assert history.main(["needle"]) == 2
            assert history.main(["--status"]) == 2
            assert history.main(["--update-only"]) == 2
        hl_db.chmod(0o600)
        dir_fd = os.open(hl_dir, history._DIR_OPEN_FLAGS)
        try:
            with pytest.raises(PermissionError):
                history.require_private_index_files(dir_fd, "history.v2.sqlite", os.geteuid())
        finally:
            os.close(dir_fd)
    finally:
        hl_db.unlink()
    assert real_db.read_bytes() == original

    hl_wal_dir = tmp_path / "hardlink_wal"
    hl_wal_dir.mkdir()
    hl_wal_db = _make_db(hl_wal_dir / "history.v2.sqlite")
    hl_wal_db.close()
    wal_outside = tmp_path / "outside_hl.wal"
    wal_outside.write_bytes(b"outside-hl")
    os.link(wal_outside, hl_wal_dir / "history.v2.sqlite-wal")
    with mock.patch.dict(os.environ, {"SESSION_INDEX_DIR": str(hl_wal_dir)}, clear=False):
        assert history.main(["needle"]) == 2
        assert history.main(["--update-only"]) == 2
    assert wal_outside.read_bytes() == b"outside-hl"


def test_update_only_creates_private_dir_and_db_with_safe_flags(tmp_path):
    idx = tmp_path / "nested" / "index"
    with mock.patch.dict(os.environ, {"SESSION_INDEX_DIR": str(idx)}, clear=False):
        with mock.patch.object(
            history,
            "load_reader",
            return_value=SimpleNamespace(AGENT="pi", sessions=lambda: ()),
        ):
            assert history.main(["--update-only", "--agent", "pi"]) == 0
    assert stat.S_IMODE(idx.stat().st_mode) == 0o700
    assert stat.S_IMODE((idx / "history.v2.sqlite").stat().st_mode) == 0o600
    assert history._DIR_OPEN_FLAGS == (os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    assert history._FILE_READ_FLAGS == (os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)


@pytest.mark.parametrize(
    "ignored_errno",
    [errno.EINVAL, errno.EROFS, errno.EBADF, errno.ENOTSUP, errno.EOPNOTSUPP],
)
def test_fsync_ignores_only_supported_errnos(ignored_errno):
    with mock.patch("os.fsync", side_effect=OSError(ignored_errno, "unsupported")):
        history._fsync_fd(1)


@pytest.mark.parametrize("fatal_errno", [errno.EIO, errno.ENOSPC])
def test_fsync_reraises_fatal_errnos(fatal_errno):
    with mock.patch("os.fsync", side_effect=OSError(fatal_errno, "fatal")):
        with pytest.raises(OSError) as exc:
            history._fsync_fd(1)
    assert exc.value.errno == fatal_errno


def test_read_regular_utf8_bounded_and_load_reader_guards(tmp_path):
    src = tmp_path / "mod.py"
    src.write_text("VALUE = 42\n", encoding="utf-8")
    assert history._read_regular_utf8_bounded(tmp_path, "mod.py", max_bytes=64) == "VALUE = 42\n"
    with pytest.raises(ValueError):
        history._read_regular_utf8_bounded(tmp_path, "mod.py", max_bytes=5)

    bad_utf8 = tmp_path / "bad_utf8.py"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(ValueError):
        history._read_regular_utf8_bounded(tmp_path, "bad_utf8.py", max_bytes=64)

    nul_file = tmp_path / "nul.py"
    nul_file.write_bytes(b"a = 1\x00\n")
    with pytest.raises(ValueError):
        history._read_regular_utf8_bounded(tmp_path, "nul.py", max_bytes=64)

    sym = tmp_path / "sym.py"
    sym.symlink_to(src)
    with pytest.raises(OSError):
        history._read_regular_utf8_bounded(tmp_path, "sym.py", max_bytes=64)

    hl_mod = tmp_path / "hl_mod.py"
    os.link(src, hl_mod)
    try:
        with pytest.raises(OSError):
            history._read_regular_utf8_bounded(tmp_path, "hl_mod.py", max_bytes=64)
    finally:
        hl_mod.unlink()

    with pytest.raises(ValueError):
        history._read_regular_utf8_bounded(tmp_path, "../mod.py", max_bytes=64)

    fake_secret = _join("gh", "p_", "A" * 24)
    with pytest.raises(ValueError) as exc:
        history.load_reader(fake_secret)
    assert fake_secret not in str(exc.value)
    assert "[REDACTED]" in str(exc.value)

    with pytest.raises(ValueError):
        history.load_reader(_StrSub("pi"))


def test_exact_type_and_control_validation_on_search_refresh_and_cli(tmp_path):
    db_path = tmp_path / "history.v2.sqlite"
    db = _make_db(db_path)
    try:
        # Exact type checks on search.
        for bad_words in (["ok\x00"], ["ok\t"], ["ok\n"], ["ok\r"], ["\x9b31m"], ["\u200b"], ["\ud800"], [_StrSub("ok")], []):
            with pytest.raises(ValueError):
                history.search(db, bad_words, [], 10)
        with pytest.raises(ValueError):
            history.search(db, ["needle"], [_StrSub("pi")], 10)
        for bad_limit in (True, False, 0, 201, 1.0, _IntSub(10), 10**400):
            with pytest.raises(ValueError):
                history.search(db, ["needle"], [], bad_limit)
        for bad_lit in (1, 0, "yes", None):
            with pytest.raises(ValueError):
                history.search(db, ["needle"], [], 10, literal=bad_lit)

        # Reject invalid entries / lone surrogates / non-finite mtime in refresh.
        entries = [
            "not-a-dict",
            dict(key="pi:bad1", sid="bad1", fp="f1", mtime=float("nan"), load=lambda: ("", "", [("user", "valid text")])),
            dict(key="pi:bad2", sid="bad2", fp="f2", mtime=float("inf"), load=lambda: ("", "", [("user", "valid text")])),
            dict(key="pi:bad3", sid="bad3", fp="f3", mtime=True, load=lambda: ("", "", [("user", "valid text")])),
            dict(key="pi:bad4", sid="bad4", fp="f4", mtime=10**400, load=lambda: ("", "", [("user", "valid text")])),
            dict(key="pi:bad5", sid="bad5", fp="f5", mtime=1, load="not-callable"),
            dict(key="pi:bad6", sid="bad6", fp="f6", mtime=1, load=lambda: ("", "", [("user", "lone \ud800 text")])),
            dict(key="pi:one", sid="one", fp="new", mtime=2, load=lambda: ("", "", [("user", "bad \ud800 text")])),
            dict(key="pi:bad7", sid="bad7", fp="f7", mtime=1, load=lambda: (_StrSub("/p"), "", [("user", "valid text")])),
        ]
        stats = history.refresh(db, [SimpleNamespace(AGENT="pi", sessions=lambda: iter(entries))])
        assert stats["pi"] == {"seen": len(entries), "updated": 0, "skipped": len(entries)}
        assert history.search(db, ["needle"], ["pi"], 10)

        # CLI rejects non-ASCII digits and oversized limits cleanly.
        for bad_arg in ("١٠", "9" * 5000, "0", "201", "1_0"):
            with pytest.raises(SystemExit) as exc:
                history.main(["--limit", bad_arg, "--status"])
            assert exc.value.code == 2

        # allow_nan=False rejects non-finite SQLite meta values.
        db.execute("INSERT OR REPLACE INTO meta VALUES('updated:pi', ?)", (9e999,))
        db.commit()
    finally:
        db.close()

    with mock.patch.dict(os.environ, {"SESSION_INDEX_DIR": str(tmp_path)}, clear=False):
        assert history.main(["--status", "--json"]) == 2

    # require_private_index rejects non-absolute, .., and bool/non-int fd/uid.
    with pytest.raises(ValueError):
        history.require_private_index(Path("relative/history.v2.sqlite"))
    with pytest.raises(ValueError):
        history.require_private_index(Path("/tmp/../escape/history.v2.sqlite"))
    with pytest.raises(ValueError):
        history.require_no_acl_grant(True)
    with pytest.raises(ValueError):
        history.require_private_index_files(True, "history.v2.sqlite", 0)
    with pytest.raises(ValueError):
        history.require_private_index_files(0, "bad/name", 0)
    with pytest.raises(ValueError):
        history.require_private_index_files(0, "history.v2.sqlite", False)

    # CLI search with subprocess preserves benign exit codes and read-only behavior.
    clean_dir = tmp_path / "clean"
    clean_db = _make_db(clean_dir / "history.v2.sqlite")
    clean_db.close()
    env = {**os.environ, "SESSION_INDEX_DIR": str(clean_dir), "PATH": ""}
    res = subprocess.run(
        [sys.executable, "-I", "-B", str(SCRIPT), "--json", "needle"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout)[0]["sid"] == "one"
    miss = subprocess.run(
        [sys.executable, "-I", "-B", str(SCRIPT), "absentword"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert miss.returncode == 1


def test_sanitizer_redaction_and_idempotency():
    sec = _join("s3cr", "3tVal", "987654")
    gh_tok = _join("gh", "p_", "A1b2C3d4", "E5f6G7h8", "I9j0K1l2")
    sk_tok = _join("sk", "-proj-", "AbCdEfGh", "12345678", "IjKlMnOp")
    ai_tok = _join("AI", "za", "SyA1B2C3D4E5F6G7H8I9J0", "K1L2M3N4O5P6")
    aws_tok = _join("A", "KI", "A", "IOSFODNN7", "EXAMPLE")
    slack_tok = _join("xo", "xb-", "123456", "-abcdef", "-xyz987")
    slack_wh = _join("https://hooks.slack.com/ser", "vices/T000", "/B000/", "SECRET_WH")
    disc_wh = _join("https://discord.com/api/web", "hooks/123456/", "SECRET_DW")
    disc_tok = _join("M", "1234567890", "abcdefghijkl", ".", "XyZ123", ".", "abcdefghijklmnop1234567890")
    disc_mfa = _join("mfa", ".", "abcdefghij", "klmnopqrst", "uvwxyz")
    tg_url = _join("https://api.telegram.org/", "bot", "123456:", "AASECRET_TG/getMe")
    jwt = _join("ey", "JhbGciOi", "JIUzI1NiJ9", ".", "ey", "JzdWIiOiIx", "MjM0NTYifQ", ".", "sig1234567890")
    pem = _join(
        "-----BEG", "IN PRIVATE KEY-----\n",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n",
        "-----E", "ND PRIVATE KEY-----",
    )
    pem_trunc = _join("-----BEG", "IN RSA PRIVATE KEY-----\n", "MIIEowIBAAKCAQEA", sec)
    der_b64 = _join("LS0tLS1CRUdJTi", "BQUklWQVRFIEtFWS0tLS0t")
    der_hex = _join("3082", "020100", "aabbccdd" * 8)

    cases = [
        # ANSI / C1 / controls + obfuscated header
        (_join("A\x1b[31muth\u200borization: Bea", "rer ", sec), "Authorization: [REDACTED]"),
        ("\x1b]0;title\x07ok\x9b31m\x9d0;x\x9c\u202e\u2028", "ok"),
        # PEM / DER
        (pem, "[REDACTED]"),
        (pem_trunc, "[REDACTED]"),
        (der_b64, "[REDACTED]"),
        (der_hex, "[REDACTED]"),
        # HTTP headers: multi-space, obs-fold, multiline, CRLF, quoted, JSON-escaped
        (_join("API  Key: ", sec, "\r\nNext: ok"), "API  Key: [REDACTED]\nNext: ok"),
        (_join("X-Goog-Api-Key: ", sec, "\n  continued\nOther: 1"), "X-Goog-Api-Key: [REDACTED]\nOther: 1"),
        (_join("X-Goog-Signature:\n\t", sec, "\nOther: 1"), "X-Goog-Signature: [REDACTED]\nOther: 1"),
        (_join("X-Amz-Signature: ", sec), "X-Amz-Signature: [REDACTED]"),
        (_join("Private-Token: ", sec), "Private-Token: [REDACTED]"),
        (_join("Cookie: sid=", sec, "; theme=dark"), "Cookie: [REDACTED]"),
        (_join('{"API  Key": "', sec, '", "ok": true}'), '{"API  Key": "[REDACTED]", "ok": true}'),
        (_join('{\\"x-goog-api-key\\": \\"', sec, '\\"}'), '{\\"x-goog-api-key\\": \\"[REDACTED]\\"}'),
        (_join('"Authorization: Bea', 'rer ', sec, '\\r\\nX-Ok: 1"'), '"Authorization: [REDACTED]\\r\\nX-Ok: 1"'),
        # Standalone auth schemes
        (_join("Bea", "rer ", sec), "Bea" + "rer [REDACTED]"),
        (_join("Ba", "sic ", "dXNlcjpwYXNz"), "Ba" + "sic [REDACTED]"),
        (_join("Di", "gest username=\"a\", response=\"", sec, "\""), "Di" + "gest [REDACTED]"),
        (_join("Ha", "wk id=\"a\", mac=\"", sec, "\""), "Ha" + "wk [REDACTED]"),
        (_join("AWS4-HMAC-", "SHA256 Credential=abc, Signature=", sec), "AWS4-HMAC-SHA256 [REDACTED]"),
        # YAML block scalars
        (_join("api_key: |\n  ", sec, "\n  more\nok: 1"), "api_key: [REDACTED]\nok: 1"),
        (_join("secret: |-\n  ", sec, "\nother: 2"), "secret: [REDACTED]\nother: 2"),
        (_join("token: |+\n  ", sec, "\nother: 3"), "token: [REDACTED]\nother: 3"),
        (_join("password: >\n  ", sec, "\nother: 4"), "password: [REDACTED]\nother: 4"),
        (_join("passwd: >-\n  ", sec, "\nother: 5"), "passwd: [REDACTED]\nother: 5"),
        (_join("client_secret: >+\n  ", sec, "\nother: 6"), "client_secret: [REDACTED]\nother: 6"),
        # Query / matrix / fragment / bare params
        (_join("https://example.com/cb?code=", sec, "&otp=123456&ok=1"), "https://example.com/cb?code=[REDACTED]&otp=[REDACTED]&ok=1"),
        (_join("https://example.com/a;totp=123456/b#hmac=", sec), "https://example.com/a;totp=[REDACTED]/b#hmac=[REDACTED]"),
        (_join("auth_code=", sec, " x_goog_sig=", sec, " next=//evil.test/cb"), "auth_code=[REDACTED] x_goog_sig=[REDACTED] next=[REDACTED]"),
        (_join("x=//", "al", "ice:", sec, "@host/p"), "x=//[REDACTED]@host/p"),
        (_join("https://example.com/p%3Ftoken%3D", sec, "%26ok%3D1"), "https://example.com/p%3Ftoken%3D[REDACTED]%26ok%3D1"),
        (_join("https://example.com/p%253Ftoken%253D", sec, "%2526ok%253D1"), "https://example.com/p%253Ftoken%253D[REDACTED]%2526ok%253D1"),
        # URI userinfo: raw, user-only, pct-encoded, backslash-escaped, bare
        (_join("https://", "al", "ice:", sec, "@example.com/path"), "https://[REDACTED]@example.com/path"),
        (_join("https://", "secretuser", "@example.com/path"), "https://[REDACTED]@example.com/path"),
        (_join("ssh://", "git:", sec, "@github.com/org/repo.git"), "ssh://[REDACTED]@github.com/org/repo.git"),
        (_join("https%3A%2F%2F", "al", "ice%3A", sec, "%40example.com%2Fpath"), "https%3A%2F%2F[REDACTED]%40example.com%2Fpath"),
        (_join("https%253A%252F%252F", "al", "ice%253A", sec, "%2540example.com%252Fpath"), "https%253A%252F%252F[REDACTED]%2540example.com%252Fpath"),
        (_join("https:\\/\\/", "al", "ice:", sec, "@example.com\\/path"), "https:\\/\\/[REDACTED]@example.com\\/path"),
        (_join("\\/\\/", "al", "ice:", sec, "@example.com\\/path"), "\\/\\/[REDACTED]@example.com\\/path"),
        (_join("al", "ice:", sec, "@db.internal:5432"), "[REDACTED]@db.internal:5432"),
        # [REDACTED] / // [REDACTED] / [[REDACTED]] smuggling
        (_join("token=[REDACTED]", sec), "token=[REDACTED]"),
        (_join("token=// [REDACTED]", sec), "token=[REDACTED]"),
        (_join("token=[[REDACTED]]", sec), "token=[REDACTED]"),
        ("[[REDACTED]]", "[REDACTED]"),
        ("[[[REDACTED]]]", "[REDACTED]"),
        (_join("Authorization: Bea", "rer // [REDACTED]", sec), "Authorization: [REDACTED]"),
        (_join("https://[REDACTED]:", sec, "@example.com/path"), "https://[REDACTED]@example.com/path"),
        # CLI flags
        (_join("--token ", sec, " --bearer ", sec, " --api-key=", sec, " --password ", sec), "--token [REDACTED] --bearer [REDACTED] --api-key=[REDACTED] --password [REDACTED]"),
        (_join("cu", "rl ", "--user ", "al", "ice:", sec, " --proxy-user ", "px:", sec), "curl --user [REDACTED] --proxy-user [REDACTED]"),
        (_join("cu", "rl ", "-u ", "al", "ice:", sec, " -U ", "px:", sec), "curl -u [REDACTED] -U [REDACTED]"),
        (_join("cu", "rl ", "-u", "al", "ice:", sec), "curl -u[REDACTED]"),
        (_join("cu", "rl ", '-u"', "al", "ice:", sec, '"'), 'curl -u"[REDACTED]"'),
        (_join("cu", "rl ", "-u [REDACTED]", sec), "curl -u [REDACTED]"),
        # Token prefixes & webhooks
        (gh_tok, "[REDACTED]"),
        (sk_tok, "[REDACTED]"),
        (ai_tok, "[REDACTED]"),
        (aws_tok, "[REDACTED]"),
        (slack_tok, "[REDACTED]"),
        (slack_wh, "https://hooks.slack.com/services/[REDACTED]"),
        (disc_wh, "https://discord.com/api/webhooks/[REDACTED]"),
        (disc_tok, "[REDACTED]"),
        (disc_mfa, "[REDACTED]"),
        (tg_url, "https://api.telegram.org/bot[REDACTED]/getMe"),
        (jwt, "[REDACTED]"),
        # DER after '=', PuTTY PPK, yaml api_token, matrix jsessionid, --oauth2-bearer=
        (_join("key=", "MIIE", "vQIBADANBgkq", "hkiG9w0BAQEF", "AASCBKcw"), "key=[REDACTED]"),
        (_join("der=", "3082", "020100", "aabbccdd" * 8), "der=[REDACTED]"),
        (
            _join(
                "PuTTY-User-", "Key-File-2: ssh-rsa\n",
                "Encryption: none\n",
                "Comment: demo\n",
                "Public-Lines: 1\n",
                "AAAAB3NzaC1yc2E\n",
                "Private-Lines: 1\n",
                sec, "\n",
                "Private-MAC: ", "deadbeef", "0123456789\n",
                "Next: ok",
            ),
            "[REDACTED]\nNext: ok",
        ),
        (
            _join(
                "PuTTY-User-", "Key-File-3: ssh-ed25519\n",
                "Encryption: none\n",
                "Private-Lines: 1\n",
                sec, "\n",
                "Private-MAC: ", "cafebabe", "0123456789",
            ),
            "[REDACTED]",
        ),
        (
            _join(
                "PuTTY-User-", "Key-File-2: ssh-rsa\n",
                "Encryption: none\n",
                "Private-Lines: 1\n",
                sec,
            ),
            "[REDACTED]",
        ),
        (
            _join(
                '{"ppk":"', "PuTTY-User-", "Key-File-2: ssh-rsa\\n",
                "Encryption: none\\n",
                "Private-Lines: 1\\n",
                sec, "\\n",
                "Private-MAC: ", "deadbeef", '"}',
            ),
            '{"ppk":"[REDACTED]"}',
        ),
        (_join("Private-Lines: 1\n", sec, "\nPrivate-MAC: ", "deadbeef"), "[REDACTED]"),
        (_join("api", "_token: ", sec), "api_token: [REDACTED]"),
        (_join("api", "-token: ", sec), "api-token: [REDACTED]"),
        (_join("api", "_token: |\n  ", sec, "\nok: 1"), "api_token: [REDACTED]\nok: 1"),
        (_join("https://example.com/app;", "jsession", "id=", sec, "?a=1"), "https://example.com/app;jsessionid=[REDACTED]?a=1"),
        (_join("https://example.com/app;", "JSESSION", "ID=", sec, ";x=1"), "https://example.com/app;JSESSIONID=[REDACTED];x=1"),
        (_join("https://example.com/app%3B", "jsession", "id%3D", sec, "%3Fa%3D1"), "https://example.com/app%3Bjsessionid%3D[REDACTED]%3Fa%3D1"),
        (_join("https://example.com/app;", "jsession", "id=", sec, "/next"), "https://example.com/app;jsessionid=[REDACTED]/next"),
        (_join("cu", "rl ", "--oauth2", "-bearer=", sec), "curl --oauth2-bearer=[REDACTED]"),
        (_join("cu", "rl ", "--oauth2", "-bearer ", sec), "curl --oauth2-bearer [REDACTED]"),
        (_join("cu", "rl ", "--oauth2", '-bearer="', sec, '"'), 'curl --oauth2-bearer="[REDACTED]"'),
        (_join("url=https://example.com/auth?", "otp=", sec), "url=https://example.com/auth?otp=[REDACTED]"),
        (_join("redirect=https://example.com/cb?", "api_key=", sec), "redirect=https://example.com/cb?api_key=[REDACTED]"),
        (_join("https://ptb.discord.com/api/", "v10/webhooks/123456/", sec), "https://ptb.discord.com/api/v10/webhooks/[REDACTED]"),
        # [REDACTED] slash/space/double-slash & slash-only/@-slash smuggling
        (_join("https://[REDACTED]@/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://[REDACTED]/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://[REDACTED]:/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("[REDACTED]@/", sec, "@example.com"), "[REDACTED]@example.com"),
        (_join("https://[REDACTED]%40%2F", sec, "%40example.com/a"), "https://[REDACTED]%40example.com/a"),
        (_join("token=", "[REDACTED] ", sec), "token=[REDACTED]"),
        (_join("Bea", "rer [REDACTED] ", sec), "Bea" + "rer [REDACTED]"),
        (_join("--tok", "en [REDACTED] ", sec), "--token [REDACTED]"),
        (_join("https://[REDACTED] ", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://[REDACTED]%20", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("// [REDACTED] ", sec, "@example.com/a"), "//[REDACTED]@example.com/a"),
        (_join("// [REDACTED]", sec, "@example.com/a"), "//[REDACTED]@example.com/a"),
        (_join("Bea", "rer // [REDACTED] ", sec), "Bea" + "rer [REDACTED]"),
        (_join("// [REDACTED] ", sec), "//[REDACTED]"),
        (_join("//[REDACTED] ", sec, "@example.com/a"), "//[REDACTED]@example.com/a"),
        (_join("Bea", "rer //[REDACTED] ", sec), "Bea" + "rer [REDACTED]"),
        (_join("//[REDACTED] ", sec), "//[REDACTED]"),
        (_join("token=", "// [REDACTED] ", sec), "token=[REDACTED]"),
        (_join("url=", "// [REDACTED] ", sec, "@example.com/a"), "url=//[REDACTED]@example.com/a"),
        (_join("token=", "//[REDACTED] ", sec), "token=[REDACTED]"),
        (_join("url=", "//[REDACTED] ", sec, "@example.com/a"), "url=//[REDACTED]@example.com/a"),
        (_join("token=", "[[REDACTED]] ", sec), "token=[REDACTED]"),
        (_join("https://", sec, ":/@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://al", "ice:/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join(sec, ":/@example.com"), "[REDACTED]@example.com"),
        (_join("https:///", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("al", "ice:/", sec, "@example.com"), "[REDACTED]@example.com"),
        (_join("https://al", "ice@/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://al", "ice%40%2F", sec, "%40example.com/a"), "https://[REDACTED]%40example.com/a"),
        (_join("al", "ice@/", sec, "@example.com"), "[REDACTED]@example.com"),
        (_join("url=al", "ice@/", sec, "@example.com"), "url=[REDACTED]@example.com"),
        (_join("cu", "rl -u ", "// [REDACTED] ", sec), "curl -u [REDACTED]"),
        (_join("cu", "rl --us", "er //[REDACTED] ", sec), "curl --user [REDACTED]"),
        # Trailing-URL preservation & idempotency after curl flags / [REDACTED]
        (_join("cu", "rl ", "-u ", "al", "ice:", sec, " https://", "example.com"), "curl -u [REDACTED] https://example.com"),
        (_join("cu", "rl ", "-u", "al", "ice:", sec, " https://", "example.com"), "curl -u[REDACTED] https://example.com"),
        (_join("cu", "rl ", "-U ", "al", "ice:", sec, " https://", "example.com"), "curl -U [REDACTED] https://example.com"),
        (_join("cu", "rl ", "-U", "px:", sec, " https://", "example.com"), "curl -U[REDACTED] https://example.com"),
        (_join("cu", "rl ", "--oauth2", "-bearer=", sec, " https://", "example.com"), "curl --oauth2-bearer=[REDACTED] https://example.com"),
        (_join("cu", "rl ", "--oauth2", "-bearer ", sec, " https://", "example.com"), "curl --oauth2-bearer [REDACTED] https://example.com"),
        (_join("cu", "rl ", "--us", "er ", "al", "ice:", sec, " https://", "example.com/v1"), "curl --user [REDACTED] https://example.com/v1"),
        (_join("cu", "rl ", "-u ", "al", "ice:", sec, " https://", "bob:", sec, "@example.com/v1"), "curl -u [REDACTED] https://[REDACTED]@example.com/v1"),
        (_join("cu", "rl ", "-u [REDACTED] ", sec, " https://", "example.com"), "curl -u [REDACTED] https://example.com"),
        (_join("cu", "rl ", "-u // [REDACTED] ", sec, " https://", "example.com"), "curl -u [REDACTED] https://example.com"),
        (_join("// ", "[[REDACTED]] ", "https://", "example.com"), "//[REDACTED] https://example.com"),
        (_join("tok", "en=", "[REDACTED] ", "://", sec), "token=[REDACTED]"),
    ]
    for raw, expected in cases:
        once = history._sanitize_diagnostic(raw)
        assert once == expected, f"mismatch for {raw!r}: {once!r} != {expected!r}"
        assert history._sanitize_diagnostic(once) == once, f"not idempotent for {once!r}"
        assert sec not in once


def test_sanitizer_preserves_benign_strings():
    benign = [
        "git@github.com:org/repo.git",
        "ssh://git@github.com/org/repo.git",
        "https://example.com/path",
        "https://example.com/@alice/post",
        "https://example.com:8080/@alice/post",
        "https://example.com/users/alice@example.com/profile",
        "file:///var/tmp/doc",
        "mailto:alice@example.com",
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "ghcr.io/org/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        "[REDACTED]",
        "error using Bearer [REDACTED] for call",
        "got Basic [REDACTED] failure",
        "token=[REDACTED] ok=1",
        _join("tok", "en=[REDACTED] ", "https://", "example.com"),
        _join("Bea", "rer [REDACTED] ", "https://", "example.com"),
        _join("cu", "rl -u [REDACTED] ", "mailto:alice2@sub.", "example.com"),
        "// [REDACTED] failed",
        "https://[REDACTED]@example.com/a",
        "https://[REDACTED]/path",
    ]
    for text in benign:
        assert history._sanitize_diagnostic(text) == text

    # Query ?code= still redacted even though bare code=0 is preserved.
    assert history._sanitize_diagnostic("exit code=0 ?code=secret") == "exit code=0 ?code=[REDACTED]"
    assert history.terminal_text("title\nLog: fake") == "title\\nLog: fake"
    assert history.terminal_text("needle \u009b31m") == "needle "


def test_sanitizer_adversarial_probes_are_linear_and_idempotent():
    probes = {
        "50k_basic": _join("Ba", "sic ", "A" * 50_000),
        "100k_basic": _join("Ba", "sic ", "A" * 100_000),
        "Basic*8k": _join("Ba", "sic ") * 8_000,
        "Basic_tight_8k": _join("Ba", "sic") * 8_000,
        "50k_json_esc": _join('{"api_key":"', '\\"' * 25_000, '"}'),
        "50k_query": _join("https://example.com/p?", "a=1&" * 12_500),
        "50k_cli_u": _join("cu", "rl -u ", "a" * 50_000),
        "enc_https_bare_at_50k": _join("https%3A%2F%2F", "a" * 50_000, "@"),
        "enc_https_bare_at_100k": _join("https%3A%2F%2F", "a" * 100_000, "@"),
        "enc2_https_bare_at_50k": _join("https%253A%252F%252F", "a" * 50_000, "%2540"),
        "enc_https_bare_at_red_50k": _join("https%3A%2F%2F", "[REDACTED]" * 5_000, "@"),
        "https_ats_up_4k": _join("https://", "u:p@" * 4_000, "host"),
        "https_ats_up_8k": _join("https://", "u:p@" * 8_000, "host"),
        "http_ats_up_4k": _join("http://", "u:p@" * 4_000, "host"),
        "http_ats_up_8k": _join("http://", "u:p@" * 8_000, "host"),
        "dbl_bracket_red": "[[REDACTED]]",
        "eq_dbl_open_50k": _join("token=", "[[" * 25_000),
        "eq_dbl_open_bare_50k": _join("=", "[[" * 25_000),
        "colon_dbl_open_50k": _join("token: ", "[[" * 25_000),
        "50k_eq": "=" * 50_000,
        "50k_colon": ":" * 50_000,
        "50k_red_smug": "[REDACTED] " * 5_000,
        "50k_red_smug_slash": "//[REDACTED] " * 4_000,
        "50k_at_slash": _join("https://", "a@/" * 16_000, "host"),
        "50k_colon_slash": _join("https://", "a:/" * 16_000, "host"),
        "nested_uri_bomb": _join("https://", "u:p@" * 2_000, "https://", "a:b@" * 2_000, "host"),
    }
    # Warm up bytecode / imports before timing.
    history._sanitize_diagnostic("warmup")
    for name, payload in probes.items():
        t0 = time.perf_counter()
        once = history._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.06, f"{name} took {elapsed:.4f}s"
        twice = history._sanitize_diagnostic(once)
        assert twice == once, f"{name} not idempotent"
    assert history._sanitize_diagnostic(probes["dbl_bracket_red"]) == "[REDACTED]"
    assert history._sanitize_diagnostic(probes["eq_dbl_open_50k"]) == "token=[REDACTED]"
    assert history._sanitize_diagnostic(probes["nested_uri_bomb"]) == "https://[REDACTED]@https://[REDACTED]@host"
    assert history._sanitize_diagnostic(probes["https_ats_up_8k"]) == "https://[REDACTED]@host"
    assert history._sanitize_diagnostic(probes["http_ats_up_8k"]) == "http://[REDACTED]@host"
    assert history._sanitize_diagnostic(probes["enc_https_bare_at_50k"]) == "https%3A%2F%2F[REDACTED]@"
    assert history._sanitize_diagnostic(probes["enc2_https_bare_at_50k"]) == "https%253A%252F%252F[REDACTED]%2540"
    assert history._sanitize_diagnostic(probes["enc_https_bare_at_red_50k"]) == "https%3A%2F%2F[REDACTED]@"
