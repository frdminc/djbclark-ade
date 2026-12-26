"""Security and O(N) sanitizer tests for bin/ade_config_edit.py."""
from __future__ import annotations

import fcntl
import json
import os
import stat
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_config_edit as ace


def _join(*parts: str) -> str:
    return "".join(parts)


def _secret(tag: str) -> str:
    return _join("zzSec", "Ret_", tag, "_9xQ7mP2kL4")


def _make_local_home(tmp_path: Path) -> Path:
    h = tmp_path / "h"
    h.mkdir()
    return h


def _local_path(home: Path) -> Path:
    return home / ".config" / "djbclark-ade" / "local.toml"


# --- File I/O, lock, and atomic replace guards ---------------------------------------------------


def test_read_text_regular_refuses_symlink_dangling_hardlink_fifo_dir_and_bad_bytes(tmp_path: Path):
    real = tmp_path / "real.toml"
    real.write_text("[lead]\nfable_lead = true\n", encoding="utf-8")

    sym = tmp_path / "sym.toml"
    sym.symlink_to(real)
    with pytest.raises(ace.EditError, match="symlink"):
        ace._read_text_regular(sym)

    dangling = tmp_path / "dangling.toml"
    dangling.symlink_to(tmp_path / "missing.toml")
    with pytest.raises(ace.EditError, match="symlink"):
        ace._read_text_regular(dangling)

    hl = tmp_path / "hl.toml"
    os.link(real, hl)
    with pytest.raises(ace.EditError, match="hardlink"):
        ace._read_text_regular(hl)

    fifo = tmp_path / "pipe.toml"
    os.mkfifo(fifo)
    with pytest.raises(ace.EditError, match="not a regular file"):
        ace._read_text_regular(fifo)

    sub = tmp_path / "adir"
    sub.mkdir()
    with pytest.raises(ace.EditError, match="not a regular file"):
        ace._read_text_regular(sub)

    nul_file = tmp_path / "nul.toml"
    nul_file.write_bytes(b"a = 1\x00\n")
    with pytest.raises(ace.EditError, match="NUL"):
        ace._read_text_regular(nul_file)

    bad_utf8 = tmp_path / "bad.toml"
    bad_utf8.write_bytes(b"\xff\xfe\xfa")
    with pytest.raises(ace.EditError, match="UTF-8"):
        ace._read_text_regular(bad_utf8)


def test_read_text_regular_bounded_size(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(ace, "MAX_FILE_BYTES", 64)
    p = tmp_path / "big.toml"
    p.write_text("x" * 65, encoding="utf-8")
    with pytest.raises(ace.EditError, match="exceeds"):
        ace._read_text_regular(p)


def test_atomic_replace_mode_guards_and_sanitized_oserror(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    target = tmp_path / "cfg.toml"
    ace._atomic_replace(target, "a = 1\n", mode=None)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600

    # Strips setuid/setgid/sticky/world-write/exec while keeping 0o640/0o644/0o664.
    ace._atomic_replace(target, "a = 2\n", mode=0o4777)
    assert stat.S_IMODE(target.stat().st_mode) == 0o664
    ace._atomic_replace(target, "a = 3\n", mode=0o640)
    assert stat.S_IMODE(target.stat().st_mode) == 0o640

    hl = tmp_path / "hl.toml"
    os.link(target, hl)
    with pytest.raises(ace.EditError, match="hardlink"):
        ace._atomic_replace(hl, "a = 4\n", mode=0o600)
    hl.unlink()

    sym = tmp_path / "sym.toml"
    sym.symlink_to(target)
    with pytest.raises(ace.EditError, match="symlink"):
        ace._atomic_replace(sym, "a = 5\n", mode=0o600)

    fifo = tmp_path / "fifo.toml"
    os.mkfifo(fifo)
    with pytest.raises(ace.EditError, match="not a regular file"):
        ace._atomic_replace(fifo, "a = 5\n", mode=0o600)

    with pytest.raises(ace.EditError, match="NUL"):
        ace._atomic_replace(target, "a = \x00\n", mode=0o600)
    with pytest.raises(ace.EditError, match="surrogate"):
        ace._atomic_replace(target, "a = '\ud800'\n", mode=0o600)

    tok = _join("sk", "-", "A1b2C3d4E5f6G7h8I9j0K1l2")

    def boom(_src: str, _dst: Path) -> None:
        raise OSError(_join("replace failed for ", tok))

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError) as exc:
        ace._atomic_replace(target, "a = 9\n", mode=0o600)
    assert tok not in str(exc.value)
    assert "[REDACTED]" in str(exc.value)
    assert not [p for p in tmp_path.glob("cfg.toml.*")]


def test_file_lock_guards_and_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    target = tmp_path / "local.toml"
    lock_path = tmp_path / "local.toml.lock"
    other = tmp_path / "other"
    other.write_text("keep", encoding="utf-8")

    lock_path.symlink_to(other)
    with pytest.raises(ace.EditError, match="symlink"):
        with ace._file_lock(target):
            pass
    lock_path.unlink()

    hl = tmp_path / "hl.lock"
    os.link(other, hl)
    hl.rename(lock_path)
    with pytest.raises(ace.EditError, match="hardlink"):
        with ace._file_lock(target):
            pass
    lock_path.unlink()

    os.mkfifo(lock_path)
    with pytest.raises(ace.EditError, match="not a regular file"):
        with ace._file_lock(target):
            pass
    lock_path.unlink()

    monkeypatch.setattr(ace, "LOCK_TIMEOUT_SEC", 0.08)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        with pytest.raises(ace.EditError, match="timed out"):
            with ace._file_lock(target):
                pass
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)

    def fail_flock(_fd: int, _op: int) -> None:
        raise OSError(5, "simulated io error")

    monkeypatch.setattr(fcntl, "flock", fail_flock)
    with pytest.raises(ace.EditError, match="flock failed"):
        with ace._file_lock(target):
            pass


def test_set_scalar_refuses_symlink_and_hardlink_without_lock_file(tmp_path: Path):
    home = _make_local_home(tmp_path)
    cfg = _local_path(home)
    cfg.parent.mkdir(parents=True)
    real = tmp_path / "real.toml"
    real.write_text("[lead]\nfable_lead = true\n", encoding="utf-8")
    cfg.symlink_to(real)
    with pytest.raises(ace.EditError, match="symlink"):
        ace.set_scalar("lead.fable_lead", False, target="local", root=REPO, home=home)
    assert not cfg.with_name(cfg.name + ".lock").exists()
    cfg.unlink()

    os.link(real, cfg)
    with pytest.raises(ace.EditError, match="hardlink"):
        ace.set_scalar("lead.fable_lead", False, target="local", root=REPO, home=home)
    assert not cfg.with_name(cfg.name + ".lock").exists()


# --- JSON / TOML / depth / value / path / HOME guards --------------------------------------------


def test_json_bounded_guards(tmp_path: Path):
    p = tmp_path / "s.json"
    with pytest.raises(ace.EditError, match="duplicate"):
        ace._parse_json_bounded('{"a": 1, "a": 2}', path=p)
    for bad in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}'):
        with pytest.raises(ace.EditError, match="constant"):
            ace._parse_json_bounded(bad, path=p)
    deep = "[" * (ace.MAX_NEST_DEPTH + 1) + "]" * (ace.MAX_NEST_DEPTH + 1)
    with pytest.raises(ace.EditError, match="depth"):
        ace._parse_json_bounded(deep, path=p)
    with pytest.raises(ace.EditError, match="NUL"):
        ace._parse_json_bounded('{"a": "\x00"}', path=p)
    with pytest.raises(ace.EditError, match="surrogate"):
        ace._parse_json_bounded('{"a": "\ud800"}', path=p)
    with pytest.raises(ace.EditError, match="invalid JSON"):
        ace._parse_json_bounded("{broken", path=p)

    # Symlinked and duplicate-key schema files rejected safely.
    p.write_text('{"title": "djbclark-ade effective config", "properties": {"schema_version": {"const": 1}}, "title": "dup"}', encoding="utf-8")
    with pytest.raises(ace.EditError, match="duplicate"):
        ace._read_json_schema_safe(p, expected_title="djbclark-ade effective config")
    sym = tmp_path / "sym.json"
    sym.symlink_to(p)
    with pytest.raises(ace.EditError, match="symlink"):
        ace._read_json_schema_safe(sym, expected_title="djbclark-ade effective config")

    # Python 3.10-safe JSON integer digit cap.
    ok_int = "9" * ace.MAX_JSON_INT_DIGITS
    assert ace._parse_json_bounded(f'{{"n": {ok_int}}}', path=p)["n"] == int(ok_int)
    for bad_int in ("9" * (ace.MAX_JSON_INT_DIGITS + 1), "-" + "9" * (ace.MAX_JSON_INT_DIGITS + 1)):
        with pytest.raises(ace.EditError, match="digits"):
            ace._parse_json_bounded(f'{{"n": {bad_int}}}', path=p)


def test_toml_value_and_depth_guards():
    bad_val: object = 123
    with pytest.raises(ace.EditError, match="string"):
        ace.parse_cli_value(bad_val, as_string=False)
    with pytest.raises(ace.EditError, match="surrogate"):
        ace.parse_cli_value("\ud800", as_string=True)
    with pytest.raises(ace.EditError, match="NUL"):
        ace.parse_cli_value("a\x00b", as_string=True)
    with pytest.raises(ace.EditError, match="bytes"):
        ace.parse_cli_value("a" * (ace.MAX_VALUE_BYTES + 1), as_string=True)
    with pytest.raises(ace.EditError, match="finite"):
        ace.parse_cli_value("nan", as_string=False)
    with pytest.raises(ace.EditError, match="finite"):
        ace.parse_cli_value("inf", as_string=False)
    with pytest.raises(ace.EditError, match="64-bit"):
        ace.parse_cli_value(str(1 << 64), as_string=False)
    deep = "[" * (ace.MAX_NEST_DEPTH + 1) + "]" * (ace.MAX_NEST_DEPTH + 1)
    with pytest.raises(ace.EditError, match="depth"):
        ace.parse_cli_value(deep, as_string=False)

    with pytest.raises(ace.EditError, match="finite"):
        ace.encode_toml_scalar(float("nan"))
    with pytest.raises(ace.EditError, match="64-bit"):
        ace.encode_toml_scalar(1 << 63)
    with pytest.raises(ace.EditError, match="NUL"):
        ace.encode_toml_scalar("a\x00b")
    with pytest.raises(ace.EditError, match="surrogate"):
        ace.encode_toml_scalar("\ud800")

    with pytest.raises(ace.EditError, match="items"):
        ace._check_string_array(["x"] * (ace.MAX_ARRAY_ITEMS + 1))
    with pytest.raises(ace.EditError, match="characters"):
        ace._check_string_array(["x" * (ace.MAX_STRING_LEN + 1)])

    nested: dict = {}
    cur = nested
    for _ in range(ace.MAX_NEST_DEPTH + 2):
        nxt: dict = {}
        cur["a"] = nxt
        cur = nxt
    with pytest.raises(ace.EditError, match="depth"):
        ace.values_equal(nested, nested)
    with pytest.raises(ace.EditError, match="depth"):
        ace.set_in_tree({}, ("a",) * (ace.MAX_NEST_DEPTH + 1), 1)
    with pytest.raises(ace.EditError, match="depth"):
        ace._skip_brackets(deep, 0)


def test_path_and_home_validation(tmp_path: Path):
    for bad_path in (
        "",
        " lead.fable_lead",
        "--target",
        "lead.\x00a",
        "lead.\x1ba",
        "lead.\u202ea",
        "lead.\u2028a",
        "lead.\ud800a",
        "lead..fable_lead",
        "a/../b",
        "a/b",
        "a\\b",
        "a" * (ace.MAX_PATH_LEN + 1),
        ".".join(["k"] * (ace.MAX_NEST_DEPTH + 1)),
    ):
        with pytest.raises(ace.EditError):
            ace.split_dotted_path(bad_path)

    # Quoted context_budget directory paths remain allowed.
    parts = ace.split_dotted_path('context_budget.budget."~/.claude".memory')
    assert parts == ("context_budget", "budget", "~/.claude", "memory")

    # HOME length bounds in both chars and UTF-8 bytes.
    with pytest.raises(ace.EditError, match="characters"):
        ace.resolve_set_target("lead.fable_lead", target="local", root=REPO, home=Path("/" + "a" * ace.MAX_HOME_LEN))
    utf8_home = Path("/" + "\u00e9" * (ace.MAX_HOME_LEN // 2))
    with pytest.raises(ace.EditError, match="UTF-8 bytes"):
        ace.resolve_set_target("lead.fable_lead", target="local", root=REPO, home=utf8_home)
    for bad_home in (Path("a\x00b"), Path("a\x1bb"), Path("a\u202eb"), Path("a\ud800b")):
        with pytest.raises(ace.EditError):
            ace.resolve_set_target("lead.fable_lead", target="local", root=REPO, home=bad_home)
    bad_bytes: object = b"/tmp/x"
    with pytest.raises(ace.EditError, match="bytes"):
        ace._validate_dir_path(bad_bytes, label="home")

    # Overlong install row ID refused.
    with pytest.raises(ace.EditError, match="identifier exceeds"):
        ace.resolve_set_target(
            f"install.component.{'a' * (ace.MAX_KEY_NAME_LEN + 1)}.chosen",
            target="repo",
            root=REPO,
            home=tmp_path,
        )

    # Error messages sanitize secrets and ANSI escapes.
    tok = _join("sk", "-", "Z9y8X7w6V5u4T3s2R1q0P9o8")
    with pytest.raises(ace.EditError) as exc:
        ace.parse_cli_value(_join("\x1b[31m{bad=", tok), as_string=False)
    msg = str(exc.value)
    assert "\x1b" not in msg
    assert tok not in msg
    err = ace.EditError(_join("\x1b[31mfailed on ", tok))
    assert "\x1b" not in str(err)
    assert tok not in str(err)
    assert "[REDACTED]" in str(err)


# --- O(N) diagnostic sanitizer: leaks, ANSI/C1, idempotency, preservation, timing ----------------


def test_sanitizer_strips_7bit_c1_iso2022_and_bidi():
    cases = [
        _join("\x1b[31merr\x1b[0m \x1b(Bok"),
        _join("\x1b]0;hidden title\x07visible"),
        _join("\x1b]0;hidden\x1b\\visible"),
        _join("\x1bPdcs_payload\x1b\\visible"),
        _join("\x1bXsos_payload\x1b\\visible"),
        _join("\x1b^pm_payload\x1b\\visible"),
        _join("\x1b_apc_payload\x1b\\visible"),
        _join("\x9b31mred\x9b0m"),
        _join("\x9d0;c1osc\x07ok"),
        _join("\x9d0;c1osc\x9cok"),
        _join("\x90c1dcs\x9cok"),
        _join("\x98c1sos\x9cok"),
        _join("\x9ec1pm\x9cok"),
        _join("\x9fc1apc\x9cok"),
        _join("a\u202eb\u2066c\u200bd\x00e\x85f\u2028g"),
        _join("head\x1b]0;unterminated_secret"),
        _join("head\x9dunterminated_secret"),
    ]
    for raw in cases:
        out = ace.sanitize_diagnostic(raw)
        assert "\x1b" not in out
        assert "\x9b" not in out
        assert "\x9d" not in out
        assert "\x90" not in out
        assert "\x98" not in out
        assert "\x9e" not in out
        assert "\x9f" not in out
        assert "\u202e" not in out
        assert "\u2066" not in out
        assert "\u200b" not in out
        assert "\x00" not in out
        assert "\u2028" not in out
        assert ace.sanitize_diagnostic(out) == out


def test_sanitizer_redacts_pem_openssh_and_ppk_with_partial_excerpts():
    body1 = _join("MIIE", "owIBAAKCAQEA", "xyz987654321")
    body2 = _join("Q1d2E3f4", "G5h6I7j8K9l0")
    pem_full = _join(
        "before\n-----BEGIN ", "RSA PRI", "VATE KEY-----\n",
        body1, "\n", body2, "\n-----END ", "RSA PRI", "VATE KEY-----\nafter",
    )
    pem_openssh = _join(
        "-----BEGIN ", "OPENSSH PRI", "VATE KEY-----\n", body1, "\n", body2,
    )
    pem_escaped = _join(
        'err="-----BEGIN ', "EC PRI", "VATE KEY-----\\n", body1, "\\n", body2,
        '\\n-----END ', "EC PRI", 'VATE KEY-----" tail',
    )
    pem_obfuscated = _join(
        "-----BEGIN ", "PRI", "VATE KEY-----\n\x1b[31m", body1, "\u200b\n",
        body2, "\n-----END ", "PRI", "VATE KEY-----",
    )
    ppk_b1 = _join("AAAAB3Nza", "C1yc2EAAAADAQ")
    ppk_b2 = _join("cHJpdmF0ZQ", "tlc3M1Njc4OTA")
    ppk_mac = _join("deadbeef", "0123456789abcdef", "12345678")
    ppk_full = _join(
        "Pu", "TTY-User-", "Key-File-3: ssh-ed25519\n",
        "Encryption: none\n",
        "Comment: demo\n",
        "Public-Lines: 1\n", ppk_b1, "\n",
        "Private-Lines: 1\n", ppk_b2, "\n",
        "Private-MAC: ", ppk_mac, "\nafter_ok",
    )
    ppk_partial = _join(
        "Pu", "TTY-User-", "Key-File-2: ssh-rsa\n",
        "Public-Lines: 2\n", ppk_b1, "\n",
    )
    ppk_lines_only = _join("Private-Lines: 1\n", ppk_b2, "\nafter_ok")
    ppk_escaped = _join(
        '"Pu', "TTY-User-", "Key-File-2: ssh-rsa\\nPrivate-Lines: 1\\n",
        ppk_b2, "\\nPrivate-MAC: ", ppk_mac, '" tail',
    )

    for raw, leaks, keep in (
        (pem_full, (body1, body2), ("before", "after")),
        (pem_openssh, (body1, body2), ()),
        (pem_escaped, (body1, body2), ("tail",)),
        (pem_obfuscated, (body1, body2), ()),
        (ppk_full, (ppk_b1, ppk_b2, ppk_mac), ("after_ok",)),
        (ppk_partial, (ppk_b1,), ()),
        (ppk_lines_only, (ppk_b2,), ("after_ok",)),
        (ppk_escaped, (ppk_b2, ppk_mac), ("tail",)),
    ):
        out = ace.sanitize_diagnostic(raw)
        for leak in leaks:
            assert leak not in out, (raw, out)
        for kept in keep:
            assert kept in out, (raw, out)
        assert "[REDACTED]" in out
        assert ace.sanitize_diagnostic(out) == out


def test_sanitizer_redacts_secrets_webhooks_headers_flags_userinfo_and_tails():
    s = _secret
    tok_sk = _join("sk", "-", "a1B2c3D4e5F6g7H8i9J0k1L2")
    tok_gh = _join("gh", "p_", "1234567890abcdef12345678")
    tok_pat = _join("github_", "pat_", "11ABCDEFG_0123456789abcdef")
    tok_gl = _join("gl", "pat-", "AbCdEfGhIjKlMnOpQrSt")
    tok_gg = _join("AI", "zaSyAbCdEfGhIjKlMnOpQrStUvWx")
    tok_aw = _join("AK", "IAIOSFODNN7EXAMPLE")
    tok_sl = _join("xo", "xb-1234567890-1234567890-abcd")
    tok_hf = _join("hf", "_AbCdEfGhIjKlMnOpQrSt")
    tok_jwt = _join("ey", "JhbGciOiJIUzI1NiJ9.", "ey", "JzdWIiOiIxMjM0NTY3ODkwIn0.", "signaturePart123456")
    disc_tok = _join("DiscHookTok", "_ABCDEFGHIJKLMN_1234567890")
    slk_12 = _join("SlkTok", "123456")

    vectors: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [
        # Webhooks (Discord v10/v9/unver, Slack 12-char)
        (_join("https://dis", "cord.com/api/v10/web", "hooks/123456789012345678/", disc_tok), (disc_tok,), ()),
        (_join("https://dis", "cord.com/api/v9/web", "hooks/123456789012345678/", disc_tok), (disc_tok,), ()),
        (_join("https://dis", "cordapp.com/api/web", "hooks/123456789012345678/", disc_tok), (disc_tok,), ()),
        (_join("https://hooks.sla", "ck.com/ser", "vices/T00000001/B00000002/", slk_12), (slk_12,), ()),
        # Token prefixes
        (tok_sk, (tok_sk,), ()),
        (tok_gh, (tok_gh,), ()),
        (tok_pat, (tok_pat,), ()),
        (tok_gl, (tok_gl,), ()),
        (tok_gg, (tok_gg,), ()),
        (tok_aw, (tok_aw,), ()),
        (tok_sl, (tok_sl,), ()),
        (tok_hf, (tok_hf,), ()),
        (tok_jwt, (tok_jwt,), ()),
        # Raw, 1x, 2x pct-encoded URI & bare userinfo + bare @/ + slash-only pw + spaced [REDACTED]
        (_join("https://alice:", s("u1"), "@example.com/api"), (s("u1"),), ("example.com/api",)),
        (_join("https://alice:", s("u2"), "%40example.com/api"), (s("u2"),), ("example.com/api",)),
        (_join("https%3A%2F%2Falice%3A", s("u3"), "%40example.com%2Fapi"), (s("u3"),), ("example.com",)),
        (_join("https%253A%252F%252Falice%253A", s("u4"), "%2540example.com%252Fapi"), (s("u4"),), ("example.com",)),
        (_join("https://alice:", s("u5"), "@/path"), (s("u5"),), ("@/",)),
        (_join(s("u6"), "@/path"), (s("u6"),), ("@/",)),
        (_join("https://alice:/@example.com/x"), ("alice:",), ("example.com/x",)),
        (_join("https://alice:///@example.com/x"), ("alice:",), ("example.com/x",)),
        (_join("alice:", s("u7"), "@example.com"), (s("u7"),), ("example.com",)),
        (_join("[REDACTED] ", s("sp1"), "@example.com"), (s("sp1"),), ("example.com",)),
        # Query / param secrets including nested url=/redirect=/href=
        (_join("https://example.com?tok", "en=", s("q1"), "&ok=1"), (s("q1"),), ("ok=1",)),
        (_join("https://example.com?url=https%3A%2F%2Fx.test%2Fc%3Ftok", "en%3D", s("q2"), "%26ok%3D1"), (s("q2"),), ("%26ok%3D1",)),
        (_join("https://example.com?redirect=https%253A%252F%252Fx.test%253Fapi_", "key%253D", s("q3"), "%2526ok%253D1"), (s("q3"),), ("%2526ok%253D1",)),
        (_join("href='https://example.com?access_", "token=", s("q4"), "'"), (s("q4"),), ()),
        # RFC 7616 Digest + Bearer/Token/Basic + no-colon API-key headers
        (_join("Author", "ization: Dig", "est username=\"mufasa\", realm=\"test@host\", nonce=\"", s("dg1"), "\", response=\"", s("dg2"), "\", opaque=\"", s("dg3"), "\""), (s("dg1"), s("dg2"), s("dg3")), ("Dig",)),
        (_join("Author", "ization: Bea", "rer ", s("br1"), "\nHost: example.com"), (s("br1"),), ("Host: example.com",)),
        (_join("Author", "ization: Bas", "ic ", s("bs1")), (s("bs1"),), ()),
        (_join("Tok", "en ", s("tk1")), (s("tk1"),), ()),
        (_join("Api-", "Key ", s("ak1")), (s("ak1"),), ()),
        (_join("Api", "Key ", s("ak2")), (s("ak2"),), ()),
        (_join("X-Api-", "Key ", s("ak3")), (s("ak3"),), ()),
        (_join("X-Goog-", "Api-Key ", s("ak4")), (s("ak4"),), ()),
        (_join("Coo", "kie: sid=", s("ck1")), (s("ck1"),), ()),
        # CLI secret flags preserving trailing URLs
        (_join("curl -u alice:", s("cf1"), " https://example.com/a"), (s("cf1"),), ("https://example.com/a",)),
        (_join("curl -U alice:", s("cf2"), " https://example.com/b"), (s("cf2"),), ("https://example.com/b",)),
        (_join("curl -ualice:", s("cf3"), " https://example.com/c"), (s("cf3"),), ("https://example.com/c",)),
        (_join("curl --oauth2-", "bea", "rer ", s("cf4"), " https://example.com/d"), (s("cf4"),), ("https://example.com/d",)),
        (_join("curl --oauth2-", "bea", "rer [[REDACTED]] ", s("cf5"), " https://example.com/e"), (s("cf5"),), ("https://example.com/e",)),
        (_join("tool --api-", "key=", s("cf6"), " --ok"), (s("cf6"),), ("--ok",)),
        # Chained smuggled tails + deferred bracket collapse
        (_join("tok", "en= [REDACTED] ", s("sm1")), (s("sm1"),), ()),
        (_join("// [REDACTED] ", s("sm2")), (s("sm2"),), ()),
        (_join("tok", "en=//[REDACTED] ", s("sm3")), (s("sm3"),), ()),
        (_join("tok", "en=// [REDACTED] [REDACTED] ", s("sm4"), "&ok=1"), (s("sm4"),), ("&ok=1",)),
        (_join("Bea", "rer [[REDACTED]] ", s("sm5")), (s("sm5"),), ()),
        (_join("Bea", "rer [REDACTED] ", s("sm6")), (s("sm6"),), ()),
        (_join("Dig", "est [[REDACTED]] ", s("sm7")), (s("sm7"),), ()),
        (_join("[[[REDACTED]]] ok"), (), ("[REDACTED]", "ok")),
    ]

    for raw, leaks, keep in vectors:
        out = ace.sanitize_diagnostic(raw)
        for leak in leaks:
            assert leak not in out, (raw, out)
        for kept in keep:
            assert kept in out, (raw, out)
        assert "[[REDACTED]]" not in out, out
        assert ace.sanitize_diagnostic(out) == out, (raw, out)


def test_sanitizer_preserves_benign_inputs():
    benign = [
        "https://example.com/@alice/post",
        "https://example.com:8443/@alice/post",
        "git@github.com:org/repo.git",
        "mailto:alice@example.com",
        "contact alice@example.com for help",
        "curl -u https://example.com/api",
        "curl -U https://example.com/api",
        _join("curl --oauth2-", "bea", "rer https://example.com/api"),
        "key=val status=ok model=opus",
        "Content-Type: application/json",
        "Host: example.com",
        "keys.OPENAI_API_KEY.notes",
        "the bearer of bad news",
        "Digest is computed with SHA-256",
        "token error in config",
    ]
    for raw in benign:
        out = ace.sanitize_diagnostic(raw)
        assert out == raw, (raw, out)
        assert ace.sanitize_diagnostic(out) == out


def test_sanitizer_wave2_regressions():
    s = _secret
    der_rsa = _join(
        "MII", "EvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC",
        "7x9y2z4w8v1u3t5s6r0q9p8o7n6m5l4k3j2i",
    )
    der_ec = _join(
        "MIG", "HAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg",
        "1234567890abcdef1234567890abcdef12345678",
    )
    slk_12 = _join("Ab12", "Cd34", "Ef56")

    vectors: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [
        # Core leaks: env_tok, json_tok, json_pw, yaml_pw, der_b64_pkcs8_80
        (_join("API_TOK", "EN=", s("et1")), (s("et1"),), ("API_TOKEN=[REDACTED]",)),
        (_join("export API_TOK", "EN=", s("et2")), (s("et2"),), ("export API_TOKEN=[REDACTED]",)),
        (_join("export DB_PASS", "WORD=", s("ep1")), (s("ep1"),), ("export DB_PASSWORD=[REDACTED]",)),
        (_join("export MY_PW=", s("ep2")), (s("ep2"),), ("export MY_PW=[REDACTED]",)),
        (_join('{"tok', 'en": "', s("jt1"), '"}'), (s("jt1"),), ('"token": "[REDACTED]"',)),
        (_join('{"pass', 'word": "', s("jp1"), '", "ok": true}'), (s("jp1"),), ('"ok": true',)),
        (_join('{\\"tok', 'en\\": \\"', s("je1"), '\\"}'), (s("je1"),), ('\\"token\\": \\"[REDACTED]\\"',)),
        (_join('{\\"pass', 'word\\": \\"', s("je2"), '\\"}'), (s("je2"),), ('\\"password\\": \\"[REDACTED]\\"',)),
        (_join('{\\\\"tok', 'en\\\\": \\\\"', s("je3"), '\\\\"}'), (s("je3"),), ()),
        (_join("pass", "word: ", s("yp1")), (s("yp1"),), ("password: [REDACTED]",)),
        (_join("tok", "en: ", s("tc1")), (s("tc1"),), ("token: [REDACTED]",)),
        (_join("key=", der_rsa), (der_rsa[:20],), ("key=[REDACTED]",)),
        (_join("key=", der_ec), (der_ec[:20],), ("key=[REDACTED]",)),
        # Short Slack webhook (7-char and 6-char team/bot IDs + 12-char token)
        (_join("https://hooks.sla", "ck.com/ser", "vices/T123456/B123456/", slk_12), (slk_12,), ()),
        (_join("https://hooks.sla", "ck.com/ser", "vices/T12345/B12345/", slk_12), (slk_12,), ()),
        # OVH headers
        (_join("X-Ovh-", "Application: ", s("ov1")), (s("ov1"),), ()),
        (_join("X-Ovh-", "Consumer: ", s("ov2")), (s("ov2"),), ()),
        (_join("X-Ovh-", "Signature: $1$", s("ov3")), (s("ov3"),), ()),
        (_join('{"x-ovh-', 'signature": "$1$', s("ov4"), '"}'), (s("ov4"),), ()),
        # Spaced curl -u / --user
        (_join("curl -u alice: ", s("cu1"), " https://example.com"), (s("cu1"),), ("https://example.com",)),
        (_join("curl -u alice : ", s("cu2"), " https://example.com"), (s("cu2"),), ("https://example.com",)),
        (_join("curl -u [REDACTED] ", s("cu3"), " https://example.com"), (s("cu3"),), ("https://example.com",)),
        (_join('curl -u "alice":', s("cu4"), " https://example.com"), (s("cu4"),), ("https://example.com",)),
        (_join("curl --user alice: ", s("cu5"), " https://example.com"), (s("cu5"),), ("https://example.com",)),
        # CRLF-flattened Authorization header + trailing secret
        (_join("ok Author", "ization: Bea", "rer ", s("cr1"), "\r\nend"), (s("cr1"),), ("ok Authorization: Bearer [REDACTED] end",)),
        (_join("ok Author", "ization: Bea", "rer [REDACTED] ", s("cr2")), (s("cr2"),), ("ok Authorization: Bearer [REDACTED]",)),
        # Smuggling variants (red_smug_*, dbl_slash_eq_red_sp, red_at_bare_tok, https_sp_at, colon_dbl_open)
        (_join("[REDACTED] ", s("ra1"), "@/example.com"), (s("ra1"),), ("@/example.com",)),
        (_join("https://example.com/[REDACTED] ", s("ra2"), "@/path"), (s("ra2"),), ("https://example.com/[REDACTED]@/path",)),
        (_join("https://[REDACTED] ", s("ra3"), " @/path"), (s("ra3"),), ("@/path",)),
        (_join("https://[REDACTED]@/ ", s("ra4")), (s("ra4"),), ()),
        (_join("https://[REDACTED]@/", s("ra5"), "@example.com"), (s("ra5"),), ("@example.com",)),
        (_join("https://[REDACTED]%40%2f", s("ra6")), (s("ra6"),), ()),
        (_join("https://[REDACTED]:", s("rc1"), "/path"), (s("rc1"),), ("https://[REDACTED]",)),
        (_join("[REDACTED]:/", s("rc2")), (s("rc2"),), ()),
        (_join("[REDACTED]://", s("rc3")), (s("rc3"),), ()),
        (_join("https://[REDACTED]:/ ", s("rc4"), "@example.com"), (s("rc4"),), ("https://[REDACTED]",)),
        (_join("[REDACTED]/", s("rs1")), (s("rs1"),), ()),
        (_join("[REDACTED]//", s("rs2")), (s("rs2"),), ()),
        (_join("https://[REDACTED]/", s("rs3"), "@example.com"), (s("rs3"),), ("@example.com",)),
        (_join("https://alice:[REDACTED]/", s("rs4"), "@example.com"), ("alice:", s("rs4")), ("@example.com",)),
        (_join("[REDACTED]%2f", s("rp1")), (s("rp1"),), ()),
        (_join("[REDACTED]%252f", s("rp2")), (s("rp2"),), ()),
        (_join("https://[REDACTED]%2f", s("rp3"), "%40example.com"), (s("rp3"),), ("%40example.com",)),
        (_join("https%3A%2F%2F[REDACTED]%2F", s("rp4"), "%40example.com"), (s("rp4"),), ("%40example.com",)),
        (_join("tok", "en=//=[REDACTED] ", s("ds1")), (s("ds1"),), ()),
        (_join("//=[REDACTED] ", s("ds2")), (s("ds2"),), ()),
        (_join("// = [REDACTED] ", s("ds3")), (s("ds3"),), ()),
        (_join("tok", "en//=[REDACTED] ", s("ds4")), (s("ds4"),), ()),
        (_join("tok", "en=// [REDACTED] [REDACTED] ", s("ds5")), (s("ds5"),), ()),
        (_join("tok", "en=// [REDACTED] ", s("ds6"), " [REDACTED]"), (s("ds6"),), ()),
        (_join("alice:/@example.com"), ("alice:",), ("@example.com",)),
        (_join("alice:///@example.com"), ("alice:",), ("@example.com",)),
        (_join("https:///alice:/@example.com"), ("alice:",), ("https:///[REDACTED]",)),
        (_join("alice:%2f@example.com"), ("alice:",), ("@example.com",)),
        (_join("alice:%252f@example.com"), ("alice:",), ("@example.com",)),
        (_join("https://", s("au1"), "@/example.com"), (s("au1"),), ("@/example.com",)),
        (_join("https:///", s("au2"), "@/example.com"), (s("au2"),), ("@/example.com",)),
        (_join("https://example.com/", s("au3"), "@/x"), (s("au3"),), ("https://example.com/[REDACTED]@/x",)),
        (_join("https%3A%2F%2F", s("ap1"), "%40%2Fexample.com"), (s("ap1"),), ("%40%2Fexample.com",)),
        (_join("https%3A%2F%2Fexample.com%2F", s("ap2"), "%40%2Fx"), (s("ap2"),), ("%40%2F",)),
        (_join(s("ar1"), "%40%2Fexample.com"), (s("ar1"),), ("%40%2Fexample.com",)),
        (_join(s("ar2"), "%2540%252Fexample.com"), (s("ar2"),), ("%2540%252Fexample.com",)),
        (_join("Dig", 'est [[username="a", response="', s("dg4"), '"]]'), (s("dg4"),), ()),
        (_join("Author", "ization: Dig", 'est [[username="a", response="', s("dg5"), '"]]'), (s("dg5"),), ()),
        (_join("Dig", 'est [REDACTED] response="', s("dg6"), '"'), (s("dg6"),), ()),
        (_join("Author", "ization: Dig", 'est [REDACTED] response="', s("dg7"), '"'), (s("dg7"),), ()),
        (_join("[REDACTED]@", s("rb1")), (s("rb1"),), ()),
        (_join("[REDACTED]@ ", s("rb2")), (s("rb2"),), ()),
        (_join("https://[REDACTED]@", s("rb3"), ":8080/path"), (s("rb3"),), (":8080/path",)),
        (_join("https:// ", s("hs1"), "@example.com"), (s("hs1"),), ("@example.com",)),
        (_join("https://alice: ", s("hs2"), "@example.com"), ("alice:", s("hs2")), ("@example.com",)),
        (_join("https:// ", s("hs3"), "%40example.com"), (s("hs3"),), ("%40example.com",)),
        (_join("tok", "en:[[", s("cd1")), (s("cd1"),), ()),
        (_join("tok", "en: [[", s("cd2")), (s("cd2"),), ()),
        (_join("tok", "en:[[REDACTED]] ", s("cd3")), (s("cd3"),), ()),
        (_join("tok", "en:[REDACTED]] ", s("cd4")), (s("cd4"),), ()),
        (_join("tok", "en:[[", s("cd5"), "]]"), (s("cd5"),), ()),
        (_join("tok", "en:[REDACTED]]]"), (), ("token:[REDACTED]",)),
        (_join("tok", "en=[REDACTED]]]"), (), ("token=[REDACTED]",)),
        (_join("tok", "en: ", s("tc2"), " https://example.com"), (s("tc2"),), ("https://example.com",)),
    ]
    for raw, leaks, keep in vectors:
        out = ace.sanitize_diagnostic(raw)
        for leak in leaks:
            assert leak not in out, (raw, out)
        for kept in keep:
            assert kept in out, (raw, out)
        assert "[[REDACTED]]" not in out, (raw, out)
        assert ace.sanitize_diagnostic(out) == out, (raw, out)

    benign_wave2 = [
        "https://[REDACTED]:8443/path",
        "https://[REDACTED]@example.com/api",
        "https://[REDACTED]@/path",
        _join("https://dis", "cord.com/api/web", "hooks/123/[REDACTED]/slack"),
        "bypass=1 max_tokens=100",
        _join('{"tok', 'en": ""}'),
        _join('{"tok', 'en": null}'),
        '{"url": "https://example.com"}',
        _join("tok", "en: [REDACTED] end"),
        _join("tok", "en: https://example.com"),
    ]
    for raw in benign_wave2:
        out = ace.sanitize_diagnostic(raw)
        assert out == raw, (raw, out)
        assert ace.sanitize_diagnostic(out) == out


def test_sanitizer_linear_timing_4k_50k_100k():
    for size in (4_000, 50_000, 100_000):
        probes = [
            "a" * size,
            "@" * size,
            "%40" * (size // 3),
            "%2540" * (size // 5),
            "https://u:" + "a/" * (size // 2),
            "https://" + "%252f%2540" * (size // 10) + "example.com",
            "https://example.com?" + "a=1&" * (size // 4),
            _join("tok", "en:[[") * (size // 7),
            _join("tok", "en=[[") * (size // 7),
            _join("tok", "en=[") * (size // 6),
            "\x1b]0;" + "x" * size,
            "\x1b[31m" * (size // 5),
            "\x9d" + "y" * size,
            _join("Bea", "rer ") * (size // 7),
            "[REDACTED] " * (size // 11),
            _join("tok", "en= ") + "[REDACTED] " * (size // 11) + "end",
            _join("-----BEGIN ", "RSA PRI", "VATE KEY-----\n") + "A" * size,
            _join("Pu", "TTY-User-", "Key-File-2: ssh-rsa\nPrivate-Lines: 50000\n") + "AAAA\n" * (size // 5),
            _join("Dig", "est ") + 'username="a", ' * (size // 14),
            _join("X-Api-", "Key ") + "k" * size,
        ]
        for probe in probes:
            t0 = time.perf_counter()
            out = ace.sanitize_diagnostic(probe, max_chars=size + 64)
            dt = time.perf_counter() - t0
            limit = 0.06 if size <= 50_000 else 0.14
            assert dt < limit, f"slow probe size={size} dt={dt:.4f}s prefix={probe[:30]!r}"
            assert ace.sanitize_diagnostic(out, max_chars=size + 64) == out


def test_sanitizer_wave3_regressions():
    s = _secret
    vectors: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [
        # Double-bracket Digest variants (bare, spaced, semicolon, single/escaped quote, trailing tail)
        (_join("Dig", "est [[", s("dgw1"), "]]"), (s("dgw1"),), ("Digest [REDACTED]",)),
        (_join("Author", "ization: Dig", "est [[", s("dgw2"), "]]"), (s("dgw2"),), ("Authorization: Digest [REDACTED]",)),
        (_join("Dig", 'est [[ username="a", response="', s("dgw3"), '" ]]'), (s("dgw3"),), ("Digest [REDACTED]",)),
        (_join("Dig", 'est [[username="a"; response="', s("dgw4"), '"]]'), (s("dgw4"),), ("Digest [REDACTED]",)),
        (_join("Dig", 'est [[username="a"]] ', s("dgw5")), (s("dgw5"),), ("Digest [REDACTED]",)),
        (_join("Author", "ization: Dig", 'est [ [username="a", response="', s("dgw6"), '"] ]'), (s("dgw6"),), ("Authorization: Digest [REDACTED]",)),
        (_join("Dig", 'est [["', s("dgw7"), '"]]'), (s("dgw7"),), ("Digest [REDACTED]",)),
        (_join("Dig", "est [[nonce: ", s("dgw8"), "]]"), (s("dgw8"),), ("Digest [REDACTED]",)),
        (_join("Dig", 'est [[username=\\"a\\", response=\\"', s("dgw9"), '\\"]]'), (s("dgw9"),), ("Digest [REDACTED]",)),
        (_join("Dig", "est [[username='a', response='", s("dgw10"), "']]"), (s("dgw10"),), ("Digest [REDACTED]",)),
        (_join("Dig", 'est [[username="a", bad="', s("dgw11"), '"]]'), (s("dgw11"),), ("Digest [REDACTED]",)),
        (_join("Dig", 'est [[REDACTED]] response="', s("dgw12"), '"'), (s("dgw12"),), ("Digest [REDACTED]",)),
        # Spaced slash-only password variants (raw and pct-encoded)
        (_join("alice:/ ", s("sl1"), "@example.com"), ("alice:", s("sl1")), ("@example.com",)),
        ("alice: / @example.com", ("alice:",), ("@example.com",)),
        ("alice:/ @example.com", ("alice:",), ("@example.com",)),
        ("alice: ///@example.com", ("alice:",), ("@example.com",)),
        ("alice: // @example.com", ("alice:",), ("@example.com",)),
        ("https://alice:/ @example.com", ("alice:",), ("https://[REDACTED]@example.com",)),
        (_join("https://alice:/ ", s("sl2"), "@example.com"), ("alice:", s("sl2")), ("https://[REDACTED]@example.com",)),
        (_join("alice:%2f ", s("sl3"), "@example.com"), ("alice:", s("sl3")), ("@example.com",)),
        (_join("alice:%252f ", s("sl4"), "@example.com"), ("alice:", s("sl4")), ("@example.com",)),
        ("alice:/ /@example.com", ("alice:",), ("@example.com",)),
        ("alice: / /@example.com", ("alice:",), ("@example.com",)),
        ("mailto:/ alice@example.com", ("mailto:",), ("@example.com",)),
        # Bare @/ URI, pct-encoded URI, and raw variants with trailing @host (leak + idem)
        (_join("https://@/", s("at1"), "@example.com"), (s("at1"),), ("https://[REDACTED]@example.com",)),
        (_join("https://@//", s("at2"), "@example.com"), (s("at2"),), ("https://[REDACTED]@example.com",)),
        (_join("https:///@/", s("at3"), "@example.com"), (s("at3"),), ("https:///[REDACTED]",)),
        (_join("https%3A%2F%2F%40%2F", s("at4"), "%40example.com"), (s("at4"),), ("https%3A%2F%2F[REDACTED]%40example.com",)),
        (_join("https%253A%252F%252F%2540%252F", s("at5"), "%2540example.com"), (s("at5"),), ("https%253A%252F%252F[REDACTED]%2540example.com",)),
        (_join("https%3A%2F%2F%2F%40%2F", s("at6"), "%40example.com"), (s("at6"),), ("%40example.com",)),
        (_join("@/", s("at7"), "@example.com"), (s("at7"),), ("[REDACTED]@example.com",)),
        (_join("err @/", s("at8"), "@example.com"), (s("at8"),), ("@example.com",)),
        (_join("%40%2F", s("at9"), "%40example.com"), (s("at9"),), ("%40example.com",)),
        (_join("%2540%252F", s("at10"), "%2540example.com"), (s("at10"),), ("%2540example.com",)),
        (_join("https://example.com/@/", s("at11"), "@example.com"), (s("at11"),), ("@example.com",)),
        # Lone UTF-16 surrogates stripped
        ("a\ud800b\udfffc", ("\ud800", "\udfff"), ("abc",)),
        # Smuggling Case 4 preserves known URL schemes while redacting secrets
        ("[REDACTED]%2540https://example.com", (), ("[REDACTED]%2540https://example.com",)),
        (_join("[REDACTED]%2540", s("smu1"), "://example.com"), (s("smu1"),), ()),
        (_join("https://[REDACTED]%253a%2540" * 3), (), ("https://[REDACTED]%2540https://[REDACTED]%2540",)),
    ]
    for raw, leaks, keep in vectors:
        out = ace.sanitize_diagnostic(raw)
        for leak in leaks:
            assert leak not in out, (raw, out)
        for kept in keep:
            assert kept in out, (raw, out)
        assert ace.sanitize_diagnostic(out) == out, (raw, out)

    for benign in (
        "https://example.com/@/path",
        "https://example.com:8443/ alice@example.com",
        "https://alice:8080/ @example.com",
        "Digest [info] ok",
    ):
        assert ace.sanitize_diagnostic(benign) == benign


def test_sanitizer_enc2_https_rep_linear():
    # Regression guard for O(N^2) uncached _UI_STOP_RE.search on repeated https://%253a%2540.
    def _median_sec(payload: str, *, default_max: bool = False) -> tuple[float, str]:
        samples: list[float] = []
        out = ""
        for _ in range(3):
            t0 = time.perf_counter()
            if default_max:
                out = ace.sanitize_diagnostic(payload)
            else:
                out = ace.sanitize_diagnostic(payload, max_chars=len(payload) + 64)
            samples.append(time.perf_counter() - t0)
        samples.sort()
        return samples[1], out

    small = "https://%253a%2540" * 700
    large = "https://%253a%2540" * 2800
    dt_small, _ = _median_sec(small)
    dt_large, out_large = _median_sec(large)
    assert dt_large < 0.25, f"enc2_https_rep 50k slow: {dt_large:.4f}s"
    assert dt_large < max(dt_small, 0.002) * 7.0, f"superlinear scaling: small={dt_small:.4f}s large={dt_large:.4f}s"
    assert ace.sanitize_diagnostic(out_large, max_chars=len(large) + 64) == out_large

    # Default max_chars=4096 must also stay strictly linear because redaction runs before truncation.
    dt_default, out_default = _median_sec("https://%253a%2540" * 2630, default_max=True)
    assert dt_default < 0.25, f"enc2_https_rep default max_chars slow: {dt_default:.4f}s"
    assert len(out_default) == ace.MAX_DIAG_CHARS
    assert ace.sanitize_diagnostic(out_default) == out_default

    # Companion repeated probes that exercise the same monotonic caches.
    for probe in (
        "https://[REDACTED]%253a%2540" * 2630,
        "https://@/" * 5000 + "@",
        _join("Dig", "est ") + "[[" * 20000,
        _join("Dig", "est [[a]\n") * 5000,
        "alice:/ " + " / " * 16000 + "@example.com",
    ):
        dt, out = _median_sec(probe)
        assert dt < 0.25, f"slow probe dt={dt:.4f}s prefix={probe[:30]!r}"
        assert ace.sanitize_diagnostic(out, max_chars=len(probe) + 64) == out


def test_cli_safe_json_and_error_bounds():
    msg = ace.sanitize_diagnostic("x" * (ace.MAX_DIAG_CHARS + 500))
    assert len(msg) == ace.MAX_DIAG_CHARS
    assert msg.endswith("...")
    assert ace.sanitize_diagnostic(msg) == msg
    assert json.loads(json.dumps({"err": msg}))["err"] == msg
