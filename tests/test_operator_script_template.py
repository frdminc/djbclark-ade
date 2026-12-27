"""Offline unit tests for skills/operator-script/templates/operator_script.py."""
from __future__ import annotations

import importlib.util
import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
TEMPLATE = REPO / "skills" / "operator-script" / "templates" / "operator_script.py"
SKILL_MD = REPO / "skills" / "operator-script" / "SKILL.md"
VALID_UUID = "adc10229-a76a-457d-91e6-ad66a90e153f"


def _load_template():
    spec = importlib.util.spec_from_file_location("operator_script_template", TEMPLATE)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_fake_secretspec(tmp_path: Path, *, stdout_val: str = "", exit_code: int = 0) -> tuple[Path, Path, Path]:
    argv_log = tmp_path / "ss-argv.json"
    stdin_log = tmp_path / "ss-stdin.txt"
    val_file = tmp_path / "ss-out.txt"
    val_file.write_text(stdout_val, encoding="utf-8")
    exe = tmp_path / "fake-sudo-secretspec"
    exe.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"Path({str(argv_log)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
        f"Path({str(stdin_log)!r}).write_text(sys.stdin.read(), encoding='utf-8')\n"
        f"sys.stdout.write(Path({str(val_file)!r}).read_text(encoding='utf-8'))\n"
        f"sys.exit({exit_code})\n",
        encoding="utf-8",
    )
    exe.chmod(0o700)
    return exe, argv_log, stdin_log


def _make_fake_paseo(tmp_path: Path, *, exit_code: int = 5) -> tuple[Path, Path]:
    argv_log = tmp_path / "paseo-argv.json"
    exe = tmp_path / "fake-paseo"
    exe.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"Path({str(argv_log)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
        f"sys.exit({exit_code})\n",
        encoding="utf-8",
    )
    exe.chmod(0o700)
    return exe, argv_log


def test_skill_and_template_exist():
    assert SKILL_MD.is_file()
    assert TEMPLATE.is_file()
    text = SKILL_MD.read_text(encoding="utf-8")
    assert "Measure, don't assume" in text
    assert "sudo-secretspec" in text


def test_validate_agent_id_accepts_canonical_uuid_and_rejects_bad_inputs():
    mod = _load_template()
    assert mod.validate_agent_id(VALID_UUID) == VALID_UUID
    for bad in ("", "not-a-uuid", f"-{VALID_UUID}", f" {VALID_UUID}", f"{VALID_UUID}\n", "1234"):
        with pytest.raises(mod.StepError) as exc_info:
            mod.validate_agent_id(bad)
        assert exc_info.value.code == mod.EXIT_USAGE


def test_ss_get_and_ss_set_enforce_stdin_only_and_never_leak_secret(tmp_path: Path, capsys):
    mod = _load_template()
    secret = "super-synthetic-secret-value-999"

    get_dir = tmp_path / "get"
    get_dir.mkdir()
    ss_get_exe, get_argv, _ = _make_fake_secretspec(get_dir, stdout_val=secret + "\n", exit_code=0)
    val = mod.ss_get("TEST_SYNTHETIC_SECRET", "unit test read", secretspec_bin=str(ss_get_exe))
    assert val == secret
    assert json.loads(get_argv.read_text(encoding="utf-8")) == ["get", "TEST_SYNTHETIC_SECRET", "--reason", "unit test read"]

    set_dir = tmp_path / "set"
    set_dir.mkdir()
    ss_set_exe, set_argv, set_stdin = _make_fake_secretspec(set_dir, exit_code=0)
    mod.ss_set("TEST_SYNTHETIC_SECRET", secret, "unit test write", secretspec_bin=str(ss_set_exe))
    argv_written = json.loads(set_argv.read_text(encoding="utf-8"))
    assert argv_written == ["set", "TEST_SYNTHETIC_SECRET", "--reason", "unit test write"]
    assert secret not in json.dumps(argv_written)
    assert set_stdin.read_text(encoding="utf-8") == secret
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err
    assert mod.sha8(secret) in captured.out

    # Dry-run ss_set does not invoke broker or print secret.
    dry_dir = tmp_path / "dry"
    dry_dir.mkdir()
    ss_dry_exe, dry_argv, _ = _make_fake_secretspec(dry_dir, exit_code=0)
    mod.ss_set("TEST_SYNTHETIC_SECRET", secret, "dry write", secretspec_bin=str(ss_dry_exe), dry_run=True)
    assert not dry_argv.exists()
    captured_dry = capsys.readouterr()
    assert secret not in captured_dry.out

    # Non-zero broker exit maps to deterministic EXIT_PREFLIGHT / EXIT_STORE.
    fail_dir = tmp_path / "fail"
    fail_dir.mkdir()
    ss_fail_exe, _, _ = _make_fake_secretspec(fail_dir, exit_code=1)
    with pytest.raises(mod.StepError) as exc_get:
        mod.ss_get("TEST_SYNTHETIC_SECRET", "fail read", secretspec_bin=str(ss_fail_exe))
    assert exc_get.value.code == mod.EXIT_PREFLIGHT
    with pytest.raises(mod.StepError) as exc_set:
        mod.ss_set("TEST_SYNTHETIC_SECRET", secret, "fail write", secretspec_bin=str(ss_fail_exe))
    assert exc_set.value.code == mod.EXIT_STORE


def test_ss_get_error_paths_detach_causes_and_preserve_whitespace(tmp_path: Path):
    mod = _load_template()

    # 1. Timeout with partial secret bytes on stdout must NOT attach TimeoutExpired as __cause__/__context__.
    secret_marker = "TOP_SECRET_TIMEOUT_TOKEN_XYZ"
    slow_exe = tmp_path / "slow-ss"
    slow_exe.write_text(
        f"#!{sys.executable}\n"
        "import sys, time\n"
        f"sys.stdout.write({secret_marker!r})\n"
        "sys.stdout.flush()\n"
        "time.sleep(5)\n",
        encoding="utf-8",
    )
    slow_exe.chmod(0o700)
    with pytest.raises(mod.StepError) as exc_to:
        mod.ss_get("TEST_TIMEOUT_SECRET", "timeout test", secretspec_bin=str(slow_exe), timeout=1)
    assert exc_to.value.code == mod.EXIT_PREFLIGHT
    assert exc_to.value.__cause__ is None
    assert exc_to.value.__context__ is None
    assert secret_marker not in str(exc_to.value)

    # 2. Invalid UTF-8 bytes from broker must map to EXIT_PREFLIGHT with no chained UnicodeDecodeError.
    bad_utf8 = tmp_path / "bad-utf8-ss"
    bad_utf8.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "sys.stdout.buffer.write(b'\\xff\\xfeSECRET\\n')\n",
        encoding="utf-8",
    )
    bad_utf8.chmod(0o700)
    with pytest.raises(mod.StepError) as exc_dec:
        mod.ss_get("TEST_BAD_UTF8", "utf8 test", secretspec_bin=str(bad_utf8))
    assert exc_dec.value.code == mod.EXIT_PREFLIGHT
    assert exc_dec.value.__cause__ is None
    assert exc_dec.value.__context__ is None
    assert "SECRET" not in str(exc_dec.value)

    # 3. Single framing LF stripped, payload whitespace and trailing CR preserved on read; outer whitespace rejected on set.
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    ws_exe, _, _ = _make_fake_secretspec(ws_dir, stdout_val="  padded token  \n", exit_code=0)
    assert mod.ss_get("TEST_WS_SECRET", "ws read", secretspec_bin=str(ws_exe)) == "  padded token  "
    cr_exe = tmp_path / "cr-ss"
    cr_exe.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "sys.stdout.buffer.write(b'token\\r\\n')\n",
        encoding="utf-8",
    )
    cr_exe.chmod(0o700)
    assert mod.ss_get("TEST_CR_SECRET", "cr read", secretspec_bin=str(cr_exe)) == "token\r"
    for bad_val in (" leading", "trailing ", "has\x00nul"):
        with pytest.raises(mod.StepError) as exc_ws:
            mod.ss_set("TEST_WS_SECRET", bad_val, "ws write", secretspec_bin=str(ws_exe))
        assert exc_ws.value.code == mod.EXIT_USAGE


def test_atomic_write_private_sets_0600_maps_setup_errors_and_cleans_temp(tmp_path: Path):
    mod = _load_template()
    target = tmp_path / "priv" / "state.json"
    mod.atomic_write_private(target, '{"ok": true}\n')
    assert target.read_text(encoding="utf-8") == '{"ok": true}\n'
    assert stat.S_IMODE(target.stat().st_mode) == 0o600

    # Non-private mode rejected with EXIT_USAGE.
    with pytest.raises(mod.StepError) as exc_mode:
        mod.atomic_write_private(target, "{}", mode=0o644)
    assert exc_mode.value.code == mod.EXIT_USAGE

    # Setup failure (parent is a regular file, not a directory) maps to EXIT_STORE instead of uncaught OSError.
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("file", encoding="utf-8")
    with pytest.raises(mod.StepError) as exc_mkdir:
        mod.atomic_write_private(blocker / "state.json", "{}")
    assert exc_mkdir.value.code == mod.EXIT_STORE

    # Invalid UTF-8 (lone surrogate) maps to EXIT_STORE in both dry-run and live paths without leaving temp files.
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    with pytest.raises(mod.StepError) as exc_dry_enc:
        mod.atomic_write_private(clean_dir / "state.json", "\ud800", dry_run=True)
    assert exc_dry_enc.value.code == mod.EXIT_STORE
    with pytest.raises(mod.StepError) as exc_enc:
        mod.atomic_write_private(clean_dir / "state.json", "\ud800")
    assert exc_enc.value.code == mod.EXIT_STORE
    assert list(clean_dir.iterdir()) == []

    # Replace failure (target is a directory) maps to EXIT_STORE and cleans up the staged temp file.
    dir_target = clean_dir / "existing-dir"
    dir_target.mkdir()
    with pytest.raises(mod.StepError) as exc_rep:
        mod.atomic_write_private(dir_target, "{}")
    assert exc_rep.value.code == mod.EXIT_STORE
    assert list(clean_dir.iterdir()) == [dir_target]


def test_cli_dry_run_and_live_notify_exit_codes(tmp_path: Path):
    paseo_exe, paseo_argv = _make_fake_paseo(tmp_path, exit_code=5)

    # --dry-run succeeds and does not invoke paseo binary.
    r_dry = subprocess.run(
        [sys.executable, str(TEMPLATE), "--dry-run", "--notify-agent", VALID_UUID, "--paseo-bin", str(paseo_exe)],
        capture_output=True, text=True, check=False,
    )
    assert r_dry.returncode == 0, r_dry.stderr
    assert "VERDICT:" in r_dry.stdout
    assert not paseo_argv.exists()

    # Live run invokes paseo send --json --no-wait -- <uuid> <msg> and treats exit 5 (queued) as success.
    r_live = subprocess.run(
        [sys.executable, str(TEMPLATE), "--notify-agent", VALID_UUID, "--paseo-bin", str(paseo_exe)],
        capture_output=True, text=True, check=False,
    )
    assert r_live.returncode == 0, r_live.stderr
    sent_argv = json.loads(paseo_argv.read_text(encoding="utf-8"))
    assert sent_argv[:5] == ["send", "--json", "--no-wait", "--", VALID_UUID]
    assert "operator-script-template: ok" in sent_argv[5]

    # Invalid --notify-agent fails with deterministic EXIT_USAGE (2).
    r_bad = subprocess.run(
        [sys.executable, str(TEMPLATE), "--notify-agent", "--evil"],
        capture_output=True, text=True, check=False,
    )
    assert r_bad.returncode == 2


def test_ss_assert_declared_uses_exact_set_membership_and_fails_closed(tmp_path: Path, monkeypatch):
    mod = _load_template()
    sample_toml = (
        '[project]\n'
        'name = "demo"\n'
        'MY_NAME = "project-key-must-not-match"\n'
        '\n'
        '[profiles.default]\n'
        'MY_NAME_SUFFIX = { description = "near match", required = false }\n'
        'EXACT_TARGET = { description = "real target", required = false } # comment with """\n'
        '"QUOTED_TARGET" = { description = "quoted key", required = false }\n'
        'DOTTED_TARGET.description = "dotted key"\n'
        '\n'
        '[[other]]\n'
        'ARRAY_TABLE_KEY = { description = "must not leak into default" }\n'
        '\n'
        '[profiles.default.SUBTABLE_TARGET]\n'
        'description = """\n'
        'SPOOFED_IN_MULTILINE = "not a declaration"\n'
        '"""\n'
        'required = false\n'
        '\n'
        '[profiles.dev.prod]\n'
        'NESTED_DEV_PROD_KEY = { description = "nested under dev, not literal dev.prod" }\n'
        '\n'
        '[profiles."dev.prod"]\n'
        'LITERAL_DOTTED_PROFILE_KEY = { description = "literal dotted profile" }\n'
        '\n'
        '[profiles.staging]\n'
        'STAGING_ONLY = { description = "wrong profile", required = false }\n'
    )
    decl_dir = tmp_path / "decl"
    decl_dir.mkdir()
    ss_decl_exe, decl_argv, _ = _make_fake_secretspec(decl_dir, stdout_val=sample_toml, exit_code=0)

    # Exact matches in [profiles.default] succeed (inline, quoted, dotted, and subtable syntax).
    for ok_name in ("EXACT_TARGET", "QUOTED_TARGET", "DOTTED_TARGET", "SUBTABLE_TARGET"):
        mod.ss_assert_declared(ok_name, "preflight check", secretspec_bin=str(ss_decl_exe))
    assert json.loads(decl_argv.read_text(encoding="utf-8")) == ["export-declarations", "--reason", "preflight check"]

    # Substring near-match, project-level key, array-table key, and multiline spoof MUST fail EXIT_PREFLIGHT.
    for bad_name in ("MY_NAME", "ARRAY_TABLE_KEY", "SPOOFED_IN_MULTILINE"):
        with pytest.raises(mod.StepError) as exc_sub:
            mod.ss_assert_declared(bad_name, "preflight check", secretspec_bin=str(ss_decl_exe))
        assert exc_sub.value.code == mod.EXIT_PREFLIGHT
        assert f"sudo-secretspec add {bad_name}" in exc_sub.value.fix

    # Wrong profile and dotted-profile vs nested-table scoping MUST be exact.
    with pytest.raises(mod.StepError) as exc_prof:
        mod.ss_assert_declared("STAGING_ONLY", "preflight check", secretspec_bin=str(ss_decl_exe))
    assert exc_prof.value.code == mod.EXIT_PREFLIGHT
    mod.ss_assert_declared("STAGING_ONLY", "preflight check", profile="staging", secretspec_bin=str(ss_decl_exe))
    mod.ss_assert_declared("LITERAL_DOTTED_PROFILE_KEY", "preflight check", profile="dev.prod", secretspec_bin=str(ss_decl_exe))
    with pytest.raises(mod.StepError) as exc_nested:
        mod.ss_assert_declared("NESTED_DEV_PROD_KEY", "preflight check", profile="dev.prod", secretspec_bin=str(ss_decl_exe))
    assert exc_nested.value.code == mod.EXIT_PREFLIGHT

    # Missing TOML parser (e.g. bare Python 3.9/3.10 without tomli) MUST fail closed with EXIT_PREFLIGHT.
    monkeypatch.setattr(mod, "tomllib", None)
    with pytest.raises(mod.StepError) as exc_noparser:
        mod.ss_assert_declared("EXACT_TARGET", "no parser", secretspec_bin=str(ss_decl_exe))
    assert exc_noparser.value.code == mod.EXIT_PREFLIGHT
    monkeypatch.undo()

    # Non-zero exit, bad UTF-8, and malformed TOML (including missing assignment value) fail closed with detached EXIT_PREFLIGHT.
    fail_dir = tmp_path / "decl-fail"
    fail_dir.mkdir()
    ss_fail_exe, _, _ = _make_fake_secretspec(fail_dir, stdout_val="", exit_code=1)
    with pytest.raises(mod.StepError) as exc_rc:
        mod.ss_assert_declared("EXACT_TARGET", "fail", secretspec_bin=str(ss_fail_exe))
    assert exc_rc.value.code == mod.EXIT_PREFLIGHT

    for idx, bad_toml in enumerate(("[profiles.default\nbroken", "[profiles.default]\nWRONG_TARGET =\n")):
        bad_toml_dir = tmp_path / f"decl-bad-toml-{idx}"
        bad_toml_dir.mkdir()
        ss_bad_toml, _, _ = _make_fake_secretspec(bad_toml_dir, stdout_val=bad_toml, exit_code=0)
        with pytest.raises(mod.StepError) as exc_toml:
            mod.ss_assert_declared("WRONG_TARGET", "bad toml", secretspec_bin=str(ss_bad_toml))
        assert exc_toml.value.code == mod.EXIT_PREFLIGHT
        assert exc_toml.value.__cause__ is None
        assert exc_toml.value.__context__ is None

    bad_utf8_exe = tmp_path / "decl-bad-utf8"
    bad_utf8_exe.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write(b'\\xff\\xfe')\n", encoding="utf-8")
    bad_utf8_exe.chmod(0o700)
    with pytest.raises(mod.StepError) as exc_utf8:
        mod.ss_assert_declared("EXACT_TARGET", "bad utf8", secretspec_bin=str(bad_utf8_exe))
    assert exc_utf8.value.code == mod.EXIT_PREFLIGHT
    assert exc_utf8.value.__cause__ is None
    assert exc_utf8.value.__context__ is None


def _join(*parts: str) -> str:
    return "".join(parts)


def test_sanitize_diagnostic_coercion_controls_and_keys():
    mod = _load_template()
    san = mod.sanitize_diagnostic

    class _BoomStr:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    assert san(None) == ""
    assert san(42) == "42"
    assert san(b"ok\x1b[0m", max_len=None) == "ok"
    assert san(bytearray(_join("tok", "en=", "ByteArrSec99").encode("utf-8"))) == "token=[REDACTED]"
    assert san(memoryview(_join("tok", "en=", "MemViewSec99").encode("utf-8"))) == "token=[REDACTED]"
    assert san(b"ok\xff\xfe") == "ok\ufffd\ufffd"
    assert san(_BoomStr()) == "<unprintable>"

    ansi_cases = [
        ("\x1b[31merr\x1b[0m", "\x1b", "err"),
        ("\x1b[?25lhi\x1b[?25h", "\x1b", "hi"),
        ("\x9b31mred\x9b0m", "\x9b", "red"),
        ("\x1b]0;spoof\x07ok", "spoof", "ok"),
        ("\x1b]8;;https://evil.invalid\x1b\\link\x1b]8;;\x1b\\", "evil.invalid", "link"),
        ("\x9d0;spoof\x9cok", "spoof", "ok"),
        ("\x1bP+q436f\x1b\\ok", "436f", "ok"),
        ("\x1bXhid\x1b\\\x1b^prv\x1b\\\x1b_apc\x1b\\ok", "apc", "ok"),
        ("\x1b$B$3\x1b(Bok", "\x1b", "ok"),
        ("a\x00b\x07c\x0eb\x0fc\x7fd\x85e\u2028f\u2029g", "\x85", "abcbcd"),
        ("a\u200bb\u200dc\u061cd\u202ee\u2066f\ufeffg\U000e0041h\U000e0100i", "\u202e", "abcdefghi"),
        ("a\ud800b\udfffc", "\ud800", "abc"),
        ("line1\r\nline2\rline3", "\r", "line1 line2 line3"),
    ]
    for raw, forbidden, expected_sub in ansi_cases:
        out = san(raw)
        assert forbidden not in out and expected_sub in out and san(out) == out
    for ch in ("\ud800", "\u202e", "\U000e0100"):
        assert mod._INVISIBLE_BIDI_RE.sub("", f"a{ch}b") == "ab"
        assert mod._has_unsafe_text(f"a{ch}b") is True
    assert san(_join("gh", "\u200b", "p_", "\x1b[31m", "AbCdEfGhIjKlMnOpQrSt123456")) == "[REDACTED]"

    pem_priv = _join("-----BEGIN ", "OPENSSH PRIVATE KEY", "-----\n", "PRIVBODY99\n", "-----END ", "OPENSSH PRIVATE KEY", "-----")
    pem_trunc = _join("-----BEGIN ", "RSA PRIVATE KEY", "-----\n", "TRUNCBODY88")
    ppk_full = _join("PuTTY-User-Key-File-", "3: ssh-ed25519\nPrivate-Lines: 1\n", "PPKBODY77\n", "Private-", "MAC: ", "deadbeef01234567")
    ppk_bare = _join("Private-", "Lines: 2\n", "BAREBODY1\nBAREBODY2\n", "Private-", "Hash: ", "cafebabe01234567")
    for raw in (pem_priv, pem_trunc, ppk_full, ppk_bare):
        assert san(raw) == "[REDACTED]" and san(san(raw)) == "[REDACTED]"
    pub_pem = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----"
    assert san(pub_pem) == "-----BEGIN PUBLIC KEY----- MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A -----END PUBLIC KEY-----"
    for ssh_pub in ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample user@host", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABExample user@host"):
        assert san(ssh_pub) == ssh_pub


def test_sanitize_diagnostic_tokens_webhooks_urls_headers_flags_kv_and_placeholders():
    mod = _load_template()
    san = mod.sanitize_diagnostic

    redaction_cases = [
        (_join("sk-", "proj-", "AbCdEfGhIjKlMnOpQrSt1234"), "AbCdEfGhIjKlMnOpQrSt1234"),
        (_join("sk-", "AbCdEfGhIjKlMnOpQrSt1234"), "AbCdEfGhIjKlMnOpQrSt1234"),
        (_join("gh", "p_", "AbCdEfGhIjKlMnOpQrSt1234"), "AbCdEfGhIjKlMnOpQrSt1234"),
        (_join("gh", "r_", "AbCdEfGhIjKlMnOpQrSt1234"), "AbCdEfGhIjKlMnOpQrSt1234"),
        (_join("github_", "pat_", "AbCdEfGhIjKlMnOpQrSt1234"), "AbCdEfGhIjKlMnOpQrSt1234"),
        (_join("AI", "za", "SyAbCdEfGhIjKlMnOpQrStUvWx01"), "SyAbCdEfGhIjKlMnOpQrStUvWx01"),
        (_join("ya", "29.", "AbCdEfGhIjKlMnOpQrStUvWx01"), "AbCdEfGhIjKlMnOpQrStUvWx01"),
        (_join("GOC", "SPX-", "AbCdEfGhIjKlMnOpQrStUvWx01"), "AbCdEfGhIjKlMnOpQrStUvWx01"),
        (_join("AK", "IA", "0123456789ABCDEF"), "0123456789ABCDEF"),
        (_join("AS", "IA", "0123456789ABCDEF"), "0123456789ABCDEF"),
        (_join("xox", "b-", "1234567890-abcdef"), "1234567890-abcdef"),
        (_join("rk_", "live_", "AbCdEfGhIjKlMn12"), "AbCdEfGhIjKlMn12"),
        (_join("pk_", "test_", "AbCdEfGhIjKlMn12"), "AbCdEfGhIjKlMn12"),
        (_join("sk_", "live_", "AbCdEfGhIjKlMn12"), "AbCdEfGhIjKlMn12"),
        (_join("eyJ", "hbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTYifQ", ".", "SflKxwRJSMeKKF2Q"), "eyJzdWIiOiIxMjM0NTYifQ"),
        (_join("npm_", "AbCdEfGhIjKlMnOpQrSt1234"), "AbCdEfGhIjKlMnOpQrSt1234"),
        (_join("pypi-", "AbCdEfGhIjKlMnOpQrSt1234"), "AbCdEfGhIjKlMnOpQrSt1234"),
        (_join("hf_", "AbCdEfGhIjKlMnOpQrSt1234"), "AbCdEfGhIjKlMnOpQrSt1234"),
        (_join("https://relay.invalid/bot", "12345678", ":AABbCcDdEeFfGgHhIiJjKkLl"), "AABbCcDdEeFfGgHhIiJjKkLl"),
        (_join("https://relay.invalid/services/", "T00001/B00002/", "SlackPathSec99"), "SlackPathSec99"),
        (_join("https://relay.invalid/api/webhooks/", "123456/", "HookPathSec88"), "HookPathSec88"),
        (_join("https://relay.invalid/api/v10/webhooks/", "123456/", "HookV10Sec77"), "HookV10Sec77"),
        (_join("https://relay.invalid/hooks/catch/", "12345/", "CatchPathSec66"), "CatchPathSec66"),
        (_join("https://", "alice:UrlPass99", "@example.com/path"), "UrlPass99"),
        (_join("postgres://", "admin:p@ss99", "@db.internal:5432/app"), "p@ss99"),
        (_join("Author", "ization: Bearer ", "HdrBearer99"), "HdrBearer99"),
        (_join("Proxy-Author", "ization: Basic ", "YWxpY2U6c2Vj"), "YWxpY2U6c2Vj"),
        (_join("Cook", "ie: sid=CookSec1; pref=dark"), "CookSec1"),
        (_join("Set-Cook", "ie: session=SetCookSec2; HttpOnly"), "SetCookSec2"),
        (_join("X-Api-", "Key: XApiKeySec3"), "XApiKeySec3"),
        (_join("X-Auth-", "Token: XAuthSec4"), "XAuthSec4"),
        (_join("X-Access-", "Token: XAccessSec5"), "XAccessSec5"),
        (_join("Private-", "Token: PrivTokSec6"), "PrivTokSec6"),
        (_join("X-CSRF-", "Token: CsrfSec7"), "CsrfSec7"),
        (_join("X-Session-", "Token: SessSec8"), "SessSec8"),
        (_join("http.extra", 'header="Author', "ization: Bearer ", 'ExtraHdrSec9"'), "ExtraHdrSec9"),
        (_join("Cook", "ie: sid=MultiCook1\nAuthor", "ization: Bearer ", "MultiAuth2\nstatus=ok"), "MultiCook1"),
        (_join("Be", "arer ", "StandBearer99"), "StandBearer99"),
        (_join("Ba", "sic ", "YWxpY2U6c2VjcmV0"), "YWxpY2U6c2VjcmV0"),
        (_join("tool --", "token ", "CliTok1"), "CliTok1"),
        (_join("tool --", "api-key=", "CliKey2"), "CliKey2"),
        (_join("tool --", "password ", '"Cli Pass 3"'), "Cli Pass 3"),
        (_join("['tool', '--", "secret', '", "CliSec4']"), "CliSec4"),
        (_join("tool --", "auth ", "CliAuth5"), "CliAuth5"),
        (_join("tool --", "bearer ", "CliBearer6"), "CliBearer6"),
        (_join("curl --", 'header "X-Custom: ', 'CliHdr7"'), "CliHdr7"),
        (_join("curl -u ", "alice:CliUserPass8", " https://example.com"), "CliUserPass8"),
        (_join("curl --", "user=", "alice:CliLongPass9", " https://example.com"), "CliLongPass9"),
        (_join("OVH_CON", "SUMER_KEY=", "OvhCkSec1"), "OvhCkSec1"),
        (_join('{"', "client_secret", '": "', 'JsonSec2"}'), "JsonSec2"),
        (_join('{"', "consumerKey", '": "', 'JsonCkSec3"}'), "JsonCkSec3"),
        (_join('{"', "password", '": "', 'my \\"quoted\\" PassSec4"}'), "PassSec4"),
        (_join("error: ", "token=", "NestedKvSec5"), "NestedKvSec5"),
    ]
    for raw, forbidden in redaction_cases:
        out = san(raw)
        assert forbidden not in out and "[REDACTED]" in out, f"failed on {raw!r} -> {out!r}"
        assert san(out) == out, f"not idempotent: {out!r} -> {san(out)!r}"

    preserved_cases = [
        "alice@example.com",
        "https://example.com/users/alice@example.com",
        "See https://example.com or email alice@example.com",
        "https://example.com/api/v1/status?email=alice@example.com",
        "Use a Bearer token in the Authorization header",
        "Basic authentication required",
        "git push -u origin main",
        "tool --token-file /x/tok.txt --dry-run",
        "token_ttl=3600 api_key_id=123",
        "VERDICT: operator-script-template: ok (mode=dry-run, sha8=deadbeef)",
        "token=[REDACTED] password=<redacted> secret=*** api_key=none",
        'password=null token=true secret=false api_key="" token=\'\'',
    ]
    for expected in preserved_cases:
        assert san(expected) == expected and san(san(expected)) == expected


def test_sanitize_diagnostic_truncation_cap_and_linear_scaling():
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic

    assert san("abcdefghij", max_len=6) == "abc..."
    assert san("abcdefghij", max_len=2) == "ab"
    assert san("abcdefghij", max_len=0) == ""
    assert san(_join("tok", "en=", "a" * 50), max_len=10) == "token=..."
    assert san("[REDACTED] ok", max_len=5) == "..."
    assert san("[REDACTED] ok", max_len=2) == ""
    huge = san("ok " * 30_000, max_len=20)
    assert len(huge) <= 20 and huge.endswith("...")

    for bad_max_len in (True, False, "5", 3.5):
        with pytest.raises(mod.StepError) as exc_ml:
            san("ok", max_len=bad_max_len)
        assert exc_ml.value.code == mod.EXIT_USAGE

    unit = "ok step=1 mode=dry-run status=200 sha8=deadbeef https://example.com/a/b\n"
    p_small = (unit * ((25_000 // len(unit)) + 1))[:25_000]
    p_large = (unit * ((100_000 // len(unit)) + 1))[:100_000]
    t0 = time.process_time()
    san(p_small)
    dt_small = time.process_time() - t0
    t0 = time.process_time()
    san(p_large)
    dt_large = time.process_time() - t0
    assert dt_large < 0.30 and dt_large / max(dt_small, 1e-6) <= 10.0

    for adv in (
        "aa." * 5_000,
        "a://b" * 2_000,
        "ab://c" * 2_000,
        "token=" * 2_000,
        "token=" + "[REDACTED]" * 2_000,
        "token=" + "${" * 2_000,
        "token=" + "${a:-" * 1_000 + "}" * 1_000,
        "token=" + "[" * 1_000 + "]" * 1_000,
        "Private-Lines: 1" + " a" * 2_000,
        "Private-Lines: " + "9" * 5_000,
        "Cookie: sid=1\n" * 1_500,
        "\x1b]0;a" * 1_500,
        'curl --header="X-Custom: ' + '\\"' * 1_500,
    ):
        t0 = time.process_time()
        san(adv)
        assert time.process_time() - t0 < 0.15


def test_sanitize_diagnostic_review_regressions_i1_to_i6_and_bonus():
    mod = _load_template()
    san = mod.sanitize_diagnostic

    exact_cases = [
        # I1: inline [REDACTED] (case-insensitive, Unicode shift) and ${VAR} inside unquoted KV values.
        (_join("tok", "en=[REDACTED]", "leakTok99"), "token=[REDACTED]"),
        (_join("tok", "en=[redacted]", "leakTok99"), "token=[REDACTED]"),
        (_join("tok", "en=pre[REDACTED]", "mid"), "token=[REDACTED]"),
        (_join("tok", "en=\u0130[REDACTED]", "leakTok99"), "token=[REDACTED]"),
        (_join("tok", "en=${API_TOKEN}", "sec"), "token=[REDACTED]"),
        (_join("{tok", "en=${API_TOKEN}", "sec}"), "{token=[REDACTED]}"),
        (_join("tok", "en=${API_TOKEN}"), "token=[REDACTED]"),
        ("[token=[REDACTED]]", "[token=[REDACTED]]"),
        ("token=[REDACTED] status=ok", "token=[REDACTED] status=ok"),
        (_join("tok", "en=${unclosed status=ok"), "token=[REDACTED] status=ok"),
        # I2: header smuggled trailing tokens after [REDACTED].
        (_join("Cook", "ie: [REDACTED] ", "sid=Leak123"), "Cookie: [REDACTED]"),
        (_join("Author", "ization: Bearer [REDACTED] ", "leakTok99"), "Authorization: Bearer [REDACTED]"),
        ("Authorization: Bearer [REDACTED]", "Authorization: Bearer [REDACTED]"),
        ("Cookie: [REDACTED]", "Cookie: [REDACTED]"),
        ("Authorization: Bearer [REDACTED]   ", "Authorization: Bearer [REDACTED]"),
        (_join("Cook", "ie: [REDACTED] ", "sid=Leak123\nstatus=ok"), 'Cookie: "[REDACTED]" status=ok'),
        ("Cookie: [REDACTED]\nstatus=ok", 'Cookie: "[REDACTED]" status=ok'),
        # I3: unquoted Digest / multi-part header with internal quotes.
        (
            _join("Author", 'ization: Digest username="bob", response="', 'DigSec123"'),
            "Authorization: Digest [REDACTED]",
        ),
        (
            _join("Author", 'ization: Digest realm="r", response="', 'DigSec123"\nstatus=ok'),
            'Authorization: "Digest [REDACTED]" status=ok',
        ),
        # I4: URL userinfo starting with [REDACTED] and containing multiple '@' (linear authority scan).
        (_join("https://[REDACTED]:", "LeakPw99", "@example.invalid/"), "https://[REDACTED]@example.invalid/"),
        (_join("https://", "u:p@s3c", "@example.invalid/"), "https://[REDACTED]@example.invalid/"),
        (
            _join("https://", "u:p@s3c", "@example.invalid/?email=alice@example.invalid"),
            "https://[REDACTED]@example.invalid/?email=alice@example.invalid",
        ),
        ("https://example.invalid/?email=alice@example.invalid", "https://example.invalid/?email=alice@example.invalid"),
        ("https://[REDACTED]@example.invalid/", "https://[REDACTED]@example.invalid/"),
        ("https://@example.invalid/", "https://@example.invalid/"),
        (_join("https://", "u:p]word", "@example.invalid/"), "https://[REDACTED]@example.invalid/"),
        (_join("tok", "en=https://", "u:p@s3c", "@example.invalid/"), "token=[REDACTED]"),
        # I5: unclosed quotes spanning newline or EOF emit closing quote for strict idempotency.
        (_join("pass", 'word="Sec99\nstatus=ok'), 'password="[REDACTED]" status=ok'),
        (_join("pass", "word='Sec99\nstatus=ok"), "password='[REDACTED]' status=ok"),
        (_join("pass", 'word="Sec99'), 'password="[REDACTED]"'),
        (_join("pass", "word='Sec99"), "password='[REDACTED]'"),
        ('password="[REDACTED]\nstatus=ok', 'password="[REDACTED]" status=ok'),
        (_join("pass", 'word="Sec99\\"'), 'password="[REDACTED]"'),
        ("password='", "password=''"),
        # I6: inline payload after Private-Lines: N and Private-Hash:.
        (_join("Private-", "Lines: 1 ", "PRIVINLINE"), "[REDACTED]"),
        (_join("Private-", "Lines: 1 ", "PRIVINLINE ", "Private-", "Hash: ", "cafebabe01234567"), "[REDACTED]"),
        (_join("Private-", "Lines: 1 ", "PRIVINLINE\n", "Private-", "Hash: ", "cafebabe01234567"), "[REDACTED]"),
        (_join("Private-", "Lines: 1 ", "PRIVINLINE ", "Private-", "MAC: ", "deadbeef01234567"), "[REDACTED]"),
        (_join("Private-", "Hash: ", "cafebabe01234567"), "Private-Hash: [REDACTED]"),
        # Bonus: or-v1, bare Telegram, unquoted --header=, and extra KV keys.
        (_join("sk-", "or-v1-", "AbCdEfGhIjKlMn12"), "[REDACTED]"),
        (_join("12345678", ":AABbCcDdEeFfGgHhIiJjKkLl"), "[REDACTED]"),
        (_join("12345678901", ":AABbCcDdEeFfGgHhIiJjKkLl"), "[REDACTED]"),
        (_join("curl --", "header=X-Custom: ", "HdrVal99"), "curl --header=[REDACTED]"),
        (_join("curl --", "header=X-Custom: ", "HdrVal99 --dry-run"), "curl --header=[REDACTED] --dry-run"),
        (_join("curl --", "header=Author", "ization: Bearer ", "Tok123"), "curl --header=[REDACTED]"),
        (
            _join("curl --", "header=Author", 'ization: Digest username="bob", response="', 'DigSec123"'),
            "curl --header=[REDACTED]",
        ),
        ("curl --header=X-Custom: [REDACTED]", "curl --header=[REDACTED]"),
        (_join("access_", "key=", "AccKeySec1"), "access_key=[REDACTED]"),
        (_join("aws_access_", "key=", "AwsAccSec2"), "aws_access_key=[REDACTED]"),
        (_join("signing_", "key=", "SignKeySec3"), "signing_key=[REDACTED]"),
        (_join("hmac_signing_", "key=", "HmacSignSec4"), "hmac_signing_key=[REDACTED]"),
        (_join("session_", "id=", "SessIdSec5"), "session_id=[REDACTED]"),
        (_join("user_session_", "id=", "UsrSessSec6"), "user_session_id=[REDACTED]"),
        (_join("bear", "er=", "BearerKvSec7"), "bearer=[REDACTED]"),
        (_join("webhook_", "url=", "https://hooks.invalid/secret8"), "webhook_url=[REDACTED]"),
    ]
    for raw, expected in exact_cases:
        p1 = san(raw)
        p2 = san(p1)
        p3 = san(p2)
        assert p1 == expected, f"{raw!r} -> {p1!r} != {expected!r}"
        assert p1 == p2 == p3, f"not idempotent on {raw!r}: {p1!r} -> {p2!r} -> {p3!r}"

    # 12 digits before :AA should not trigger the 8..11-digit bare Telegram rule.
    long_digits = _join("123456789012", ":AABbCcDdEeFfGgHhIiJjKkLl")
    assert san(long_digits) == long_digits

    # Multiline headers preserve trailing non-header lines and remain strictly idempotent.
    multi = _join("Cook", "ie: sid=MultiCook1\nAuthor", "ization: Bearer ", "MultiAuth2\nstatus=ok")
    p1 = san(multi)
    assert "MultiCook1" not in p1 and "MultiAuth2" not in p1 and "status=ok" in p1
    assert p1 == san(p1) == san(san(p1))


def test_sanitize_diagnostic_rereview_c82c1879_i1_to_i6():
    mod = _load_template()
    san = mod.sanitize_diagnostic

    nested_json_api = json.dumps({"inner": json.dumps({_join("api_", "key"): _join("PlainJson", "Esc99")})})
    nested_json_cookie = json.dumps({"inner": json.dumps({_join("Cook", "ie"): _join("sid=", "JsonCook", "Esc99")})})
    nested_json_q = json.dumps({"inner": json.dumps({_join("api_", "key"): _join('a "q" ', "EscQ", "99")})})
    nested_json_bs = json.dumps({"inner": json.dumps({_join("api_", "key"): _join("BsSec", "99\\")})})
    nested_json_auth = json.dumps({"inner": json.dumps({_join("Author", "ization"): _join("Bearer ", "JsonBr", "99")})})
    nested_json_exp_api = json.dumps({"inner": json.dumps({_join("api_", "key"): "[REDACTED]"})})
    nested_json_exp_cookie = json.dumps({"inner": json.dumps({_join("Cook", "ie"): "[REDACTED]"})})
    nested_json_exp_auth = json.dumps({"inner": json.dumps({_join("Author", "ization"): "Bearer [REDACTED]"})})

    cases = [
        # I1: nested ${...} and JSON-escaped KV/header strings (including inner escaped quotes/backslashes).
        (_join("tok", "en=${A:-${B}}", "secNest99"), "token=[REDACTED]"),
        (_join("{tok", "en=${A:-${B}}", "secNest99}"), "{token=[REDACTED]}"),
        (nested_json_api, nested_json_exp_api),
        (nested_json_cookie, nested_json_exp_cookie),
        (nested_json_q, nested_json_exp_api),
        (nested_json_bs, nested_json_exp_api),
        (nested_json_auth, nested_json_exp_auth),
        # I2: CLI escaped quotes (incl. quoted Digest) and unclosed quotes spanning newline.
        (
            _join("curl --", 'header "Author', 'ization: Digest username=\\"bob\\", response=\\"', 'DigQ99\\"" https://example.com'),
            'curl --header "[REDACTED]" https://example.com',
        ),
        (
            _join("tool --", 'password "a \\"b\\" ', 'EscPw99" --dry-run'),
            'tool --password "[REDACTED]" --dry-run',
        ),
        (_join("tool --", 'token="', "UnclTok99\nstatus=ok"), 'tool --token="[REDACTED]" status=ok'),
        (_join("curl --", 'header "X-Custom: ', "UnclHdr99\nstatus=ok"), 'curl --header "[REDACTED]" status=ok'),
        (_join("curl -u ", '"alice:', 'UnclPw99\nstatus=ok'), 'curl -u "[REDACTED]" status=ok'),
        # I3: CLI flag variants, -H handling, argv-list, attached -u, --api_key, --oauth2-bearer.
        (_join("curl --", "header=X-Custom: ", "ValA ValB --fail"), "curl --header=[REDACTED] --fail"),
        (_join("curl --", "header=X-Custom: ", "ValA ValB, --fail"), "curl --header=[REDACTED], --fail"),
        (_join("curl --", "header=X-Custom: ", "ValA ValB\nstatus=ok"), "curl --header=[REDACTED] status=ok"),
        ('{"cmd": ' + _join('"curl --', "header=X-Custom: ", 'ValA"}'), '{"cmd": "curl --header=[REDACTED]"}'),
        (
            _join('curl -H "X-Custom: ', 'HdrCust99" https://example.com'),
            'curl -H "[REDACTED]" https://example.com',
        ),
        (
            _join('curl -H "X-Api-Key: ', 'HdrKey99" https://example.com'),
            'curl -H "[REDACTED]" https://example.com',
        ),
        (_join("['curl', '-u', '", "alice:ListPw1']"), "['curl', '-u', '[REDACTED]']"),
        (_join('[\\"tool\\", \\"--', 'token\\", \\"', 'EscTok1\\"]'), '[\\"tool\\", \\"--token\\", \\"[REDACTED]\\"]'),
        (_join('[\\"curl\\", \\"-u\\", \\"', 'alice:EscPw1\\"]'), '[\\"curl\\", \\"-u\\", \\"[REDACTED]\\"]'),
        (_join('[\\"curl\\", \\"-H\\", \\"X-Custom: ', 'EscHdr1\\"]'), '[\\"curl\\", \\"-H\\", \\"[REDACTED]\\"]'),
        (_join("curl -u", "alice:AttPw1 https://example.com"), "curl -u[REDACTED] https://example.com"),
        (_join("tool --", "api_key=", "ApiUnder1"), "tool --api_key=[REDACTED]"),
        (_join("tool --", "oauth2-bearer ", "OauthTok1"), "tool --oauth2-bearer [REDACTED]"),
        ('tool -H "host"', 'tool -H "host"'),
        # I4: PPK quoted tags, quoted inline body, literal \r\n-escaped blocks, and \nafter preservation.
        (_join("Private-", 'Lines: 1 "', 'PRIVINLQ"'), "[REDACTED]"),
        (_join("Private-", 'Lines: 1 "', 'PRIVINLQ"\nafter'), "[REDACTED] after"),
        (_join("Private-", "Lines: 1 ", "PRIVINLINE\nafter"), "[REDACTED] after"),
        (
            _join("Private-", "Lines: 1 ", "PRIVINLINE\n", "Private-", 'Hash: "', 'cafebabe1234"\nafter'),
            "[REDACTED] after",
        ),
        (_join("Private-", 'Hash: "', 'cafebabe1234"'), 'Private-Hash: "[REDACTED]"'),
        (_join("Private-", "MAC: '", "deadbeef1234'"), "Private-MAC: '[REDACTED]'"),
        (_join("Private-", 'Hash: "', 'cafebabe1234\nafter'), 'Private-Hash: "[REDACTED]" after'),
        (
            _join("PuTTY-User-Key-File-", "3: ssh-ed25519\\r\\nPrivate-Lines: 1\\r\\n", "PPKBODY77\\r\\n", "Private-", "MAC: ", "deadbeef1234\\r\\nafter"),
            "[REDACTED]\\r\\nafter",
        ),
        (
            _join("Private-", "Lines: 2\\r\\n", "BARE1\\r\\nBARE2\\r\\n", "Private-", 'Hash: "', 'cafebabe1234"\\r\\nafter'),
            "[REDACTED]\\r\\nafter",
        ),
        # I5: unterminated 7-bit OSC/DCS before CSI/CR/LF.
        ("\x1b]0;secretOsc\x1b[31mkept", "kept"),
        ("\x1b]0;secretOsc\r\nkept", "kept"),
        ("\x1b]0;secretOsc\nkept", "kept"),
        ("\x1bP+q436f\x1b[31mkept", "kept"),
        # I6: empty multiline header idempotency and balanced bracket KV value.
        ("Cookie: \nstatus=ok", 'Cookie: "" status=ok'),
        ("Cookie:\nstatus=ok", 'Cookie:"" status=ok'),
        (_join("tok", "en=a[b]c"), "token=[REDACTED]"),
        (_join("tok", "en=a[b[c]d]e"), "token=[REDACTED]"),
        (_join("tok", "en=a[b]c]"), "token=[REDACTED]]"),
    ]
    for raw, expected in cases:
        p1 = san(raw)
        p2 = san(p1)
        p3 = san(p2)
        assert p1 == expected, f"{raw!r} -> {p1!r} != {expected!r}"
        assert p1 == p2 == p3, f"not idempotent on {raw!r}: {p1!r} -> {p2!r} -> {p3!r}"

    # I6: negative max_len clamps to empty string.
    assert san("abcdefghij", max_len=-1) == ""
    assert san(_join("tok", "en=", "SecretVal99"), max_len=-50) == ""


def test_read_bounded_and_validate_path_hardening(tmp_path: Path, monkeypatch):
    import os

    mod = _load_template()
    root = tmp_path / "root"
    root.mkdir()
    priv = root / "priv.txt"
    priv.write_text("hello", encoding="utf-8")
    priv.chmod(0o600)
    assert mod.read_bounded_text(priv, require_private=True, allowed_root=root) == "hello"

    # Symlink target rejected (O_NOFOLLOW).
    link = root / "link.txt"
    link.symlink_to(priv)
    with pytest.raises(mod.StepError) as exc_sym:
        mod.read_bounded_bytes(link)
    assert exc_sym.value.code == mod.EXIT_PREFLIGHT

    # FIFO rejected without blocking (O_NONBLOCK + S_ISREG).
    fifo = root / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(mod.StepError) as exc_fifo:
        mod.read_bounded_bytes(fifo)
    assert exc_fifo.value.code == mod.EXIT_PREFLIGHT

    # Directory, oversized file, non-private mode, and bad UTF-8 rejected.
    with pytest.raises(mod.StepError):
        mod.read_bounded_bytes(root)
    with pytest.raises(mod.StepError):
        mod.read_bounded_bytes(priv, max_bytes=3)
    world = root / "world.txt"
    world.write_text("x", encoding="utf-8")
    world.chmod(0o644)
    with pytest.raises(mod.StepError):
        mod.read_bounded_bytes(world, require_private=True)
    bad_utf8 = root / "bad.bin"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(mod.StepError) as exc_utf8:
        mod.read_bounded_text(bad_utf8)
    assert exc_utf8.value.__cause__ is None
    assert exc_utf8.value.__context__ is None

    # Path / HOME / tilde validation.
    for bad_path in ("", "-flag", "a\x00b", "a\u202eb", "a\ud800b", "~otheruser/.ssh"):
        with pytest.raises(mod.StepError) as exc_p:
            mod.validate_path(bad_path)
        assert exc_p.value.code == mod.EXIT_USAGE
    with pytest.raises(mod.StepError):
        mod.validate_path(root / ".." / "escape", reject_dotdot=True)
    with pytest.raises(mod.StepError):
        mod.validate_path(tmp_path / "outside.txt", allowed_root=root)

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(mod.os, "environ", {"HOME": str(fake_home)})
    assert mod.validate_path("~/sub/file.txt") == fake_home / "sub" / "file.txt"
    monkeypatch.setattr(mod.os, "environ", {"HOME": "relative/home"})
    with pytest.raises(mod.StepError) as exc_home:
        mod.validate_path("~/sub/file.txt")
    assert exc_home.value.code == mod.EXIT_USAGE


def test_atomic_write_private_extra_guards_and_json_strict(tmp_path: Path):
    mod = _load_template()
    root = tmp_path / "w"
    root.mkdir()
    good = root / "ok.json"
    mod.atomic_write_private(good, '{"a": 1}\n', mode=0o400, allowed_root=root)
    assert stat.S_IMODE(good.stat().st_mode) == 0o400
    assert mod.load_json_private(good, allowed_root=root) == {"a": 1}

    # Bool mode rejected, symlink target and symlink parent rejected.
    with pytest.raises(mod.StepError) as exc_bool:
        mod.atomic_write_private(root / "b.json", "{}", mode=True)
    assert exc_bool.value.code == mod.EXIT_USAGE
    sym_target = root / "sym.json"
    sym_target.symlink_to(good)
    with pytest.raises(mod.StepError) as exc_sym_t:
        mod.atomic_write_private(sym_target, "{}")
    assert exc_sym_t.value.code == mod.EXIT_STORE
    sym_parent = root / "symdir"
    real_dir = tmp_path / "realdir"
    real_dir.mkdir()
    sym_parent.symlink_to(real_dir)
    with pytest.raises(mod.StepError) as exc_sym_p:
        mod.atomic_write_private(sym_parent / "f.json", "{}")
    assert exc_sym_p.value.code == mod.EXIT_STORE

    # JSON strictness: NaN/Infinity, depth, node count, byte limit, and root shape.
    for bad_json in ("NaN", '{"x": Infinity}', '{"x": -Infinity}', "{" * 40 + "}" * 40, "[1,2,3,4,5,6]"):
        with pytest.raises(mod.StepError) as exc_j:
            mod.parse_json_strict(bad_json, max_depth=8, max_nodes=4)
        assert exc_j.value.code == mod.EXIT_USAGE
        assert exc_j.value.__cause__ is None
        assert exc_j.value.__context__ is None
    list_file = root / "list.json"
    mod.atomic_write_private(list_file, "[1, 2]\n", mode=0o600)
    with pytest.raises(mod.StepError) as exc_type:
        mod.load_json_private(list_file, expected_type=dict)
    assert exc_type.value.code == mod.EXIT_USAGE


def test_toml_shape_bounded_subprocess_notify_sigint_and_ast(tmp_path: Path, monkeypatch):
    import ast
    import math

    mod = _load_template()

    # Malformed TOML shape must fail closed.
    bad_shape_dir = tmp_path / "bad-shape"
    bad_shape_dir.mkdir()
    for idx, content in enumerate(('profiles = "oops"\n', "[profiles]\ndefault = 123\n")):
        d = bad_shape_dir / str(idx)
        d.mkdir()
        exe, _, _ = _make_fake_secretspec(d, stdout_val=content, exit_code=0)
        with pytest.raises(mod.StepError) as exc_shape:
            mod.ss_declared_names("shape check", secretspec_bin=str(exe))
        assert exc_shape.value.code == mod.EXIT_PREFLIGHT

    # Bounded stdout cap kills overly chatty broker without leaking output.
    secret_chunk = "NOISY_SECRET_PART_"
    noisy_exe = tmp_path / "noisy-ss"
    noisy_exe.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        f"sys.stdout.write({secret_chunk!r} * 5000)\n",
        encoding="utf-8",
    )
    noisy_exe.chmod(0o700)
    with pytest.raises(mod.StepError) as exc_cap:
        mod.ss_get("TEST_CAP_SECRET", "cap test", secretspec_bin=str(noisy_exe), max_bytes=128)
    assert exc_cap.value.code == mod.EXIT_PREFLIGHT
    assert "OutputTooLarge" in str(exc_cap.value)
    assert secret_chunk not in str(exc_cap.value)

    # Timeout and reason validation.
    for bad_timeout in (True, 0, -1, math.inf, math.nan, 9999):
        with pytest.raises(mod.StepError) as exc_to:
            mod.ss_get("TEST_TO", "ok", secretspec_bin=str(noisy_exe), timeout=bad_timeout)
        assert exc_to.value.code == mod.EXIT_USAGE
    for bad_reason in ("", "--flag", "bad\nline", "bad\u202eline"):
        with pytest.raises(mod.StepError) as exc_r:
            mod.ss_get("TEST_REASON", bad_reason, secretspec_bin=str(noisy_exe))
        assert exc_r.value.code == mod.EXIT_USAGE

    # Lone surrogate rejected in ss_set dry-run without uncaught UnicodeEncodeError.
    with pytest.raises(mod.StepError) as exc_surr:
        mod.ss_set("TEST_SURR", "\ud800", "dry surr", dry_run=True)
    assert exc_surr.value.code == mod.EXIT_USAGE

    # notify_agent sanitizes ANSI and secrets before passing argv to paseo.
    paseo_exe, paseo_argv = _make_fake_paseo(tmp_path, exit_code=0)
    dirty_msg = _join("done \x1b[31m", "token=", "SuperSecretNotify99", "\x1b[0m")
    assert mod.notify_agent(VALID_UUID, dirty_msg, paseo_bin=str(paseo_exe)) is True
    sent = json.loads(paseo_argv.read_text(encoding="utf-8"))
    assert "SuperSecretNotify99" not in sent[5]
    assert "\x1b" not in sent[5]

    # KeyboardInterrupt maps to exit code 130.
    def _raise_sigint(_checks):
        raise KeyboardInterrupt

    monkeypatch.setattr(mod, "run_preflight", _raise_sigint)
    with pytest.raises(SystemExit) as exc_sig:
        mod.main([])
    assert exc_sig.value.code == 130

    # Template source hygiene: Python 3.10 AST, zero assert, zero suppression comments.
    src = TEMPLATE.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(TEMPLATE), feature_version=(3, 10))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
    assert _join("type: ", "ignore") not in src
    assert _join("no", "sec") not in src
    assert _join("# ", "noqa") not in src


def test_pr1926_review_regressions(tmp_path: Path, monkeypatch, capsys):
    import math

    mod = _load_template()
    san = mod.sanitize_diagnostic

    # 1. High: tilde remainders starting with '/' must not escape HOME via os.path.join.
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(mod.os, "environ", {"HOME": str(fake_home)})
    for bad_tilde in ("~//etc/passwd", "~///etc/passwd", "~//"):
        with pytest.raises(mod.StepError) as exc_tilde:
            mod.validate_path(bad_tilde)
        assert exc_tilde.value.code == mod.EXIT_USAGE
    assert mod.validate_path("~/sub/file.txt") == fake_home / "sub" / "file.txt"
    assert mod.validate_path("~") == fake_home

    # 2. Low: allowed_root resolution failures (symlink loop RuntimeError, PermissionError) stay inside StepError.
    def _raise_loop(self, strict: bool = False):
        raise RuntimeError("Symlink loop")

    monkeypatch.setattr(Path, "resolve", _raise_loop)
    for fn in (
        lambda: mod.validate_path(tmp_path / "f.txt", allowed_root=tmp_path),
        lambda: mod.read_bounded_bytes(tmp_path / "f.txt", allowed_root=tmp_path),
        lambda: mod.atomic_write_private(tmp_path / "f.txt", "{}\n", allowed_root=tmp_path),
    ):
        with pytest.raises(mod.StepError) as exc_loop:
            fn()
        assert exc_loop.value.code == mod.EXIT_USAGE
        assert exc_loop.value.__cause__ is None
        assert exc_loop.value.__context__ is None
    monkeypatch.undo()

    def _raise_perm(self, strict: bool = False):
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "resolve", _raise_perm)
    with pytest.raises(mod.StepError) as exc_perm:
        mod.validate_path(tmp_path / "f.txt", allowed_root=tmp_path)
    assert exc_perm.value.code == mod.EXIT_USAGE
    assert exc_perm.value.__cause__ is None
    assert exc_perm.value.__context__ is None
    monkeypatch.undo()

    # 3. P2 / Medium: non-finite floats from JSON exponent overflow (1e400, 1e999) rejected.
    for overflow_json in ('{"expires_in": 1e400}', '{"x": -1e400}', '{"x": 1e999}', "[1e999]"):
        with pytest.raises(mod.StepError) as exc_ov:
            mod.parse_json_strict(overflow_json)
        assert exc_ov.value.code == mod.EXIT_USAGE
        assert exc_ov.value.__cause__ is None
        assert exc_ov.value.__context__ is None
    ov_file = tmp_path / "ov.json"
    mod.atomic_write_private(ov_file, '{"expires_in": 1e400}\n', mode=0o600)
    with pytest.raises(mod.StepError) as exc_ov_file:
        mod.load_json_private(ov_file)
    assert exc_ov_file.value.code == mod.EXIT_USAGE
    with pytest.raises(ValueError):
        mod._validate_json_shape({"x": math.inf}, max_depth=8, max_nodes=8)
    assert mod.parse_json_strict('{"ok": 1.5, "tiny": 1e-400, "big": 1e308}') == {"ok": 1.5, "tiny": 0.0, "big": 1e308}

    # 4. Medium: invalid paseo_bin warns and skips notification without aborting successful run.
    for bad_paseo in ("", "-evil", "~otheruser/bin/paseo", "~//etc/paseo"):
        assert mod.notify_agent(VALID_UUID, "ok", paseo_bin=bad_paseo) is False
        out = capsys.readouterr().out
        assert "warning: invalid paseo CLI path" in out
    monkeypatch.setattr(mod.os, "environ", {"HOME": "relative/home"})
    assert mod.notify_agent(VALID_UUID, "ok", paseo_bin="~/bin/paseo") is False
    monkeypatch.undo()
    assert mod.main(["--notify-agent", VALID_UUID, "--paseo-bin=-evil"]) == mod.EXIT_OK
    cli_out = capsys.readouterr().out
    assert "warning: invalid paseo CLI path" in cli_out
    assert "VERDICT: operator-script-template: ok (mode=live)" in cli_out
    assert mod.main(["--notify-agent", VALID_UUID, "--paseo-bin", "~//etc/paseo"]) == mod.EXIT_OK
    cli_out2 = capsys.readouterr().out
    assert "warning: invalid paseo CLI path" in cli_out2
    assert "VERDICT: operator-script-template: ok (mode=live)" in cli_out2

    # 5. Medium: VERDICT sanitizes measurement labels and values (secrets, ANSI, newlines).
    dirty_measurements = [
        mod.Measurement(label="note", value=_join("ok\n", "tok", "en", "=", "vvvv1111\x1b[31m")),
        mod.Measurement(label=_join("api_", "key"), value="vvvv2222"),
    ]
    orig_measurement = mod.Measurement
    monkeypatch.setattr(mod, "Measurement", lambda label, value, warning=None: dirty_measurements[0])
    monkeypatch.setattr(mod, "report_measurements", lambda _m: None)
    assert mod.main([]) == mod.EXIT_OK
    verdict_out = capsys.readouterr().out
    assert "vvvv1111" not in verdict_out
    assert "\x1b" not in verdict_out
    verdict_lines = [ln for ln in verdict_out.splitlines() if ln.startswith("VERDICT:")]
    assert len(verdict_lines) == 1
    assert "[REDACTED]" in verdict_lines[0]
    monkeypatch.setattr(mod, "Measurement", lambda label, value, warning=None: dirty_measurements[1])
    assert mod.main([]) == mod.EXIT_OK
    verdict_kv = capsys.readouterr().out
    assert "vvvv2222" not in verdict_kv
    assert "api_key=[REDACTED]" in verdict_kv
    monkeypatch.setattr(mod, "Measurement", orig_measurement)
    monkeypatch.undo()

    # 6, 7, 8. Medium: secret_key/camelCase keys, extended CLI auth flags, age secret keys, and DER PKCS#8.
    sample_age = _join("AGE-SECRET-", "KEY-1", "Q" * 30, "P" * 28)
    sample_age_lower = sample_age.lower()
    sample_rsa = _join("MIIE", "A" * 40, "B" * 40)
    sample_ed = _join("MC4", "CAQAw", "B" * 26, "C" * 26)
    secret_cases = [
        (_join("secret_", "key", "=", "aaaa1111"), "aaaa1111"),
        (_join("aws_secret_", "key", "=", "aaaa2222"), "aaaa2222"),
        (_join("AGE_SECRET_", "KEY", "=", "aaaa3333"), "aaaa3333"),
        (_join("access", "Key", "=", "aaaa4444"), "aaaa4444"),
        (_join("secret", "Key", "=", "aaaa5555"), "aaaa5555"),
        (_join("signing", "Key", "=", "aaaa6666"), "aaaa6666"),
        (_join("session", "Id", "=", "aaaa7777"), "aaaa7777"),
        (_join("session", "ID", "=", "aaaa8888"), "aaaa8888"),
        (_join("private", "Key", "=", "aaaa9999"), "aaaa9999"),
        (_join("application", "Key", "=", "aaaa1010"), "aaaa1010"),
        (_join("consumer", "Key", "=", "aaaa1111"), "aaaa1111"),
        (_join('{"http.extra', 'Header": "Bearer ', 'aaaa1212"}'), "aaaa1212"),
        (_join("age", "SecretKey", "=", "aaaa1313"), "aaaa1313"),
        (_join("tool --", "auth-token ", "bbbb1111"), "bbbb1111"),
        (_join("tool --", "access-token", "=", "bbbb2222"), "bbbb2222"),
        (_join("tool --", "refresh-token ", '"bbbb 3333"'), "bbbb 3333"),
        (_join("tool --", "secret-key", "=", "bbbb4444"), "bbbb4444"),
        (_join("tool --", "client-secret ", "bbbb5555"), "bbbb5555"),
        (_join("tool --", "access_key ", "bbbb6666"), "bbbb6666"),
        (_join("tool --", "signing-key", "=", "bbbb7777"), "bbbb7777"),
        (_join("tool --", "bearer-token ", "bbbb8888"), "bbbb8888"),
        (_join("tool --", "id-token ", "bbbb9999"), "bbbb9999"),
        (_join("tool --", "session-token", "=", "bbbb1010"), "bbbb1010"),
        (_join("tool --", "passphrase ", "bbbb1111"), "bbbb1111"),
        (_join("tool --", "oauth2_bearer ", "bbbb1212"), "bbbb1212"),
        (sample_age, "Q" * 30),
        (sample_age_lower, "q" * 30),
        (sample_rsa, "A" * 20 + "B" * 20),
        (sample_ed, "B" * 16 + "C" * 16),
    ]
    for raw, forbidden in secret_cases:
        p1 = san(raw)
        assert forbidden not in p1 and "[REDACTED]" in p1, f"failed on {raw!r} -> {p1!r}"
        assert san(p1) == p1, f"not idempotent on {raw!r}: {p1!r} -> {san(p1)!r}"
    # Benign -file flags remain intact.
    assert san("tool --access-token-file /x/tok.txt --dry-run") == "tool --access-token-file /x/tok.txt --dry-run"
    assert san("tool --secret-key-file /x/key.txt --dry-run") == "tool --secret-key-file /x/key.txt --dry-run"
    # Linear-time check on _CAMEL_BOUNDARY_RE worst-case input and _DER_PK_RE input.
    assert mod._norm_key("A" * 1000) == "a" * 1000
    assert san(("MII" + "A" * 20 + " ") * 500).startswith("MII")

    # 9. Medium: max_len cap must not split a secret across _RAW_DIAG_CAP and expose its prefix.
    pad = "x" * (mod._RAW_DIAG_CAP - 6)
    boundary_url = pad + _join("https://alice:", "pppp9999", "@example.com/path")
    out_url_large = san(boundary_url, max_len=70_000)
    assert "alice" not in out_url_large and "pppp9999" not in out_url_large
    assert out_url_large.endswith("https://[REDACTED]@example.com/path")
    assert san(out_url_large, max_len=70_000) == out_url_large

    boundary_tok = pad[:-1] + " " + _join("gh", "p_", "Z" * 20, "9" * 6)
    out_tok_large = san(boundary_tok, max_len=70_000)
    assert "ghp_" not in out_tok_large and "Z" * 10 not in out_tok_large and out_tok_large.endswith("[REDACTED]")
    assert san(out_tok_large, max_len=70_000) == out_tok_large

    out_tok_exact = san(boundary_tok, max_len=mod._RAW_DIAG_CAP)
    assert "ghp_" not in out_tok_exact and "Z" * 10 not in out_tok_exact and out_tok_exact.endswith("...")
    assert san(out_tok_exact, max_len=mod._RAW_DIAG_CAP) == out_tok_exact

    out_url_nospace = san(boundary_url, max_len=mod._RAW_DIAG_CAP)
    assert out_url_nospace == "..." and "alice" not in out_url_nospace and "pppp9999" not in out_url_nospace

    raw_bytes_boundary = (b"x" * (mod._RAW_DIAG_CAP * 4 - 4)) + b" " + _join("gh", "p_", "Y" * 20, "8" * 6).encode()
    out_bytes = san(raw_bytes_boundary, max_len=mod._RAW_DIAG_CAP)
    assert "ghp_" not in out_bytes and "Y" * 10 not in out_bytes and out_bytes.endswith("...")
    assert san(out_bytes, max_len=mod._RAW_DIAG_CAP) == out_bytes

    out_bytes_large = san(raw_bytes_boundary, max_len=mod._RAW_DIAG_CAP + 100)
    assert "ghp_" not in out_bytes_large and "Y" * 10 not in out_bytes_large
    assert out_bytes_large.endswith("...") or out_bytes_large.endswith("[REDACTED]")
