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


def test_sanitize_diagnostic_redacts_all_probe_families_and_is_idempotent():
    mod = _load_template()
    san = mod.sanitize_diagnostic

    redaction_cases = [
        # Core provider tokens, JWT, cookies, age keys, PEM, PPK, DER PKCS#8, pct URIs, enc1/enc2, digest.
        ("openai_sk", _join("err=", "sk-", "proj-", "AbCdEf", "GhIjKl", "MnOpQr", "StUvWx", "1234"), _join("AbCdEf", "GhIjKl", "MnOpQr", "StUvWx", "1234")),
        ("openai_sk_plain", _join("k ", "sk-", "AbCdEf", "GhIjKl", "MnOpQr", "St1234"), _join("AbCdEf", "GhIjKl", "MnOpQr", "St1234")),
        ("google_aiza", _join("k=", "AIza", "SyAbCd", "EfGhIj", "KlMnOp", "QrStUv", "WxYz01", "23456"), _join("SyAbCd", "EfGhIj", "KlMnOp", "QrStUv", "WxYz01", "23456")),
        ("gitlab_pat", _join("tok ", "glpat-", "AbCdEf", "GhIjKl", "MnOp1234"), _join("AbCdEf", "GhIjKl", "MnOp1234")),
        ("hf_tok", _join("tok ", "hf_", "AbCdEf", "GhIjKl", "MnOpQr", "StUvWx", "1234"), _join("AbCdEf", "GhIjKl", "MnOpQr", "StUvWx", "1234")),
        ("gh_pat", _join("tok ", "ghp_", "AbCdEf", "GhIjKl", "MnOpQr", "St1234", "56"), _join("AbCdEf", "GhIjKl", "MnOpQr", "St1234", "56")),
        ("aws_key", _join("key ", "AKIA", "0123", "4567", "89AB", "CDEF"), _join("0123", "4567", "89AB", "CDEF")),
        ("jwt", _join("j=", "eyJhbG", "ciOiJI", "UzI1NiJ9", ".", "eyJzdW", "IiOiIx", "MjM0NTYifQ", ".", "SflKxw", "RJSMeK", "KF2QT4", "fwpMeJ", "f36POk6y"), _join("eyJzdW", "IiOiIx", "MjM0NTYifQ")),
        ("cookie_hdr", _join("Cookie", ": ", "sid=synth", "eticVAL999", "; pref=dark"), _join("synth", "eticVAL999")),
        ("set_cookie_hdr", _join("Set-Cookie", ": ", "session=SYN", "TH987; HttpOnly"), _join("SYN", "TH987")),
        ("age_secret_upper", _join("AGE-", "SECRET-", "KEY-", "1QPZRY", "9X8GF2", "TVDW0S", "3JN54K", "HCE"), _join("1QPZRY", "9X8GF2", "TVDW0S", "3JN54K", "HCE")),
        ("age_secret_lower", _join("age-", "secret-", "key-", "1qpzry", "9x8gf2", "tvdw0s", "3jn54"), _join("1qpzry", "9x8gf2", "tvdw0s", "3jn54")),
        ("age_secret_20", _join("Age-", "Secret-", "Key-", "ABCDE", "FGHIJ", "KLMNO", "PQRST"), _join("ABCDE", "FGHIJ", "KLMNO", "PQRST")),
        ("pem", _join("-----BEGIN ", "OPENSSH ", "PRIVATE KEY", "-----\n", "AAAASEC", "RET99\n", "-----END ", "OPENSSH ", "PRIVATE KEY", "-----"), _join("AAAASEC", "RET99")),
        ("ppk_full", _join("PuTTY-User-Key-File-", "3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\n", "AAAAPPK", "SEC\n", "Private-", "MAC: ", "01234567", "89abcdef", "01234567", "89abcdef"), _join("AAAAPPK", "SEC")),
        ("ppk_headerless_esc", _join("Private-", "Lines: 2\\n", "AAAAPPK", "ESC1\\nBBBPPK", "ESC2\\n", "Private-", "MAC: ", "deadbeef", "01234567", "89abcdef"), _join("AAAAPPK", "ESC1")),
        ("ppk_headerless_esc_nomac", _join('"Private-', 'Lines: 1\\n', "AAAAPPK", "ESCNO", '\\n"'), _join("AAAAPPK", "ESCNO")),
        ("ppk_mac_only", _join("Private-", "MAC: ", "deadbeef", "01234567", "89abcdef", "01234567", "89abcdef"), _join("deadbeef", "01234567", "89abcdef")),
        ("der_pkcs8_rsa", _join("MII", "EvgIBA", "DANBgk", "qhkiG9", "w0BAQE", "FAASCBK", "A" * 50), _join("EvgIBA", "DANBgk", "qhkiG")),
        ("der_pkcs8_ec", _join("MIG", "HAgEAM", "BMGByq", "GSM49A", "gEGCCq", "GSM49AwEH", "B" * 50), _join("HAgEAM", "BMGByq", "GSM49")),
        ("der_pkcs8_80", _join("MII", "Q" * 77), "Q" * 40),
        ("der_pkcs8_ed25519", _join("MC4CAQ", "AwBQYD", "2VwBCI", "EI", "C" * 44), _join("2VwBCI", "EI")),
        ("http_userinfo_pct1", _join("https://", "alice%3A", "MyPctSec", "@example.com/p"), "MyPctSec"),
        ("http_userinfo_pct2", _join("https://", "alice:", "p%40MyPctSec2", "@example.com/p"), "MyPctSec2"),
        ("http_userinfo_pct3", _join("https://", "alice%3A", "MyPctSec3", "%40example.com/p"), "MyPctSec3"),
        ("http_userinfo_pct4", _join("https%3A%2F%2F", "alice%3A", "MyPctSec4", "%40example.com%2Fp"), "MyPctSec4"),
        ("http_userinfo_pct_slash_host", _join("https://", "a.b%2F", "MyPctSec5", "@example.com/p"), "MyPctSec5"),
        ("at_slash_bare_pct_uri1", _join("https://", "bare%2F", "SlashPctTok1", "@example.com/p"), "SlashPctTok1"),
        ("at_slash_bare_pct_uri2", _join("https://", "bare%2F", "SlashPctTok2", "%40example.com/p"), "SlashPctTok2"),
        ("at_slash_bare_pct_uri3", _join("https://", "bare/part%20", "SlashPctTok3", "@example.com/p"), "SlashPctTok3"),
        ("enc1_tok", _join("access_", "token", "%3D", "EncOne", "Secret123", "%26ok%3D1"), _join("EncOne", "Secret123")),
        ("enc1_bearer", _join("Bearer", "%20", "EncBearer", "Tok123"), _join("EncBearer", "Tok123")),
        ("enc1_cookie", _join("Cookie", "%3A%20", "sid%3D", "EncCook123"), "EncCook123"),
        ("enc2_tok", _join("pass", "word", "%253D", "EncTwo", "Secret456", "%2526ok%253D1"), _join("EncTwo", "Secret456")),
        ("enc2_bearer", _join("Bearer", "%2520", "EncTwo", "Bearer456"), _join("EncTwo", "Bearer456")),
        ("enc2_auth", _join("Author", "ization", "%253A%2520", "Basic%2520", "ZHVtbX", "k6c2Vj"), _join("ZHVtbX", "k6c2Vj")),
        ("enc_u003d", _join("tok", "en", "\\u003d", "EscUnicode", "Tok99"), _join("EscUnicode", "Tok99")),
        ("digest_hdr", _join("Author", "ization", ": ", 'Digest username="alice", realm="r", nonce="n1", response="', "deadbeef", "DIGEST99", '"'), _join("deadbeef", "DIGEST99")),
        ("digest_bare", _join("Digest ", 'username="alice", nonce="n2", response="', "cafeBABE", '99"'), _join("cafeBABE", "99")),
        ("basic_hdr", _join("Author", "ization", ": ", "Basic ", "YWxpY2", "U6c2Vj", "cmV0"), _join("YWxpY2", "U6c2Vj", "cmV0")),
        ("basic_bare", _join("Basic ", "YWxpY2", "U6c2Vj", "cmV0"), _join("YWxpY2", "U6c2Vj", "cmV0")),
        ("auth_hdr_quoted", _join('-H "Author', "ization", ": ", "Bearer ", "QAuth", "Tok99", '" --verbose'), _join("QAuth", "Tok99")),
        # Webhooks (Discord 1-22 digits, Slack standard/short/gov, Teams, Telegram).
        ("discord_full", _join("https://discord.com/api/v10/webhooks/", "123456", "789012", "345678", "/", "AbCdEf", "Gh_Tok123"), _join("AbCdEf", "Gh_Tok123")),
        ("discord_short_id", _join("https://discord.com/api/webhooks/", "42", "/", "DiscShort", "Tok9"), _join("DiscShort", "Tok9")),
        ("discord_22_id", _join("https://canary.discordapp.com/api/webhooks/", "123456", "789012", "345678", "9012", "/", "Disc22", "Tok9"), _join("Disc22", "Tok9")),
        ("discord_pct", _join("https://discord.com%2Fapi%2Fwebhooks%2F", "999", "%2F", "DiscPct", "Tok9"), _join("DiscPct", "Tok9")),
        ("slack_std", _join("https://hooks.slack.com/services/", "T00001/", "B00002/", "AbCdEf", "123456"), _join("AbCdEf", "123456")),
        ("slack_short", _join("https://hooks.slack.com/services/", "T1/", "B2/", "x9y8"), "x9y8"),
        ("slack_gov", _join("https://hooks.slack-gov.com/services/", "T01/", "B02/", "GovTok", "77"), _join("GovTok", "77")),
        ("slack_noscheme", _join("hooks.slack.com/services/", "T11/", "B22/", "NoScheme", "Tok"), _join("NoScheme", "Tok")),
        ("teams", _join("https://contoso.webhook.office.com/webhookb2/", "aaa-bbb/", "IncomingWebhook/", "TeamsTok", "99"), _join("TeamsTok", "99")),
        ("telegram", _join("https://api.telegram.org/bot", "12345678", ":AA", "BbCcDd", "EeFfGg", "HhIiJj", "KkLlMm", "NnOo"), _join("BbCcDd", "EeFfGg", "HhIiJj", "KkLlMm", "NnOo")),
        # OVH env/JSON/escaped-JSON/headers/CLI.
        ("ovh_env_ck", _join("OVH_CON", "SUMER_KEY", "=", "ovhCK_", "SYNTH_999"), _join("ovhCK_", "SYNTH_999")),
        ("ovh_env_as", _join("OVH_APP", "LICATION_SECRET", "=", "ovhAS_", "SYNTH_888"), _join("ovhAS_", "SYNTH_888")),
        ("ovh_env_ak", _join("OVH_APP", "LICATION_KEY", "=", "ovhAK_", "SYNTH_777"), _join("ovhAK_", "SYNTH_777")),
        ("ovh_json_ck", _join('{"', "consumer", "Key", '": "', "ovhJson", "CK_666", '"}'), _join("ovhJson", "CK_666")),
        ("ovh_esc_json_ck", _join('{\\"', "consumer", "Key", '\\":\\"', "ovhEsc", "CK_555", '\\"}'), _join("ovhEsc", "CK_555")),
        ("ovh_json_as", _join('{"', "application", "Secret", '": "', "ovhJson", "AS_444", '"}'), _join("ovhJson", "AS_444")),
        ("ovh_hdr", _join("X-Ovh-", "Consumer", ": ", "ovhHdr", "CK_333"), _join("ovhHdr", "CK_333")),
        ("ovh_hdr_sig", _join("X-Ovh-", "Signature", ": ", "$1$dead", "beefSIG222"), _join("dead", "beefSIG222")),
        ("ovh_cli", _join("tool --", "consumer", "-key ", "ovhCli", "CK_111"), _join("ovhCli", "CK_111")),
        # Extra smuggling cases.
        ("red_smug_tok_sp_1", _join("https://", "[REDACTED]", " ", "SMUG_TOK_SP_1", "@example.com/p"), "SMUG_TOK_SP_1"),
        ("red_smug_tok_sp_2", _join("https://", "[REDACTED]:[REDACTED]", " ", "SMUG_TOK_SP_2", "@example.com/p"), "SMUG_TOK_SP_2"),
        ("red_smug_tok_sp_3", _join("https://user:", "[REDACTED]", " ", "SMUG_TOK_SP_3", "@example.com/p"), "SMUG_TOK_SP_3"),
        ("red_smug_tok_sp_4", _join("Bearer ", "[REDACTED]", "SMUG_TOK_SP_4"), "SMUG_TOK_SP_4"),
        ("red_smug_slash_1", _join("https://", "[REDACTED]/", "SMUG_SLASH_1", "@example.com/p"), "SMUG_SLASH_1"),
        ("red_smug_slash_2", _join("https://user:", "[REDACTED]/", "SMUG_SLASH_2", "@example.com/p"), "SMUG_SLASH_2"),
        ("red_smug_slash_3", _join("https://", "[REDACTED]:a/", "SMUG_SLASH_3", "@example.com/p"), "SMUG_SLASH_3"),
        ("eq_dbl_slash_red_red_sp_1", _join("url=//", "[REDACTED]:[REDACTED]", " ", "EQ_DBL_SEC_1", "@host.example/p"), "EQ_DBL_SEC_1"),
        ("eq_dbl_slash_red_red_sp_2", _join("url=//", "[REDACTED] [REDACTED]", " ", "EQ_DBL_SEC_2", "@host.example/p"), "EQ_DBL_SEC_2"),
        ("eq_dbl_slash_red_red_sp_3", _join("url=//", "[REDACTED]:[REDACTED]", " ", "EQ_DBL_SEC_3"), "EQ_DBL_SEC_3"),
        ("eq_dbl_slash_red_red_sp_4", _join("url=//", "[REDACTED] [REDACTED]", " ", "EQ_DBL_SEC_4"), "EQ_DBL_SEC_4"),
        ("slash_only_pw_bare_1", _join("https://user:/", "SLASH_PW_1", "@example.com/p"), "SLASH_PW_1"),
        ("slash_only_pw_bare_2", _join("https://:/", "SLASH_PW_2", "@example.com/p"), "SLASH_PW_2"),
        ("slash_only_pw_bare_3", _join("https:///", "SLASH_PW_3", "@example.com/p"), "SLASH_PW_3"),
        ("slash_only_pw_bare_4", _join("https://bare/", "SLASH_PW_4", "@example.com/p"), "SLASH_PW_4"),
        ("red_at_bare_tok_1", _join("https://", "[REDACTED]", "@", "RED_AT_TOK_1", "@example.com/p"), "RED_AT_TOK_1"),
        ("red_at_bare_tok_2", _join("https://", "[REDACTED]:[REDACTED]", "@", "RED_AT_TOK_2", "@example.com/p"), "RED_AT_TOK_2"),
        ("red_at_bare_tok_3", _join("://", "[REDACTED]", "@", "RED_AT_TOK_3", "@example.com/p"), "RED_AT_TOK_3"),
        ("red_at_bare_tok_4", _join("https://", "[REDACTED]", "@bare/", "RED_AT_TOK_4", "@example.com/p"), "RED_AT_TOK_4"),
        # 7 trail_cli cases.
        ("cli_token", _join("tool --", "token", " ", "CLI_TOK_1"), "CLI_TOK_1"),
        ("cli_token_eq", _join("tool --", "token", "=", "CLI_TOK_2"), "CLI_TOK_2"),
        ("cli_password", _join("tool --", "password", " ", '"CLI PASS 3"'), "CLI PASS 3"),
        ("cli_api_key", _join("tool --", "api-key", " ", "CLI_KEY_4"), "CLI_KEY_4"),
        ("cli_secret_argv", _join("['tool', '--", "secret", "', '", "CLI_SEC_5", "']"), "CLI_SEC_5"),
        ("cli_curl_u", _join("curl -u ", "alice:CLI_PASS_6", " https://example.com"), "CLI_PASS_6"),
        ("cli_client_secret", _join("tool --", "client-secret", " ", "CLI_CS_7", " --dry-run"), "CLI_CS_7"),
    ]
    for name, raw, forbidden in redaction_cases:
        out = san(raw)
        assert forbidden not in out, f"{name}: leaked {forbidden!r} in {out!r}"
        assert san(out) == out, f"{name}: not idempotent: {out!r} -> {san(out)!r}"

    # 25 ANSI / control / invisible / bidi / ISO-2022 / lone-surrogate cases.
    ansi_cases = [
        ("sgr_color", "\x1b[31merr\x1b[0m", "\x1b"),
        ("sgr_truecolor", "\x1b[38;2;255;0;128mhi\x1b[0m", "\x1b"),
        ("cursor_move", "\x1b[2J\x1b[Hok", "\x1b"),
        ("dec_private", "\x1b[?25lhide\x1b[?25h", "\x1b"),
        ("bracket_paste", "\x1b[200~x\x1b[201~", "\x1b"),
        ("c1_csi", "\x9b31mred\x9b0m", "\x9b"),
        ("osc_bel", "\x1b]0;spoof\x07ok", "spoof"),
        ("osc_st", "\x1b]0;spoof\x1b\\ok", "spoof"),
        ("osc_8", "\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\", "evil.example"),
        ("c1_osc", "\x9d0;spoof\x9cok", "spoof"),
        ("dcs", "\x1bP+q436f\x1b\\ok", "436f"),
        ("sos", "\x1bXhidden\x1b\\ok", "hidden"),
        ("pm", "\x1b^priv\x1b\\ok", "priv"),
        ("apc", "\x1b_Gf=32;AAA\x1b\\ok", "Gf=32"),
        ("iso2022_jp", "\x1b$B$3$s\x1b(Bok", "\x1b"),
        ("iso2022_utf8", "\x1b%Gok\x1b%@", "\x1b"),
        ("iso2022_sosi", "a\x0eb\x0fc", "\x0e"),
        ("zwsp", "a\u200bb", "\u200b"),
        ("zwj", "a\u200db", "\u200d"),
        ("bidi_alm", "a\u061cb", "\u061c"),
        ("bidi_rlo", "a\u202eb", "\u202e"),
        ("bidi_isolate", "a\u2066b\u2069", "\u2066"),
        ("bom_tag", "\ufeffa\U000e0041b", "\ufeff"),
        ("lone_surrogate", "a\ud800b\udfffc", "\ud800"),
        ("c0_c1_ls", "a\x00b\x07c\x08d\x7fe\x85f\u2028g\u2029h", "\x85"),
    ]
    assert len(ansi_cases) == 25
    for name, raw, forbidden in ansi_cases:
        out = san(raw)
        assert forbidden not in out, f"{name}: {forbidden!r} survived in {out!r}"
        assert san(out) == out, f"{name}: not idempotent"

    # ZWSP / ANSI smuggling inside a token must still be redacted.
    smuggled = _join("tok ", "gh", "\u200b", "p_", "\x1b[31m", "AbCdEfGhIjKlMnOpQrSt123456")
    assert "AbCdEfGhIjKlMnOpQrSt123456" not in san(smuggled)

    # 9 preservation cases.
    pres_cases = [
        ("prose_bearer", "Use a Bearer token in the Authorization header"),
        ("prose_tok", "token expired, please re-authenticate"),
        ("token_ttl", "token_ttl=3600"),
        ("git_push_u", "git push -u origin main"),
        ("clean_url", "https://example.com/api/v1/status?page=2&limit=10"),
        ("email_path", "https://example.com/users/alice@example.com"),
        ("url_then_email", "See https://example.com or email alice@example.com"),
        ("token_file_flag", "tool --token-file /tmp/tok.txt --dry-run"),
        ("verdict", "VERDICT: operator-script-template: ok (mode=dry-run, sha8=deadbeef)"),
    ]
    assert len(pres_cases) == 9
    for name, expected in pres_cases:
        assert san(expected) == expected, f"{name}: altered unexpectedly"
        assert san(san(expected)) == expected

    # DER PKCS#8 boundary: length 79 stays unredacted, length 80 is redacted.
    assert san(_join("MII", "Q" * 76)) == _join("MII", "Q" * 76)
    assert san(_join("MII", "Q" * 77)) == "[REDACTED]"

    # max_len truncation, bytes input, and non-str coercion.
    assert san(b"ok\x1b[0m", max_len=None) == "ok"
    assert san("abcdefghij", max_len=6) == "abc..."
    assert san(42) == "42"


def test_sanitize_diagnostic_linear_scaling_and_latency():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic
    unit = "ok step=1 mode=dry-run status=200 sha8=deadbeef https://example.com/a/b\n"

    def median_time(size: int) -> float:
        payload = (unit * ((size // len(unit)) + 1))[:size]
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            san(payload)
            samples.append(time.perf_counter() - t0)
        return statistics.median(samples)

    t25 = median_time(25_000)
    t100 = median_time(100_000)
    assert t100 < 0.30, f"100k median too slow: {t100:.4f}s"
    ratio = t100 / max(t25, 1e-6)
    assert 1.5 <= ratio <= 8.0, f"non-linear 4x scaling ratio: {ratio:.2f}x (25k={t25:.4f}s, 100k={t100:.4f}s)"


def test_sanitize_diagnostic_wave2_regressions_and_cli_scaling():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic

    wave2_leaks = [
        # PPK escaped MAC boundary and Private-Hash field redaction.
        (
            "putty_ppk_esc_pub_priv_mac_nonhex",
            _join(
                "PuTTY-User-Key-File-",
                "3: ssh-ed25519\\nPublic-Lines: 1\\n",
                "AAAAPUB", "1\\nPrivate-Lines: 1\\n",
                "AAAAPRIV", "1\\nPrivate-MAC: ",
                "deadbeef", "SEC99\\nX-Ok: 1",
            ),
            _join("deadbeef", "SEC99"),
        ),
        (
            "putty_ppk_esc_pub_priv_mac_esctab",
            _join(
                "PuTTY-User-Key-File-",
                "3: ssh-ed25519\\nPublic-Lines: 1\\n",
                "AAAAPUB", "2\\nPrivate-Lines: 1\\n",
                "AAAAPRIV", "2\\nPrivate-MAC:\\t",
                "deadbeef", "01234567", "89abcdef\\n",
            ),
            _join("deadbeef", "01234567", "89abcdef"),
        ),
        (
            "putty_ppk_esc_pub_priv_mac_spcolon",
            _join(
                "PuTTY-User-Key-File-",
                "3: ssh-ed25519\\nPublic-Lines: 1\\n",
                "AAAAPUB", "3\\nPrivate-Lines: 1\\n",
                "AAAAPRIV", "3\\nPrivate-MAC : ",
                "deadbeef", "01234567\\nX-Ok: 1",
            ),
            _join("deadbeef", "01234567"),
        ),
        (
            "putty_ppk_esc_pub_priv_mac_quote_cmt",
            _join(
                "PuTTY-User-Key-File-",
                '3: ssh-ed25519\\nComment: "k"\\nPublic-Lines: 1\\n',
                "AAAAPUB", "4\\nPrivate-Lines: 1\\n",
                "AAAAPRIV", "4\\nPrivate-MAC: ",
                "01234567", "89abcdef\\n",
            ),
            _join("AAAAPRIV", "4"),
        ),
        (
            "putty_ppk_esc_hdrless_mac_nonhex",
            _join("Private-Lines: 1\\n", "AAAAPRIV", "5\\nPrivate-MAC: ", "deadbeef", "SEC99\\n"),
            _join("SEC", "99"),
        ),
        (
            "putty_ppk_esc_after_mac_priv_hash",
            _join(
                "PuTTY-User-Key-File-",
                "3: ssh-ed25519\\nPublic-Lines: 1\\n",
                "AAAAPUB", "6\\nPrivate-Lines: 1\\n",
                "AAAAPRIV", "6\\nPrivate-MAC: ",
                "deadbeef", "01234567\\nPrivate-Hash: ",
                "cafebabe", "12345678\\n",
            ),
            _join("cafebabe", "12345678"),
        ),
        ("ppk_hash_only_hex", _join("Private-", "Hash: ", "deadbeef", "01234567", "89abcdef"), _join("deadbeef", "01234567", "89abcdef")),
        ("ppk_hash_only_nonhex", _join("Private-", "Hash: ", "synth", "HASHval999"), _join("synth", "HASHval999")),
        ("ppk_hash_only_quoted", _join("Private-", 'Hash: "', "synth", 'HASHval999"'), _join("synth", "HASHval999")),
        # 14 extra leak families.
        ("red_smug_tok_sp_no_at", _join("https://", "[REDACTED] ", "SMUG_", "SP_A"), _join("SMUG_", "SP_A")),
        ("red_smug_tok_sp_mid", _join("https://", "tok [REDACTED] ", "SMUG_", "SP_B@example.com/p"), _join("SMUG_", "SP_B")),
        ("red_smug_tok_sp_user", _join("https://", "user:[REDACTED] ", "SMUG_", "SP_C"), _join("SMUG_", "SP_C")),
        ("red_smug_tok_sp_host", _join("https://", "example.com [REDACTED] ", "SMUG_", "SP_D@evil.com/p"), _join("SMUG_", "SP_D")),
        ("red_smug_tok_sp_bearer_colon", _join("Bearer ", "[REDACTED]:", "SMUG_", "SP_E"), _join("SMUG_", "SP_E")),
        ("red_smug_at_slash_host", _join("https://", "[REDACTED]@example.com/", "SMUG_", "AS_1@evil.com"), _join("SMUG_", "AS_1")),
        ("red_smug_at_slash_empty", _join("https://", "[REDACTED]@/", "SMUG_", "AS_2"), _join("SMUG_", "AS_2")),
        ("red_smug_at_slash_pct", _join("https%3A%2F%2F", "[REDACTED]%40example.com%2F", "SMUG_", "AS_3%40evil.com"), _join("SMUG_", "AS_3")),
        ("dbl_slash_eq_red_sp_one", _join("url=//", "[REDACTED] ", "DBL_", "SP_1"), _join("DBL_", "SP_1")),
        ("dbl_slash_eq_red_sp_two", _join("url=//", "[REDACTED] [REDACTED] ", "DBL_", "SP_2A ", "DBL_", "SP_2B"), _join("DBL_", "SP_2B")),
        ("dbl_slash_eq_red_sp_pct", _join("url=//", "[REDACTED]%20", "DBL_", "SP_3"), _join("DBL_", "SP_3")),
        ("dbl_slash_eq_red_sp_colon", _join("url=//", "[REDACTED]:", "DBL_", "SP_4"), _join("DBL_", "SP_4")),
        ("slash_only_pw_bare_raw", _join("bare/", "SL_", "PW_1@example.com/p"), _join("SL_", "PW_1")),
        ("slash_only_pw_bare_root", _join("/", "SL_", "PW_2@example.com/p"), _join("SL_", "PW_2")),
        ("slash_only_pw_bare_empty_port", _join("https://user:/", "SL_", "PW_3"), _join("SL_", "PW_3")),
        ("slash_only_pw_bare_colon1_host", _join("https://example.com:/", "SL_", "C1_1@evil.com/p"), _join("SL_", "C1_1")),
        ("slash_only_pw_bare_colon1_raw", _join("user:/", "SL_", "C1_2@example.com/p"), _join("SL_", "C1_2")),
        ("slash_only_pw_bare_colon2_host", _join("https://example.com:443/", "SL_", "C2_1@evil.com/p"), _join("SL_", "C2_1")),
        ("slash_only_pw_bare_colon2_ipv6", _join("https://[::1]:80/", "SL_", "C2_2@evil.com/p"), _join("SL_", "C2_2")),
        ("slash_only_pw_bare_colon2_raw", _join("a:b:c/", "SL_", "C2_3@example.com/p"), _join("SL_", "C2_3")),
        ("red_at_bare_tok_dbl", _join("//", "[REDACTED]@", "RAB_", "1@example.com"), _join("RAB_", "1")),
        ("red_at_bare_tok_host", _join("https://", "[REDACTED]@a.b/", "RAB_", "2@example.com"), _join("RAB_", "2")),
        ("red_at_bare_tok_raw", _join("[REDACTED]@", "RAB_", "3@example.com"), _join("RAB_", "3")),
        ("red_at_bare_tok_sp", _join("https://", "[REDACTED]@bare ", "RAB_", "4@example.com"), _join("RAB_", "4")),
        ("cli_bearer_dbl_slash_red_red_colon", _join("tool --bearer //", "[REDACTED]:[REDACTED] ", "CB_", "RR_1"), _join("CB_", "RR_1")),
        ("cli_bearer_dbl_slash_red_red_sp", _join("tool --bearer //", "[REDACTED] [REDACTED] ", "CB_", "RR_2"), _join("CB_", "RR_2")),
        ("cli_bearer_dbl_slash_red_red_bare", _join("Bearer //", "[REDACTED]:[REDACTED] ", "CB_", "RR_3"), _join("CB_", "RR_3")),
        ("at_slash_bare_uri_host", _join("https://", "example.com/", "ASB_", "U1@evil.com"), _join("ASB_", "U1")),
        ("at_slash_bare_uri_local", _join("https://", "localhost/", "ASB_", "U2@evil.com"), _join("ASB_", "U2")),
        ("at_slash_bare_pct_uri_host", _join("https%3A%2F%2F", "example.com%2F", "ASB_", "P1%40evil.com"), _join("ASB_", "P1")),
        ("at_slash_bare_raw_bare", _join("bare/", "ASB_", "R1@example.com"), _join("ASB_", "R1")),
        ("at_slash_bare_raw_eq", _join("url=bare/", "ASB_", "R2@example.com"), _join("ASB_", "R2")),
        ("query_sig_plain", _join("https://example.com/p?", "sig=", "QSIG_", "VAL1&a=1"), _join("QSIG_", "VAL1")),
        ("query_sig_amz", _join("https://example.com/p?", "X-Amz-Signature=", "QSIG_", "VAL2&a=1"), _join("QSIG_", "VAL2")),
        ("query_sig_goog", _join("https://example.com/p?", "X-Goog-Signature=", "QSIG_", "VAL3"), _join("QSIG_", "VAL3")),
        ("query_sig_hmac", _join("https://example.com/p?", "hmac=", "QSIG_", "VAL4"), _join("QSIG_", "VAL4")),
        ("query_sig_sas", _join("https://example.com/p?", "sas=", "QSIG_", "VAL5"), _join("QSIG_", "VAL5")),
        ("query_sig_pct", _join("https://example.com/p?", "sig%3D", "QSIG_", "VAL6%26a%3D1"), _join("QSIG_", "VAL6")),
        ("cli_u_attached_plain", _join("cu", "rl -u", "alice", ":", "CLI_UA_", "1 https://example.com"), _join("CLI_UA_", "1")),
        ("cli_u_attached_sgl", _join("cu", "rl -u'", "alice", ":", "CLI_UA_", "2' https://example.com"), _join("CLI_UA_", "2")),
        ("cli_u_attached_dbl", _join("cu", 'rl -u"', "alice", ":", "CLI_UA_", '3" https://example.com'), _join("CLI_UA_", "3")),
        ("cli_u_attached_nocolon_user", _join("cu", "rl -u", ":", "CLI_UA_", "4 https://example.com"), _join("CLI_UA_", "4")),
        ("prose_auth_pw_plain", _join("authenticated with pass", "word ", "PROSE_PW_", "1"), _join("PROSE_PW_", "1")),
        ("prose_auth_pw_is", _join("auth pass", "word is ", "PROSE_PW_", "2"), _join("PROSE_PW_", "2")),
        ("prose_auth_pw_colon_is", _join("pass", "word: is ", "PROSE_PW_", "3"), _join("PROSE_PW_", "3")),
        ("prose_auth_pw_eq", _join("auth with p", "w=", "PROSE_PW_", "4"), _join("PROSE_PW_", "4")),
        ("prose_auth_pw_auth_colon", _join("au", "th: user/", "PROSE_PW_", "5"), _join("PROSE_PW_", "5")),
        ("prose_auth_pw_nospace_colon", _join("au", "th:", "PROSE_PW_", "6"), _join("PROSE_PW_", "6")),
    ]
    for name, raw, forbidden in wave2_leaks:
        out = san(raw)
        assert forbidden not in out, f"{name}: leaked {forbidden!r} in {out!r}"
        assert san(out) == out, f"{name}: not idempotent: {out!r} -> {san(out)!r}"

    # PPK block keeps trailing non-secret header after escaped newline.
    ppk_tail = _join(
        "PuTTY-User-Key-File-",
        "3: ssh-ed25519\\nPublic-Lines: 1\\n",
        "AAAAPUB", "T\\nPrivate-Lines: 1\\n",
        "AAAAPRIV", "T\\nPrivate-MAC: ",
        "deadbeef", "01234567\\nX-Ok: 1",
    )
    assert san(ppk_tail) == "[REDACTED]\\nX-Ok: 1"
    assert san(san(ppk_tail)) == "[REDACTED]\\nX-Ok: 1"

    # CRLF header boundary idempotency and preservation of ' X-Ok: 1'.
    crlf_cases = [
        (_join("Author", "ization: Bearer ", "CRLF_", "S1\r\nX-Ok: 1"), "Authorization: [REDACTED] X-Ok: 1"),
        (_join("Author", "ization: Bearer ", "CRLF_", "S2\rX-Ok: 1"), "Authorization: [REDACTED] X-Ok: 1"),
        (_join("Author", "ization: Bearer ", "CRLF_", "S3\\r\\nX-Ok: 1"), "Authorization: [REDACTED]\\r\\nX-Ok: 1"),
        (_join("Coo", "kie: sid=", "CRLF_", "S4\r\nX-Ok: 1"), "Cookie: [REDACTED] X-Ok: 1"),
        (_join("Author", "ization: Bearer ", "CRLF_", "S5\r\n X-Ok: 1"), "Authorization: [REDACTED]  X-Ok: 1"),
        (_join("Author", "ization: Bearer ", "CRLF_", "S6\\r\\nX-Api-Key: ", "CRLF_", "S7\\r\\nX-Ok: 1"), "Authorization: [REDACTED]\\r\\nX-Api-Key: [REDACTED]\\r\\nX-Ok: 1"),
    ]
    for raw, expected in crlf_cases:
        out = san(raw)
        assert out == expected, f"crlf mismatch: {raw!r} -> {out!r} != {expected!r}"
        assert san(out) == out, f"crlf non-idempotent: {out!r} -> {san(out)!r}"

    # CLI trailing punctuation preservation (',', ';', '.', ')') and idempotency.
    tc_cases = [
        (_join("tool --", "token ", "TC_", "1, done"), "tool --token [REDACTED], done"),
        (_join("tool --", "token ", "TC_", "2; echo ok"), "tool --token [REDACTED]; echo ok"),
        (_join("tool --", "token ", "TC_", "3."), "tool --token [REDACTED]."),
        (_join("(tool --", "token ", "TC_", "4)"), "(tool --token [REDACTED])"),
        (_join("cu", "rl -u ", "alice", ":", "TC_", "5, done"), "curl -u [REDACTED], done"),
        (_join("cu", "rl -u ", "alice", ":", "TC_", "6; echo ok"), "curl -u [REDACTED]; echo ok"),
        (_join("cu", "rl -u ", "alice", ":", "TC_", "7."), "curl -u [REDACTED]."),
        (_join("(cu", "rl -u ", "alice", ":", "TC_", "8)"), "(curl -u [REDACTED])"),
        (_join("sshpass -p ", "TC_", "9, echo"), "sshpass -p [REDACTED], echo"),
        (_join("mysql -p", "TC_", "10."), "mysql -p[REDACTED]."),
        (_join("(redis-cli -a ", "TC_", "11)"), "(redis-cli -a [REDACTED])"),
        (_join("openssl req -passin pass:", "TC_", "12;"), "openssl req -passin pass:[REDACTED];"),
        (_join("Bearer ", "TC_", "13."), "Bearer [REDACTED]."),
    ]
    for raw, expected in tc_cases:
        out = san(raw)
        assert out == expected, f"tc mismatch: {raw!r} -> {out!r} != {expected!r}"
        assert san(out) == out, f"tc non-idempotent: {out!r} -> {san(out)!r}"

    # 26th ANSI case (unterminated OSC) and extra preservation checks.
    osc_out = san("\x1b]0;spoof_unterm")
    assert "spoof_unterm" not in osc_out and san(osc_out) == osc_out
    for clean in (
        "password is missing",
        "password: is empty",
        "auth: failed",
        "curl -unix:///var/run/docker.sock",
        "curl -url:https://example.com",
        "tool -u https://example.com",
        "@babel/core@7.24.0",
        "git@github.com:org/repo.git",
        "https://[REDACTED]@db/api",
        "https://[REDACTED]:8080/api",
    ):
        assert san(clean) == clean, f"clean altered: {clean!r} -> {san(clean)!r}"

    # Linear timing check on adversarial cli_u_100k and space-padded header inputs.
    def med(payload: str) -> float:
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            san(payload)
            samples.append(time.perf_counter() - t0)
        return statistics.median(samples)

    for lbl, builder in (
        ("cli_u_spaces", lambda s: ("-u " * (s // 3)) + ":x"),
        ("cli_u_attached", lambda s: "-u" + ("a" * s) + ":x"),
        ("auth_hdr_red_sp", lambda s: "Authorization: [REDACTED]" + (" " * s) + "X-Ok: 1"),
    ):
        t25 = med(builder(25_000))
        t100 = med(builder(100_000))
        ratio = t100 / max(t25, 1e-6)
        assert ratio <= 8.0, f"{lbl} non-linear 4x ratio: {ratio:.2f}x (25k={t25:.4f}s, 100k={t100:.4f}s)"
        assert t100 < 0.60, f"{lbl} 100k too slow: {t100:.4f}s"


def test_sanitize_diagnostic_wave3_regressions():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic

    wave3_cases = [
        # 1. red_smug_tok_sp (preserving trailing ' ok' / punctuation / headers / kv).
        ("red_smug_tok_sp_tok_ok", _join("tok", "en=[REDACTED] ", "W3_", "TOK1 ok"), _join("W3_", "TOK1"), " ok"),
        ("red_smug_tok_sp_pw_ok", _join("pass", "word=[REDACTED] ", "W3_", "PW1 ok"), _join("W3_", "PW1"), " ok"),
        ("red_smug_tok_sp_tab_ok", _join("tok", "en=[REDACTED]\t", "W3_", "TAB1 ok"), _join("W3_", "TAB1"), " ok"),
        ("red_smug_tok_sp_dbl_red", _join("tok", "en=[REDACTED] [REDACTED] ", "W3_", "DR1 ok"), _join("W3_", "DR1"), " ok"),
        ("red_smug_tok_sp_colon", _join("tok", "en: [REDACTED] ", "W3_", "COL1 ok"), _join("W3_", "COL1"), " ok"),
        ("red_smug_tok_sp_bearer", _join("Bearer [REDACTED] ", "W3_", "BR1 ok"), _join("W3_", "BR1"), " ok"),
        ("red_smug_tok_sp_cli", _join("tool --tok", "en [REDACTED] ", "W3_", "CLI1 ok"), _join("W3_", "CLI1"), " ok"),
        ("red_smug_tok_sp_prose", _join("pass", "word [REDACTED] ", "W3_", "PR1 ok"), _join("W3_", "PR1"), " ok"),
        ("red_smug_tok_sp_b64_eq", _join("tok", "en=[REDACTED] ", "Zm9v", "YmFy== ok"), _join("Zm9v", "YmFy"), " ok"),
        ("red_smug_tok_sp_hdr", _join("tok", "en=[REDACTED] ", "W3_", "HDR1 X-Ok: 1"), _join("W3_", "HDR1"), " X-Ok: 1"),
        ("red_smug_tok_sp_kv", _join("tok", "en=[REDACTED] ", "W3_", "KV1 status=200"), _join("W3_", "KV1"), " status=200"),
        ("red_smug_tok_sp_comma", _join("tok", "en=[REDACTED] ", "W3_", "CM1, ok"), _join("W3_", "CM1"), ", ok"),
        ("red_smug_tok_sp_crlf_hdr", _join("tok", "en=[REDACTED] \r\nX-Ok: 1"), "", "X-Ok: 1"),
        ("red_smug_tok_sp_done", _join("tok", "en=[REDACTED] ", "W3_", "DN1 done"), _join("W3_", "DN1"), " done"),
        # 2. red_smug_at_slash (raw, spaced, single- and double-percent-encoded).
        ("red_smug_at_slash_raw", _join("[REDACTED]@/", "W3_", "AS1"), _join("W3_", "AS1"), ""),
        ("red_smug_at_slash_sp", _join("[REDACTED] @/ ", "W3_", "AS2"), _join("W3_", "AS2"), ""),
        ("red_smug_at_slash_sp_ok", _join("[REDACTED] @/ ", "W3_", "AS2B ok"), _join("W3_", "AS2B"), " ok"),
        ("red_smug_at_slash_pct_up", _join("[REDACTED]%40%2F", "W3_", "AS3"), _join("W3_", "AS3"), ""),
        ("red_smug_at_slash_pct_lo", _join("[REDACTED]%40%2f", "W3_", "AS4"), _join("W3_", "AS4"), ""),
        ("red_smug_at_slash_dbl_up", _join("[REDACTED]%2540%252F", "W3_", "AS5"), _join("W3_", "AS5"), ""),
        ("red_smug_at_slash_dbl_lo", _join("[REDACTED]%2540%252f", "W3_", "AS6"), _join("W3_", "AS6"), ""),
        ("red_smug_at_slash_pct_sp", _join("[REDACTED]%20%40%2F%20", "W3_", "AS7"), _join("W3_", "AS7"), ""),
        ("red_smug_at_slash_dbl_sp", _join("[REDACTED]%2520%2540%252F%2520", "W3_", "AS8"), _join("W3_", "AS8"), ""),
        ("red_smug_at_slash_uri_sp", _join("https://[REDACTED] @/ ", "W3_", "AS9"), _join("W3_", "AS9"), ""),
        ("red_smug_at_slash_uri_pct", _join("https%3A%2F%2F[REDACTED]%40%2F", "W3_", "AS10"), _join("W3_", "AS10"), ""),
        ("red_smug_at_slash_uri_dbl", _join("https%253A%252F%252F[REDACTED]%2540%252F", "W3_", "AS11"), _join("W3_", "AS11"), ""),
        ("red_smug_at_slash_red_after", _join("[REDACTED] @/ [REDACTED] ", "W3_", "AS12 ok"), _join("W3_", "AS12"), " ok"),
        ("red_smug_at_slash_dbl_sl", _join("[REDACTED]@//", "W3_", "AS13"), _join("W3_", "AS13"), ""),
        ("red_smug_at_slash_crlf_hdr", _join("[REDACTED] @/ ", "W3_", "AS14\nX-Ok: 1"), _join("W3_", "AS14"), " X-Ok: 1"),
        # 3. dbl_slash_eq_red_sp.
        ("dbl_slash_eq_red_sp_1", _join("//[REDACTED]=[REDACTED] ", "W3_", "DS1"), _join("W3_", "DS1"), ""),
        ("dbl_slash_eq_red_sp_2", _join("=[REDACTED]//[REDACTED] ", "W3_", "DS2"), _join("W3_", "DS2"), ""),
        ("dbl_slash_eq_red_sp_3", _join("//[REDACTED]=", "W3_", "DS3"), _join("W3_", "DS3"), ""),
        ("dbl_slash_eq_red_sp_url_ok", _join("url=//[REDACTED]=[REDACTED] ", "W3_", "DS4 ok"), _join("W3_", "DS4"), " ok"),
        ("dbl_slash_eq_red_sp_pct_eq", _join("url=//[REDACTED]%3D", "W3_", "DS5"), _join("W3_", "DS5"), ""),
        ("dbl_slash_eq_red_sp_dbl_eq", _join("url=//[REDACTED]%253D", "W3_", "DS6"), _join("W3_", "DS6"), ""),
        ("dbl_slash_eq_red_sp_pct_sl", _join("=[REDACTED]%2f%2f[REDACTED] ", "W3_", "DS7"), _join("W3_", "DS7"), ""),
        ("dbl_slash_eq_red_sp_dbl_sl", _join("=[REDACTED]%252f%252f[REDACTED] ", "W3_", "DS8"), _join("W3_", "DS8"), ""),
        ("dbl_slash_eq_red_sp_hdr", _join("url=//[REDACTED]=[REDACTED] ", "W3_", "DS9 X-Ok: 1"), _join("W3_", "DS9"), " X-Ok: 1"),
        # 4. red_at_bare_tok.
        ("red_at_bare_tok_raw", _join("[REDACTED]@", "W3_", "RB1"), _join("W3_", "RB1"), ""),
        ("red_at_bare_tok_uri", _join("https://[REDACTED]@", "W3_", "RB2"), _join("W3_", "RB2"), ""),
        ("red_at_bare_tok_dbl", _join("//[REDACTED]@", "W3_", "RB3"), _join("W3_", "RB3"), ""),
        ("red_at_bare_tok_path", _join("https://[REDACTED]@", "W3_", "RB4/path"), _join("W3_", "RB4"), "/path"),
        ("red_at_bare_tok_ok", _join("[REDACTED]@", "W3_", "RB5 ok"), _join("W3_", "RB5"), " ok"),
        ("red_at_bare_tok_pct", _join("[REDACTED]%40", "W3_", "RB6"), _join("W3_", "RB6"), ""),
        ("red_at_bare_tok_dbl_pct", _join("[REDACTED]%2540", "W3_", "RB7"), _join("W3_", "RB7"), ""),
        ("red_at_bare_tok_low", _join("[REDACTED]@", "bare", "tok"), _join("bare", "tok"), ""),
        ("red_at_bare_tok_digits", _join("https://[REDACTED]@", "a1b2c3", "d4e5f6"), _join("a1b2c3", "d4e5f6"), ""),
        ("red_at_bare_tok_red_sp", _join("https://[REDACTED]@[REDACTED] ", "W3_", "RB8 ok"), _join("W3_", "RB8"), " ok"),
        ("red_at_bare_tok_paren", _join("([REDACTED]@", "W3_", "RB9)"), _join("W3_", "RB9"), ")"),
        ("red_at_bare_tok_bad_brack", _join("https://[REDACTED]@[", "not-ipv6]"), "not-ipv6", ""),
        # 5. ovh_cons_key_q (quoted, unquoted, uppercase, hyphen, colon, CLI, pct-encoded).
        ("ovh_cons_key_sq", _join("ovh_cons_key='", "W3_OVH_", "1'"), _join("W3_OVH_", "1"), ""),
        ("ovh_cons_key_dq", _join('ovh_cons_key="', "W3_OVH_", '2"'), _join("W3_OVH_", "2"), ""),
        ("ovh_cons_key_unq", _join("ovh_cons_key=", "W3_OVH_", "3"), _join("W3_OVH_", "3"), ""),
        ("ovh_cons_key_up_sq", _join("OVH_CONS_KEY='", "W3_OVH_", "4'"), _join("W3_OVH_", "4"), ""),
        ("ovh_cons_key_up_unq", _join("OVH_CONS_KEY=", "W3_OVH_", "5"), _join("W3_OVH_", "5"), ""),
        ("ovh_cons_key_hyph_sq", _join("ovh-cons-key='", "W3_OVH_", "6'"), _join("W3_OVH_", "6"), ""),
        ("ovh_cons_key_hyph_unq", _join("ovh-cons-key=", "W3_OVH_", "7"), _join("W3_OVH_", "7"), ""),
        ("ovh_cons_key_up_hyph", _join("OVH-CONS-KEY='", "W3_OVH_", "8'"), _join("W3_OVH_", "8"), ""),
        ("ovh_cons_key_colon_sq", _join("ovh_cons_key: '", "W3_OVH_", "9'"), _join("W3_OVH_", "9"), ""),
        ("ovh_cons_key_cli", _join("--ovh-cons-key ", "W3_OVH_", "10"), _join("W3_OVH_", "10"), ""),
        ("ovh_cons_key_cli_sq", _join("--ovh-cons-key='", "W3_OVH_", "11'"), _join("W3_OVH_", "11"), ""),
        ("ovh_cons_key_pct_eq", _join("ovh_cons_key%3D", "W3_OVH_", "12"), _join("W3_OVH_", "12"), ""),
        ("ovh_cons_key_dbl_eq", _join("ovh_cons_key%253D'", "W3_OVH_", "13'"), _join("W3_OVH_", "13"), ""),
        ("ovh_cons_key_ck", _join("ovh_ck='", "W3_OVH_", "14'"), _join("W3_OVH_", "14"), ""),
        ("ovh_cons_key_cons", _join("CONS_KEY='", "W3_OVH_", "15'"), _join("W3_OVH_", "15"), ""),
        ("ovh_cons_key_smug", _join("ovh_cons_key=[REDACTED] ", "W3_OVH_", "16 ok"), _join("W3_OVH_", "16"), " ok"),
    ]
    for name, raw, forbidden, must_end in wave3_cases:
        out = san(raw)
        if forbidden:
            assert forbidden not in out, f"{name}: leaked {forbidden!r} in {out!r}"
        if must_end:
            assert out.endswith(must_end), f"{name}: {raw!r} -> {out!r} missing tail {must_end!r}"
        assert san(out) == out, f"{name}: non-idempotent: {out!r} -> {san(out)!r}"

    # Valid domains/hosts and non-secret text preserved.
    for clean in (
        "[REDACTED]@example.com",
        "https://[REDACTED]@example.com/api",
        "https://[REDACTED]@db/api",
        "https://[REDACTED]@localhost/api",
        "https://[REDACTED]@localhost:8080/api",
        "https://[REDACTED]@127.0.0.1:8080/api",
        "https://[REDACTED]@[::1]:8080/p",
        "([REDACTED]@[::1]:8080)",
        "https://[REDACTED]@api-host/v1",
        "https://[REDACTED]@svc:8080/v1",
        "https://[REDACTED]@example.com:",
        "[REDACTED]%40example.com",
        "token=[REDACTED] ok",
        "Bearer [REDACTED] ok",
        "ovh_cons_key='[REDACTED]'",
        "ovh_cons_key: '[REDACTED]'",
    ):
        assert san(clean) == clean, f"wave3 clean altered: {clean!r} -> {san(clean)!r}"

    # Explicit CRLF header idempotency.
    for raw, expected in (
        (_join("Author", "ization: Bearer ", "W3_CR_", "1\r\nX-Ok: 1"), "Authorization: [REDACTED] X-Ok: 1"),
        (_join("Author", "ization: Bearer ", "W3_CR_", "2\r\n X-Ok: 1"), "Authorization: [REDACTED]  X-Ok: 1"),
        (_join("Coo", "kie: sid=", "W3_CR_", "3\r\nX-Ok: 1"), "Cookie: [REDACTED] X-Ok: 1"),
    ):
        out = san(raw)
        assert out == expected and san(out) == out

    # Explicit 4-point linear timing ladder up to 50k on Wave 3 adversarial shapes.
    def med(payload: str) -> float:
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            san(payload)
            samples.append(time.perf_counter() - t0)
        return statistics.median(samples)

    sizes = (5_000, 10_000, 25_000, 50_000)
    for lbl, builder in (
        ("w3_red_sp_tail", lambda s: "token=[REDACTED]" + (" [REDACTED]" * (s // 11))),
        ("w3_red_at_pct", lambda s: "[REDACTED]%40%2F " * (s // 17)),
        ("w3_dbl_eq_red", lambda s: "url=//[REDACTED]" + ("=[REDACTED]" * (s // 11))),
        ("w3_red_at_brack", lambda s: "[REDACTED]@[" + ("a" * s)),
    ):
        t5, t10, t25, t50 = (med(builder(sz)) for sz in sizes)
        ratio = t50 / max(t10, 1e-6)
        assert ratio <= 10.0, f"{lbl} non-linear 5x ratio: {ratio:.2f}x (5k={t5:.4f}s, 10k={t10:.4f}s, 25k={t25:.4f}s, 50k={t50:.4f}s)"
        assert t50 < 0.40, f"{lbl} 50k too slow: {t50:.4f}s"


def test_sanitize_diagnostic_wave3_remediation():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic
    looks = mod._looks_like_smuggled_redact_val

    # Decision A: _looks_like_smuggled_redact_val direct classification checks.
    for yes_tok in (
        _join("aB", "3d", "e"),
        _join("aB", "3d", "ef"),
        _join("MYK", "12AB"),
        _join("W3_", "TOK1"),
        _join("W3_", "DN1"),
        _join("abc", "defg1"),
        _join("tok", "123", "45"),
        _join("dead", "beef", "0123", "45"),
        _join("Zm9v", "YmFy", "=="),
        _join("header", "1.pay", "load1.sig", "val1"),
        _join("AbCdEf", "GhIjKl", "MnOp"),
        _join("AbCd", "EfGh"),
        _join("AbCdEf", "12/34Gh", "IjKl56"),
        _join("-s3cr3t", "Tok99"),
        _join("mysec", "ret"),
        _join("mytok", "enx"),
        _join("MyError", "123"),
        _join("ERR_", "404"),
    ):
        assert looks(yes_tok) is True, f"expected secret-like: {yes_tok!r}"
    for no_tok in (
        "",
        "ok",
        "done",
        "retry",
        "next",
        "end",
        "subcommand",
        "-v",
        "-flag",
        "-dry-run",
        "--verbose",
        "[REDACTED]",
        "[REDACTED",
        "http://example.com",
        "https://example.com",
        "HTTP://EXAMPLE.COM",
        "HTTPS://EXAMPLE.COM",
        "X-Ok:",
        "configured",
        "key=val",
        "a=b==",
        "owner/repo",
        "example.com/api",
        "App.example.com:8080",
        "SHA256",
        "sha1",
        "md5",
        "base64",
        "utf8",
        "ipv4",
        "http2",
        "tls13",
        "oauth2",
        "python3",
        "node22",
        "ubuntu24",
        "ed25519",
        "x25519",
        "ed448",
        "x448",
        "rsa2048",
        "rsa4096",
        "ecdsa256",
        "pkcs8",
        "x509",
        "Abcdefgh",
        "ValueError",
        "MyException",
        "DeprecationWarning",
        "failed_at_step",
        "positional_arg",
    ):
        assert looks(no_tok) is False, f"expected non-secret: {no_tok!r}"

    # Decision A: Chained [REDACTED] [REDACTED] stops on stopwords/flags/headers/URLs/kv.
    assert san(_join("tok", "en=[REDACTED] [REDACTED] ", "short", "x ok")) == "token=[REDACTED] ok"
    assert san(_join("tok", "en=[REDACTED] [REDACTED] ", "short", "x done")) == "token=[REDACTED] done"
    assert san(_join("tok", "en=[REDACTED] [REDACTED] ", "retry")) == "token=[REDACTED] retry"
    assert san(_join("tok", "en=[REDACTED] [REDACTED] ", "next")) == "token=[REDACTED] next"
    assert san(_join("tok", "en=[REDACTED] [REDACTED] ", "end")) == "token=[REDACTED] end"
    assert san(_join("tok", "en=[REDACTED] [REDACTED] ", "--verbose")) == "token=[REDACTED] --verbose"
    assert san(_join("tok", "en=[REDACTED] [REDACTED] ", "-v")) == "token=[REDACTED] -v"
    assert san(_join("tok", "en=[REDACTED] [REDACTED] ", "X-Ok: 1")) == "token=[REDACTED] X-Ok: 1"
    assert san(_join("tok", "en=[REDACTED] [REDACTED] ", "HTTPS://example.com")) == "token=[REDACTED] HTTPS://example.com"
    assert san(_join("tok", "en=[REDACTED] [REDACTED] ", "k=v")) == "token=[REDACTED] k=v"
    assert san(_join("tok", "en=[REDACTED] [REDACTED] ", "-s3cr3t", "Tok99 ok")) == "token=[REDACTED] ok"

    # C1: Pass-2/3 idempotency at both max_len=None and default.
    c1_idemp_cases = [
        (_join("tok", "en=", "AbCd", "1234 retry"), "token=[REDACTED] retry"),
        (_join("Bear", "er ", "AbCd", "1234 failed_at_step"), "Bearer [REDACTED] failed_at_step"),
        (_join("tool --tok", "en ", "AbCd", "1234 positional_arg"), "tool --token [REDACTED] positional_arg"),
        (_join("tok", "en=", "AbCd", "1234 owner/repo"), "token=[REDACTED] owner/repo"),
        (_join("tok", "en=[REDACTED] ", "AbCd", "1234 retry"), "token=[REDACTED] retry"),
        (_join("tok", "en=[REDACTED] ", "SHA256"), "token=[REDACTED] SHA256"),
        (_join("tok", "en=[REDACTED] ", "ERR_", "404"), "token=[REDACTED]"),
    ]
    for raw, expected in c1_idemp_cases:
        for kw in ({}, {"max_len": None}):
            p1 = san(raw, **kw)
            p2 = san(p1, **kw)
            p3 = san(p2, **kw)
            assert p1 == expected, f"c1 mismatch ({kw}): {raw!r} -> {p1!r} != {expected!r}"
            assert p1 == p2 == p3, f"c1 non-idempotent ({kw}): {p1!r} -> {p2!r} -> {p3!r}"

    # C2: 4-point linear scaling ladder for "a/b@[" * n and "[REDACTED]@[;" * n.
    def med(payload: str) -> float:
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            san(payload)
            samples.append(time.perf_counter() - t0)
        return statistics.median(samples)

    c2_sizes = (3_125, 6_250, 12_500, 25_000)
    for lbl, builder in (
        ("c2_ab_at_brack", lambda n: "a/b@[" * n),
        ("c2_red_at_brack_semi", lambda n: "[REDACTED]@[;" * n),
    ):
        t0, t1, t2, t3 = (med(builder(sz)) for sz in c2_sizes)
        ratio = t3 / max(t0, 1e-6)
        assert ratio <= 16.0, f"{lbl} non-linear 8x ratio: {ratio:.2f}x ({t0:.4f}s, {t1:.4f}s, {t2:.4f}s, {t3:.4f}s)"
        assert t3 < 0.60, f"{lbl} 25k too slow: {t3:.4f}s"

    # C3: All 5 Wave 3 smuggling leak paths + Pass-2/3 idempotency.
    c3_cases = [
        # 1. url=[REDACTED] <S> / =[REDACTED] <S> (incl. //, %2f%2f, %252f%252f).
        ("c3_1_url", _join("url=[REDACTED] ", "AbCd", "1234 ok"), _join("AbCd", "1234"), " ok"),
        ("c3_1_bare_eq", _join("=[REDACTED] ", "AbCd", "1234 ok"), _join("AbCd", "1234"), " ok"),
        ("c3_1_url_dbl", _join("url=[REDACTED] // ", "AbCd", "1234 ok"), _join("AbCd", "1234"), " ok"),
        ("c3_1_url_pct_dbl", _join("url=[REDACTED] %2f%2f ", "AbCd", "1234 ok"), _join("AbCd", "1234"), " ok"),
        ("c3_1_url_dbl_pct", _join("url=[REDACTED] %252f%252f ", "AbCd", "1234 ok"), _join("AbCd", "1234"), " ok"),
        ("c3_1_url_pct20", _join("url=[REDACTED]%20", "AbCd", "1234%20ok"), _join("AbCd", "1234"), "%20ok"),
        # 2. =[REDACTED] %2f%2f [REDACTED] <S> / =[REDACTED] // [REDACTED] <S> with literal/%20/%2520 whitespace.
        ("c3_2_pct_sp_red", _join("=[REDACTED] %2f%2f [REDACTED] ", "W3_", "DS7 ok"), _join("W3_", "DS7"), " ok"),
        ("c3_2_lit_sp_red", _join("=[REDACTED] // [REDACTED] ", "W3_", "DS1 ok"), _join("W3_", "DS1"), " ok"),
        ("c3_2_pct20_all", _join("=[REDACTED]%20%2f%2f%20[REDACTED]%20", "W3_", "DS8%20ok"), _join("W3_", "DS8"), "%20ok"),
        ("c3_2_pct2520_all", _join("=[REDACTED]%2520%252f%252f%2520[REDACTED]%2520", "W3_", "DS9%2520ok"), _join("W3_", "DS9"), "%2520ok"),
        ("c3_2_url_dbl_both", _join("url=//[REDACTED] // [REDACTED] ", "W3_", "DS10 ok"), _join("W3_", "DS10"), " ok"),
        # 3. token%3D[REDACTED]%20<S>, Authorization%3A%20Bearer%20[REDACTED] <S>, [REDACTED]@%20<S>.
        ("c3_3_tok_pct", _join("tok", "en%3D[REDACTED]%20", "AbCd", "1234"), _join("AbCd", "1234"), ""),
        ("c3_3_tok_sp_pct", _join("tok", "en%3D[REDACTED] %20", "AbCd", "1234%20ok"), _join("AbCd", "1234"), ""),
        ("c3_3_auth_pct_hdr", _join("Author", "ization%3A%20Bearer%20[REDACTED] ", "AbCd", "1234 X-Ok: 1"), _join("AbCd", "1234"), " X-Ok: 1"),
        ("c3_3_auth_pct_sp", _join("Author", "ization%3A%20Bearer%20[REDACTED]%20", "AbCd", "1234"), _join("AbCd", "1234"), ""),
        ("c3_3_auth_dbl_pct_hdr", _join("Author", "ization%253A%2520Bearer%2520[REDACTED] ", "AbCd", "1234 X-Ok: 1"), _join("AbCd", "1234"), " X-Ok: 1"),
        ("c3_3_auth_dbl_pct_sp", _join("Author", "ization%253A%2520Bearer%2520[REDACTED]%2520", "AbCd", "1234"), _join("AbCd", "1234"), ""),
        ("c3_3_red_at_pct20", _join("[REDACTED]@%20", "AbCd", "1234"), _join("AbCd", "1234"), ""),
        ("c3_3_red_at_pct2520", _join("[REDACTED]%40%2520", "AbCd", "1234"), _join("AbCd", "1234"), ""),
        ("c3_3_red_at_dbl_pct2520", _join("[REDACTED]%2540%2520", "AbCd", "1234"), _join("AbCd", "1234"), ""),
        ("c3_3_red_at_uri_sp", _join("https://[REDACTED]@ ", "AbCd", "1234 ok"), _join("AbCd", "1234"), " ok"),
        # 4. [REDACTED] %20%40%2F <S> variants (backward %20/%2520 scan).
        ("c3_4_pct_at_slash", _join("[REDACTED] %20%40%2F ", "AbCd", "1234"), _join("AbCd", "1234"), ""),
        ("c3_4_pct_sp_at_slash", _join("[REDACTED] %20 %40%2F ", "AbCd", "1234"), _join("AbCd", "1234"), ""),
        ("c3_4_pct_after_at_slash", _join("[REDACTED]%20 %40%2F ", "AbCd", "1234"), _join("AbCd", "1234"), ""),
        ("c3_4_dbl_sp_at_slash", _join("[REDACTED] %2520 %2540%252F ", "AbCd", "1234"), _join("AbCd", "1234"), ""),
        # 5. token="[REDACTED]" <S> (preserving outer quotes).
        ("c3_5_quoted_dq", _join("tok", 'en="[REDACTED]" ', "AbCd", "1234 ok"), _join("AbCd", "1234"), " ok"),
        ("c3_5_quoted_sq", _join("tok", "en='[REDACTED]'%20", "AbCd", "1234%20ok"), _join("AbCd", "1234"), "%20ok"),
        ("c3_5_quoted_dbl_pct", _join("tok", 'en="[REDACTED]"%2520', "AbCd", "1234%2520ok"), _join("AbCd", "1234"), "%2520ok"),
        ("c3_5_quoted_chain", _join("tok", 'en="[REDACTED]" [REDACTED] ', "W3_", "DR1 ok"), _join("W3_", "DR1"), " ok"),
        ("c3_5_quoted_colon", _join("tok", 'en: "[REDACTED]" ', "AbCd", "1234 ok"), _join("AbCd", "1234"), " ok"),
        ("c3_5_quoted_cli", _join("tool --tok", 'en "[REDACTED]" ', "AbCd", "1234 ok"), _join("AbCd", "1234"), " ok"),
        ("c3_5_quoted_prose", _join("pass", 'word "[REDACTED]" ', "AbCd", "1234 ok"), _join("AbCd", "1234"), " ok"),
    ]
    for name, raw, forbidden, must_end in c3_cases:
        for kw in ({}, {"max_len": None}):
            p1 = san(raw, **kw)
            p2 = san(p1, **kw)
            p3 = san(p2, **kw)
            assert forbidden not in p1, f"{name} ({kw}): leaked {forbidden!r} in {p1!r}"
            if must_end:
                assert p1.endswith(must_end), f"{name} ({kw}): {p1!r} missing tail {must_end!r}"
            assert p1 == p2 == p3, f"{name} ({kw}): non-idempotent {p1!r} -> {p2!r} -> {p3!r}"
    assert san(_join("tok", 'en="[REDACTED]" ', "AbCd", "1234 ok")) == 'token="[REDACTED]" ok'
    assert san(_join("tok", "en='[REDACTED]' ", "AbCd", "1234 ok")) == "token='[REDACTED]' ok"

    # C3 preservation checks.
    for clean in (
        "url=[REDACTED] retry",
        "url=[REDACTED] ok",
        "url=[REDACTED] // ok",
        "url=[REDACTED] // example.com/api",
        'token="[REDACTED]" retry',
        "https://[REDACTED]@db01/v1",
        "https://[REDACTED]@web001/v1",
    ):
        for kw in ({}, {"max_len": None}):
            assert san(clean, **kw) == clean
            assert san(san(clean, **kw), **kw) == clean

    # I1: Multiline unclosed quote must never swallow across newlines.
    i1_cases = [
        (_join("tok", 'en="', "ML_EQ_", '1\nX-Ok: 1\npass', 'word="', "ML_EQ_", '2"'), _join("ML_EQ_", "1"), 'X-Ok: 1 password="[REDACTED]"'),
        (_join("tok", "en='", "ML_SQ_", "1\nX-Ok: 1\npass", "word='", "ML_SQ_", "2'"), _join("ML_SQ_", "1"), "X-Ok: 1 password='[REDACTED]'"),
        (_join("tok", 'en: "', "ML_COL_", "1\nX-Ok: 1"), _join("ML_COL_", "1"), "X-Ok: 1"),
        (_join("pass", 'word "', "ML_PR_", "1\nX-Ok: 1"), _join("ML_PR_", "1"), "X-Ok: 1"),
    ]
    for raw, forbidden, must_contain in i1_cases:
        p1 = san(raw)
        assert forbidden not in p1, f"i1 leaked {forbidden!r} in {p1!r}"
        assert must_contain in p1, f"i1 swallowed {must_contain!r} in {p1!r}"
        assert p1 == san(p1) == san(san(p1))
    assert san('token="') == 'token="'

    # I2: Clean single-label hosts with trailing digits preserved; longer/mixed tokens redacted.
    assert san("https://[REDACTED]@db01/v1") == "https://[REDACTED]@db01/v1"
    for bad_host in (
        _join("https://[REDACTED]@", "bare1234", "/v1"),
        _join("https://[REDACTED]@", "a1b2c3d4e5f6", "/v1"),
        _join("https://[REDACTED]@", "W3_RB4", "/v1"),
    ):
        out = san(bad_host)
        assert out == "https://[REDACTED]/v1", f"i2 failed to redact {bad_host!r}: {out!r}"
        assert san(out) == out

    # I3: OVH short keys (dash, underscore, flat forms) across _KV_HINT_RE, env '=', YAML ':', and CLI flags.
    ovh_keys = (
        "ovh_ck", "ovh-ck", "ovhck",
        "ovh_ak", "ovh-ak", "ovhak",
        "ovh_as", "ovh-as", "ovhas",
        "ovh_app_key", "ovh-app-key", "ovhappkey",
        "ovh_cons_key", "ovh-cons-key", "ovhconskey",
    )
    for idx, key in enumerate(ovh_keys):
        assert mod._KV_HINT_RE.search(key) is not None, f"i3 _KV_HINT_RE missed {key!r}"
        sec = _join("OVH_I3_", f"{idx:02d}Z")
        for fmt in (f"{key}={sec}", f"{key}: {sec}", f"--{key} {sec}"):
            p1 = san(fmt)
            assert sec not in p1, f"i3 leaked for {fmt!r}: {p1!r}"
            assert p1 == san(p1) == san(san(p1))


def test_sanitize_diagnostic_round2_remediation():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic

    def assert_idemp(name: str, raw: str, *, expected: str | None = None, forbidden: str = "", must_contain: str = "", must_end: str = "") -> None:
        for kw in ({}, {"max_len": None}):
            p1 = san(raw, **kw)
            p2 = san(p1, **kw)
            p3 = san(p2, **kw)
            if expected is not None:
                assert p1 == expected, f"{name} ({kw}): {raw!r} -> {p1!r} != {expected!r}"
            if forbidden:
                assert forbidden not in p1, f"{name} ({kw}): leaked {forbidden!r} in {p1!r}"
            if must_contain:
                assert must_contain in p1, f"{name} ({kw}): missing {must_contain!r} in {p1!r}"
            if must_end:
                assert p1.endswith(must_end), f"{name} ({kw}): {p1!r} missing tail {must_end!r}"
            assert p1 == p2 == p3, f"{name} ({kw}): non-idempotent {p1!r} -> {p2!r} -> {p3!r}"

    # C1: All 6 Reviewer B repros + bare %20/%2520 non-redaction.
    c1_cases = [
        ("c1_auth_pct_sp", _join("Author", "ization%3A%20 ", "R2_C1_", "A1"), _join("R2_C1_", "A1"), "Authorization%3A%20 [REDACTED]"),
        ("c1_auth_dbl_pct_sp", _join("Author", "ization%253A%2520 ", "R2_C1_", "A2"), _join("R2_C1_", "A2"), "Authorization%253A%2520 [REDACTED]"),
        ("c1_auth_pct_red", _join("Author", "ization%3A%20 [REDACTED]"), "", "Authorization%3A%20 [REDACTED]"),
        ("c1_auth_pct_red_hdr", _join("Author", "ization%3A%20 [REDACTED] X-Ok: 1"), "", "Authorization%3A%20 [REDACTED] X-Ok: 1"),
        ("c1_tok_pct_sp", _join("tok", "en%3A%20 ", "R2_C1_", "T1"), _join("R2_C1_", "T1"), "token%3A%20 [REDACTED]"),
        ("c1_tok_pct_lit_pct", _join("tok", "en%3A %20", "R2_C1_", "T2"), _join("R2_C1_", "T2"), "token%3A %20[REDACTED]"),
        ("c1_tok_pct_bearer_red", _join("tok", "en%3A%20Bearer%20[REDACTED] ", "R2_C1_", "T3"), _join("R2_C1_", "T3"), "token%3A%20[REDACTED]"),
        ("c1_tok_pct_bearer_red_ok", _join("tok", "en%3A%20Bearer%20[REDACTED] ok"), "", "token%3A%20[REDACTED] ok"),
        ("c1_tok_pct_bearer_red_retry", _join("tok", "en%3A%20Bearer%20[REDACTED] retry"), "", "token%3A%20[REDACTED] retry"),
        ("c1_auth_bare_pct20", _join("Author", "ization%3A%20 %20"), "", "Authorization%3A%20 %20"),
        ("c1_auth_bare_sp", _join("Author", "ization%3A%20 "), "", "Authorization%3A%20"),
        ("c1_tok_bare_pct20", _join("tok", "en%3A%20%20"), "", "token%3A%20%20"),
        ("c1_tok_lit_bare_pct20", _join("tok", "en: %20"), "", "token: %20"),
    ]
    for name, raw, forbidden, expected in c1_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)

    # C2: Quoted/JSON-escaped secrets after [REDACTED] @/, escaped/unspaced token="[REDACTED]", and JSON closing braces.
    c2_cases = [
        ("c2_raw_esc_inner", _join("[REDACTED] @/ \\\"a\\\\\\\"", "R2_C2_", "Q1\\\""), _join("R2_C2_", "Q1"), "[REDACTED]"),
        ("c2_raw_dq_inner", _join("[REDACTED] @/ \"a\\\"", "R2_C2_", "Q2\""), _join("R2_C2_", "Q2"), "[REDACTED]"),
        ("c2_raw_esc", _join("[REDACTED] @/ \\\"", "R2_C2_", "Q3\\\""), _join("R2_C2_", "Q3"), "[REDACTED]"),
        ("c2_raw_dq", _join("[REDACTED] @/ \"", "R2_C2_", "Q4\""), _join("R2_C2_", "Q4"), "[REDACTED]"),
        ("c2_uri_esc_inner", _join("https://[REDACTED] @/ \\\"a\\\\\\\"", "R2_C2_", "U1\\\""), _join("R2_C2_", "U1"), "https://[REDACTED]"),
        ("c2_uri_dq_inner", _join("https://[REDACTED] @/ \"a\\\"", "R2_C2_", "U2\""), _join("R2_C2_", "U2"), "https://[REDACTED]"),
        ("c2_uri_esc", _join("https://[REDACTED] @/ \\\"", "R2_C2_", "U3\\\""), _join("R2_C2_", "U3"), "https://[REDACTED]"),
        ("c2_uri_dq", _join("https://[REDACTED] @/ \"", "R2_C2_", "U4\""), _join("R2_C2_", "U4"), "https://[REDACTED]"),
        ("c2_uri_json_esc", _join('{"u":"https://[REDACTED] @/ \\"a\\\\\\"', "R2_C2_", 'U5\\""}'), _join("R2_C2_", "U5"), '{"u":"https://[REDACTED]"}'),
        ("c2_uri_json_clean", '{"url":"https://[REDACTED]@/"}', "", '{"url":"https://[REDACTED]"}'),
        ("c2_uri_json_clean_comma", '{"url":"https://[REDACTED]@/","ok":1}', "", '{"url":"https://[REDACTED]","ok":1}'),
        ("c2_uri_closing_dq_ok", 'url="https://[REDACTED] @/" ok', "", 'url="https://[REDACTED]" ok'),
        ("c2_esc_red_spaced", _join("tok", "en=\\\"[REDACTED]\\\" ", "R2_C2_", "E1 ok"), _join("R2_C2_", "E1"), 'token=\\"[REDACTED]\\" ok'),
        ("c2_esc_red_unspaced", _join("tok", "en=\\\"[REDACTED]\\\"", "R2_C2_", "E2"), _join("R2_C2_", "E2"), 'token=\\"[REDACTED]\\"'),
        ("c2_dq_red_unspaced", _join("tok", 'en="[REDACTED]"', "R2_C2_", "E3"), _join("R2_C2_", "E3"), 'token="[REDACTED]"'),
        ("c2_sq_red_unspaced", _join("tok", "en='[REDACTED]'", "R2_C2_", "E4"), _join("R2_C2_", "E4"), "token='[REDACTED]'"),
        ("c2_dq_red_unspaced_ok", _join("tok", 'en="[REDACTED]"', "ok"), "", 'token="[REDACTED]"ok'),
        ("c2_dq_red_unspaced_retry", _join("tok", 'en="[REDACTED]"', "retry"), "", 'token="[REDACTED]"retry'),
        ("c2_json_red_brace_sec", _join('{"tok', 'en":"[REDACTED]"} ', "R2_C2_", "J1"), _join("R2_C2_", "J1"), '{"token":"[REDACTED]"}'),
        ("c2_json_esc_red_brace_sec", _join('{\\"tok', 'en\\":\\"[REDACTED]\\"} ', "R2_C2_", "J2"), _join("R2_C2_", "J2"), '{\\"token\\":\\"[REDACTED]\\"}'),
        ("c2_json_red_brace_ok", '{"token":"[REDACTED]"} ok', "", '{"token":"[REDACTED]"} ok'),
        ("c2_json_red_brace_retry", '{"token":"[REDACTED]"} retry', "", '{"token":"[REDACTED]"} retry'),
        ("c2_json_val_brace_sec", _join('{"tok', 'en":"', "R2_C2_", 'J3"} ', "R2_C2_", "J4"), _join("R2_C2_", "J4"), '{"token":"[REDACTED]"}'),
        ("c2_json_val_brace_retry", _join('{"tok', 'en":"', "R2_C2_", 'J5"} retry'), _join("R2_C2_", "J5"), '{"token":"[REDACTED]"} retry'),
    ]
    for name, raw, forbidden, expected in c2_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)
    c2_ml = _join("https://[REDACTED] @/ \"", "R2_C2_", "ML1\nX-Ok: 1\"")
    assert_idemp("c2_uri_dq_ml", c2_ml, forbidden=_join("R2_C2_", "ML1"), must_contain="X-Ok: 1")

    # C3: Port bounds 1..65535 (no leading zero) and secret-stemmed single-label host rejection.
    for good_port in ("1", "80", "443", "8080", "65535"):
        assert mod._is_valid_port(good_port) is True
    for bad_port in ("", "0", "080", "00080", "65536", "99999", "123456", "²", "-1"):
        assert mod._is_valid_port(bad_port) is False
    for bad_host in (
        "https://[REDACTED]@example.com:99999/v1",
        "https://[REDACTED]@[::1]:99999/v1",
        "https://[REDACTED]@svc:99999/v1",
        "https://[REDACTED]@svc:0/v1",
        "https://[REDACTED]@127.0.0.1:0808/v1",
        "https://[REDACTED]@token99/v1",
        "https://[REDACTED]@mykey123/v1",
        "https://[REDACTED]@secret-a123/v1",
        "https://[REDACTED]@auth01/v1",
        "https://[REDACTED]@pwd1/v1",
    ):
        assert_idemp("c3_bad_host", bad_host, expected="https://[REDACTED]/v1")
    for good_host in (
        "https://[REDACTED]@db01/v1",
        "https://[REDACTED]@web001/v1",
        "https://[REDACTED]@svc:8080/v1",
        "https://[REDACTED]@[::1]:8080/v1",
    ):
        assert_idemp("c3_good_host", good_host, expected=good_host)

    # C4: 4-point linear scaling ladder (25k, 50k, 100k, 200k chars) for raw @ spans.
    def med(payload: str) -> float:
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            san(payload)
            samples.append(time.perf_counter() - t0)
        return statistics.median(samples)

    c4_sizes = (25_000, 50_000, 100_000, 200_000)
    for lbl, prefix, unit in (
        ("c4_red_a_at", "[REDACTED]", " a@"),
        ("c4_eq_red_at", "=[REDACTED]", " [REDACTED]@"),
    ):
        t0, t1, t2, t3 = (med(prefix + unit * ((sz - len(prefix)) // len(unit))) for sz in c4_sizes)
        ratio_8x = t3 / max(t0, 1e-6)
        assert ratio_8x < 12.0, f"{lbl} non-linear 8x ratio: {ratio_8x:.2f}x ({t0:.4f}s, {t1:.4f}s, {t2:.4f}s, {t3:.4f}s)"
        assert t3 < 1.5, f"{lbl} 200k too slow: {t3:.4f}s"

    # I1: Multiline unclosed quotes in _JSON_ESC_KV_RE and _CLI_FLAG_RE must not cross newlines.
    i1_cases = [
        (_join('{"tok', 'en":"', "R2_I1_", '1\nX-Ok: 1\n"pass', 'word":"', "R2_I1_", '2"'), _join("R2_I1_", "1"), 'X-Ok: 1 "password":"[REDACTED]"'),
        (_join('{\\"tok', 'en\\":\\"', "R2_I1_", '3\nX-Ok: 1\n\\"pass', 'word\\":\\"', "R2_I1_", '4\\"'), _join("R2_I1_", "3"), 'X-Ok: 1 \\"password\\":\\"[REDACTED]\\"'),
        (_join("tool --tok", 'en "', "R2_I1_", '5\nX-Ok: 1\n--pass', 'word "', "R2_I1_", '6"'), _join("R2_I1_", "5"), 'X-Ok: 1 --password "[REDACTED]"'),
        (_join("tool --tok", "en '", "R2_I1_", "7\nX-Ok: 1"), _join("R2_I1_", "7"), "X-Ok: 1"),
    ]
    for raw, forbidden, must_contain in i1_cases:
        assert_idemp("i1_ml", raw, forbidden=forbidden, must_contain=must_contain)
    assert_idemp("i1_esc_inner_quote", _join('{\\"tok', 'en\\":\\"a\\\\\\"', "R2_I1_", '8\\"}\nX-Ok: 1'), forbidden=_join("R2_I1_", "8"), must_contain="X-Ok: 1")
    assert_idemp("i1_bare_json_q", '{"token":"', expected='{"token":"')
    assert_idemp("i1_bare_cli_q", 'tool --token "', expected='tool --token "')

    # I2: Percent-encoded OVH short key separators.
    for idx, fmt in enumerate((
        "ovh%5Fck%3D",
        "ovh%255Fck%253D",
        "ovh%2Dak%3D",
        "ovh%5Fcons%5Fkey%3D",
        "ovh%5fas%3d",
        "ovh%252Das%253D",
        "ovh%5Fapp%5Fkey%3D",
        "ovh%5Fck%3A%20",
    )):
        sec = _join("R2_I2_OVH", f"{idx}")
        assert_idemp(f"i2_ovh_{idx}", fmt + sec, forbidden=sec)

    # I3: token=<S1> <S2> redacts both in Pass 1 while stopwords/non-secrets stay.
    i3_cases = [
        ("i3_eq_two_secs", _join("tok", "en=", "R2_I3_", "S1 ", "R2_I3_", "S2"), "token=[REDACTED]"),
        ("i3_eq_sec_retry", _join("tok", "en=", "R2_I3_", "S1 retry"), "token=[REDACTED] retry"),
        ("i3_eq_sec_red_ok", _join("tok", "en=", "R2_I3_", "S1 [REDACTED] ok"), "token=[REDACTED] ok"),
        ("i3_eq_sec_ok", _join("tok", "en=", "R2_I3_", "S1 ok"), "token=[REDACTED] ok"),
    ]
    for name, raw, expected in i3_cases:
        assert_idemp(name, raw, expected=expected)

    # I4: Basic [REDACTED] <S> and pre-ANSI-strip [REDACTED]+ANSI+<S>.
    i4_cases = [
        ("i4_basic_red_sec", _join("Basic [REDACTED] ", "R2_I4_", "B1"), _join("R2_I4_", "B1"), "Basic [REDACTED]"),
        ("i4_basic_red_ok", "Basic [REDACTED] ok", "", "Basic [REDACTED] ok"),
        ("i4_basic_pct_red_sec", _join("Basic%20[REDACTED]%20", "R2_I4_", "B2"), _join("R2_I4_", "B2"), "Basic%20[REDACTED]"),
        ("i4_basic_two_secs", _join("Basic ", "YWxpY2", "U6c2Vj", " ", "R2_I4_", "B3"), _join("R2_I4_", "B3"), "Basic [REDACTED]"),
        ("i4_tok_pct_basic_red", _join("tok", "en%3A%20Basic%20[REDACTED] ", "R2_I4_", "B4"), _join("R2_I4_", "B4"), "token%3A%20[REDACTED]"),
        ("i4_ansi_sec", _join("[REDACTED]\x1b[31m", "R2_I4_", "A1"), _join("R2_I4_", "A1"), "[REDACTED]"),
        ("i4_ansi_sec_ok", _join("[REDACTED]\x1b[31m", "R2_I4_", "A2\x1b[0m ok"), _join("R2_I4_", "A2"), "[REDACTED] ok"),
        ("i4_ansi_split_sec", _join("[REDACTED]\x1b[31mAb\x1b[0mCd", "1234"), "Cd1234", "[REDACTED]"),
        ("i4_ansi_myk", _join("[REDACTED]\x1b[31m", "MYK", "12AB"), _join("MYK", "12AB"), "[REDACTED]"),
        ("i4_ansi_dash_sec", _join("[REDACTED]\x1b[31m", "-s3cr3t", "Tok99"), _join("-s3cr3t", "Tok99"), "[REDACTED]"),
        ("i4_ansi_flag", "[REDACTED]\x1b[31m--verbose", "", "[REDACTED]--verbose"),
        ("i4_ansi_retry", "[REDACTED]\x1b[0mretry", "", "[REDACTED]retry"),
        ("i4_ansi_ok", "[REDACTED]\x1b[0mok", "", "[REDACTED]ok"),
        ("i4_ansi_hdr", "[REDACTED]\x1b[0mX-Ok: 1", "", "[REDACTED]X-Ok: 1"),
        ("i4_ansi_osc_sec", _join("[REDACTED]\x1b]0;spoof\x07", "R2_I4_", "A3"), _join("R2_I4_", "A3"), "[REDACTED]"),
        ("i4_ansi_tok_eq", _join("tok", "en=[REDACTED]\x1b[31m", "R2_I4_", "A4\x1b[0m ok"), _join("R2_I4_", "A4"), "token=[REDACTED] ok"),
    ]
    for name, raw, forbidden, expected in i4_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)


def test_sanitize_diagnostic_round3_remediation():
    mod = _load_template()
    san = mod.sanitize_diagnostic

    def assert_idemp(
        name: str,
        raw: str,
        *,
        expected: str | None = None,
        forbidden: str = "",
        must_contain: str = "",
    ) -> None:
        for kw in ({}, {"max_len": None}):
            p1 = san(raw, **kw)
            p2 = san(p1, **kw)
            p3 = san(p2, **kw)
            if expected is not None:
                assert p1 == expected, f"{name} ({kw}): {raw!r} -> {p1!r} != {expected!r}"
            if forbidden:
                assert forbidden not in p1, f"{name} ({kw}): leaked {forbidden!r} in {p1!r}"
            if must_contain:
                assert must_contain in p1, f"{name} ({kw}): missing {must_contain!r} in {p1!r}"
            assert p1 == p2 == p3, f"{name} ({kw}): non-idempotent {p1!r} -> {p2!r} -> {p3!r}"

    # C1: Valid escaped newline sequences (\n, \\n, \\\n) inside quoted values + raw CR/LF stops.
    c1_sec = _join("S3cr3", "t1")
    c1_cases = [
        ("c1_json_esc_bs1_n", _join('{\\"tok', 'en\\":\\"a\\n', c1_sec, '\\"}'), c1_sec, '{\\"token\\":\\"[REDACTED]\\"}'),
        ("c1_json_esc_bs2_n", _join('{\\"tok', 'en\\":\\"a\\\\n', c1_sec, '\\"}'), c1_sec, '{\\"token\\":\\"[REDACTED]\\"}'),
        ("c1_json_esc_bs3_n", _join('{\\"tok', 'en\\":\\"a\\\\\\n', c1_sec, '\\"}'), c1_sec, '{\\"token\\":\\"[REDACTED]\\"}'),
        ("c1_eq_esc_bs1_n", _join("tok", 'en=\\"a\\n', c1_sec, '\\"'), c1_sec, 'token=\\"[REDACTED]\\"'),
        ("c1_eq_esc_bs2_n", _join("tok", 'en=\\"a\\\\n', c1_sec, '\\"'), c1_sec, 'token=\\"[REDACTED]\\"'),
    ]
    for name, raw, forbidden, expected in c1_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)
    assert_idemp("c1_json_raw_lf", _join('{\\"tok', 'en\\":\\"a', c1_sec, "\nX-Ok: 1"), forbidden=c1_sec, must_contain="X-Ok: 1")
    assert_idemp("c1_eq_raw_cr", _join("tok", 'en=\\"a', c1_sec, "\rX-Ok: 1"), forbidden=c1_sec, must_contain="X-Ok: 1")

    # C2: Even-backslash quote parity, consecutive quoted @/ spans, quoted smuggled tails, eq guard, unspaced brace tail.
    c2_q2 = _join("S3cr3", "tQ2")
    c2_j7 = _join("S3cr3", "tJ7")
    c2_e7 = _join("S3cr3", "tE7")
    c2_cases = [
        ("c2_even_bs_raw", _join('[REDACTED] @/ \\"a\\\\"', c2_q2, '\\"'), c2_q2, "[REDACTED]"),
        ("c2_even_bs_json", _join('{\\"tok', 'en\\":\\"a\\\\"', c2_j7, '\\"}'), c2_j7, '{\\"token\\":\\"[REDACTED]\\"}'),
        ("c2_even_bs_eq", _join("tok", 'en=\\"a\\\\"', c2_e7, '\\"'), c2_e7, 'token=\\"[REDACTED]\\"'),
        ("c2_slash_consec_esc_sp", _join('[REDACTED] @/ \\"a\\" \\"', "R3_C2_", 'Q1\\"'), _join("R3_C2_", "Q1"), "[REDACTED]"),
        ("c2_slash_consec_dq_sp", _join('[REDACTED] @/ "a" "', "R3_C2_", 'Q2"'), _join("R3_C2_", "Q2"), "[REDACTED]"),
        ("c2_slash_consec_esc_unsp", _join('[REDACTED] @/ \\"a\\"\\"', "R3_C2_", 'Q3\\"'), _join("R3_C2_", "Q3"), "[REDACTED]"),
        ("c2_slash_consec_dq_unsp", _join('[REDACTED] @/ "a""', "R3_C2_", 'Q4"'), _join("R3_C2_", "Q4"), "[REDACTED]"),
        ("c2_slash_consec_stop_ok", _join('https://[REDACTED] @/ "a" "', "R3_C2_", 'Q5" "ok"'), _join("R3_C2_", "Q5"), 'https://[REDACTED] "ok"'),
        ("c2_slash_consec_stop_eq", 'https://[REDACTED] @/ "a" "foo=bar"', "", 'https://[REDACTED] "foo=bar"'),
        ("c2_slash_consec_stop_unsp_ok", 'https://[REDACTED] @/ "a""ok"', "", 'https://[REDACTED]"ok"'),
        ("c2_slash_consec_stop_hdr", 'https://[REDACTED] @/ "a" "X-Ok: 1"', "", 'https://[REDACTED] "X-Ok: 1"'),
        ("c2_slash_consec_stop_flag", 'https://[REDACTED] @/ "a" "--flag"', "", 'https://[REDACTED] "--flag"'),
        ("c2_tail_dq", _join("tok", 'en="[REDACTED]" "', "R3_C2_", 'T1"'), _join("R3_C2_", "T1"), 'token="[REDACTED]"'),
        ("c2_tail_esc", _join("tok", 'en=\\"[REDACTED]\\" \\"', "R3_C2_", 'T2\\"'), _join("R3_C2_", "T2"), 'token=\\"[REDACTED]\\"'),
        ("c2_tail_colon_ok", _join("tok", 'en: [REDACTED] "', "R3_C2_", 'T3" ok'), _join("R3_C2_", "T3"), "token: [REDACTED] ok"),
        ("c2_tail_cli", _join("tool --tok", 'en "[REDACTED]" "', "R3_C2_", 'T4"'), _join("R3_C2_", "T4"), 'tool --token "[REDACTED]"'),
        ("c2_tail_dq_unsp_pair", _join("tok", 'en="[REDACTED]" "', "R3_C2_", 'T5""', "R3_C2_", 'T6"'), _join("R3_C2_", "T6"), 'token="[REDACTED]"'),
        ("c2_tail_dq_stop_ok", 'token="[REDACTED]" "ok"', "", 'token="[REDACTED]" "ok"'),
        ("c2_tail_dq_stop_eq", 'token="[REDACTED]" "foo=bar"', "", 'token="[REDACTED]" "foo=bar"'),
        ("c2_tail_json_key_kept", _join('{"tok', 'en":"[REDACTED]"} "', "R3_C2_", 'mysecret": "ok"'), "", _join('{"tok', 'en":"[REDACTED]"} "', "R3_C2_", 'mysecret": "ok"')),
        ("c2_guard_pw_dq", _join("tok", "en=[REDACTED] [REDACTED] pass", 'word="', "R3_C2_", 'P1"'), _join("R3_C2_", "P1"), 'token=[REDACTED] password="[REDACTED]"'),
        ("c2_guard_tok_esc", _join("tok", "en=[REDACTED] [REDACTED] tok", 'en=\\"', "R3_C2_", 'P2\\"'), _join("R3_C2_", "P2"), 'token=[REDACTED] token=\\"[REDACTED]\\"'),
        ("c2_guard_pw_esc", _join("tok", "en=[REDACTED] [REDACTED] pass", 'word=\\"', "R3_C2_", 'P2\\"'), _join("R3_C2_", "P2"), 'token=[REDACTED] password=\\"[REDACTED]\\"'),
        ("c2_guard_pw_pct_eq", _join("tok", "en=[REDACTED] [REDACTED] pass", 'word%3D"', "R3_C2_", 'P3"'), _join("R3_C2_", "P3"), 'token=[REDACTED] password%3D"[REDACTED]"'),
        ("c2_guard_pw_dbl_pct_eq", _join("tok", "en=[REDACTED] [REDACTED] pass", 'word%253D"', "R3_C2_", 'P4"'), _join("R3_C2_", "P4"), 'token=[REDACTED] password%253D"[REDACTED]"'),
        ("c2_guard_pw_sp_red", _join("tok", "en=[REDACTED] [REDACTED] pass", "word= [REDACTED]"), "", "token=[REDACTED] password= [REDACTED]"),
        ("c2_brace_unsp_red", _join('{"tok', 'en":"[REDACTED]"}', "R3_C2_", "B1"), _join("R3_C2_", "B1"), '{"token":"[REDACTED]"}'),
        ("c2_brace_unsp_esc_red", _join('{\\"tok', 'en\\":\\"[REDACTED]\\"}', "R3_C2_", "B2"), _join("R3_C2_", "B2"), '{\\"token\\":\\"[REDACTED]\\"}'),
        ("c2_brace_unsp_ok", '{"token":"[REDACTED]"}ok', "", '{"token":"[REDACTED]"}ok'),
        ("c2_brace_unsp_retry", '{"token":"[REDACTED]"}retry', "", '{"token":"[REDACTED]"}retry'),
        ("c2_brace_unsp_val", _join('{"tok', 'en":"', "R3_C2_", 'B3"}', "R3_C2_", "B4"), _join("R3_C2_", "B4"), '{"token":"[REDACTED]"}'),
    ]
    for name, raw, forbidden, expected in c2_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)

    # I1: Digest%20[REDACTED] / "Digest [REDACTED]" Pass-1/2/3 idempotency across all 4 handlers.
    i1_cases = [
        ("i1_eq_digest_pct", _join("tok", "en=Digest%20[REDACTED] ", "R3_I1_", "D1"), _join("R3_I1_", "D1"), "token=[REDACTED]"),
        ("i1_colon_digest_pct", _join("tok", "en: Digest%20[REDACTED] ", "R3_I1_", "D2"), _join("R3_I1_", "D2"), "token: [REDACTED]"),
        ("i1_prose_digest_pct", _join("pass", "word is Digest%20[REDACTED] ", "R3_I1_", "D3"), _join("R3_I1_", "D3"), "password is [REDACTED]"),
        ("i1_cli_digest_pct", _join("tool --tok", "en Digest%20[REDACTED] ", "R3_I1_", "D4"), _join("R3_I1_", "D4"), "tool --token [REDACTED]"),
        ("i1_eq_digest_q_sp", _join("tok", 'en="Digest [REDACTED]" ', "R3_I1_", "Q1"), _join("R3_I1_", "Q1"), 'token="[REDACTED]"'),
        ("i1_colon_digest_q_sp", _join("tok", 'en: "Digest [REDACTED]" ', "R3_I1_", "Q2"), _join("R3_I1_", "Q2"), 'token: "[REDACTED]"'),
        ("i1_prose_digest_q_sp", _join("pass", 'word is "Digest [REDACTED]" ', "R3_I1_", "Q3"), _join("R3_I1_", "Q3"), 'password is "[REDACTED]"'),
        ("i1_cli_digest_q_sp", _join("tool --tok", 'en "Digest [REDACTED]" ', "R3_I1_", "Q4"), _join("R3_I1_", "Q4"), 'tool --token "[REDACTED]"'),
        ("i1_eq_digest_sp", _join("tok", "en=Digest [REDACTED] ", "R3_I1_", "D5"), _join("R3_I1_", "D5"), "token=[REDACTED]"),
        ("i1_cli_digest_sp", _join("tool --tok", "en Digest [REDACTED] ", "R3_I1_", "D8"), _join("R3_I1_", "D8"), "tool --token [REDACTED]"),
        ("i1_eq_digest_pct_ok", _join("tok", "en=Digest%20[REDACTED] ok"), "", "token=[REDACTED] ok"),
    ]
    for name, raw, forbidden, expected in i1_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)

    # I2: Percent-encoded key%3Dval / key%253Dval stops and _looks_like_smuggled_redact_val hardening.
    i2_cases = [
        ("i2_pct_eq_stop", _join("tok", "en=[REDACTED] [REDACTED] foo%3Dbar"), "", "token=[REDACTED] foo%3Dbar"),
        ("i2_dbl_pct_eq_stop", _join("tok", "en=[REDACTED] [REDACTED] foo%253Dbar"), "", "token=[REDACTED] foo%253Dbar"),
        ("i2_b64_pct_eq_pad", _join("tok", "en=[REDACTED] AbCd", "1234%3D%3D"), _join("AbCd", "1234"), "token=[REDACTED]"),
    ]
    for name, raw, forbidden, expected in i2_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)
    for bad_tok in ("", "header:", "header:.", "header%3A", "header%253A", "header%3A,", "mysecreté"):
        assert mod._looks_like_smuggled_redact_val(bad_tok) is False, f"unexpected True for {bad_tok!r}"
    assert mod._looks_like_smuggled_redact_val("mysecret") is True

    # I3: Chained ANSI + [REDACTED] + trailing secret run stopping on Decision A boundaries.
    i3_cases = [
        ("i3_ansi_chain_sec", _join("[REDACTED]\x1b[31m[REDACTED] ", "R3_I3_", "A1"), _join("R3_I3_", "A1"), "[REDACTED]"),
        ("i3_ansi_chain_sec_ok", _join("[REDACTED]\x1b[31m[REDACTED] ", "R3_I3_", "A2 ok"), _join("R3_I3_", "A2"), "[REDACTED] ok"),
        ("i3_ansi_chain_sec_reset_ok", _join("[REDACTED]\x1b[31m[REDACTED] ", "R3_I3_", "A3\x1b[0m ok"), _join("R3_I3_", "A3"), "[REDACTED] ok"),
        ("i3_ansi_chain_ok_reset", "[REDACTED]\x1b[31m[REDACTED] ok\x1b[0m", "", "[REDACTED] ok"),
        ("i3_ansi_chain_triple", _join("[REDACTED]\x1b[31m[REDACTED] [REDACTED] ", "R3_I3_", "A4"), _join("R3_I3_", "A4"), "[REDACTED]"),
        ("i3_ansi_chain_unsp_sec", _join("[REDACTED]\x1b[31m[REDACTED]\x1b[0m", "R3_I3_", "A5"), _join("R3_I3_", "A5"), "[REDACTED]"),
        ("i3_ansi_chain_unsp_retry", "[REDACTED]\x1b[31m[REDACTED]\x1b[0mretry", "", "[REDACTED]retry"),
        ("i3_ansi_chain_flag", "[REDACTED]\x1b[31m[REDACTED] --verbose", "", "[REDACTED] --verbose"),
        ("i3_ansi_chain_pct_eq", "[REDACTED]\x1b[31m[REDACTED] foo%3Dbar", "", "[REDACTED] foo%3Dbar"),
        ("i3_ansi_chain_pw_guard", _join("[REDACTED]\x1b[31m[REDACTED] pass", 'word="', "R3_I3_", 'A6"'), _join("R3_I3_", "A6"), '[REDACTED] password="[REDACTED]"'),
    ]
    for name, raw, forbidden, expected in i3_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)


def test_sanitize_diagnostic_round4_remediation():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic

    def assert_idemp(
        name: str,
        raw: str,
        *,
        expected: str | None = None,
        forbidden: str = "",
        must_contain: str = "",
    ) -> None:
        for kw in ({}, {"max_len": None}):
            p1 = san(raw, **kw)
            p2 = san(p1, **kw)
            p3 = san(p2, **kw)
            if expected is not None:
                assert p1 == expected, f"{name} ({kw}): {raw!r} -> {p1!r} != {expected!r}"
            if forbidden:
                assert forbidden not in p1, f"{name} ({kw}): leaked {forbidden!r} in {p1!r}"
            if must_contain:
                assert must_contain in p1, f"{name} ({kw}): missing {must_contain!r} in {p1!r}"
            assert p1 == p2 == p3, f"{name} ({kw}): non-idempotent {p1!r} -> {p2!r} -> {p3!r}"

    # .islower() hardening in _is_cli_flag_token.
    for good_flag in ("-a", "-my_flag", "-foo-bar", "--verbose", "--X1"):
        assert mod._is_cli_flag_token(good_flag) is True, f"expected True for {good_flag!r}"
    for bad_flag in ("-s3cr3t", "-a1b2", "-k9x", "-123", "-aé", "-", "-__"):
        assert mod._is_cli_flag_token(bad_flag) is False, f"expected False for {bad_flag!r}"

    # C1: \u003d and \x3d escaped equals must stop smuggled tail consumption across all 4 handlers + _match_red_no_at.
    c1_sec = _join("X9kQ", "2mZ7")
    c1_cases = [
        ("c1_eq_tail_u003d", _join("tok", "en=[REDACTED] [REDACTED] pass", "word\\u003d", c1_sec), "token=[REDACTED] password\\u003d[REDACTED]"),
        ("c1_eq_tail_x3d", _join("tok", "en=[REDACTED] [REDACTED] pass", "word\\x3d", c1_sec), "token=[REDACTED] password\\x3d[REDACTED]"),
        ("c1_ansi_u003d", _join("[REDACTED]\x1b[31m[REDACTED] pass", "word\\u003d", c1_sec), "[REDACTED] password\\u003d[REDACTED]"),
        ("c1_ansi_x3d", _join("[REDACTED]\x1b[31m[REDACTED] pass", "word\\x3d", c1_sec), "[REDACTED] password\\x3d[REDACTED]"),
        ("c1_dbl_slash_u003d", _join("tok", "en=[REDACTED] // pass", "word\\u003d", c1_sec), "token=[REDACTED] // password\\u003d[REDACTED]"),
        ("c1_dbl_slash_x3d", _join("tok", "en=[REDACTED] // pass", "word\\x3d", c1_sec), "token=[REDACTED] // password\\x3d[REDACTED]"),
        ("c1_uri_at_slash_u003d", _join("https://[REDACTED] @/ pass", "word\\u003d", c1_sec), "https://[REDACTED] password\\u003d[REDACTED]"),
        ("c1_uri_at_slash_x3d", _join("https://[REDACTED] @/ pass", "word\\x3d", c1_sec), "https://[REDACTED] password\\x3d[REDACTED]"),
    ]
    for name, raw, expected in c1_cases:
        assert_idemp(name, raw, expected=expected, forbidden=c1_sec)

    # I1: Decision A %3a/%253a header-colon preservation across all 5 call sites.
    i1_cases = [
        ("i1_eq_tail_pct3a", _join("tok", "en=[REDACTED] [REDACTED] X-Ok%3A 1"), "token=[REDACTED] X-Ok%3A 1"),
        ("i1_eq_tail_pct253a", _join("tok", "en=[REDACTED] [REDACTED] X-Ok%253A 1"), "token=[REDACTED] X-Ok%253A 1"),
        ("i1_ansi_pct3a", "[REDACTED]\x1b[31m[REDACTED] X-Ok%3A 1", "[REDACTED] X-Ok%3A 1"),
        ("i1_ansi_pct253a", "[REDACTED]\x1b[31m[REDACTED] X-Ok%253A 1", "[REDACTED] X-Ok%253A 1"),
        ("i1_dbl_slash_pct3a", _join("tok", "en=[REDACTED] // X-Ok%3A 1"), "token=[REDACTED] // X-Ok%3A 1"),
        ("i1_dbl_slash_pct253a", _join("tok", "en=[REDACTED] // X-Ok%253A 1"), "token=[REDACTED] // X-Ok%253A 1"),
        ("i1_eq_tail_hdr_punct", _join("tok", "en=[REDACTED] [REDACTED] header%3A."), "token=[REDACTED] header%3A."),
    ]
    for name, raw, expected in i1_cases:
        assert_idemp(name, raw, expected=expected)
    assert mod._is_quoted_stop_content("X-Ok%3A") is True
    assert mod._is_quoted_stop_content("X-Ok%253A;") is True

    # I2(a): Multiline closed-quote KV values + double-encoded 5-backslash close + unclosed scaling (10k/40k).
    ml_sec = _join("S3cr3", "t1")
    i2a_cases = [
        ("i2a_json_dq_ml", _join('{"tok', 'en":"a\n', ml_sec, '"}'), '{"token":"[REDACTED]"}'),
        ("i2a_json_esc_ml", _join('{\\"tok', 'en\\":\\"a\n', ml_sec, '\\"}'), '{\\"token\\":\\"[REDACTED]\\"}'),
        ("i2a_eq_esc_ml", _join("tok", 'en=\\"a\n', ml_sec, '\\"'), 'token=\\"[REDACTED]\\"'),
        ("i2a_eq_dq_ml", _join("tok", 'en="a\n', ml_sec, '"'), 'token="[REDACTED]"'),
        ("i2a_json_esc_5bs", _join('{\\"tok', 'en\\":\\"a\\\\\\\\\\", \\"next\\":\\"hello\\"}'), '{\\"token\\":\\"[REDACTED]\\", \\"next\\":\\"hello\\"}'),
        ("i2a_eq_uncl_ml_sec", _join("tok", 'en="a\n', ml_sec), 'token="[REDACTED]"'),
        ("i2a_eq_uncl_ml_hdr", _join("tok", 'en="a\nX-Ok: 1'), 'token="[REDACTED]" X-Ok: 1'),
    ]
    for name, raw, expected in i2a_cases:
        assert_idemp(name, raw, expected=expected, forbidden=ml_sec)

    def med(sample: str) -> float:
        times: list[float] = []
        for _ in range(5):
            t0 = time.perf_counter()
            san(sample)
            times.append(time.perf_counter() - t0)
        return statistics.median(times)

    for lbl, s10, s40 in (
        ("i2a_scale_eq_uncl", _join("tok", 'en="a\n') + "x" * 10_000, _join("tok", 'en="a\n') + "x" * 40_000),
        ("i2a_scale_json_uncl", _join('{"tok', 'en":"a\n') * 10_000, _join('{"tok', 'en":"a\n') * 40_000),
        ("i2a_scale_json_esc_uncl", (_join('{\\"tok', 'en\\":\\"a') + "\n") * 10_000, (_join('{\\"tok', 'en\\":\\"a') + "\n") * 40_000),
    ):
        t10 = med(s10)
        t40 = med(s40)
        ratio = t40 / max(t10, 1e-6)
        assert ratio < 8.0, f"{lbl} non-linear 4x ratio: {ratio:.2f}x ({t10:.4f}s -> {t40:.4f}s)"

    # I2(b): Unclosed non-secret quote before newline at @/ must stay idempotent.
    assert_idemp("i2b_nl_sec", _join("https://[REDACTED]@/ \"a\n", c1_sec), expected=_join('https://[REDACTED] "a ', c1_sec))
    assert_idemp("i2b_nl_hello", 'https://[REDACTED]@/ "a\nhello', expected='https://[REDACTED] "a hello')

    # I3: URL preservation and unspaced consecutive-quote stop checks after @/.
    i3_cases = [
        ("i3_url_sp", '[REDACTED] @/ "a" "https://example.com"', '[REDACTED] "https://example.com"'),
        ("i3_url_unsp", '[REDACTED] @/ "a""https://example.com"', '[REDACTED]"https://example.com"'),
        ("i3_url_esc_unsp", '[REDACTED] @/ "a"\\"https://example.com\\"', '[REDACTED]\\"https://example.com\\"'),
        ("i3_unsp_eq", '[REDACTED] @/ "a""foo=bar"', '[REDACTED]"foo=bar"'),
        ("i3_unsp_flag", '[REDACTED] @/ "a""--verbose"', '[REDACTED]"--verbose"'),
        ("i3_unsp_hdr", '[REDACTED] @/ "a""X-Ok: 1"', '[REDACTED]"X-Ok: 1"'),
    ]
    for name, raw, expected in i3_cases:
        assert_idemp(name, raw, expected=expected)


def test_sanitize_diagnostic_round5_remediation():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic

    def assert_idemp(
        name: str,
        raw: str,
        *,
        expected: str | None = None,
        forbidden: str = "",
    ) -> None:
        for kw in ({}, {"max_len": None}):
            p1 = san(raw, **kw)
            p2 = san(p1, **kw)
            p3 = san(p2, **kw)
            if expected is not None:
                assert p1 == expected, f"{name} ({kw}): {raw!r} -> {p1!r} != {expected!r}"
            if forbidden:
                assert forbidden not in p1, f"{name} ({kw}): leaked {forbidden!r} in {p1!r}"
            assert "]]" not in p1, f"{name} ({kw}): stray ']' in {p1!r}"
            assert p1 == p2 == p3, f"{name} ({kw}): non-idempotent {p1!r} -> {p2!r} -> {p3!r}"

    # C1: KV prefixes, [REDACTED], and percent-encoded quotes after =/%3d/%253d stop URI/tail matchers cleanly.
    c1_sec = _join("X9kQ", "2mZ7")
    c1_cases: list[tuple[str, str, str | None]] = [
        ("c1_sl_eq_dq", _join("https://[REDACTED] @/ pass", 'word="', c1_sec, '"'), 'https://[REDACTED] password="[REDACTED]"'),
        ("c1_sl_eq_sq", _join("https://[REDACTED] @/ pass", "word='", c1_sec, "'"), "https://[REDACTED] password='[REDACTED]'"),
        ("c1_sl_eq_edq", _join("https://[REDACTED] @/ pass", 'word=\\"', c1_sec, '\\"'), None),
        ("c1_sl_eq_red", _join("https://[REDACTED] @/ pass", "word=[REDACTED]"), "https://[REDACTED] password=[REDACTED]"),
        ("c1_sl_unsp_eq_red", _join("https://[REDACTED]@/pass", "word=[REDACTED]"), "https://[REDACTED]password=[REDACTED]"),
        ("c1_sl_unsp_eq_dq", _join("https://[REDACTED]@/pass", 'word="', c1_sec, '"'), 'https://[REDACTED]password="[REDACTED]"'),
        ("c1_sl_pct_dq", _join("https://[REDACTED] @/ pass", "word%3d%22", c1_sec, "%22"), "https://[REDACTED] password%3d[REDACTED]"),
        ("c1_sl_pct_sq", _join("https://[REDACTED] @/ pass", "word%3d%27", c1_sec, "%27"), "https://[REDACTED] password%3d[REDACTED]"),
        ("c1_sl_dblpct_dq", _join("https://[REDACTED] @/ pass", "word%253d%2522", c1_sec, "%2522"), "https://[REDACTED] password%253d[REDACTED]"),
        ("c1_sl_dblpct_sq", _join("https://[REDACTED] @/ pass", "word%253d%2527", c1_sec, "%2527"), "https://[REDACTED] password%253d[REDACTED]"),
        ("c1_sl_pct_red", _join("https://[REDACTED] @/ pass", "word%3d[REDACTED]"), "https://[REDACTED] password%3d[REDACTED]"),
        ("c1_sl_dblpct_red", _join("https://[REDACTED] @/ pass", "word%253d[REDACTED]"), "https://[REDACTED] password%253d[REDACTED]"),
        ("c1_sl_unsp_u003d", _join("https://[REDACTED]@/pass", "word\\u003d", c1_sec), "https://[REDACTED]password\\u003d[REDACTED]"),
        ("c1_sl_unsp_x3d", _join("https://[REDACTED]@/pass", "word\\x3d", c1_sec), "https://[REDACTED]password\\x3d[REDACTED]"),
        ("c1_sl_foo_red", "https://[REDACTED] @/ foo=[REDACTED]", "https://[REDACTED] foo=[REDACTED]"),
        ("c1_sl_unsp_foo_red", "https://[REDACTED]@/foo=[REDACTED]", "https://[REDACTED]foo=[REDACTED]"),
        ("c1_at_u003d", _join("https://[REDACTED]@pass", "word\\u003d", c1_sec), "https://[REDACTED]@password\\u003d[REDACTED]"),
        ("c1_at_x3d", _join("https://[REDACTED]@pass", "word\\x3d", c1_sec), "https://[REDACTED]@password\\x3d[REDACTED]"),
        ("c1_at_eq_dq", _join("https://[REDACTED]@pass", 'word="', c1_sec, '"'), 'https://[REDACTED]@password="[REDACTED]"'),
        ("c1_at_eq_sq", _join("https://[REDACTED]@pass", "word='", c1_sec, "'"), "https://[REDACTED]@password='[REDACTED]'"),
        ("c1_at_eq_red", _join("https://[REDACTED]@pass", "word=[REDACTED]"), "https://[REDACTED]@password=[REDACTED]"),
        ("c1_at_pct_dq", _join("https://[REDACTED]@pass", "word%3d%22", c1_sec, "%22"), "https://[REDACTED]@password%3d[REDACTED]"),
        ("c1_at_dblpct_dq", _join("https://[REDACTED]@pass", "word%253d%2522", c1_sec, "%2522"), "https://[REDACTED]@password%253d[REDACTED]"),
        ("c1_at_pct_red", _join("https://[REDACTED]@pass", "word%3d[REDACTED]"), "https://[REDACTED]@password%3d[REDACTED]"),
        ("c1_at_foo_red", "https://[REDACTED]@foo=[REDACTED]", "https://[REDACTED]@foo=[REDACTED]"),
        ("c1_no_at_eq_dq", _join("https://[REDACTED] pass", 'word="', c1_sec, '"'), 'https://[REDACTED] password="[REDACTED]"'),
        ("c1_no_at_pct_dq", _join("https://[REDACTED] pass", "word%3d%22", c1_sec, "%22"), "https://[REDACTED] password%3d[REDACTED]"),
        ("c1_no_at_pct_red", _join("https://[REDACTED] pass", "word%3d[REDACTED]"), "https://[REDACTED] password%3d[REDACTED]"),
        ("c1_no_at_colon_dq", _join("https://[REDACTED]:pass", 'word="', c1_sec, '"'), 'https://[REDACTED]:password="[REDACTED]"'),
        ("c1_eq_tail_pct_dq", _join("tok", "en=[REDACTED] [REDACTED] pass", "word%3d%22", c1_sec, "%22"), "token=[REDACTED] password%3d[REDACTED]"),
        ("c1_eq_tail_red", _join("tok", "en=[REDACTED] [REDACTED] pass", "word=[REDACTED]"), "token=[REDACTED] password=[REDACTED]"),
        ("c1_ansi_pct_dq", _join("[REDACTED]\x1b[31m[REDACTED] pass", "word%3d%22", c1_sec, "%22"), "[REDACTED] password%3d[REDACTED]"),
        ("c1_dbl_sl_red", _join("tok", "en=[REDACTED] // pass", "word=[REDACTED]"), "token=[REDACTED] // password=[REDACTED]"),
    ]
    for name, raw, expected in c1_cases:
        assert_idemp(name, raw, expected=expected, forbidden=c1_sec)

    # C2: Multiline unclosed JSON-escaped KV openers regardless of leading non-whitespace characters.
    c2_sec = _join("S3cr3", "t2")
    c2_cases = [
        ("c2_brace", _join('{\\"tok', 'en\\":\\"a\n{\\"pass', 'word\\":\\"', c2_sec, '\\"}'), '{\\"token\\":\\"[REDACTED]\\" {\\"password\\":\\"[REDACTED]\\"}'),
        ("c2_indent_brace", _join('{\\"tok', 'en\\":\\"a\n  {\\"pass', 'word\\":\\"', c2_sec, '\\"}'), '{\\"token\\":\\"[REDACTED]\\"   {\\"password\\":\\"[REDACTED]\\"}'),
        ("c2_indent_array", _join('{\\"tok', 'en\\":\\"a\n  [{\\"pass', 'word\\":\\"', c2_sec, '\\"}]'), '{\\"token\\":\\"[REDACTED]\\"   [{\\"password\\":\\"[REDACTED]\\"}]'),
        ("c2_comma", _join('{\\"tok', 'en\\":\\"a\n,\\"pass', 'word\\":\\"', c2_sec, '\\"}'), '{\\"token\\":\\"[REDACTED]\\" ,\\"password\\":\\"[REDACTED]\\"}'),
        ("c2_note_prefix", _join('{\\"tok', 'en\\":\\"a\nnote: \\"pass', 'word\\":\\"', c2_sec, '\\"}'), '{\\"token\\":\\"[REDACTED]\\" note: \\"password\\":\\"[REDACTED]\\"}'),
    ]
    for name, raw, expected in c2_cases:
        assert_idemp(name, raw, expected=expected, forbidden=c2_sec)

    # C3: Multiline closed/unclosed quoted values handled by _sub_redacted_tail without stray quotes.
    c3_extra = _join("EXTRA", "SEC9")
    c3_cases = [
        ("c3_cli_closed", _join('tool --tok', 'en "a\n', c2_sec, '"'), 'tool --token "[REDACTED]"'),
        ("c3_cli_closed_sq", _join("tool --tok", "en 'a\n", c2_sec, "'"), "tool --token '[REDACTED]'"),
        ("c3_cli_closed_crlf", _join('tool --tok', 'en "a\r\n', c2_sec, '"'), 'tool --token "[REDACTED]"'),
        ("c3_prose_closed", _join('pass', 'word is "a\n', c2_sec, '"'), 'password is "[REDACTED]"'),
        ("c3_colon_closed", _join('tok', 'en: "a\n', c2_sec, '"'), 'token: "[REDACTED]"'),
        ("c3_cli_uncl_hdr", _join('tool --tok', 'en "a\nX-Ok: 1'), 'tool --token "[REDACTED]" X-Ok: 1'),
        ("c3_cli_uncl_sec", _join('tool --tok', 'en "a\n', c2_sec), 'tool --token "[REDACTED]"'),
        ("c3_cli_uncl_sec_hdr", _join('tool --tok', 'en "a\n', c2_sec, "\nX-Ok: 1"), 'tool --token "[REDACTED]" X-Ok: 1'),
        ("c3_cli_closed_tail", _join('tool --tok', 'en "a\n', c2_sec, '" ', c3_extra), 'tool --token "[REDACTED]"'),
        ("c3_cli_closed_ok", _join('tool --tok', 'en "a\n', c2_sec, '" ok'), 'tool --token "[REDACTED]" ok'),
    ]
    for name, raw, expected in c3_cases:
        assert_idemp(name, raw, expected=expected, forbidden=c2_sec)
        assert c3_extra not in san(raw), f"{name}: leaked {c3_extra!r}"

    def med(sample: str) -> float:
        times: list[float] = []
        for _ in range(5):
            t0 = time.perf_counter()
            san(sample)
            times.append(time.perf_counter() - t0)
        return statistics.median(times)

    cli_unit = _join("tool --tok", 'en "a\n')
    kv_unit = _join("tool --tok", 'en "a\n', "tok", 'en="b\n')
    for lbl, s10, s40 in (
        ("c3_scale_cli_uncl_rep", cli_unit * 10_000, cli_unit * 40_000),
        ("c3_scale_cli_uncl_pad", cli_unit + "x" * 10_000, cli_unit + "x" * 40_000),
        ("c3_scale_cli_uncl_kv_rep", kv_unit * 5_000, kv_unit * 20_000),
    ):
        t10 = med(s10)
        t40 = med(s40)
        ratio = t40 / max(t10, 1e-6)
        assert ratio < 8.0, f"{lbl} non-linear 4x ratio: {ratio:.2f}x ({t10:.4f}s -> {t40:.4f}s)"


def test_sanitize_diagnostic_round6_remediation():
    import re
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic

    def assert_idemp(
        name: str,
        raw: str,
        *,
        expected: str | None = None,
        forbidden: tuple[str, ...] = (),
    ) -> None:
        for kw in ({}, {"max_len": None}):
            p1 = san(raw, **kw)
            p2 = san(p1, **kw)
            p3 = san(p2, **kw)
            if expected is not None:
                assert p1 == expected, f"{name} ({kw}): {raw!r} -> {p1!r} != {expected!r}"
            for bad in forbidden:
                if bad:
                    assert bad not in p1, f"{name} ({kw}): leaked {bad!r} in {p1!r}"
            assert "]]" not in p1, f"{name} ({kw}): stray ']' in {p1!r}"
            assert p1 == p2 == p3, f"{name} ({kw}): non-idempotent {p1!r} -> {p2!r} -> {p3!r}"

    # C1 + I1: Spaced-before-eq/%3d/%253d/\u003d KV prefixes with key-safety guards.
    c1_sec = _join("X9kQ", "2mZ7")
    fake_tok = _join("AbCdEf", "123456")
    c1_cases: list[tuple[str, str, str, tuple[str, ...]]] = [
        ("c1_sp_uri_dq", _join("https://[REDACTED] @/ pass", 'word = "', c1_sec, '"'), 'https://[REDACTED] password = "[REDACTED]"', (c1_sec,)),
        ("c1_sp_uri_sq", _join("https://[REDACTED] @/ pass", "word = '", c1_sec, "'"), "https://[REDACTED] password = '[REDACTED]'", (c1_sec,)),
        ("c1_sp_uri_unq", _join("https://[REDACTED] @/ pass", "word = ", c1_sec), "https://[REDACTED] password = [REDACTED]", (c1_sec,)),
        ("c1_sp_uri_at", _join("https://[REDACTED]@pass", 'word = "', c1_sec, '"'), 'https://[REDACTED]@password = "[REDACTED]"', (c1_sec,)),
        ("c1_sp_raw_at", _join("[REDACTED]@pass", 'word = "', c1_sec, '"'), '[REDACTED]@password = "[REDACTED]"', (c1_sec,)),
        ("c1_sp_raw_sl", _join("[REDACTED] @/ pass", 'word = "', c1_sec, '"'), '[REDACTED] password = "[REDACTED]"', (c1_sec,)),
        ("c1_sp_eq_tail", _join("tok", "en=[REDACTED] [REDACTED] pass", 'word = "', c1_sec, '"'), 'token=[REDACTED] password = "[REDACTED]"', (c1_sec,)),
        ("c1_sp_ansi", _join("[REDACTED]\x1b[31m[REDACTED] pass", 'word = "', c1_sec, '"'), '[REDACTED] password = "[REDACTED]"', (c1_sec,)),
        ("c1_sp_dbl_sl", _join("tok", "en=[REDACTED] // pass", 'word = "', c1_sec, '"'), 'token=[REDACTED] // password = "[REDACTED]"', (c1_sec,)),
        ("c1_sp_uri_red", _join("https://[REDACTED] @/ pass", "word = [REDACTED]"), "https://[REDACTED] password = [REDACTED]", (c1_sec,)),
        ("c1_sp_pct20_pct3d", _join("https://[REDACTED] @/ pass", "word%20%3d%20%22", c1_sec, "%22"), "https://[REDACTED] password%20%3d%20[REDACTED]", (c1_sec,)),
        ("c1_sp_ws_pct3d", _join("https://[REDACTED] @/ pass", "word %3d %22", c1_sec, "%22"), "https://[REDACTED] password %3d [REDACTED]", (c1_sec,)),
        ("c1_sp_ws_pct3d_unq", _join("https://[REDACTED] @/ pass", "word %3d ", c1_sec), "https://[REDACTED] password %3d [REDACTED]", (c1_sec,)),
        ("c1_sp_ws_pct3d_red", _join("https://[REDACTED] @/ pass", "word %3d [REDACTED]"), "https://[REDACTED] password %3d [REDACTED]", (c1_sec,)),
        ("c1_sp_dblpct_dq", _join("https://[REDACTED] @/ pass", "word %253d %2522", c1_sec, "%2522"), "https://[REDACTED] password %253d [REDACTED]", (c1_sec,)),
        ("c1_sp_lead_slash", _join("https://[REDACTED] @/ /pass", 'word = "', c1_sec, '"'), 'https://[REDACTED] /password = "[REDACTED]"', (c1_sec,)),
        ("c1_sp_u003d", _join("https://[REDACTED] @/ pass", 'word \\u003d "', c1_sec, '"'), 'https://[REDACTED] password \\u003d "[REDACTED]"', (c1_sec,)),
        ("c1_sp_nonkey_dq", _join("[REDACTED] @/ ", fake_tok, ' = "foo"'), '[REDACTED] = "foo"', (fake_tok,)),
        ("c1_sp_nonkey_unq", _join("[REDACTED] @/ ", fake_tok, " = ", c1_sec), _join("[REDACTED] = ", c1_sec), (fake_tok,)),
        ("c1_sp_nonkey_u003d", _join("https://[REDACTED] @/ ", fake_tok, ' \\u003d "foo"'), 'https://[REDACTED] \\u003d "foo"', (fake_tok,)),
        ("c1_sp_nonkey_path", _join("https://[REDACTED] @/ ", fake_tok, '/foo = "bar"'), 'https://[REDACTED] = "bar"', (fake_tok,)),
    ]
    for name, raw, expected, forbidden in c1_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)

    # C2: Multiline JSON-escaped KV with odd backslash counts (\\\" and \\\\\").
    bs3 = "\\\\\\"
    bs5 = "\\\\\\\\\\"
    bs7 = "\\\\\\\\\\\\\\"
    c2_cases: list[tuple[str, str, str, tuple[str, ...]]] = [
        (
            "c2_3bs_json_brace",
            _join("{", bs3, '"tok', "en", bs3, '":', bs3, '"a\n{', bs3, '"pass', "word", bs3, '":', bs3, '"', c1_sec, bs3, '"}'),
            _join("{", bs3, '"token', bs3, '":', bs3, '"[REDACTED]', bs3, '" {', bs3, '"password', bs3, '":', bs3, '"[REDACTED]', bs3, '"}'),
            (c1_sec,),
        ),
        (
            "c2_3bs_json_indent",
            _join("{", bs3, '"tok', "en", bs3, '":', bs3, '"a\n  {', bs3, '"pass', "word", bs3, '":', bs3, '"', c1_sec, bs3, '"}'),
            _join("{", bs3, '"token', bs3, '":', bs3, '"[REDACTED]', bs3, '"   {', bs3, '"password', bs3, '":', bs3, '"[REDACTED]', bs3, '"}'),
            (c1_sec,),
        ),
        (
            "c2_3bs_json_7bs_inner",
            _join("{", bs3, '"tok', "en", bs3, '":', bs3, '"a', bs7, '"b\n{', bs3, '"pass', "word", bs3, '":', bs3, '"', c1_sec, bs3, '"}'),
            _join("{", bs3, '"token', bs3, '":', bs3, '"[REDACTED]', bs3, '" {', bs3, '"password', bs3, '":', bs3, '"[REDACTED]', bs3, '"}'),
            (c1_sec,),
        ),
        (
            "c2_3bs_eq_pair",
            _join("tok", "en=", bs3, '"a\npass', "word=", bs3, '"', c1_sec, bs3, '"'),
            _join("token=", bs3, '"[REDACTED]', bs3, '" password=', bs3, '"[REDACTED]', bs3, '"'),
            (c1_sec,),
        ),
        (
            "c2_1bs_eq_pair",
            _join("tok", 'en=\\"a\npass', 'word=\\"', c1_sec, '\\"'),
            'token=\\"[REDACTED]\\" password=\\"[REDACTED]\\"',
            (c1_sec,),
        ),
        (
            "c2_3bs_eq_json",
            _join("tok", "en=", bs3, '"a\n{', bs3, '"pass', "word", bs3, '":', bs3, '"', c1_sec, bs3, '"}'),
            _join("token=", bs3, '"[REDACTED]', bs3, '" {', bs3, '"password', bs3, '":', bs3, '"[REDACTED]', bs3, '"}'),
            (c1_sec,),
        ),
        (
            "c2_5bs_json_brace",
            _join("{", bs5, '"tok', "en", bs5, '":', bs5, '"a\n{', bs5, '"pass', "word", bs5, '":', bs5, '"', c1_sec, bs5, '"}'),
            _join("{", bs5, '"token', bs5, '":', bs5, '"[REDACTED]', bs5, '" {', bs5, '"password', bs5, '":', bs5, '"[REDACTED]', bs5, '"}'),
            (c1_sec,),
        ),
        (
            "c2_3bs_outer_1bs",
            _join("{", bs3, '"tok', "en", bs3, '":', bs3, '"a\\"\n', c1_sec),
            _join("{", bs3, '"token', bs3, '":', bs3, '"[REDACTED]', bs3, '"\\" ', c1_sec),
            (),
        ),
        (
            "c2_3bs_outer_2bs",
            _join("tok", "en=", bs3, '"a\\\\"\n', c1_sec),
            _join("token=", bs3, '"[REDACTED]', bs3, '"\\\\" ', c1_sec),
            (),
        ),
        (
            "c2_3bs_outer_0bs",
            _join("tok", "en=", bs3, '"a"\n', c1_sec),
            _join("token=", bs3, '"[REDACTED]', bs3, '"" ', c1_sec),
            (),
        ),
    ]
    for name, raw, expected, forbidden in c2_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)

    # C3: _sub_redacted_tail trailing backslash parity before closing quotes.
    c3_cases: list[tuple[str, str, str, tuple[str, ...]]] = [
        ("c3_cli_esc_dq", _join("tool --tok", 'en "a\\"\n', c1_sec, '"'), 'tool --token "[REDACTED]"', (c1_sec,)),
        ("c3_prose_esc_dq", _join("pass", 'word is "a\\"\n', c1_sec, '"'), 'password is "[REDACTED]"', (c1_sec,)),
        ("c3_colon_esc_dq", _join("tok", 'en: "a\\"\n', c1_sec, '"'), 'token: "[REDACTED]"', (c1_sec,)),
        ("c3_cli_even_bs", _join("tool --tok", 'en "a\\\\"\nhello world'), 'tool --token "[REDACTED]" hello world', ()),
        ("c3_cli_esc_uncl_sec", _join("tool --tok", 'en "a\\"\n', c1_sec), 'tool --token "[REDACTED]"', (c1_sec,)),
        ("c3_cli_esc_uncl_hdr", _join("tool --tok", 'en "a\\"\nX-Ok: 1'), 'tool --token "[REDACTED]" X-Ok: 1', ()),
        ("c3_cli_esc_closed_ok", _join("tool --tok", 'en "a\\"\n', c1_sec, '" ok'), 'tool --token "[REDACTED]" ok', (c1_sec,)),
    ]
    for name, raw, expected, forbidden in c3_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)

    esc_pat = re.compile(r'(tok[a-z]+=)(\\"(?:[^\\\r\n]|\\[^\r\n])*\\")')
    esc_red_1 = _join("tok", 'en=\\"[REDACTED]\\" ', c1_sec)
    esc_red_3 = _join("tok", 'en=\\"[REDACTED]\\\\\\" ', c1_sec)
    assert mod._sub_redacted_tail(
        esc_pat,
        lambda m: m.group(0),
        esc_red_1,
        red_group=2,
        consume_after_red=True,
    ) == _join("tok", 'en=\\"[REDACTED]\\"')
    assert mod._sub_redacted_tail(
        esc_pat,
        lambda m: m.group(0),
        esc_red_3,
        red_group=2,
        consume_after_red=True,
    ) == esc_red_3

    # Round 6: C1 (@/%40/%2540// KV-prefix shrink), C2 + I1(a) (unified key classification & quoted KV keys),
    # and I1(b) (closed-quote newline flattening).
    r6_sec = _join("Z9qK", "4mX7")
    r6_sec2 = _join("Y8pJ", "3kW2")
    r6_cases: list[tuple[str, str, str, tuple[str, ...]]] = [
        # C1
        ("r6_c1_multi_at", _join("tok", "en=[REDACTED] [REDACTED] a:b@c@pass", 'word = "', r6_sec, '"'), 'token=[REDACTED]@password = "[REDACTED]"', (r6_sec,)),
        ("r6_c1_dbl_sl_at", _join("tok", "en=[REDACTED] // a:b@c@pass", 'word = "', r6_sec, '"'), 'token=[REDACTED]@password = "[REDACTED]"', (r6_sec,)),
        ("r6_c1_unsp_eq", _join("tok", "en=[REDACTED] [REDACTED] a:b@c@pass", 'word="', r6_sec, '"'), 'token=[REDACTED]@password="[REDACTED]"', (r6_sec,)),
        ("r6_c1_slash_at", _join("tok", "en=[REDACTED] foo/bar@pass", 'word = "', r6_sec, '"'), 'token=[REDACTED]@password = "[REDACTED]"', (r6_sec,)),
        ("r6_c1_direct_at", _join("tok", "en=[REDACTED]@pass", 'word = "', r6_sec, '"'), 'token=[REDACTED]@password = "[REDACTED]"', (r6_sec,)),
        ("r6_c1_direct_at_unsp", _join("tok", "en=[REDACTED]@pass", 'word="', r6_sec, '"'), 'token=[REDACTED]@password="[REDACTED]"', (r6_sec,)),
        ("r6_c1_pct40", _join("tok", "en=[REDACTED]%40pass", 'word = "', r6_sec, '"'), 'token=[REDACTED]%40password = "[REDACTED]"', (r6_sec,)),
        ("r6_c1_pct2540", _join("tok", "en=[REDACTED]%2540pass", 'word = "', r6_sec, '"'), 'token=[REDACTED]%2540password = "[REDACTED]"', (r6_sec,)),
        ("r6_c1_at_u003d", _join("tok", "en=[REDACTED]@pass", 'word\\u003d"', r6_sec, '"'), 'token=[REDACTED]@password\\u003d"[REDACTED]"', (r6_sec,)),
        ("r6_c1_at_slash_pw", _join("tok", "en=[REDACTED]@foo/pass", 'word = "', r6_sec, '"'), 'token=[REDACTED]/password = "[REDACTED]"', (r6_sec,)),
        ("r6_c1_abc_pct40", _join("tok", "en=abc%40pass", 'word = "', r6_sec, '"'), 'token=[REDACTED]%40password = "[REDACTED]"', (r6_sec,)),
        ("r6_c1_at_fake_key", _join("tok", "en=[REDACTED]@", fake_tok, '="foo"'), 'token=[REDACTED]"foo"', (fake_tok,)),
        # C2 + I1(a)
        ("r6_c2_unsp_fake", _join("https://[REDACTED] @/ ", fake_tok, '="foo"'), 'https://[REDACTED]"foo"', (fake_tok,)),
        ("r6_c2_u003d_fake", _join("https://[REDACTED] @/ ", fake_tok, '\\u003d"foo"'), 'https://[REDACTED]\\u003d"foo"', (fake_tok,)),
        ("r6_c2_unsp_fake_secval", _join("https://[REDACTED] @/ ", fake_tok, '="', r6_sec, '"'), _join('https://[REDACTED]"', r6_sec, '"'), (fake_tok,)),
        ("r6_c2_q_fake_sp", _join('[REDACTED] @/ "', fake_tok, '" = "foo"'), '[REDACTED] = "foo"', (fake_tok,)),
        ("r6_c2_q_fake_unsp", _join('https://[REDACTED] @/ "', fake_tok, '"="foo"'), 'https://[REDACTED]="foo"', (fake_tok,)),
        ("r6_c2_q_fake_u003d", _join('https://[REDACTED] @/ "', fake_tok, '"\\u003d"foo"'), 'https://[REDACTED]\\u003d"foo"', (fake_tok,)),
        ("r6_c2_url_fake_unsp", _join("url=//[REDACTED] [REDACTED] ", fake_tok, '="foo"'), 'url=//[REDACTED]"foo"', (fake_tok,)),
        ("r6_c2_url_fake_u003d", _join("url=//[REDACTED] [REDACTED] ", fake_tok, '\\u003d"foo"'), 'url=//[REDACTED]\\u003d"foo"', (fake_tok,)),
        ("r6_i1a_uri_sq_pct22", _join("https://[REDACTED] @/ 'pass", "word'=%22", r6_sec, "%22"), "https://[REDACTED] 'password'=[REDACTED]", (r6_sec,)),
        ("r6_i1a_uri_sq_nosp", _join("https://[REDACTED] @/'pass", "word'=%22", r6_sec, "%22"), "https://[REDACTED]'password'=[REDACTED]", (r6_sec,)),
        ("r6_i1a_url_dq_pct22", _join('url=//[REDACTED] [REDACTED] "pass', 'word"=%22', r6_sec, "%22"), 'url=//[REDACTED] "password"=[REDACTED]', (r6_sec,)),
        ("r6_i1a_url_sq_pct22", _join("url=//[REDACTED] [REDACTED] 'pass", "word'=%22", r6_sec, "%22"), "url=//[REDACTED] 'password'=[REDACTED]", (r6_sec,)),
        ("r6_i1a_raw_dq_sp", _join('[REDACTED] @/ "pass', 'word" = "', r6_sec, '"'), '[REDACTED] "password" = "[REDACTED]"', (r6_sec,)),
        ("r6_i1a_raw_after_q", _join('[REDACTED] @/ "a" "pass', 'word" = "', r6_sec, '"'), '[REDACTED] "password" = "[REDACTED]"', (r6_sec,)),
        ("r6_i1a_uri_dq_u003d", _join('https://[REDACTED] @/ "pass', 'word" \\u003d "', r6_sec, '"'), 'https://[REDACTED] "password" \\u003d "[REDACTED]"', (r6_sec,)),
        ("r6_i1a_uri_pct22_key", _join("https://[REDACTED] @/ %22pass", "word%22=%22", r6_sec, "%22"), "https://[REDACTED] %22password%22=[REDACTED]", (r6_sec,)),
        ("r6_i1a_uri_esc_dq_key", _join('https://[REDACTED] @/ \\"pass', 'word\\"=\\"', r6_sec, '\\"'), 'https://[REDACTED] \\"password\\"=\\"[REDACTED]\\"', (r6_sec,)),
        ("r6_i1a_uri_dq_pct3d", _join('https://[REDACTED] @/ "pass', 'word" %3d "', r6_sec, '"'), 'https://[REDACTED] "password" %3d "[REDACTED]"', (r6_sec,)),
        # I1(b)
        ("r6_i1b_even_bs_nl", _join("tool --tok", 'en "a\\\\"\n', r6_sec), 'tool --token "[REDACTED]"', (r6_sec,)),
        ("r6_i1b_closed_nl", _join("tool --tok", 'en "a"\n', r6_sec), 'tool --token "[REDACTED]"', (r6_sec,)),
        ("r6_i1b_is_red_nl", _join("tool --tok", 'en "[REDACTED]"\n', r6_sec), 'tool --token "[REDACTED]"', (r6_sec,)),
        ("r6_i1b_blank_line", _join("tool --tok", 'en "a"\n\n', r6_sec), 'tool --token "[REDACTED]"', (r6_sec,)),
        ("r6_i1b_two_lines", _join("tool --tok", 'en "a\\\\"\n', r6_sec, "\n", r6_sec2), 'tool --token "[REDACTED]"', (r6_sec, r6_sec2)),
        ("r6_i1b_quoted_next", _join("tool --tok", 'en "a\\\\"\n"', r6_sec, '"'), 'tool --token "[REDACTED]"', (r6_sec,)),
        ("r6_i1b_benign_even_bs", _join("tool --tok", 'en "a\\\\"\nhello'), 'tool --token "[REDACTED]" hello', ()),
        ("r6_i1b_benign_blank", _join("tool --tok", 'en "a"\n\nhello'), 'tool --token "[REDACTED]" hello', ()),
        ("r6_i1b_sec_then_benign", _join("tool --tok", 'en "a"\n', r6_sec, "\nhello"), 'tool --token "[REDACTED]" hello', (r6_sec,)),
        ("r6_i1b_next_kv", _join("tool --tok", 'en "a"\npass', 'word = "', r6_sec, '"'), 'tool --token "[REDACTED]" password = "[REDACTED]"', (r6_sec,)),
        ("r6_i1b_next_qkv", _join("tool --tok", 'en "a"\n\'pass', 'word\' = "', r6_sec, '"'), 'tool --token "[REDACTED]" \'password\' = "[REDACTED]"', (r6_sec,)),
    ]
    for name, raw, expected, forbidden in r6_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)

    # Linear O(N) scaling checks for newly added backslash/pct20/3bs/spaced-eq and Round 6 paths.
    def med(sample: str) -> float:
        times: list[float] = []
        for _ in range(5):
            t0 = time.perf_counter()
            san(sample)
            times.append(time.perf_counter() - t0)
        return statistics.median(times)

    u_3bs = _join("{", bs3, '"tok', "en", bs3, '":', bs3, '"a\n')
    r6_at_unit = _join("tok", "en=[REDACTED]@pass", 'word="', r6_sec, '" ')
    r6_qkv_unit = _join("https://[REDACTED] @/ 'pass", "word'=%22", r6_sec, "%22 ")
    r6_nl_unit = _join("tool --tok", 'en "a"\n', r6_sec, "\n")
    for lbl, s10, s40 in (
        ("c2_scale_bs_no_quote", "\\" * 10_000 + 'a"', "\\" * 40_000 + 'a"'),
        ("c1_scale_pct20_eq", "password" + "%20" * 10_000 + "x", "password" + "%20" * 40_000 + "x"),
        ("c2_scale_3bs_uncl", u_3bs * 2_000, u_3bs * 8_000),
        ("r6_scale_at_kv", r6_at_unit * 1_000, r6_at_unit * 4_000),
        ("r6_scale_qkv", r6_qkv_unit * 1_000, r6_qkv_unit * 4_000),
        ("r6_scale_nl_quote", r6_nl_unit * 1_000, r6_nl_unit * 4_000),
    ):
        t10 = med(s10)
        t40 = med(s40)
        ratio = t40 / max(t10, 1e-6)
        assert ratio < 8.0, f"{lbl} non-linear 4x ratio: {ratio:.2f}x ({t10:.4f}s -> {t40:.4f}s)"


def test_sanitize_diagnostic_round7_remediation():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic

    def assert_idemp(
        name: str,
        raw: str,
        *,
        expected: str | None = None,
        forbidden: tuple[str, ...] = (),
    ) -> str:
        p1 = san(raw)
        p2 = san(p1)
        p3 = san(p2)
        assert p1 == p2 == p3, f"{name} non-idempotent:\n  P1={p1!r}\n  P2={p2!r}\n  P3={p3!r}"
        for tok in forbidden:
            assert tok not in p1, f"{name} leaked {tok!r} in P1={p1!r}"
        if expected is not None:
            assert p1 == expected, f"{name} mismatch:\n  got ={p1!r}\n  want={expected!r}"
        return p1

    s1 = _join("AbCdEf", "123456")
    s2 = _join("Z9qK", "4mX7")
    s3 = _join("Xy7K", "p2Qm9Rt4")
    s4 = _join("S3cr", "3tVal99")

    # _classify_kv_prefix_key rejects secret-prefixed /<key> and @<key> while keeping sensitive colon keys.
    assert mod._classify_kv_prefix_key(_join("pass", "word:")) == (True, True)
    assert mod._classify_kv_prefix_key(_join("pass", "word%3a")) == (True, True)
    assert mod._classify_kv_prefix_key(_join("pass", "word%253a")) == (True, True)
    assert mod._classify_kv_prefix_key(_join("sub/pass", "word:")) == (True, True)
    assert mod._classify_kv_prefix_key(_join("foo@pass", "word:")) == (True, True)
    assert mod._classify_kv_prefix_key(_join(s1, "/pass", "word:")) == (False, False)
    assert mod._classify_kv_prefix_key(_join(s1, "/pass", "word=")) == (False, False)
    assert mod._classify_kv_prefix_key(_join(s1, "@pass", "word:")) == (False, False)
    assert mod._classify_kv_prefix_key("host:8080") == (False, False)
    assert mod._classify_kv_prefix_key("msg") == (True, False)

    r7_cases: list[tuple[str, str, str | None, tuple[str, ...]]] = [
        # C1: colon / pct-colon KV prefix handling and downstream redaction.
        ("r7_c1_uri_at_at_colon", _join("https://[REDACTED]@", s1, "@pass", 'word:"', s2, '"'), 'https://[REDACTED]@password:"[REDACTED]"', (s1, s2)),
        ("r7_c1_dblsl_sp_colon", _join("url=//[REDACTED] [REDACTED] ", s1, "@pass", 'word : "', s2, '"'), 'url=//[REDACTED]@password : "[REDACTED]"', (s1, s2)),
        ("r7_c1_raw_at_colon", _join("tok", "en=[REDACTED] [REDACTED] foo@pass", 'word:"', s2, '"'), 'token=[REDACTED]@password:"[REDACTED]"', (s2,)),
        ("r7_c1_uri_atsl_qcolon", _join('https://[REDACTED] @/ "pass', 'word":"', s2, '"'), 'https://[REDACTED] "password":"[REDACTED]"', (s2,)),
        ("r7_c1_raw_atsl_qcolon", _join('[REDACTED] @/ "pass', 'word":"', s2, '"'), '[REDACTED] "password":"[REDACTED]"', (s2,)),
        ("r7_c1_q_pct3a", _join('"pass', 'word"%3a"', s2, '"'), '"password"%3a"[REDACTED]"', (s2,)),
        ("r7_c1_pct40_pct3a", _join("%40pass", 'word%3a"', s2, '"'), '%40password%3a"[REDACTED]"', (s2,)),
        ("r7_c1_q_pct253a", _join('"pass', 'word"%253a"', s2, '"'), '"password"%253a"[REDACTED]"', (s2,)),
        ("r7_c1_pct40_pct253a", _join("%40pass", 'word%253a"', s2, '"'), '%40password%253a"[REDACTED]"', (s2,)),
        ("r7_c1_sec_sl_colon", _join("tok", "en=[REDACTED] ", s1, "/pass", 'word:"', s2, '"'), 'token=[REDACTED]/password:"[REDACTED]"', (s1, s2)),
        ("r7_c1_sec_sl_eq", _join("tok", "en=[REDACTED] ", s1, "/pass", 'word="', s2, '"'), 'token=[REDACTED]/password="[REDACTED]"', (s1, s2)),
        ("r7_c1_sec_pct2f_colon", _join("tok", "en=[REDACTED] ", s1, "%2fpass", 'word:"', s2, '"'), 'token=[REDACTED]%2fpassword:"[REDACTED]"', (s1, s2)),
        ("r7_c1_uri_sec_sl_colon", _join("url=//[REDACTED]@", s1, "/pass", 'word:"', s2, '"'), 'url=//[REDACTED]/password:"[REDACTED]"', (s1, s2)),
        ("r7_c1_uri_sec_sl_eq", _join("url=//[REDACTED]@", s1, "/pass", 'word="', s2, '"'), 'url=//[REDACTED]/password="[REDACTED]"', (s1, s2)),
        ("r7_c1_atsl_sec_sl_colon", _join("https://[REDACTED] @/ ", s1, "/pass", 'word:"', s2, '"'), 'https://[REDACTED]/password:"[REDACTED]"', (s1, s2)),
        ("r7_c1_benign_host_port", "https://[REDACTED]@host:8080/foo", "https://[REDACTED]@host:8080/foo", ()),
        ("r7_c1_benign_msg_colon", 'https://[REDACTED] @/ "msg": "hi"', 'https://[REDACTED]: "hi"', ()),
        # C2: max(cand_at, cand_sl) shrinking across @/%40/%2540 and /%2f/%252f.
        ("r7_c2_at_sec_sl", _join("tok", "en=abc@", s1, "/pass", 'word="', s2, '"'), 'token=[REDACTED]/password="[REDACTED]"', (s1, s2)),
        ("r7_c2_pct40_sec_sl", _join("tok", "en=abc%40", s1, "/pass", 'word="', s2, '"'), 'token=[REDACTED]/password="[REDACTED]"', (s1, s2)),
        ("r7_c2_at_sub_sl", _join("tok", "en=abc@sub/pass", 'word="', s2, '"'), 'token=[REDACTED]/password="[REDACTED]"', (s2,)),
        ("r7_c2_pct40_sec_pct2f", _join("tok", "en=abc%40", s1, "%2fpass", 'word="', s2, '"'), 'token=[REDACTED]%2fpassword="[REDACTED]"', (s1, s2)),
        ("r7_c2_pct2540_sec_pct252f", _join("tok", "en=abc%2540", s1, "%252fpass", 'word="', s2, '"'), 'token=[REDACTED]%252fpassword="[REDACTED]"', (s1, s2)),
        ("r7_c2_at_sec_sl_colon", _join("tok", "en=abc@", s1, "/pass", 'word:"', s2, '"'), 'token=[REDACTED]/password:"[REDACTED]"', (s1, s2)),
        ("r7_c2_pct40_sec_pct2f_pct3a", _join("tok", "en=abc%40", s1, "%2fpass", 'word%3a"', s2, '"'), 'token=[REDACTED]%2fpassword%3a"[REDACTED]"', (s1, s2)),
        # I1: newline / CR smuggled secrets after closed quoted (and unquoted) KV values.
        ("r7_i1_dq_lf", _join("tok", 'en="a"\n', s2), 'token="[REDACTED]"', (s2,)),
        ("r7_i1_dq_cr", _join("tok", 'en="a"\r', s2), 'token="[REDACTED]"', (s2,)),
        ("r7_i1_esc_dq_lf", _join("tok", 'en=\\"a\\"\n', s2), 'token=\\"[REDACTED]\\"', (s2,)),
        ("r7_i1_json_brace_lf", _join('{"tok', 'en":"a"}\n', s2), '{"token":"[REDACTED]"}', (s2,)),
        ("r7_i1_benign_lf", _join("tok", 'en="a"\nhello world'), 'token="[REDACTED]" hello world', ()),
        ("r7_i1_unq_lf", _join("tok", "en=abc\n", s2), "token=[REDACTED]", (s2,)),
        ("r7_i1_unq_cr", _join("tok", "en=abc\r", s2), "token=[REDACTED]", (s2,)),
        # Fuzzer-discovered regressions: quoted key + unquoted colon value, %3a in prose regex, escaped quotes.
        ("r7_fz_qkey_unq_pct3a", _join("tok", 'en=[REDACTED] [REDACTED]%2540/"pass', 'word"%20%3a%20', s2, " X-Ok: 1"), "token=[REDACTED] X-Ok: 1", (s2,)),
        ("r7_fz_prose_pct3a_sq", _join("https://[REDACTED] @/ api", "_key %3a '", s4, "' ok"), "https://[REDACTED] api_key %3a '[REDACTED]' ok", (s4,)),
        ("r7_fz_prose_pct3a_unq", _join("sec", "ret=abc@foo/pass", "word %3a ", s3), "secret=[REDACTED]/password %3a [REDACTED]", (s3,)),
        ("r7_fz_colon_esc_dq_nl", _join("tok", "en=abc%40", s1, "%40api", "_key %3a \\\"", s3, "\\\"\n", s2), 'token=[REDACTED]@api_key %3a \\"[REDACTED]\\"', (s1, s2, s3)),
        ("r7_fz_atsl_q_unq_pct253a", _join('https://[REDACTED] @/ "pass', 'word"%253a', s3, " X-Ok: 1"), "https://[REDACTED] X-Ok: 1", (s3,)),
        ("r7_fz_atsl_host_pct3a", _join('https://[REDACTED] @/ "host" %3a ', s1, " retry"), "https://[REDACTED] retry", (s1,)),
    ]
    for name, raw, expected, forbidden in r7_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)

    # 4k -> 32k linear O(N) scaling (<15x for 8x growth) on repeated inner-loop triggers.
    def med(sample: str) -> float:
        times: list[float] = []
        for _ in range(3):
            t0 = time.perf_counter()
            san(sample)
            times.append(time.perf_counter() - t0)
        return statistics.median(times)

    for lbl, unit in (
        ("r7_scale_a_eq_pct", "a=%"),
        ("r7_scale_a_col_pct", "a:%"),
        ("r7_scale_a_eq_brack", "a=["),
        ("r7_scale_a_eq_bs", "a=\\"),
        ("r7_scale_a_pct3d_pct", "a%3d%"),
        ("r7_scale_a_eq_pct22", "a=%22"),
        ("r7_scale_pct20", "%20"),
        ("r7_scale_spaces", " "),
        ("r7_scale_quotes", '"'),
    ):
        t4 = med(unit * (4_000 // len(unit)))
        t32 = med(unit * (32_000 // len(unit)))
        ratio = t32 / max(t4, 1e-6)
        assert ratio < 15.0, f"{lbl} non-linear 8x ratio: {ratio:.2f}x ({t4:.4f}s -> {t32:.4f}s)"


def test_sanitize_diagnostic_round9_regressions():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic

    def assert_idemp(
        name: str,
        raw: str,
        *,
        expected: str | None = None,
        forbidden: tuple[str, ...] = (),
    ) -> str:
        p1 = san(raw)
        p2 = san(p1)
        assert p1 == p2, f"{name} not idempotent:\n  P1={p1!r}\n  P2={p2!r}"
        for tok in forbidden:
            assert tok not in p1, f"{name} leaked {tok!r} in P1={p1!r}"
        if expected is not None:
            assert p1 == expected, f"{name} mismatch:\n  got ={p1!r}\n  want={expected!r}"
        return p1

    s1 = _join("s3cr", "3t91")
    s2 = _join("AbCd", "Ef99")
    s3 = _join("tok_", "Zz88Xy77")
    s4 = _join("Pass", "W0rd42")

    # Proactive CodeQL ReDoS fix: no overlapping trailing [ \t]* after literal ':'.
    assert "[ \\t]*:[ \\t]*" not in mod._AUTH_HEADER_RE.pattern
    assert "((?:[ \\t]*:|%3[aA]|%253[aA])(?:%20|%2520|[ \\t])*)" in mod._AUTH_HEADER_RE.pattern
    assert_idemp("r9_hdr_raw_colon", _join("Authori", "zation: ", s1), expected="Authorization: [REDACTED]", forbidden=(s1,))
    assert_idemp("r9_hdr_ws_colon", _join("Authori", "zation   :   ", s1), expected="Authorization   :   [REDACTED]", forbidden=(s1,))
    assert_idemp("r9_hdr_pct3a", _join("Authori", "zation%3a%20", s1), expected="Authorization%3a%20[REDACTED]", forbidden=(s1,))
    assert_idemp("r9_hdr_pct253a", _join("Authori", "zation%253a%2520", s1), expected="Authorization%253a%2520[REDACTED]", forbidden=(s1,))

    # C1: _classify_kv_prefix_key handles %40/%2540/%2f/%252f alongside raw @ and /.
    assert mod._classify_kv_prefix_key(_join("%40tok", "en")) == (True, True)
    assert mod._classify_kv_prefix_key(_join("%2540tok", "en")) == (True, True)
    assert mod._classify_kv_prefix_key(_join("foo%2fsec", "ret")) == (True, True)
    assert mod._classify_kv_prefix_key(_join("foo%252fsec", "ret")) == (True, True)
    assert mod._classify_kv_prefix_key(_join(s1, "%2fsec", "ret")) == (False, False)
    assert mod._classify_kv_prefix_key(_join(s1, "%2540tok", "en")) == (False, False)
    assert mod._find_redact_kv_split(_join("%40tok", 'en="', s2, '"'), 0, 9, 19) == 0

    r9_cases: list[tuple[str, str, str | None, tuple[str, ...]]] = [
        # C1 repros (all 5) + encoded/escaped-quote variants.
        ("r9_c1_pct40_q", _join("tok", 'en="', s1, '"%40tok', 'en="', s2, '"'), 'token="[REDACTED]"%40token="[REDACTED]"', (s1, s2)),
        ("r9_c1_pct2f_q", _join("tok", 'en="', s1, '"%2fsec', 'ret="', s2, '"'), 'token="[REDACTED]"%2fsecret="[REDACTED]"', (s1, s2)),
        ("r9_c1_pct2f_unq", _join("tok", 'en="', s1, '"%2fsec', "ret=", s2), 'token="[REDACTED]"%2fsecret=[REDACTED]', (s1, s2)),
        ("r9_c1_red_sl_col", _join("x=[REDACTED] ", s1, "/tok", "en:", s2), "x=[REDACTED]/token:[REDACTED]", (s1, s2)),
        ("r9_c1_red_pct2f_eq", _join("x=[REDACTED] ", s1, "%2ftok", "en=", s2), "x=[REDACTED]%2ftoken=[REDACTED]", (s1, s2)),
        ("r9_c1_pct40_sp_q", _join("tok", 'en="', s1, '" %40tok', 'en="', s2, '"'), 'token="[REDACTED]" %40token="[REDACTED]"', (s1, s2)),
        ("r9_c1_pct2540_pct253d", _join("x=[REDACTED] ", s1, "%2540tok", "en%253d", s2), "x=[REDACTED]@token%253d[REDACTED]", (s1, s2)),
        ("r9_c1_pct252f_pct3a", _join("x=[REDACTED] ", s1, "%252ftok", "en%3a", s2), "x=[REDACTED]%252ftoken%3a[REDACTED]", (s1, s2)),
        ("r9_c1_atsl_pos0_pct2f", _join("[REDACTED] @/ %2ftok", "en=", s1), "[REDACTED] %2ftoken=[REDACTED]", (s1,)),
        ("r9_c1_uri_pos0_pct2f", _join("https://[REDACTED]@%2ftok", "en=", s1), "https://[REDACTED]token=[REDACTED]", (s1,)),
        ("r9_c1_unq_esc_q_split", _join("[REDACTED] @/ %2540tok", "en%253d", s3, "%2520%2fsec", 'ret=\\"', s1, '\\" ok'), '[REDACTED] %2540token%253d[REDACTED]%2520%2fsecret=\\"[REDACTED]\\" ok', (s1, s3)),
        ("r9_c1_unq_esc_sq_split", _join("[REDACTED] @/ %252Fclient_", "secret=", s4, "%20%252Fpass", "word=\\'", s2, "\\' ok"), "[REDACTED] %252Fclient_secret=[REDACTED]%20%252Fpassword=\\'[REDACTED]\\' ok", (s2, s4)),
        # C2 repros (both) + prose variations.
        ("r9_c2_uri_api_key_is_q", _join("https://[REDACTED]@api_", 'key is "', s1, '"'), 'https://[REDACTED]@api_key is "[REDACTED]"', (s1,)),
        ("r9_c2_atsl_api_key_is_unq", _join("[REDACTED] @/ api_", "key is ", s1), "[REDACTED] api_key is [REDACTED]", (s1,)),
        ("r9_c2_uri_password_was", _join("https://[REDACTED]@pass", "word was ", s4), "https://[REDACTED]@password was [REDACTED]", (s4,)),
        ("r9_c2_atsl_auth_token_is", _join("[REDACTED] @/ auth_", 'token is "', s2, '"'), '[REDACTED] auth_token is "[REDACTED]"', (s2,)),
        # I1: horizontal ws before newline + continuation after same-line smuggled secret.
        ("r9_i1_dq_sp_nl", _join("tok", 'en="', s1, '" \n', s2), 'token="[REDACTED]"', (s1, s2)),
        ("r9_i1_dq_tab_crlf", _join("tok", 'en="', s1, '"\t\r\n', s2), 'token="[REDACTED]"', (s1, s2)),
        ("r9_i1_unq_sp_nl", _join("tok", "en=", s1, " \n", s2), "token=[REDACTED]", (s1, s2)),
        ("r9_i1_colon_sp_nl", _join("tok", "en: ", s1, " \n", s2), "token: [REDACTED]", (s1, s2)),
        ("r9_i1_json_sp_nl", _join('{"tok', 'en": "', s1, '"} \n', s2), '{"token": "[REDACTED]"}', (s1, s2)),
        ("r9_i1_same_line_then_nl", _join("tok", 'en="', s1, '" ', s2, "\n", s3), 'token="[REDACTED]"', (s1, s2, s3)),
        ("r9_i1_ml_ws_chain", _join("tok", 'en="', s1, '" \n', s2, " \n", s3), 'token="[REDACTED]"', (s1, s2, s3)),
        ("r9_i1_benign_after_sp_nl", _join("tok", 'en="', s1, '" \nnormal prose'), 'token="[REDACTED]"  normal prose', (s1,)),
        # I2 repros (all 4) + chained @/ + encoded @/ + post-KV multi-@ dedup.
        ("r9_i2_abc_atsl", _join("tok", "en=abc @/ ", s1), "token=[REDACTED]", (s1,)),
        ("r9_i2_sec_atsl", _join("tok", "en=", s1, " @/ ", s2), "token=[REDACTED]", (s1, s2)),
        ("r9_i2_colon_atsl", _join("tok", "en: ", s1, " @/ ", s2), "token: [REDACTED]", (s1, s2)),
        ("r9_i2_sp_slash_atsl", _join("tok", "en=", s1, " @ / ", s2), "token=[REDACTED]", (s1, s2)),
        ("r9_i2_chained_atsl", _join("tok", "en=", s1, " @/ ", s2, " @/ ", s3), "token=[REDACTED]", (s1, s2, s3)),
        ("r9_i2_pct40_slash", _join("tok", "en=", s1, " %40/ ", s2), "token=[REDACTED]", (s1, s2)),
        ("r9_i2_pct2540_pct252f", _join("tok", "en=", s1, " %2540%252f ", s2), "token=[REDACTED]", (s1, s2)),
        ("r9_i2_post_kv_multiat_dedup", _join("tok", 'en="', s1, '"%40pwd%3a', s1, "%26@sec", "ret=%2522", s2, "%2522 ok"), 'token="[REDACTED]"@secret=[REDACTED] ok', (s1, s2)),
        ("r9_i2_ws_red_multiat_dedup", _join("[REDACTED] @/ %40client_", "secret: ", s4, " %2540client_", "secret=", s3, " ok"), "[REDACTED]@client_secret=[REDACTED] ok", (s3, s4)),
    ]
    for name, raw, expected, forbidden in r9_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)

    # 4k -> 32k linear scaling checks on Round 9 paths.
    def med(sample: str) -> float:
        san(sample)
        times: list[float] = []
        for _ in range(3):
            t0 = time.process_time()
            san(sample)
            times.append(time.process_time() - t0)
        return statistics.median(times)

    for lbl, sample_fn in (
        ("r9_scale_auth_hdr_ws", lambda n: "Authorization" + " " * 100 + ":" + " \t" * (n // 2) + "\n"),
        ("r9_scale_c1_pct2f_seps", lambda n: "x=[REDACTED] " + "a%2f" * (n // 4) + _join("tok", "en=", s1)),
        ("r9_scale_c2_prose_rep", lambda n: "https://[REDACTED]@api_key " * (n // 27)),
        ("r9_scale_i1_ws_nl", lambda n: _join("tok", 'en="', s1, '"') + " \t" * (n // 2) + "\n" + s2),
        ("r9_scale_i2_chained_atsl", lambda n: "token=abc" + _join(" @/ ", s1) * (n // 12)),
    ):
        t4 = med(sample_fn(4_000))
        t32 = med(sample_fn(32_000))
        ratio = t32 / max(t4, 1e-6)
        assert ratio < 15.0, f"{lbl} non-linear 8x ratio: {ratio:.2f}x ({t4:.4f}s -> {t32:.4f}s)"


def test_sanitize_diagnostic_round10_regressions():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic

    def assert_idemp(
        name: str,
        raw: str,
        *,
        expected: str | None = None,
        forbidden: tuple[str, ...] = (),
    ) -> str:
        p1 = san(raw)
        p2 = san(p1)
        p3 = san(p2)
        assert p1 == p2 == p3, f"{name} not idempotent:\n  P1={p1!r}\n  P2={p2!r}\n  P3={p3!r}"
        for tok in forbidden:
            assert tok not in p1, f"{name} leaked {tok!r} in P1={p1!r}"
        if expected is not None:
            assert p1 == expected, f"{name} mismatch:\n  got ={p1!r}\n  want={expected!r}"
        return p1

    s1 = _join("s3cr", "3t91")
    s2 = _join("AbCd", "Ef99")
    s3 = _join("tok_", "Zz88Xy77")
    s4 = _join("Pass", "W0rd42")
    s5 = _join("X9kQ", "2mZ7")
    s6 = _join("t0k_", "Ab12Cd34")
    s7 = _join("Qz88", "Rt12")
    s8 = _join("Br55", "Hs66")
    s9 = _join("Zz91", "Qq82")
    s10 = _join("mY5e", "cret77")
    s11 = _join("Vn73", "Wx90")

    # Non-overlapping quantifier guard on _LINE_KV_EQ_PREFIX_RE.
    assert "[ \\t]*:[ \\t]*" not in mod._LINE_KV_EQ_PREFIX_RE.pattern
    # Dead regex removed.
    assert not hasattr(mod, "_UNQUOTED_VAL_ATOM_RE")

    r10_cases: list[tuple[str, str, str | None, tuple[str, ...]]] = [
        # B9 C1: uniform _is_prose_redact_ahead + nested KV guards (all 8 repros).
        ("r10_c1_eq_red_pw_q", _join("x=[REDACTED] pass", 'word is "', s2, '"'), 'x=[REDACTED] password is "[REDACTED]"', (s2,)),
        ("r10_c1_uri_pw_was", _join("https://[REDACTED] pass", "word was ", s1), "https://[REDACTED] password was [REDACTED]", (s1,)),
        ("r10_c1_atsl_cs_q", _join("[REDACTED] @/ [REDACTED] client_", 'secret is "', s5, '"'), '[REDACTED] client_secret is "[REDACTED]"', (s5,)),
        ("r10_c1_uri_col_red_pw", _join("https://[REDACTED]:[REDACTED] pass", "word is ", s2), "https://[REDACTED]:[REDACTED] password is [REDACTED]", (s2,)),
        ("r10_c1_url_dbl_auth_tok", _join("url=//[REDACTED] [REDACTED] auth_", "token is ", s3), "url=//[REDACTED] auth_token is [REDACTED]", (s3,)),
        ("r10_c1_ansi_red_pw", _join("[REDACTED]\x1b[31m[REDACTED] pass", "word is ", s2), "[REDACTED] password is [REDACTED]", (s2,)),
        ("r10_c1_ovh_pw_q", _join("ovh_cons_key=pass", 'word is "', s4, '"'), 'ovh_cons_key=password is "[REDACTED]"', (s4,)),
        ("r10_c1_ovh_auth_tok_unq", _join("ovh_cons_key=auth_", "token is ", s3), "ovh_cons_key=auth_token is [REDACTED]", (s3,)),
        # B9 C2: hyphenated auth headers protected from URI/tail swallowing (all 4 repros + extras).
        ("r10_c2_uri_x_api_key_pct", _join("https://[REDACTED]@x-api-", "key : %2527", s3, "%2527"), "https://[REDACTED]@x-api-key : [REDACTED]", (s3,)),
        ("r10_c2_atsl_x_api_key_pct", _join("[REDACTED] @/ x-api-", "key : %2527", s1, "%2527"), "[REDACTED] x-api-key : [REDACTED]", (s1,)),
        ("r10_c2_uri_x_api_key_esc", _join("https://[REDACTED]@x-api-", 'key%253A\\"', s4, '\\"'), "https://[REDACTED]@x-api-key%253A[REDACTED]", (s4,)),
        ("r10_c2_uri_x_api_key_raw", _join("https://[REDACTED]@x-api-", "key: ", s1), "https://[REDACTED]@x-api-key: [REDACTED]", (s1,)),
        ("r10_c2_uri_x_ovh_consumer", _join("https://[REDACTED]@x-ovh-", "consumer: ", s1), "https://[REDACTED]@x-ovh-consumer: [REDACTED]", (s1,)),
        ("r10_c2_uri_x_auth_token", _join("https://[REDACTED]@x-auth-", "token : %2527", s3, "%2527"), "https://[REDACTED]@x-auth-token : [REDACTED]", (s3,)),
        ("r10_c2_uri_private_token", _join("https://[REDACTED]@private-", "token: ", s2), "https://[REDACTED]@private-token: [REDACTED]", (s2,)),
        ("r10_c2_uri_proxy_auth", _join("https://[REDACTED]@proxy-authori", "zation: ", s4), "https://[REDACTED]@proxy-authorization: [REDACTED]", (s4,)),
        ("r10_c2_bearer_colon", _join("Bear", "er: ", s1), "Bearer: [REDACTED]", (s1,)),
        ("r10_c2_basic_colon", _join("Bas", "ic: ", s2), "Basic: [REDACTED]", (s2,)),
        ("r10_c2_digest_eq", _join("Dig", "est=", s3), "Digest=[REDACTED]", (s3,)),
        # B9 I1 + R10 fuzz root causes: splitting, unspaced [REDACTED], encoded sep peek, convergence.
        ("r10_i1_colon_split", _join("tok", "en: ", s1, "%252fauth_", "token= ", s4, '%2Fsec', 'ret="', s3, '" ok'), 'token: [REDACTED]%2Fsecret="[REDACTED]" ok', (s1, s4, s3)),
        ("r10_i1_colon_split_min", _join("tok", "en: [REDACTED]%2Fsec", 'ret="[REDACTED]"'), 'token: [REDACTED]%2Fsecret="[REDACTED]"', ()),
        ("r10_i1_at_slash_quote", _join("[REDACTED] @/ '", s5, "'%20@%252f%2f", s3), "[REDACTED]", (s5, s3)),
        ("r10_i1_uri_dbl_sl", _join("https://[REDACTED]@refresh_", "token = %2527", s1, "%2527 //\t", s5), "https://[REDACTED]@refresh_token = [REDACTED]", (s1, s5)),
        ("r10_i1_quoted_at_sl", _join("tok", 'en="', s1, '" @/ ', s2), 'token="[REDACTED]"', (s1, s2)),
        ("r10_i1_basic_nonidem", _join("x=[REDACTED] \\'", s3, "\\'%20%2540 alice@example.com"), "x=[REDACTED]@example.com", (s3,)),
        ("r10_i1_eq_pct_quote", _join("https://[REDACTED]@tok", "en%3d%27", s2, "%27 [REDACTED]%20, pass", 'word=\\"', s4, '\\"'), 'https://[REDACTED]@token%3d[REDACTED]%20, password=\\"[REDACTED]\\"', (s2, s4)),
        ("r10_i1_uri_red_dbl_sl", _join("https://[REDACTED]//%20", s2, s1), "https://[REDACTED]", (s2, s1)),
        ("r10_i1_uri_preserve_next_url", "https://[REDACTED]  https://example.com", "https://[REDACTED]  https://example.com", ()),
        ("r10_i1_uri_ml_preserve_next_url", _join("https://[REDACTED]@[REDACTED] \r\nhttps://example.com  \\'", s1, "\\' \r\n[REDACTED]"), _join("https://[REDACTED]  https://example.com  \\'", s1, "\\'  [REDACTED]"), ()),
        ("r10_i1_auth_hdr_crlf_x_ok", _join("Authori", "zation: Bearer ", s1, "\r\nX-Ok: 1"), "Authorization: [REDACTED] X-Ok: 1", (s1,)),
        ("r10_i1_pct27_red_done", _join("client_", "secret was '", s2, "'%20pass", 'word%253d"', s4, '" sec', "ret%3d%2527[REDACTED]%2527done"), 'client_secret was \'[REDACTED]\'%20password%253d"[REDACTED]" secret%3d[REDACTED]done', (s2, s4)),
        ("r10_i1_api_key_nested_prose", _join("api_", "key=client_", "secret%2520was%2520", s1), "api_key=client_secret%2520was%2520[REDACTED]", (s1,)),
        ("r10_i1_api_key_leading_seps_prose", _join("api_", "key=%252Fsec", "ret%20was%20", s9, "%20%2F"), "api_key=%252Fsecret%20was%20[REDACTED]%20%2F", (s9,)),
        ("r10_i1_atsl_cli_flag", _join("[REDACTED] @/--tok", "en ", s1), "[REDACTED]--token [REDACTED]", (s1,)),
        ("r10_i1_tool_cli_pct20", _join("tool --tok", "en %2520", s6), "tool --token %2520[REDACTED]", (s6,)),
        ("r10_i1_ovh_nested_cli_flag", _join("ovh_cons_key= --api-", "key ", s7), "ovh_cons_key= --api-key [REDACTED]", (s7,)),
        ("r10_i1_sshpass_step5_conv", "sshpass -p &\t@ %2520%252f", "sshpass -p [REDACTED]", ()),
        ("r10_i1_ovh_preserve_next_uri", _join('ovh_cons_key=next  "', s2, '"%2520"', s3, '"https://example.com'), "ovh_cons_key=[REDACTED]https://example.com", (s2, s3)),
        ("r10_i1_red_glued_esc_quote", _join("curl -u auth_", "token is '", s1, "'\t[REDACTED]\\\"", s3, '\\" /'), "curl -u auth_token is '[REDACTED]' /", (s1, s3)),
        ("r10_i1_red_glued_secret", _join("[REDACTED] @/%2540\t%2520Authori", "zation%253a%2527[REDACTED]%2527\t[REDACTED]", s4), "[REDACTED] @/%2540 %2520Authorization%253a[REDACTED]", (s4,)),
        ("r10_i1_cli_pct2f_peek", _join("Bas", "ic %2f%2f%2520--api-", "key ", s8, "  --sec", "ret ", s7, "%20%2f%20", s6), "Basic [REDACTED]  --secret [REDACTED]", (s8, s7, s6)),
        ("r10_i1_uri_pct26_peek", _join("https://[REDACTED]%2520%26  ", s9), "https://[REDACTED]", (s9,)),
        ("r10_i1_ansi_enc_sep_tail", _join("tok", 'en="', s10, '" [REDACTED]%2f%2f%20\x1b[31m%20, %26ovh_cons_key=\\\'', s11, "\\'"), 'token="[REDACTED]"%2f%2f%20%20, %26ovh_cons_key=\\\'[REDACTED]\\\'', (s10, s11)),
        ("r10_i1_ml_flatten_idemp", _join("api_", 'key is @%252F%20%2540  \n%252f%252f\n\n[REDACTED]'), "api_key is [REDACTED]", ()),
        ("r10_i1_ml_uri_hdr_idemp", _join("http://api_", "key : %27", s2, "%27@%2520\r\n\"", s1, '"%2520\'', s5, "'  pass", "word%3a'", s2, "'"), "http://api_key : [REDACTED]  password%3a'[REDACTED]'", (s1, s2, s5)),
        ("r10_i1_ovh_nested_hdr_after_eq", _join("x=[REDACTED] ", s1, "\tovh_cons_key=x-api-", "key: ", s4), "x=[REDACTED] ovh_cons_key=x-api-key: [REDACTED]", (s1, s4)),
        # B9 I2: %20/%2520 spaces in prose secret guards preserve key and redact value.
        ("r10_i2_pct40_api_key_pct20", _join("https://[REDACTED]%40api_", "key%20is%20", s1), "https://[REDACTED]@api_key%20is%20[REDACTED]", (s1,)),
        ("r10_i2_pct252f_token_is", _join("https://[REDACTED]%252F tok", "en is ", s4), "https://[REDACTED]%252F token is [REDACTED]", (s4,)),
    ]
    for name, raw, expected, forbidden in r10_cases:
        out = assert_idemp(name, raw, expected=expected, forbidden=forbidden)
        if name == "r10_i1_uri_ml_preserve_next_url":
            assert any(tok == "https://example.com" for tok in out.split()), f"{name} truncated URL: {out!r}"

    # 4k -> 32k linear scaling checks on Round 10 paths (process_time).
    def med(sample: str) -> float:
        san(sample)
        times: list[float] = []
        for _ in range(3):
            t0 = time.process_time()
            san(sample)
            times.append(time.process_time() - t0)
        return statistics.median(times)

    for lbl, sample_fn in (
        ("r10_scale_ovh_nested_eq", lambda n: "ovh_cons_key=" + ("a=1/" * (n // 4))),
        ("r10_scale_ovh_nested_p20", lambda n: "ovh_cons_key=" + ("a%20b/" * (n // 6))),
        ("r10_scale_colon_pct2f_rep", lambda n: _join("tok", "en: ", s1, "%2f") * (n // 20)),
        ("r10_scale_prose_p20_rep_amp", lambda n: _join("api_", "key%20is%20", s1, "%26") * (n // 28)),
    ):
        t4 = med(sample_fn(4_000))
        t32 = med(sample_fn(32_000))
        ratio = t32 / max(t4, 1e-6)
        assert ratio < 15.0, f"{lbl} non-linear 8x ratio: {ratio:.2f}x ({t4:.4f}s -> {t32:.4f}s)"


def test_sanitize_diagnostic_round11_prose_header_keys():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic

    def assert_idemp(
        name: str,
        raw: str,
        *,
        expected: str | None = None,
        forbidden: tuple[str, ...] = (),
    ) -> str:
        p1 = san(raw)
        p2 = san(p1)
        p3 = san(p2)
        assert p1 == p2 == p3, f"{name} not idempotent:\n  P1={p1!r}\n  P2={p2!r}\n  P3={p3!r}"
        for tok in forbidden:
            assert tok not in p1, f"{name} leaked {tok!r} in P1={p1!r}"
        if expected is not None:
            assert p1 == expected, f"{name} mismatch:\n  got ={p1!r}\n  want={expected!r}"
        return p1

    q8 = _join("q8Fn", "5dRx")
    r7 = _join("r7Vb", "2nLw")
    k9 = _join("k9Qx", "3mZp")
    s3 = _join("s3cr", "3t91")
    a9 = _join("AbCd", "Ef99")
    z4 = _join("z4Hj", "8sKd")
    m2 = _join("m2Wc", "6pYt")

    r11_cases: list[tuple[str, str, str | None, tuple[str, ...]]] = [
        # All 8 Reviewer B10 C1 repros verbatim (secrets split via _join).
        ("r11_c1_http_pct20_x_api_key_is", _join("http://[REDACTED]%20x-api-", "key is%20", q8), "http://[REDACTED]%20x-api-key is%20[REDACTED]", (q8,)),
        ("r11_c1_http_sp_x_api_key_is", _join("http://[REDACTED] x-api-", "key is ", q8), "http://[REDACTED] x-api-key is [REDACTED]", (q8,)),
        ("r11_c1_http_pct20_x_auth_token_is", _join("http://[REDACTED]%20x-auth-", "token is%20", q8), "http://[REDACTED]%20x-auth-token is%20[REDACTED]", (q8,)),
        ("r11_c1_https_pair_tab_x_api_key_was", _join("https://[REDACTED]:[REDACTED] x-api-", "key\twas%20", r7), "https://[REDACTED]:[REDACTED] x-api-key was%20[REDACTED]", (r7,)),
        ("r11_c1_https_pair_sp_x_api_key_was", _join("https://[REDACTED]:[REDACTED] x-api-", "key was ", r7), "https://[REDACTED]:[REDACTED] x-api-key was [REDACTED]", (r7,)),
        ("r11_c1_ansi_red_x_api_key_was_pct27", _join("[REDACTED]\x1b[31m[REDACTED] x-api-", "key was %2527", k9, "%2527"), "[REDACTED] x-api-key was [REDACTED]", (k9,)),
        ("r11_c1_atsl_x_api_key_is", _join("[REDACTED] @/ x-api-", "key is ", s3), "[REDACTED] x-api-key is [REDACTED]", (s3,)),
        ("r11_c1_json_dblsl_amp_ovh_was", _join('{"%2540 //[REDACTED] &ovh_cons_', "key was%20", r7), '{"%2540 //[REDACTED] &ovh_cons_key was%20[REDACTED]', (r7,)),
        # Additional aligned prose secret/header/OVH/session_id keys.
        ("r11_hdr_x_access_token", _join("http://[REDACTED] x-access-", "token is ", a9), "http://[REDACTED] x-access-token is [REDACTED]", (a9,)),
        ("r11_hdr_x_session_token", _join("http://[REDACTED] x-session-", "token was ", a9), "http://[REDACTED] x-session-token was [REDACTED]", (a9,)),
        ("r11_hdr_x_csrf_token", _join("x-csrf-", "token is ", a9), "x-csrf-token is [REDACTED]", (a9,)),
        ("r11_hdr_x_xsrf_token", _join("x-xsrf-", "token was ", a9), "x-xsrf-token was [REDACTED]", (a9,)),
        ("r11_hdr_private_token", _join("private-", "token is ", a9), "private-token is [REDACTED]", (a9,)),
        ("r11_hdr_x_gitlab_token", _join("x-gitlab-", "token is ", a9), "x-gitlab-token is [REDACTED]", (a9,)),
        ("r11_hdr_x_github_token", _join("x-github-", "token was ", a9), "x-github-token was [REDACTED]", (a9,)),
        ("r11_hdr_x_webhook_secret", _join("x-webhook-", "secret is ", a9), "x-webhook-secret is [REDACTED]", (a9,)),
        ("r11_hdr_x_secret", _join("x-", "secret is ", a9), "x-secret is [REDACTED]", (a9,)),
        ("r11_hdr_x_ovh_consumer", _join("https://[REDACTED]:[REDACTED] X-Ovh-", "Consumer was ", r7), "https://[REDACTED]:[REDACTED] X-Ovh-Consumer was [REDACTED]", (r7,)),
        ("r11_ovh_pct5f_was", _join("ovh%5fcons%5f", "key was ", a9), "ovh%5fcons%5fkey was [REDACTED]", (a9,)),
        ("r11_session_id_hint", _join("http://[REDACTED]%20session_", 'id%20is%20"', a9, '"'), 'http://[REDACTED]%20session_id%20is%20"[REDACTED]"', (a9,)),
        # Mixed-case ANSI prose keys preserved (not stripped by _looks_like_smuggled_redact_val).
        ("r11_ansi_mixed_x_api_key", _join("[REDACTED]\x1b[31mX-Api-", "Key was ", r7), "[REDACTED]X-Api-Key was [REDACTED]", (r7,)),
        ("r11_ansi_mixed_x_auth_token", _join("[REDACTED]\x1b[31mX-Auth-", "Token was ", r7), "[REDACTED]X-Auth-Token was [REDACTED]", (r7,)),
        ("r11_ansi_lower_password", _join("[REDACTED]\x1b[31mpass", "word is ", r7), "[REDACTED]password is [REDACTED]", (r7,)),
        ("r11_ovh_nested_x_api_key_was", _join("ovh_cons_key=X-Api-", "Key was ", r7), "ovh_cons_key=X-Api-Key was [REDACTED]", (r7,)),
        # Glued token + key name must NOT masquerade as a suffix prose key name.
        ("r11_glued_secret_key", _join("https://[REDACTED]:[REDACTED] %252f%252f", z4, "client_secret\twas\t\\\"", m2, "\\\""), None, (z4,)),
        # Pure-case suffix-key prefixes preserved and their is/was values redacted.
        ("r11_suffix_done_cs", _join("url=//[REDACTED] [REDACTED] doneclient_", "secret was ", s3), "url=//[REDACTED] doneclient_secret was [REDACTED]", (s3,)),
        ("r11_suffix_svc_api_key", _join("http://[REDACTED] svc_api_", "key was ", a9), "http://[REDACTED] svc_api_key was [REDACTED]", (a9,)),
        ("r11_suffix_app_client_secret", _join("http://[REDACTED]%20app_client_", "secret was%20", r7), "http://[REDACTED]%20app_client_secret was%20[REDACTED]", (r7,)),
        ("r11_suffix_corp_refresh_token", _join("corp-refresh-", "token is ", q8), "corp-refresh-token is [REDACTED]", (q8,)),
        ("r11_suffix_upper_svc_api_key", _join("SVC_API_", "KEY is ", k9), "SVC_API_KEY is [REDACTED]", (k9,)),
    ]
    for name, raw, expected, forbidden in r11_cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)

    # Ambiguous bare prose words and non-secret metadata must stay untouched.
    for clean in (
        "the auth is ok",
        "auth is oauth2",
        "auth is custom123",
        "cookie is set",
        "authorization is delegated",
        "sid is 12345",
        "x-api-key format",
        "x-api-key rotated",
        "x-api-key is missing",
        "password is missing",
    ):
        assert_idemp(f"r11_pres_{clean}", clean, expected=clean)

    # 4k -> 32k linear scaling checks on Round 11 prose/header paths (process_time).
    def med(sample: str) -> float:
        san(sample)
        times: list[float] = []
        for _ in range(3):
            t0 = time.process_time()
            san(sample)
            times.append(time.process_time() - t0)
        return statistics.median(times)

    for lbl, sample_fn in (
        ("r11_scale_xapi_p20", lambda n: "x-api-key%20is%20" * (n // 17) + "ok"),
        ("r11_scale_ovh_was", lambda n: "ovh_cons_key was " * (n // 17) + "ok"),
        ("r11_scale_ovh_pct5f", lambda n: "ovh%5fcons%5fkey%20was%20" * (n // 25) + "ok"),
        ("r11_scale_ansi_xapi", lambda n: "[REDACTED]\x1b[31m" + "X-Api-Key was " * (n // 14) + "ok"),
        ("r11_scale_session_id", lambda n: "session_id is " * (n // 14) + "ok"),
    ):
        t4 = med(sample_fn(4_000))
        t32 = med(sample_fn(32_000))
        ratio = t32 / max(t4, 1e-6)
        assert ratio < 15.0, f"{lbl} non-linear 8x ratio: {ratio:.2f}x ({t4:.4f}s -> {t32:.4f}s)"


def test_sanitize_diagnostic_round12_ansi_kv_prefixes():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic

    def assert_idemp(name: str, raw: str, *, expected: str, forbidden: tuple[str, ...]) -> None:
        p1 = san(raw)
        p2 = san(p1)
        p3 = san(p2)
        assert p1 == p2 == p3, f"{name} not idempotent:\n  P1={p1!r}\n  P2={p2!r}\n  P3={p3!r}"
        for tok in forbidden:
            assert tok not in p1, f"{name} leaked {tok!r} in P1={p1!r}"
        assert p1 == expected, f"{name} mismatch:\n  got ={p1!r}\n  want={expected!r}"

    v3 = _join("v3Np", "8rTx")
    a9 = _join("AbCd", "Ef99")

    cases: list[tuple[str, str, str, tuple[str, ...]]] = [
        # Reviewer B11 C1 repros (secrets split via _join).
        ("r12_pw_eq_sq", _join("[REDACTED]\x1b[31mpass", "word='", v3, "'"), "[REDACTED]password='[REDACTED]'", (v3,)),
        ("r12_auth_tok_eq_sq", _join("[REDACTED]\x1b[31mauth_", "token='", v3, "'"), "[REDACTED]auth_token='[REDACTED]'", (v3,)),
        ("r12_auth_tok_p253d_sq", _join("[REDACTED]\x1b[31mauth_", "token%253d'", v3, "'"), "[REDACTED]auth_token%253d'[REDACTED]'", (v3,)),
        ("r12_api_key_eq_sq", _join("[REDACTED]\x1b[31mapi_", "key='", v3, "'"), "[REDACTED]api_key='[REDACTED]'", (v3,)),
        ("r12_client_sec_eq_sq", _join("[REDACTED]\x1b[31mclient_", "secret='", v3, "'"), "[REDACTED]client_secret='[REDACTED]'", (v3,)),
        ("r12_tok_p3d_sq", _join("[REDACTED]\x1b[31mtok", "en%3d'", v3, "'"), "[REDACTED]token%3d'[REDACTED]'", (v3,)),
        ("r12_pw_p253d_dq", _join('[REDACTED]\x1b[31mpass', 'word%253d"', v3, '"'), '[REDACTED]password%253d"[REDACTED]"', (v3,)),
        ("r12_ovh_cons_eq_sq", _join("[REDACTED]\x1b[31movh_cons_", "key='", v3, "'"), "[REDACTED]ovh_cons_key='[REDACTED]'", (v3,)),
        ("r12_x_api_key_eq_sq", _join("[REDACTED]\x1b[31mx-api-", "key='", v3, "'"), "[REDACTED]x-api-key='[REDACTED]'", (v3,)),
        # Unquoted, spaced, uppercase pct, colon, embedded ANSI, and escaped '=' variants.
        ("r12_pw_eq_unquoted", _join("[REDACTED]\x1b[31mpass", "word=", v3), "[REDACTED]password=[REDACTED]", (v3,)),
        ("r12_auth_tok_eq_unquoted", _join("[REDACTED]\x1b[31mauth_", "token=", v3), "[REDACTED]auth_token=[REDACTED]", (v3,)),
        ("r12_pw_p3d_unquoted", _join("[REDACTED]\x1b[31mpass", "word%3d", v3), "[REDACTED]password%3d[REDACTED]", (v3,)),
        ("r12_auth_tok_p253d_unquoted", _join("[REDACTED]\x1b[31mauth_", "token%253d", v3), "[REDACTED]auth_token%253d[REDACTED]", (v3,)),
        ("r12_pw_eq_sp_sq", _join("[REDACTED]\x1b[31mpass", "word= '", v3, "'"), "[REDACTED]password= '[REDACTED]'", (v3,)),
        ("r12_pw_emb_ansi_eq", _join("[REDACTED]\x1b[31mpass\x1b[0m", "word='", v3, "'"), "[REDACTED]password='[REDACTED]'", (v3,)),
        ("r12_pw_end_ansi_p253d", _join("[REDACTED]\x1b[31mpass", "word\x1b[0m%253d'", v3, "'"), "[REDACTED]password%253d'[REDACTED]'", (v3,)),
        ("r12_pw_u003d_sq", _join("[REDACTED]\x1b[31mpass", "word\\u003d'", v3, "'"), "[REDACTED]password\\u003d'[REDACTED]'", (v3,)),
        ("r12_pw_x3d_sq", _join("[REDACTED]\x1b[31mpass", "word\\x3d'", v3, "'"), "[REDACTED]password\\x3d'[REDACTED]'", (v3,)),
        ("r12_pw_ansi_u003d_sq", _join("[REDACTED]\x1b[31mpass", "word\x1b[0m\\u003d'", v3, "'"), "[REDACTED]password\\u003d'[REDACTED]'", (v3,)),
        ("r12_pw_u003d_unquoted", _join("[REDACTED]\x1b[31mpass", "word\\u003d", v3), "[REDACTED]password\\u003d[REDACTED]", (v3,)),
        ("r12_ovh_p3D_sq", _join("[REDACTED]\x1b[31movh_cons_", "key%3D'", v3, "'"), "[REDACTED]ovh_cons_key%3D'[REDACTED]'", (v3,)),
        ("r12_xapi_p253D_sq", _join("[REDACTED]\x1b[31mX-Api-", "Key%253D'", v3, "'"), "[REDACTED]X-Api-Key%253D'[REDACTED]'", (v3,)),
        ("r12_pw_p3a_sq", _join("[REDACTED]\x1b[31mpass", "word%3a'", v3, "'"), "[REDACTED]password%3a'[REDACTED]'", (v3,)),
        ("r12_tok_p253a_sq", _join("[REDACTED]\x1b[31mtok", "en%253a'", v3, "'"), "[REDACTED]token%253a'[REDACTED]'", (v3,)),
        ("r12_pw_colon_unquoted", _join("[REDACTED]\x1b[31mpass", "word:", v3), "[REDACTED]password:[REDACTED]", (v3,)),
        ("r12_pw_colon_sp_unquoted", _join("[REDACTED]\x1b[31mpass", "word: ", v3), "[REDACTED]password: [REDACTED]", (v3,)),
        ("r12_b11_fuzz_row", _join("[REDACTED]\x1b[31mauth_", "token%253d'", v3, "'%2520secret\\x3d\\'[REDACTED]\\'"), "[REDACTED]auth_token%253d'[REDACTED]'%2520secret\\x3d\\'[REDACTED]\\'", (v3,)),
        # Non-key base64/trailing-'=' secrets after ANSI MUST still be stripped.
        ("r12_nonkey_b64_eq_1", _join("[REDACTED]\x1b[31m", v3, "="), "[REDACTED]", (v3,)),
        ("r12_nonkey_b64_eq_2", _join("[REDACTED]\x1b[31m", a9, "="), "[REDACTED]", (a9,)),
        ("r12_nonkey_p3d", _join("[REDACTED]\x1b[31m", v3, "%3d"), "[REDACTED]", (v3,)),
    ]
    for name, raw, expected, forbidden in cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)

    # 4k -> 32k linear scaling check on repeated ANSI-preceded KV prefixes (process_time).
    def med(sample: str) -> float:
        san(sample)
        times: list[float] = []
        for _ in range(3):
            t0 = time.process_time()
            san(sample)
            times.append(time.process_time() - t0)
        return statistics.median(times)

    for lbl, sample_fn in (
        ("r12_scale_ansi_pw_eq", lambda n: ("[REDACTED]\x1b[31mpassword='[REDACTED]' ") * (n // 38)),
        ("r12_scale_ansi_at_p253d", lambda n: ("[REDACTED]\x1b[31mauth_token%253d'[REDACTED]' ") * (n // 43)),
        ("r12_scale_ansi_esc_eq", lambda n: ("[REDACTED]\x1b[31mpassword\x1b[0m\\u003d'[REDACTED]' ") * (n // 47)),
    ):
        t4 = med(sample_fn(4_000))
        t32 = med(sample_fn(32_000))
        ratio = t32 / max(t4, 1e-6)
        assert ratio < 15.0, f"{lbl} non-linear 8x ratio: {ratio:.2f}x ({t4:.4f}s -> {t32:.4f}s)"


def test_sanitize_diagnostic_round13_ansi_kv_lb_and_ws():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic

    def assert_idemp(name: str, raw: str, *, expected: str, forbidden: tuple[str, ...]) -> None:
        p1 = san(raw)
        p2 = san(p1)
        p3 = san(p2)
        assert p1 == p2 == p3, f"{name} not idempotent:\n  P1={p1!r}\n  P2={p2!r}\n  P3={p3!r}"
        for tok in forbidden:
            assert tok not in p1, f"{name} leaked {tok!r} in P1={p1!r}"
        assert p1 == expected, f"{name} mismatch:\n  got ={p1!r}\n  want={expected!r}"

    v3 = _join("v3Np", "8rTx")
    a9 = _join("AbCd", "Ef99")

    cases: list[tuple[str, str, str, tuple[str, ...]]] = [
        # Reviewer B12 C1 repros (CSI 'm' before KV head + ANSI/whitespace before separator).
        ("r13_x_api_key_sp_col_sq", _join("[REDACTED]\x1b[31mX-Api-", "Key : '", v3, "'"), "[REDACTED]X-Api-Key : [REDACTED]", (v3,)),
        ("r13_x_auth_tok_sp_col_sq", _join("[REDACTED]\x1b[31mX-Auth-", "Token : '", v3, "'"), "[REDACTED]X-Auth-Token : [REDACTED]", (v3,)),
        ("r13_pw_ansi_sp_eq_sq", _join("[REDACTED]\x1b[31mpass", "word\x1b[0m = '", v3, "'"), "[REDACTED]password = '[REDACTED]'", (v3,)),
        ("r13_pw_emb_ansi_sp_eq_sq", _join("[REDACTED]\x1b[31mpass\x1b[0m", "word = '", v3, "'"), "[REDACTED]password = '[REDACTED]'", (v3,)),
        ("r13_pw_ansi_sp_col_sq", _join("[REDACTED]\x1b[31mpass", "word\x1b[0m : '", v3, "'"), "[REDACTED]password : '[REDACTED]'", (v3,)),
        ("r13_pw_ansi_sp_eq_uq", _join("[REDACTED]\x1b[31mpass", "word\x1b[0m = ", v3), "[REDACTED]password = [REDACTED]", (v3,)),
        ("r13_x_emb_ansi_api_key_col", _join("[REDACTED]\x1b[31mX-\x1b[0mApi-", "Key : '", v3, "'"), "[REDACTED]X-Api-Key : [REDACTED]", (v3,)),
        ("r13_x_api_key_col_p20_escsq", _join("[REDACTED]\x1b[31mX-Api-", "Key : %20\\'", v3, "\\'"), "[REDACTED]X-Api-Key : %20[REDACTED]", (v3,)),
        ("r13_pw_ansi_p20_eq_sq", _join("[REDACTED]\x1b[31mpass", "word\x1b[0m%20=%20'", v3, "'"), "[REDACTED]password%20=%20'[REDACTED]'", (v3,)),
        ("r13_pw_ansi_p20_p3a_sq", _join("[REDACTED]\x1b[31mpass", "word\x1b[0m%20%3a%20'", v3, "'"), "[REDACTED]password%20%3a%20'[REDACTED]'", (v3,)),
        ("r13_pw_emb_ansi_sp_col_sq", _join("[REDACTED]\x1b[31mpass\x1b[0m", "word : '", v3, "'"), "[REDACTED]password : '[REDACTED]'", (v3,)),
        ("r13_pw_ansi_p20_p3d_p20_uq", _join("[REDACTED]\x1b[31mpass", "word\x1b[0m%20%3d%20", v3), "[REDACTED]password%20%3d%20[REDACTED]", (v3,)),
        ("r13_pw_ansi_p20_u003d_p20_uq", _join("[REDACTED]\x1b[31mpass", "word\x1b[0m%20\\u003d%20", v3), "[REDACTED]password%20\\u003d%20[REDACTED]", (v3,)),
        ("r13_pw_ansi_ws_ansi_p253D", _join("[REDACTED]\x1b[31mpass", "word\x1b[0m %20 \x1b[31m%253D'", v3, "'"), "[REDACTED]password %20 %253D'[REDACTED]'", (v3,)),
        ("r13_pw_ansi_ws_ansi_p253A", _join("[REDACTED]\x1b[31mpass", "word\x1b[0m %20 \x1b[31m%253A'", v3, "'"), "[REDACTED]password %20 %253A'[REDACTED]'", (v3,)),
        ("r13_x_api_key_col_p2520_sq", _join("[REDACTED]\x1b[31mx-api-", "key : %2520'", v3, "'"), "[REDACTED]x-api-key : %2520[REDACTED]", (v3,)),
        ("r13_pw_sp_eq_sq", _join("[REDACTED]\x1b[31mpass", "word = '", v3, "'"), "[REDACTED]password = '[REDACTED]'", (v3,)),
        ("r13_pw_sp_col_sq", _join("[REDACTED]\x1b[31mpass", "word : '", v3, "'"), "[REDACTED]password : '[REDACTED]'", (v3,)),
        ("r13_x_api_key_c1_p27", _join("[REDACTED]\x1b[1;32mX-Api-", "Key : \x1b[0m%27", a9, "%27"), "[REDACTED]X-Api-Key : [REDACTED]", (a9,)),
        ("r13_x_api_key_csi_c1_p2520", _join("[REDACTED]\x9b31mX-Api\x1b[0m-", "Key : %2520\\'", v3, "\\'"), "[REDACTED]X-Api-Key : %2520[REDACTED]", (v3,)),
        # Negative controls: non-key trailing '=' after ANSI MUST still be stripped.
        ("r13_nonkey_v3_eq", _join("[REDACTED]\x1b[31m", v3, "="), "[REDACTED]", (v3,)),
        ("r13_nonkey_a9_eq", _join("[REDACTED]\x1b[31m", a9, "="), "[REDACTED]", (a9,)),
    ]
    for name, raw, expected, forbidden in cases:
        assert_idemp(name, raw, expected=expected, forbidden=forbidden)

    def med(sample: str) -> float:
        san(sample)
        times: list[float] = []
        for _ in range(3):
            t0 = time.process_time()
            san(sample)
            times.append(time.process_time() - t0)
        return statistics.median(times)

    for lbl, sample_fn in (
        ("r13_scale_ansi_xapi_col", lambda n: ("[REDACTED]\x1b[31mX-Api-Key : '[REDACTED]' ") * (n // 41)),
        ("r13_scale_ansi_ws_eq", lambda n: ("[REDACTED]\x1b[31mpassword\x1b[0m %20 \x1b[31m%253D'[REDACTED]' ") * (n // 49)),
    ):
        t4 = med(sample_fn(4_000))
        t32 = med(sample_fn(32_000))
        ratio = t32 / max(t4, 1e-6)
        assert ratio < 15.0, f"{lbl} non-linear 8x ratio: {ratio:.2f}x ({t4:.4f}s -> {t32:.4f}s)"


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


def test_codeql_host_regex_and_invisible_bidi_regression():
    import time

    mod = _load_template()

    # Exact host-label semantics preserved without ambiguous [a-z0-9-]* backtracking.
    strict_re = mod._CLEAN_HOST_STRICT_RE
    raw_at_re = mod._RAW_HOST_AFTER_AT_RE
    assert "[a-z0-9-]*[a-z]" not in strict_re.pattern
    assert "[a-z0-9-]*[a-z]" not in raw_at_re.pattern

    valid_hosts = (
        "localhost",
        "127.0.0.1",
        "[::1]",
        "example.com",
        "sub.0-9a.example",
        "a.1b",
        "a.b1",
        "a.1-2-b.3c",
        "a.0a0-b1",
        "UPPER.Case-9.IO",
    )
    invalid_hosts = (
        "",
        "single",
        "a.123",
        "a.1-2-3",
        "a.123.456",
        "1.2.3",
        "a..b",
        "a.",
        ".a",
        "a.b!",
    )
    for host in valid_hosts:
        assert strict_re.fullmatch(host) is not None, f"strict rejected {host!r}"
        assert strict_re.fullmatch(f"{host}:8443") is not None, f"strict rejected port {host!r}"
        assert raw_at_re.match(host) is not None, f"raw_at rejected {host!r}"
        assert raw_at_re.match(f"{host}:8443/path") is not None, f"raw_at rejected path {host!r}"
    for host in invalid_hosts:
        assert strict_re.fullmatch(host) is None, f"strict accepted {host!r}"
        assert raw_at_re.match(host) is None, f"raw_at accepted {host!r}"

    # Worst-case non-matching inputs stay linear (<20ms solo process_time).
    for sample in ("aa." * 2000 + "!", "-." + "aa." * 2000 + "!"):
        for rx_name, fn in (
            ("strict", strict_re.fullmatch),
            ("raw_at", raw_at_re.match),
        ):
            t0 = time.process_time()
            res = fn(sample)
            elapsed = time.process_time() - t0
            assert res is None, f"{rx_name} matched bad sample"
            assert elapsed < 0.020, f"{rx_name} took {elapsed:.4f}s on len={len(sample)}"

    # Raw-string _INVISIBLE_BIDI_RE still strips lone surrogates, bidi overrides, and VS supplement.
    bidi_re = mod._INVISIBLE_BIDI_RE
    for ch in ("\ud800", "\u202e", "\U000e0100"):
        assert bidi_re.sub("", f"a{ch}b") == "ab", f"bidi failed to strip U+{ord(ch):X}"
        assert mod._has_unsafe_text(f"a{ch}b") is True, f"_has_unsafe_text missed U+{ord(ch):X}"
