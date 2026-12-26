"""Unit tests for .github/scripts/publish-roster.py hardening."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / ".github" / "scripts" / "publish-roster.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module():
    spec = importlib.util.spec_from_file_location("publish_roster_mod", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


pr = _load_module()
RED = _join("[", "REDAC", "TED", "]")


def _make_minimal_repo(root: Path, *, roster_script_text: str | None = None) -> Path:
    (root / "bin").mkdir(parents=True, exist_ok=True)
    (root / "skills" / "alpha").mkdir(parents=True, exist_ok=True)
    (root / "skills" / "alpha" / "SKILL.md").write_text(
        "---\nname: alpha\ndescription: Alpha skill.\n---\n",
        encoding="utf-8",
    )
    script = root / "bin" / "ade-roster"
    if roster_script_text is None:
        script.write_text((REPO / "bin" / "ade-roster").read_text(encoding="utf-8"), encoding="utf-8")
    else:
        script.write_text(roster_script_text, encoding="utf-8")
    script.chmod(0o755)
    return root


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout.strip()


def _init_git_with_remote(tmp_path: Path, *, roster_script_text: str | None = None) -> tuple[Path, Path]:
    root = _make_minimal_repo(tmp_path / "repo", roster_script_text=roster_script_text)
    remote = tmp_path / "remote.git"
    remote.mkdir()
    _git(remote, "init", "--bare")
    _git(root, "init", "-b", "master")
    _git(root, "config", "user.name", "Test")
    _git(root, "config", "user.email", "test@example.com")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "initial")
    _git(root, "remote", "add", "origin", str(remote))
    return root, remote


def _assert_idem(sample: str) -> str:
    once = pr.sanitize_text(sample)
    twice = pr.sanitize_text(once)
    assert twice == once, f"non-idempotent:\n1: {once!r}\n2: {twice!r}"
    return once


def test_validate_oid():
    sha1 = "a" * 40
    sha256 = "0123456789abcdef" * 4
    assert pr._validate_oid(sha1, "HEAD") == sha1
    assert pr._validate_oid(sha256, "blob") == sha256
    for bad in ("", "a" * 39, "a" * 41, "A" * 40, "g" * 40, sha1 + "\n", f" {sha1}"):
        with pytest.raises(pr.PublishError):
            pr._validate_oid(bad, "test")


def test_validate_root_rejects_bad_paths_and_symlinks(tmp_path: Path):
    for bad in (
        "",
        "bad\x00path",
        "bad\npath",
        "bad\x1bpath",
        "bad\x7fpath",
        "bad\x85path",
        "bad\ud800path",
        "a" * (pr.MAX_PATH_LEN + 1),
        "\u4e2d" * 1500,  # 1500 chars <= 4096, 4500 UTF-8 bytes > 4096
    ):
        with pytest.raises(pr.PublishError):
            pr._validate_root(bad)
    assert pr.main(["--root", ""]) == 1

    missing = tmp_path / "missing"
    with pytest.raises(pr.PublishError):
        pr._validate_root(missing)

    regular = tmp_path / "file"
    regular.write_text("x", encoding="utf-8")
    with pytest.raises(pr.PublishError):
        pr._validate_root(regular)

    sym_root = tmp_path / "sym_bin"
    real_bin = tmp_path / "real_bin"
    real_bin.mkdir()
    (sym_root / "skills").mkdir(parents=True)
    os.symlink(real_bin, sym_root / "bin")
    with pytest.raises(pr.PublishError):
        pr._validate_root(sym_root)

    sym_skills = tmp_path / "sym_skills"
    real_skills = tmp_path / "real_skills"
    real_skills.mkdir()
    (sym_skills / "bin").mkdir(parents=True)
    os.symlink(real_skills, sym_skills / "skills")
    with pytest.raises(pr.PublishError):
        pr._validate_root(sym_skills)


def test_open_and_read_regular_guards(tmp_path: Path):
    reg = tmp_path / "regular.txt"
    reg.write_bytes(b"hello")
    assert pr._open_and_read_regular(reg, max_bytes=10, label="reg") == b"hello"

    with pytest.raises(pr.PublishError):
        pr._open_and_read_regular(reg, max_bytes=4, label="reg")

    sym = tmp_path / "link.txt"
    os.symlink(reg, sym)
    with pytest.raises(pr.PublishError):
        pr._open_and_read_regular(sym, max_bytes=10, label="sym")

    d = tmp_path / "subdir"
    d.mkdir()
    with pytest.raises(pr.PublishError):
        pr._open_and_read_regular(d, max_bytes=10, label="dir")

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(pr.PublishError):
        pr._open_and_read_regular(fifo, max_bytes=10, label="fifo")


def test_publish_rejects_bad_roster_script(tmp_path: Path):
    root = _make_minimal_repo(tmp_path / "repo")
    target = root / "bin" / "ade-roster"
    other = tmp_path / "other.py"
    other.write_text("# other\n", encoding="utf-8")
    target.unlink()
    os.symlink(other, target)
    with pytest.raises(pr.PublishError):
        pr.publish(root)

    target.unlink()
    target.write_bytes(b"")
    with pytest.raises(pr.PublishError):
        pr.publish(root)

    target.write_bytes(b"print(1)\x00bad")
    with pytest.raises(pr.PublishError):
        pr.publish(root)

    target.write_bytes(b"x" * (pr.MAX_SCRIPT_BYTES + 1))
    with pytest.raises(pr.PublishError):
        pr.publish(root)


def test_env_and_home_validation():
    base = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/tmp/user",
        "GIT_DIR": "/evil",
        "GIT_WORK_TREE": "/evil",
        "GIT_INDEX_FILE": "/evil",
        "LD_PRELOAD": "/evil.so",
        "PYTHONPATH": "/evil_py",
        "PYTHONSTARTUP": "/evil_start.py",
    }
    git_env = pr._build_git_env(base)
    assert git_env["GIT_TERMINAL_PROMPT"] == "0"
    assert git_env["GIT_AUTHOR_NAME"] == "github-actions[bot]"
    assert git_env["GIT_COMMITTER_NAME"] == "github-actions[bot]"
    for stripped in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "LD_PRELOAD"):
        assert stripped not in git_env

    roster_env = pr._build_roster_env(base)
    for stripped in ("PYTHONPATH", "PYTHONSTARTUP", "LD_PRELOAD"):
        assert stripped not in roster_env

    for ok_home in ("", "/tmp/clean"):
        assert pr._build_git_env({"HOME": ok_home})["HOME"] == ok_home
    assert "HOME" not in pr._build_git_env({})

    for bad_home in (
        "a" * (pr.MAX_HOME_LEN + 1),
        "\u4e2d" * 1500,  # 1500 chars <= 4096, 4500 UTF-8 bytes > 4096
        "/tmp/bad\x00x",
        "/tmp/bad\nx",
        "/tmp/bad\x1bx",
        "/tmp/bad\x7fx",
        "/tmp/bad\ud800x",
    ):
        with pytest.raises(pr.PublishError):
            pr._build_git_env({"HOME": bad_home})
        with pytest.raises(pr.PublishError):
            pr._build_roster_env({"HOME": bad_home})


def test_run_subprocess_normal_stdin_and_replace():
    rc, out, err = pr._run_subprocess(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok:' + b'\\xff' + b'!')"],
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        timeout=10.0,
        input_bytes=None,
        label="test-replace",
    )
    assert rc == 0
    assert out == "ok:\ufffd!"
    assert err == ""

    payload = b"x" * 150_000
    rc, out, err = pr._run_subprocess(
        [sys.executable, "-c", "import sys; d = sys.stdin.buffer.read(); print(len(d))"],
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        timeout=10.0,
        input_bytes=payload,
        max_input_bytes=200_000,
        label="test-stdin",
    )
    assert rc == 0
    assert out.strip() == str(len(payload))
    assert err == ""

    rc, out, err = pr._run_subprocess(
        [sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(3)"],
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        timeout=10.0,
        input_bytes=b"ignored" * 20_000,
        max_input_bytes=200_000,
        label="test-broken-pipe",
    )
    assert rc == 3
    assert out == ""
    assert err == "boom"


def test_run_subprocess_bounds_and_invalid_timeout():
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    for bad in (0.0, -1.0, float("nan"), float("inf")):
        with pytest.raises(pr.PublishError):
            pr._run_subprocess([sys.executable, "-c", "pass"], env=env, timeout=bad, label="bad-to")

    with pytest.raises(pr.PublishError):
        pr._run_subprocess(
            [sys.executable, "-c", "pass"],
            env=env,
            timeout=5.0,
            input_bytes=b"12345",
            max_input_bytes=4,
            label="big-in",
        )

    with pytest.raises(pr.PublishError):
        pr._run_subprocess(
            [sys.executable, "-c", "import sys; sys.stdout.write('x' * 5000)"],
            env=env,
            timeout=5.0,
            max_stdout_bytes=100,
            label="big-out",
        )

    with pytest.raises(pr.PublishError):
        pr._run_subprocess(
            [sys.executable, "-c", "import sys; sys.stderr.write('x' * 5000)"],
            env=env,
            timeout=5.0,
            max_stderr_bytes=100,
            label="big-err",
        )


def test_run_subprocess_timeout_kills_process_group(tmp_path: Path):
    pid_file = tmp_path / "grandchild.pid"
    code = (
        "import subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
        "time.sleep(30)"
    )
    with pytest.raises(pr.PublishError, match="timed out"):
        pr._run_subprocess(
            [sys.executable, "-c", code],
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            timeout=0.5,
            label="sleepy",
        )
    assert pid_file.exists()
    gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            os.kill(gc_pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        os.kill(gc_pid, signal.SIGKILL)
        pytest.fail("grandchild process survived timeout killpg")


def test_main_keyboard_interrupt_returns_130(tmp_path: Path):
    with mock.patch.object(pr, "publish", side_effect=KeyboardInterrupt):
        rc = pr.main(["--root", str(tmp_path)])
    assert rc == 130


def test_sanitizer_strips_ansi_osc_csi_bidi_controls_surrogates():
    tok = _join("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2")
    raw = (
        "\x1b]0;evil-title\x07"
        "\x1b[31merr\x1b[0m "
        "\x1bP1$q\x1b\\"
        "\x9b32mhi\x9bm"
        "\u202espoof\u2066iso\u2069\ufeff"
        "\x00\x01\x08\x7f\x85"
        "\ud800 "
        + _join("gh", "\x1b[31m", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2")
    )
    out = _assert_idem(raw)
    assert "\x1b" not in out
    assert "\x9b" not in out
    assert "\u202e" not in out
    assert "\u2066" not in out
    assert "\ufeff" not in out
    assert "\x00" not in out
    assert "\ud800" not in out
    assert "evil-title" not in out
    assert tok not in out
    assert RED in out


def test_sanitizer_secret_classes_and_idempotence():
    pem_hdr = _join("-----BEGIN ", "RSA ", "PRI", "VATE ", "KEY-----")
    pem_end = _join("-----END ", "RSA ", "PRI", "VATE ", "KEY-----")
    ppk_lines = _join("Pri", "vate", "-", "Lines: 2")
    ppk_mac = _join("Pri", "vate", "-", "MAC: deadbeef01234567")
    der_blob = _join("MII", "A" * 80)
    der_ed = _join("MC4CAQAw", "B" * 76)
    slack_short = _join("https://hooks.", "sla", "ck.com/services/", "T12345/B12345/abc123def456")
    disc_v = _join("https://dis", "cord.com/api/v10/web", "hooks/123456789/abc_def.123")
    disc_plain = _join("https://dis", "cordapp.com/api/web", "hooks/123456789/abc_def.123")
    disc_rel = _join("/api/v9/web", "hooks/999999/shorttok1")
    uri_cred = _join("https://", "alice", ":", "s3cr3t!", "@host.example/repo")
    https_sp = _join("https://  ", "alice", ":", "s3cr3t!", " @host.example/repo")
    pct_mix = _join("user%3A", "s3cr3t", "%40host%2Fpath and a%40b%2540c@d/e")
    red_at_bare = f"{RED}@abcdef0123456789"
    env_tok = _join("API_", "TOK", "EN=val123456")
    env_exp = _join("export DB_", "PASS", "WORD='hunter2x'")
    yaml_pw = _join("  app_", "pass", "word: sampleval99 # comment")
    json_tok = _join('{"auth_', 'tok', 'en": "tokval999"}')
    json_pw = _join('{"', 'pass', 'word": "pwval999"}')
    json_esc = _join(r'{\"api_', 'key', r'\":\"escval999\"}')
    cli_u_eq = _join("curl --us", "er=alice:p4ss")
    cli_u_sp = _join("curl --us", "er alice:p4ss")
    cli_u_s = _join("curl ", "-u ", "ali", "ce", ":", "p@ss", "/", "word")
    cli_u_g = _join("curl ", "-u", "ali", "ce", ":", "p4", "ss")
    cli_u_colon_sp = _join("curl ", "-u ", "ali", "ce", " : ", "s3cr", "3t")
    cli_u_after_sp = _join("curl ", "-u ", "ali", "ce", ": ", "s3cr", "3t")
    cli_u_before_sp = _join("curl ", "-u ", "ali", "ce", " :", "s3cr", "3t")
    cli_u_quoted_d = _join("curl ", "-u ", '"', "ali", "ce", ":", "p4", "ss", '"')
    cli_u_quoted_s = _join("curl ", "-u ", "'", "ali", "ce", ":", "p4", "ss", "'")
    cli_u_glued_q = _join("curl ", "-u", '"', "ali", "ce", ":", "p4", "ss", '"')
    cli_user_eq_q = _join("curl ", "--us", "er=", '"', "ali", "ce", ":", "p4", "ss", '"')
    cli_user_sp_q = _join("curl ", "--us", "er ", '"', "ali", "ce", ":", "p4", "ss", '"')
    ppk_esc_v2_n = _join(
        "PuTTY-User-Key-File-2: ssh-rsa\\nEn",
        "cryption: none\\nPri",
        "vate-Lines: 1\\nAAAA",
        "escSecretV2N\\nPri",
        "vate-MAC: deadbeef01234567",
    )
    ppk_esc_v2_rn = _join(
        "PuTTY-User-Key-File-2: ssh-rsa\\r\\nEn",
        "cryption: none\\r\\nPri",
        "vate-Lines: 1\\r\\nAAAA",
        "escSecretV2RN\\r\\nPri",
        "vate-MAC: deadbeef01234567",
    )
    ppk_esc_v2_r = _join(
        "PuTTY-User-Key-File-2: ssh-rsa\\rEn",
        "cryption: none\\rPri",
        "vate-Lines: 1\\rAAAA",
        "escSecretV2R\\rPri",
        "vate-MAC: deadbeef01234567",
    )
    ppk_esc_v3_r = _join(
        "PuTTY-User-Key-File-3: ssh-ed25519\\rEn",
        "cryption: none\\rArgon2-Salt: 00112233\\rPri",
        "vate-Lines: 1\\rAAAA",
        "escSecretV3R\\rPri",
        "vate-MAC: deadbeef01234567",
    )
    ppk_esc_hdrless = _join("Pri", "vate-Lines: 1\\nAAAA", "escHdrless99\\nPri", "vate-MAC: deadbeef")
    ppk_esc_v2_bad_tail = _join(
        "PuTTY-User-Key-File-2: ssh-rsa\\nPri",
        "vate-Lines: 1\\nAAAA",
        "escBadTail99\\nnot-a-mac-tail",
    )
    age_41 = _join("AGE", "-", "SEC", "RET", "-", "KEY", "-", "1" + "Q" * 25)
    age_59 = _join("AGE", "-", "SEC", "RET", "-", "KEY", "-", "1" + "Z" * 43)
    digest_standalone = _join("Di", "gest username=\"a\", realm=\"r\", response=\"", "digResp999", "\"")
    digest_dbl_bracket = _join("[[Di", "gest username=\"a\", response=\"", "digBrk999", "\"]]")
    digest_in_dbl_bracket = _join("Di", "gest [[username=\"a\", response=\"", "digInBrk9", "\"]]")
    digest_auth_dbl_bracket = _join(
        "[[Auth", "orization: Di", "gest username=\"a\", response=\"", "digAuth999", "\"]]"
    )
    digest_red_smug = _join("Di", "gest ", RED, "\"a\", response=\"", "digSmug999", "\"")
    digest_esc_json = _join(
        r"{\"h\": \"Di", "gest username=\\\\\\\"a\\\\\\\", response=\\\\\\\"", "digEsc999", r"\\\"\"}"
    )
    slack_gov = _join(
        "https://hooks.", "sla", "ck-gov.com/services/", "T12345/B12345/abc123def456"
    )
    red_smug_at_slash_1 = _join(RED, "/", "smugAtSl99", "@example.com")
    red_smug_at_slash_2 = _join("https://", RED, "@", "p1", "/", "smugAtSl88", "@example.com")
    red_smug_at_slash_3 = _join(RED, "@/", "smugAtSl77")
    red_smug_at_slash_4 = _join("https://", RED, " ", "smugUri66", "@example.com")
    red_smug_tok_sp = _join("API_", "TOK", "EN=", RED, " ", "smugTokSp99")
    red_smug_tok_sp_uri = _join("https://example.com/p?", "tok", "en=", RED, " ", "smugUriSp99", "&ok=1")
    eq_dbl_red_red_sp = _join("url=//", RED, " ", RED, " ", "eqDblLeak99")
    eq_dbl_bare = _join("//", RED, " ", RED, " ", "eqBareLeak99")
    eq_dbl_slash_sep = _join("x=//", RED, "//", RED, " ", "eqSlLeak99")
    cli_bearer_dbl = _join("curl -H \"Auth", "orization: Bea", "rer //", RED, " ", "brDblLeak99", "\"")
    cli_bearer_dbl_dbl = _join(
        "curl -H \"Auth", "orization: Bea", "rer //", RED, " ", RED, " ", "brDbl2Leak9", "\""
    )
    cli_oauth2_bearer = _join("curl --oauth2-bea", "rer //", RED, " ", "oa2Leak99")
    crlf_h = _join("Auth", "orization: Bea", "rer tok999\r\nHost: ok")
    crlf_esc = _join("X-Auth-", "Tok", r"en: abc999\r\nX-Ok: 1")
    ovh_h = _join("X-Ov", "h-Con", "sumer: ovhval123\rX-Ov", "h-Sig", "nature: sig123")
    nocolon = _join("X-Auth-", "Tok", "en rawtok12345")
    prose_b = _join("sent bea", "rer tokXYZ999. Next")
    prose_t = _join("the ", "tok", "en is s3cr3tVal99. Next")
    trail_q = _join("app_", "pass", "word='myval99'. Next")
    dbl_sp = _join("//x=", RED, " leaked12345")

    samples = [
        (f"{pem_hdr}\rbodyline1\rbodyline2\r{pem_end}", "bodyline1"),
        (f"{pem_hdr}\nbodyunclosed", "bodyunclosed"),
        (f"{ppk_lines}\rkeyline1\rkeyline2\r{ppk_mac}", "keyline1"),
        (ppk_esc_v2_n, "escSecretV2N"),
        (ppk_esc_v2_rn, "escSecretV2RN"),
        (ppk_esc_v2_r, "escSecretV2R"),
        (ppk_esc_v3_r, "escSecretV3R"),
        (ppk_esc_hdrless, "escHdrless99"),
        (ppk_esc_v2_bad_tail, "escBadTail99"),
        (f"blob={der_blob}", "A" * 40),
        (f"blob={der_ed}", "B" * 40),
        (age_41, "Q" * 20),
        (age_59, "Z" * 20),
        (digest_standalone, "digResp999"),
        (digest_dbl_bracket, "digBrk999"),
        (digest_in_dbl_bracket, "digInBrk9"),
        (digest_auth_dbl_bracket, "digAuth999"),
        (digest_red_smug, "digSmug999"),
        (digest_esc_json, "digEsc999"),
        (slack_short, "abc123def456"),
        (slack_gov, "abc123def456"),
        (disc_v, "abc_def.123"),
        (disc_plain, "abc_def.123"),
        (disc_rel, "shorttok1"),
        (uri_cred, "s3cr3t!"),
        (https_sp, "s3cr3t!"),
        (pct_mix, "s3cr3t"),
        (red_at_bare, "abcdef0123456789"),
        (red_smug_at_slash_1, "smugAtSl99"),
        (red_smug_at_slash_2, "smugAtSl88"),
        (red_smug_at_slash_3, "smugAtSl77"),
        (red_smug_at_slash_4, "smugUri66"),
        (red_smug_tok_sp, "smugTokSp99"),
        (red_smug_tok_sp_uri, "smugUriSp99"),
        (eq_dbl_red_red_sp, "eqDblLeak99"),
        (eq_dbl_bare, "eqBareLeak99"),
        (eq_dbl_slash_sep, "eqSlLeak99"),
        (cli_bearer_dbl, "brDblLeak99"),
        (cli_bearer_dbl_dbl, "brDbl2Leak9"),
        (cli_oauth2_bearer, "oa2Leak99"),
        (env_tok, "val123456"),
        (env_exp, "hunter2x"),
        (yaml_pw, "sampleval99"),
        (json_tok, "tokval999"),
        (json_pw, "pwval999"),
        (json_esc, "escval999"),
        (cli_u_eq, _join("p4", "ss")),
        (cli_u_sp, _join("p4", "ss")),
        (cli_u_s, _join("p@ss", "/", "word")),
        (cli_u_g, _join("p4", "ss")),
        (cli_u_colon_sp, _join("s3cr", "3t")),
        (cli_u_after_sp, _join("s3cr", "3t")),
        (cli_u_before_sp, _join("s3cr", "3t")),
        (cli_u_quoted_d, _join("p4", "ss")),
        (cli_u_quoted_s, _join("p4", "ss")),
        (cli_u_glued_q, _join("p4", "ss")),
        (cli_user_eq_q, _join("p4", "ss")),
        (cli_user_sp_q, _join("p4", "ss")),
        (crlf_h, "tok999"),
        (crlf_esc, "abc999"),
        (ovh_h, "ovhval123"),
        (nocolon, "rawtok12345"),
        (prose_b, "tokXYZ999"),
        (prose_t, "s3cr3tVal99"),
        (trail_q, "myval99"),
        (dbl_sp, "leaked12345"),
    ]
    for raw, leaked in samples:
        out = _assert_idem(raw)
        assert leaked not in out, f"{leaked!r} leaked in {out!r} (from {raw!r})"
        assert RED in out, f"missing redaction marker in {out!r}"

    # Verify benign strings survive intact and trailing punctuation stays outside.
    assert _assert_idem("41898282+github-actions[bot]@users.noreply.github.com") == (
        "41898282+github-actions[bot]@users.noreply.github.com"
    )
    assert _assert_idem("git push -u origin main") == "git push -u origin main"
    assert _assert_idem("curl -u https://example.com") == "curl -u https://example.com"
    assert _assert_idem("TOKEN_TTL=3600 max_tokens=100") == "TOKEN_TTL=3600 max_tokens=100"
    assert _assert_idem(_join("the ", "tok", "en is missing")) == _join("the ", "tok", "en is missing")
    assert _assert_idem(f"//x={RED} for details") == f"//x={RED} for details"
    assert _assert_idem(f"url=//{RED} {RED}") == f"url=//{RED} {RED}"
    assert _assert_idem(f"https://{RED}@github.com/org/repo@v1") == f"https://{RED}@github.com/org/repo@v1"
    assert _assert_idem(trail_q).endswith("'. Next")
    assert _assert_idem(prose_b).endswith(". Next")
    assert _assert_idem(f"[[[{RED}]]]") == RED
    assert _assert_idem(f"{RED}{RED}") == RED
    assert _assert_idem(f"[[{RED}") == f"[[{RED}"


def test_sanitizer_consume_line_sep_and_truncate_safe():
    assert pr._consume_line_sep("a\r\nb", 1) == 3
    assert pr._consume_line_sep("a\rb", 1) == 2
    assert pr._consume_line_sep("a\nb", 1) == 2
    assert pr._consume_line_sep("ab", 1) == 1
    assert pr._consume_line_sep_or_esc(r"a\r\nb", 1) == 5
    assert pr._consume_line_sep_or_esc(r"a\rb", 1) == 3
    assert pr._consume_line_sep_or_esc(r"a\nb", 1) == 3

    text = f"hello {RED} world"
    trunc = pr._truncate_safe(text, 12)
    assert trunc == "hello ..."
    assert pr.sanitize_text(trunc, max_chars=12) == trunc
    assert pr._truncate_safe("abcdef", 3) == "..."
    assert pr._truncate_safe("abcdef", 0) == ""
    uni = "a\u4e2db\u4e2dc"
    assert pr._truncate_safe(uni, 4) == "a..."


def test_sanitizer_timing_50k_chars():
    payloads = [
        "[" * 50_000,
        "@" * 50_000,
        "%40" * 16_667,
        "%2540" * 10_000,
        "a%40b%2540c@" * 4_167 + "/z",
        "\x1b]" + "x" * 50_000,
        "\x1b[" * 25_000,
        "a" * 50_000,
        "https:// " * 5_556,
        "https://%253a%2540" * 2_630,
        "https://" + "%252f%2540" * 5_000 + "example.com",
        "https://example.com/?" + "a=1&b=2&c=3&d=4&" * 3_100,
        r'{\"k\":\"v\",' * 5_000,
        "curl -u " + "a" * 100_000,
        "[[" * 12_500 + RED + "]]" * 12_500,
        _join("Pri", "vate", "-", "Lines: ") + "9" * 50_000,
        _join("Di", "gest ") + "[" * 50_000,
        "a." * 25_000 + " " + _join("tok", "en=") + RED + " x",
        f"x={RED} " * 3_800,
        _join("tok", "en=", RED, " ") * 2_000,
    ]
    for payload in payloads:
        t0 = time.monotonic()
        out = pr.sanitize_text(payload)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.05, f"sanitizer took {elapsed:.4f}s on len={len(payload)} head={payload[:20]!r}"
        assert pr.sanitize_text(out) == out


def test_publish_disables_fsmonitor_and_sanitizes_errors(tmp_path: Path):
    root, remote = _init_git_with_remote(tmp_path)
    marker = tmp_path / "hook-fired"
    hook = tmp_path / "fsmonitor.sh"
    hook.write_text(f"#!/bin/sh\necho fired > {marker}\nprintf ''\n", encoding="utf-8")
    hook.chmod(0o755)
    _git(root, "config", "core.fsmonitor", str(hook))
    _git(root, "config", "core.fsmonitorHook", str(hook))
    _git(root, "config", "core.hooksPath", str(tmp_path / "hooks"))
    (tmp_path / "hooks").mkdir()
    pre_push = tmp_path / "hooks" / "pre-push"
    pre_push.write_text(f"#!/bin/sh\necho hook > {marker}\nexit 1\n", encoding="utf-8")
    pre_push.chmod(0o755)

    head = _git(root, "rev-parse", "HEAD")
    assert pr.publish(root) == head
    assert not marker.exists()
    assert _git(remote, "show", "generated-roster:ROSTER.md").find(head) != -1

    # CLI failure sanitizes ANSI + secret from ade-roster stderr.
    leaked_tok = _join("gh", "p_", "Z9y8X7w6V5u4T3s2R1q0P9o8")
    bad_roster = (
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"sys.stderr.write('\\x1b[31merr {leaked_tok}\\x1b[0m\\n')\n"
        "sys.exit(2)\n"
    )
    bad_root, _ = _init_git_with_remote(tmp_path / "bad_case", roster_script_text=bad_roster)
    res = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(bad_root)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res.returncode == 1
    assert leaked_tok not in res.stderr
    assert "\x1b" not in res.stderr
    assert RED in res.stderr

    # NUL byte in ade-roster stdout fails closed.
    nul_roster = "#!/usr/bin/env python3\nimport sys\nsys.stdout.buffer.write(b'ok\\x00bad')\n"
    nul_root, _ = _init_git_with_remote(tmp_path / "nul_case", roster_script_text=nul_roster)
    with pytest.raises(pr.PublishError, match="NUL"):
        pr.publish(nul_root)
