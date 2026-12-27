"""Security hardening tests for skills/research/scripts/research_check.py."""
from __future__ import annotations

import ast
import functools
import http.server
import importlib.util
import os
import shutil
import socketserver
import ssl
import stat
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


def _load_module(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@functools.lru_cache(maxsize=1)
def _load():
    return _load_module("research_check_hardened")


def test_sanitize_diagnostic_delegates_to_shared_redactor(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mod = _load()
    import ade_diag_redact

    assert mod._shared_sanitize_diagnostic is ade_diag_redact.sanitize_diagnostic
    assert mod._shared_sanitize_diagnostic is not mod._fallback_sanitize_diagnostic

    calls: list[tuple[object, int | None, bool]] = []

    def spy(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "SPYSAN"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", spy)
    assert mod.sanitize_diagnostic("raw", max_len=120) == "SPYSAN"
    assert calls == [("raw", 120, True)]

    calls.clear()
    with pytest.raises(SystemExit) as exc:
        mod.die("secret failure")
    assert exc.value.code == 2
    assert calls == [("secret failure", mod.MAX_DIAGNOSTIC_LEN, True)]
    assert "error: SPYSAN" in capsys.readouterr().err


def test_sanitize_diagnostic_integration_and_bounds() -> None:
    mod = _load()
    san = mod.sanitize_diagnostic
    sec = _join("aaaa", "1111", "bbbb", "2222")
    pem_body = "A" * 32
    ppk_mac = "0" * 32
    ghp_tok = _join("gh", "p_", "a" * 24)
    sk_tok = _join("s", "k-", "proj-", "a" * 24)

    cases: list[tuple[str, str, list[str]]] = [
        (
            "ansi_bidi_surrogate",
            _join("a\x1b[31m\x1b]0;title\x07\u202e\x00\ud800", "b"),
            ["\x1b", "\x07", "title", "\u202e", "\x00", "\ud800"],
        ),
        (
            "pem_key",
            _join("-----BE", "GIN RSA PRIVATE KEY-----\n", pem_body, "\n-----E", "ND RSA PRIVATE KEY-----"),
            [pem_body, "RSA PRIVATE KEY"],
        ),
        (
            "ppk_mac",
            _join("Private-", "Lines: 1\\n", sec, "\\nPrivate-", "MAC: ", ppk_mac),
            [sec, ppk_mac],
        ),
        ("provider_tokens", _join("tok ", ghp_tok, " ", sk_tok), [ghp_tok, sk_tok]),
        (
            "url_userinfo",
            _join("https://", "ali", "ce:", sec, "@example.invalid/resource"),
            [_join("ali", "ce"), sec],
        ),
        ("auth_bearer", _join("Authori", "zation: ", "Bea", "rer ", sec), [sec]),
        ("cookie_hdr", _join("Coo", "kie: ", "sid=", sec), [sec]),
        (
            "cli_curl_u",
            _join("cu", "rl ", "-u ", "ali", "ce:", sec, " https://example.invalid"),
            [sec],
        ),
        (
            "cli_curl_user",
            _join("cu", "rl ", "--us", "er ", "ali", "ce:", sec, " https://example.invalid"),
            [sec],
        ),
        ("kv_env", _join("api_", "key=", sec), [sec]),
        ("crlf_header", _join("Authori", "zation: ", "Bea", "rer ", sec, "\r\nX-Ok: 1"), [sec, "\r", "\n"]),
    ]
    for name, raw, forbidden in cases:
        out = san(raw)
        for bad in forbidden:
            assert bad not in out, f"case {name} leaked {bad!r}: {out!r}"
        out.encode("utf-8")
        assert san(out) == out, f"case {name} not idempotent: {out!r} -> {san(out)!r}"

    for safe in (
        "https://example.org/path/page?page=2&limit=50",
        "contact alice@example.org for access",
        "git push -u origin main",
        "missing Bearer token in request header",
        "-----BEGIN CERTIFICATE----- AAAA -----END CERTIFICATE-----",
    ):
        assert san(safe) == safe

    # Truncation, None, bytes, and invalid max_len guards.
    cut_red = san(_join("ab ", "to", "ken=", sec, " cd"), max_len=14)
    assert "[R" not in cut_red and cut_red.endswith("...")
    assert san("hello", max_len=0) == ""
    assert san(None) == ""
    assert san(b"bad \xff " + _join("to", "ken=", sec).encode("utf-8"), max_len=64) == "bad \ufffd token=[REDACTED]"
    with pytest.raises(TypeError):
        san("hello", max_len=True)

    # Bounded linear smoke check on 50k input.
    t0 = time.perf_counter()
    big_out = san(_join("Bea", "rer ", "a" * 50_000), max_len=mod.MAX_DIAGNOSTIC_LEN)
    assert big_out == "Bearer [REDACTED]"
    assert time.perf_counter() - t0 < 1.0


def test_isolated_symlink_and_idempotent_sys_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load()
    before_count = sys.path.count(mod._LIB_DIR)
    assert before_count >= 1
    try:
        _load_module("research_check_reload_check")
        assert sys.path.count(mod._LIB_DIR) == before_count
    finally:
        sys.modules.pop("research_check_reload_check", None)

    monkeypatch.setattr(sys, "path", [p for p in sys.path if p != mod._LIB_DIR])
    assert sys.path.count(mod._LIB_DIR) == 0
    try:
        _load_module("research_check_isolated_check_1")
        assert sys.path.count(mod._LIB_DIR) == 1
        _load_module("research_check_isolated_check_2")
        assert sys.path.count(mod._LIB_DIR) == 1
    finally:
        sys.modules.pop("research_check_isolated_check_1", None)
        sys.modules.pop("research_check_isolated_check_2", None)

    link_path = tmp_path / "research_check_link.py"
    link_path.symlink_to(SCRIPT)
    proc = subprocess.run(
        [sys.executable, "-I", "-W", "error::ResourceWarning", str(link_path), "probe", "--brief"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "ModuleNotFoundError" not in proc.stderr
    assert "ResourceWarning" not in proc.stderr
    assert "RFC 9110" in proc.stdout

    probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util; "
                f"sp = importlib.util.spec_from_file_location('rc_sym', {str(link_path)!r}); "
                "m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic; "
                "print('SYMLINK_SHARED_OK')"
            ),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr
    assert "SYMLINK_SHARED_OK" in probe.stdout


def test_copied_skill_install_runs_standalone_and_with_skill_everywhere_marker(tmp_path: Path) -> None:
    base_env = {k: v for k, v in os.environ.items() if k != "ADE_ROOT"}
    skill_src = SCRIPT.parents[1]

    # 1. Completely isolated copy without repo lib/, .skill-everywhere, or ADE_ROOT.
    iso_skill = tmp_path / "workflows" / "ade-research"
    shutil.copytree(skill_src, iso_skill)
    iso_script = iso_skill / "scripts" / "research_check.py"
    proc = subprocess.run(
        [sys.executable, "-I", "-W", "error::ResourceWarning", str(iso_script), "probe", "--brief"],
        cwd=tmp_path,
        env=base_env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "ModuleNotFoundError" not in proc.stderr
    assert "ResourceWarning" not in proc.stderr
    assert "RFC 9110" in proc.stdout

    iso_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util\n"
                f"sp = importlib.util.spec_from_file_location('rc_fb', {str(iso_script)!r})\n"
                "m = importlib.util.module_from_spec(sp)\n"
                "sp.loader.exec_module(m)\n"
                "assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic\n"
                "assert 'aaaa0000' not in m.sanitize_diagnostic('https://' + 'alice:' + 'aaaa0000' + '@example.invalid')\n"
                "assert 'bbbb0000' not in m.sanitize_diagnostic('to' + 'ken=' + 'bbbb0000')\n"
                "q_api = m.sanitize_diagnostic('api_' + 'key=\"' + 'bbbb0000' + '\"')\n"
                "assert 'bbbb0000' not in q_api and m.sanitize_diagnostic(q_api) == q_api\n"
                "q_pw = m.sanitize_diagnostic('pass' + \"word='\" + 'bbbb0000' + \"'\")\n"
                "assert 'bbbb0000' not in q_pw and m.sanitize_diagnostic(q_pw) == q_pw\n"
                "q_unclosed = m.sanitize_diagnostic('api_' + 'key=\"' + 'bbbb0000\\nX-Ok: 1')\n"
                "assert 'bbbb0000' not in q_unclosed and 'X-Ok: 1' in q_unclosed and m.sanitize_diagnostic(q_unclosed) == q_unclosed\n"
                "assert 'cccc0000' not in m.sanitize_diagnostic('Bea' + 'rer ' + 'cccc0000')\n"
                "q_bear = m.sanitize_diagnostic('Bea' + 'rer \"' + 'cccc0000' + '\"')\n"
                "assert 'cccc0000' not in q_bear and m.sanitize_diagnostic(q_bear) == q_bear\n"
                "q_bear_sq = m.sanitize_diagnostic('Bea' + \"rer '\" + 'cccc0000' + \"'\")\n"
                "assert 'cccc0000' not in q_bear_sq and m.sanitize_diagnostic(q_bear_sq) == q_bear_sq\n"
                "q_bear_unclosed = m.sanitize_diagnostic('Bea' + 'rer \"' + 'cccc0000')\n"
                "assert 'cccc0000' not in q_bear_unclosed and m.sanitize_diagnostic(q_bear_unclosed) == q_bear_unclosed\n"
                "assert '\\x1b' not in m.sanitize_diagnostic('\\x1b[31mok\\x1b[0m')\n"
                "assert '\\n' not in m.sanitize_diagnostic('text/plain\\r\\n# via_proxy: true')\n"
                "assert m.sanitize_diagnostic(None) == '' and m.sanitize_diagnostic('x', max_len=0) == ''\n"
                "try:\n"
                "    m.sanitize_diagnostic('x', max_len=True)\n"
                "except TypeError:\n"
                "    pass\n"
                "else:\n"
                "    raise AssertionError('expected TypeError for bool max_len')\n"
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

    # 2. Copied install with .skill-everywhere pointing to source skill dir loads shared ade_diag_redact.
    marked_skill = tmp_path / "workflows" / "ade-research-marked"
    shutil.copytree(skill_src, marked_skill)
    (marked_skill / ".skill-everywhere").write_text(f"source={skill_src}\n", encoding="utf-8")
    marked_script = marked_skill / "scripts" / "research_check.py"
    marked_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util; "
                f"sp = importlib.util.spec_from_file_location('rc_mk', {str(marked_script)!r}); "
                "m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic; "
                "mac = '0' * 32; "
                "assert mac not in m.sanitize_diagnostic('Private-' + 'MAC: ' + mac); "
                "print('MARKER_SHARED_OK')"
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

    # 3. Copied install without .skill-everywhere resolves shared ade_diag_redact via ADE_ROOT.
    env_skill = tmp_path / "workflows" / "ade-research-env"
    shutil.copytree(skill_src, env_skill)
    env_script = env_skill / "scripts" / "research_check.py"
    ade_root_env = {**base_env, "ADE_ROOT": str(ROOT)}
    env_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util; "
                f"sp = importlib.util.spec_from_file_location('rc_env', {str(env_script)!r}); "
                "m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic; "
                "print('ADE_ROOT_SHARED_OK')"
            ),
        ],
        cwd=tmp_path,
        env=ade_root_env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert env_probe.returncode == 0, env_probe.stderr
    assert "ADE_ROOT_SHARED_OK" in env_probe.stdout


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

    handler = mod._SafeRedirectHandler(max_redirects=5)
    req = urllib.request.Request(
        "https://origin.example/start",
        headers={
            _join("Author", "ization"): _join("Bearer ", "tok123"),
            "X-Api-Key": "k1",
            "X-Safe": "keep",
        },
    )
    # Refuse non-http(s) redirect.
    with pytest.raises(urllib.error.URLError, match="refused redirect"):
        handler.redirect_request(req, None, 302, "Found", {}, "file:///etc/hosts")
    # Refuse credentialed redirect.
    with pytest.raises(urllib.error.URLError, match="refused redirect"):
        handler.redirect_request(req, None, 302, "Found", {}, _join("https://", "u:p", "@other.example/x"))
    # Refuse HTTPS -> HTTP downgrade.
    with pytest.raises(urllib.error.URLError, match="downgrade"):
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
    with pytest.raises(urllib.error.HTTPError) as redir_exc:
        handler2.redirect_request(new_req, None, 302, "Found", {}, "https://other.example/hop3")
    redir_exc.value.close()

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


def test_is_excerpt_reads_prefix_of_large_file_and_keeps_symlink_fifo_guards(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mod = _load()
    run = tmp_path / "run"
    sources = run / "sources"
    sources.mkdir(parents=True)

    # Larger than MAX_EXCERPT_HEAD_BYTES (4096), with a 3-byte UTF-8 char straddling byte 4096.
    header = "# content_type: search-result excerpt\n"
    pad_len = mod.MAX_EXCERPT_HEAD_BYTES - len(header.encode("utf-8")) - 1
    big_excerpt = sources / "big_exc.txt"
    big_excerpt.write_bytes(header.encode("utf-8") + (b"a" * pad_len) + "\u2026".encode("utf-8") + (b"b" * 4096))
    assert big_excerpt.stat().st_size > mod.MAX_EXCERPT_HEAD_BYTES

    big_plain = sources / "big_plain.txt"
    big_plain.write_text("# content_type: text/html\n" + ("word " * 1500), encoding="utf-8")
    assert big_plain.stat().st_size > mod.MAX_EXCERPT_HEAD_BYTES

    # Default strict read still rejects oversized files; prefix read returns exact bounded bytes.
    assert mod._read_source_text(run, "big_exc", mod.MAX_EXCERPT_HEAD_BYTES) is None
    prefix = mod._read_source_text(run, "big_exc", mod.MAX_EXCERPT_HEAD_BYTES, allow_truncate=True)
    assert prefix is not None and prefix.startswith(header)
    with big_excerpt.open("rb") as fh:
        assert mod._read_fd_bounded(fh.fileno(), 0, str(big_excerpt), allow_truncate=True) == b""

    # Symlink and FIFO protections remain enforced under allow_truncate=True.
    outside = tmp_path / "outside.txt"
    outside.write_text(header + ("x" * 6000), encoding="utf-8")
    sym = sources / "sym_exc.txt"
    sym.symlink_to(outside)
    assert mod._read_source_text(run, "sym_exc", mod.MAX_EXCERPT_HEAD_BYTES, allow_truncate=True) is None
    assert mod.is_excerpt(run, {"id": "E0002", "source_id": "sym_exc"}, {}) is False

    fifo = sources / "fifo_exc.txt"
    os.mkfifo(str(fifo))
    assert mod._read_source_text(run, "fifo_exc", mod.MAX_EXCERPT_HEAD_BYTES, allow_truncate=True) is None
    assert mod.is_excerpt(run, {"id": "E0003", "source_id": "fifo_exc"}, {}) is False

    # is_excerpt, cmd_gate, and cmd_claims classify the oversized excerpt as an excerpt lead.
    assert mod.is_excerpt(run, {"id": "E0001", "source_id": "big_exc"}, {}) is True
    assert mod.is_excerpt(run, {"id": "E0004", "source_id": "big_plain"}, {}) is False
    mod.save_evidence(run, [{"id": "E0001", "source_id": "big_exc", "family": "web", "quote": "excerpt text"}])
    (run / "report.md").write_text("Claim cites [E0001].\n", encoding="utf-8")

    assert mod.cmd_gate(run, min_rows=1, min_families=1) == 1
    gate_out = capsys.readouterr().out
    assert "0 rows" in gate_out and "1 excerpt rows excluded" in gate_out

    assert mod.cmd_claims(run) == 0
    claims_out = capsys.readouterr().out
    assert "E0001" in claims_out and "excerpt" in claims_out.lower()


def test_load_evidence_preserves_unicode_separators_and_round_trips(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mod = _load()
    run = tmp_path / "run"
    sources = run / "sources"
    sources.mkdir(parents=True)
    ev_path = run / "evidence.jsonl"

    # Initial escaped separators load cleanly, then cmd_quotes rewrites them via ensure_ascii=False.
    quote_ls = "alpha\u2028beta\u2029gamma\u0085delta"
    (sources / "src1.txt").write_text(
        f"# content_type: text/plain\n{quote_ls}\nok\u2028two\nok\u2029three\n",
        encoding="utf-8",
    )
    escaped_quote = r"alpha\u2028beta\u2029gamma\u0085delta"
    ev_path.write_text(
        f'{{"id":"E0001","source_id":"src1","quote":"{escaped_quote}"}}\r\n'
        '{"id":"E0002","source_id":"src1","quote":"ok\u2028two"}\r'
        '{"id":"E0003","source_id":"src1","quote":"ok\u2029three"}\n',
        encoding="utf-8",
    )

    loaded = mod.load_evidence(run)
    assert [r["id"] for r in loaded] == ["E0001", "E0002", "E0003"]
    assert [r["_line"] for r in loaded] == [1, 2, 3]
    assert loaded[0]["quote"] == quote_ls
    assert loaded[1]["quote"] == "ok\u2028two"
    assert loaded[2]["quote"] == "ok\u2029three"

    # cmd_quotes rewrites evidence.jsonl with ensure_ascii=False (literal U+2028/U+2029/U+0085).
    assert mod.cmd_quotes(run, update=True) == 0
    raw_after = ev_path.read_text(encoding="utf-8")
    assert "\u2028" in raw_after and "\u2029" in raw_after and "\u0085" in raw_after

    reloaded = mod.load_evidence(run)
    assert [r["id"] for r in reloaded] == ["E0001", "E0002", "E0003"]
    assert [r["_line"] for r in reloaded] == [1, 2, 3]
    assert reloaded[0]["quote"] == quote_ls
    assert reloaded[0]["verified_quote"] is True

    # Invalid JSON on line 2 after a literal U+2028 on line 1 still reports line 2.
    ev_path.write_text('{"id":"E0001","quote":"a\u2028b"}\n{bad}\n', encoding="utf-8")
    capsys.readouterr()
    with pytest.raises(SystemExit) as exc:
        mod.load_evidence(run)
    assert exc.value.code == 2
    assert ":2: bad JSON" in capsys.readouterr().err


def test_fallback_sanitize_diagnostic_url_redaction_is_linear() -> None:
    mod = _load()
    san = mod._fallback_sanitize_diagnostic
    cred = _join("user", ":", "pass")
    for scheme in ("https", "ftp", "svn+ssh", "chrome-extension"):
        raw = _join(scheme, "://", cred, "@example.org/path")
        out = san(raw)
        assert cred not in out
        assert out == f"{scheme}://[REDACTED]@example.org/path"

    for payload in (
        "a" * 50_000,
        ("a" * 50_000) + _join("://", cred, "@host/path"),
        ("a" * 50_000) + "://" + ("b" * 50_000) + "@host/path",
    ):
        t0 = time.perf_counter()
        out = san(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.2, f"fallback sanitizer took {elapsed:.3f}s on 50k input"
        if cred in payload:
            assert cred not in out


def test_save_evidence_enforces_line_and_total_limits_preserving_original(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import json

    mod = _load()
    run = tmp_path / "run"
    sources = run / "sources"
    sources.mkdir(parents=True)
    (sources / "s1.txt").write_text("# content_type: text/plain\nexact quote text\n", encoding="utf-8")
    ev_path = run / "evidence.jsonl"

    # Exact MAX_EVIDENCE_LINE_BYTES succeeds, then cmd_quotes adding verified_quote fails without clobbering.
    base_row = {"id": "E0001", "source_id": "s1", "quote": "exact quote text"}
    base_bytes = json.dumps(base_row, ensure_ascii=False, allow_nan=False).encode("utf-8")
    monkeypatch.setattr(mod, "MAX_EVIDENCE_LINE_BYTES", len(base_bytes))
    monkeypatch.setattr(mod, "MAX_EVIDENCE_BYTES", 4096)

    mod.save_evidence(run, [base_row])
    original = ev_path.read_bytes()
    assert original == base_bytes + b"\n"
    assert len(mod.load_evidence(run)) == 1

    with pytest.raises(SystemExit) as exc:
        mod.cmd_quotes(run, update=True)
    assert exc.value.code == 2
    assert "evidence line exceeds" in capsys.readouterr().err
    assert ev_path.read_bytes() == original
    assert len(mod.load_evidence(run)) == 1

    # Exact MAX_EVIDENCE_BYTES succeeds, then adding verified_quote pushes total over limit without clobbering.
    row1 = {"id": "E0001", "source_id": "s1", "quote": "exact quote text"}
    row2 = {"id": "E0002", "source_id": "s1", "quote": "exact quote text"}
    total_payload = (
        json.dumps(row1, ensure_ascii=False, allow_nan=False).encode("utf-8")
        + b"\n"
        + json.dumps(row2, ensure_ascii=False, allow_nan=False).encode("utf-8")
        + b"\n"
    )
    monkeypatch.setattr(mod, "MAX_EVIDENCE_LINE_BYTES", 4096)
    monkeypatch.setattr(mod, "MAX_EVIDENCE_BYTES", len(total_payload))

    mod.save_evidence(run, [row1, row2])
    original_total = ev_path.read_bytes()
    assert original_total == total_payload
    assert len(mod.load_evidence(run)) == 2

    with pytest.raises(SystemExit) as exc:
        mod.cmd_quotes(run, update=True)
    assert exc.value.code == 2
    assert "evidence exceeds" in capsys.readouterr().err
    assert ev_path.read_bytes() == original_total
    assert len(mod.load_evidence(run)) == 2


def test_cmd_fetch_rejects_source_exceeding_max_source_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mod = _load()
    url = "https://example.org/doc"
    header = (
        f"# source_id: src1\n# url: {url}\n# content_type: text/plain\n"
        f"# http_status: 200\n# final_url: {url}\n# via_proxy: false\n\n"
    )
    header_len = len(header.encode("utf-8"))

    monkeypatch.delenv("RESEARCH_EZPROXY_PREFIX", raising=False)
    monkeypatch.delenv("RESEARCH_PROXY_URL", raising=False)
    monkeypatch.setattr(mod, "MAX_SOURCE_BYTES", header_len + 10)

    # Exact MAX_SOURCE_BYTES succeeds with mode 0o600.
    monkeypatch.setattr(mod, "http_get", lambda *a, **k: (b"a" * 10, "text/plain", 200, url))
    run_ok = tmp_path / "ok"
    assert mod.cmd_fetch("src1", url, run_ok) == 0
    saved_ok = run_ok / "sources" / "src1.txt"
    assert len(saved_ok.read_bytes()) == mod.MAX_SOURCE_BYTES
    assert stat.S_IMODE(saved_ok.stat().st_mode) == 0o600

    # Plain-text response exceeding MAX_SOURCE_BYTES is rejected before creating sources/.
    run_big = tmp_path / "big"
    monkeypatch.setattr(mod, "http_get", lambda *a, **k: (b"a" * 11, "text/plain", 200, url))
    with pytest.raises(SystemExit) as exc:
        mod.cmd_fetch("src1", url, run_big)
    assert exc.value.code == 2
    assert f"source exceeds {mod.MAX_SOURCE_BYTES} byte limit" in capsys.readouterr().err
    assert not (run_big / "sources").exists()

    # Multi-byte UTF-8 text whose char len fits but UTF-8 byte len exceeds MAX_SOURCE_BYTES is rejected.
    run_utf8 = tmp_path / "utf8"
    monkeypatch.setattr(
        mod,
        "http_get",
        lambda *a, **k: (("\u2026" * 5).encode("utf-8"), "text/plain", 200, url),
    )
    with pytest.raises(SystemExit) as exc:
        mod.cmd_fetch("src1", url, run_utf8)
    assert exc.value.code == 2
    assert not (run_utf8 / "sources").exists()

    # PDF extraction at MAX_PDF_TEXT_BYTES pushed over MAX_SOURCE_BYTES by header is rejected.
    run_pdf = tmp_path / "pdf"
    monkeypatch.setattr(mod, "MAX_SOURCE_BYTES", 10)
    monkeypatch.setattr(mod, "MAX_PDF_TEXT_BYTES", 10)
    monkeypatch.setattr(mod.shutil, "which", lambda name: "/usr/bin/pdftotext")
    monkeypatch.setattr(mod, "_extract_pdf_text", lambda body, tool: "p" * 10)
    monkeypatch.setattr(mod, "http_get", lambda *a, **k: (b"%PDF-1.4 sample", "application/pdf", 200, url))
    with pytest.raises(SystemExit) as exc:
        mod.cmd_fetch("src1", url, run_pdf)
    assert exc.value.code == 2
    assert f"source exceeds {mod.MAX_SOURCE_BYTES} byte limit" in capsys.readouterr().err
    assert not (run_pdf / "sources").exists()
