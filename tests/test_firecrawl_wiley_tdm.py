"""Security hardening tests for bin/firecrawl_wiley_tdm.py."""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import struct
import sys
import threading
import time
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parent.parent
TARGET = REPO / "bin" / "firecrawl_wiley_tdm.py"


def _load_target():
    name = "firecrawl_wiley_tdm_hardening_test"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, str(TARGET))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


wt = _load_target()


def _join(*parts: str) -> str:
    return "".join(parts)


def _fake_pdf() -> bytes:
    return b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\nstream\nhardened\nendstream\n%%EOF\n"


class _Reply:
    def __init__(self, status: int, headers: dict[str, str], body: bytes, error: str = ""):
        self.status = status
        self.headers = headers
        self.body = body
        self.error = error


class _FakeHTTPResponse:
    def __init__(self, status: int, headers: list[tuple[str, str]], body: bytes):
        self.status = status
        self._headers = list(headers)
        self._hdr_map = {k.lower(): v for k, v in headers}
        self._buf = io.BytesIO(body)

    def getheaders(self):
        return self._headers

    def getheader(self, name: str, default=None):
        return self._hdr_map.get(name.lower(), default)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)


class _ConnFactory:
    def __init__(self, handler):
        self.handler = handler
        self.calls: list[dict] = []

    def __call__(self, host, port=443, **kwargs):
        factory = self

        class _Conn:
            def __init__(self):
                self._resp = None
                self.sock = None

            def request(self, method, target, headers=None):
                rec = {
                    "host": host,
                    "port": port,
                    "method": method,
                    "target": target,
                    "headers": dict(headers or {}),
                    "kwargs": dict(kwargs),
                }
                factory.calls.append(rec)
                status, rhdrs, body = factory.handler(rec)
                hdr_list = list(rhdrs.items()) if isinstance(rhdrs, dict) else list(rhdrs)
                self._resp = _FakeHTTPResponse(status, hdr_list, body)

            def getresponse(self):
                return self._resp

            def close(self):
                pass

        return _Conn()


def _make_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _make_wiley(tmp_path: Path, socks_factory, direct_factory=None, *, mode: str = "on", clock=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    token = _join("12345678", "-1234-", "4123-8123-", "123456789abc")
    pdftotext = _make_exec(
        tmp_path / "pdftotext",
        f"#!{sys.executable}\nprint('Hardened PDF text output.')\n",
    )
    pdfinfo = _make_exec(
        tmp_path / "pdfinfo",
        f"#!{sys.executable}\nprint('Pages: 3\\nTitle: Safe\\u200bTitle\\u202e')\n",
    )
    ss = _make_exec(
        tmp_path / "ss",
        (
            f"#!{sys.executable}\nimport sys\n"
            f"if sys.argv[2] == 'WILEY_TDM_TOKEN':\n    print('{token}')\n    sys.exit(0)\n"
            "sys.exit(1)\n"
        ),
    )
    cfg = wt.WileyTdmConfig(
        mode=mode,
        secretspec_bin=str(ss),
        state_dir=str(tmp_path / "state"),
        pdftotext_bin=str(pdftotext),
        pdfinfo_bin=str(pdfinfo),
    )
    w = wt.WileyTdm(
        cfg,
        log=io.StringIO(),
        reply_cls=_Reply,
        socks_conn_factory=socks_factory,
        direct_conn_factory=direct_factory or socks_factory,
        resolver=lambda host, port=443: "93.184.216.34",
        clock=clock or time.monotonic,
    )
    return w, token


# ---- I/O & dir_fd hardening ------------------------------------------------


def test_safe_read_file_bounded_rejects_symlink_fifo_and_oversize(tmp_path: Path):
    good = tmp_path / "good.txt"
    good.write_bytes(b"hello")
    assert wt._safe_read_file_bounded(str(good), 16) == b"hello"

    with pytest.raises(OSError):
        wt._safe_read_file_bounded(str(good), 4)

    sym = tmp_path / "sym.txt"
    sym.symlink_to(good)
    with pytest.raises(OSError):
        wt._safe_read_file_bounded(str(sym), 16)

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        wt._safe_read_file_bounded(str(fifo), 16)

    with pytest.raises(OSError):
        wt._safe_read_file_bounded(str(tmp_path / "x\x00y"), 16)

    with pytest.raises(ValueError):
        wt._safe_read_file_bounded(str(good), True)


def test_open_private_dir_fd_tightens_mode_and_refuses_symlink(tmp_path: Path):
    target = tmp_path / "state"
    target.mkdir(mode=0o755)
    fd = wt._open_private_dir_fd(str(target), create=True)
    assert fd is not None
    try:
        st = os.fstat(fd)
        assert stat.S_ISDIR(st.st_mode)
        assert (st.st_mode & 0o077) == 0
    finally:
        os.close(fd)

    sym = tmp_path / "state-link"
    sym.symlink_to(target)
    assert wt._open_private_dir_fd(str(sym), create=True) is None
    assert wt._open_private_dir_fd(str(tmp_path / "bad\u200bdir"), create=True) is None


def test_atomic_write_dir_fd_fchmod_before_fsync_and_cleanup(tmp_path: Path):
    fd = wt._open_private_dir_fd(str(tmp_path / "atomic"), create=True)
    assert fd is not None
    try:
        events: list[str] = []
        real_fchmod = os.fchmod
        real_fsync = os.fsync

        def spy_fchmod(f, mode):
            events.append(f"fchmod:{oct(mode)}")
            return real_fchmod(f, mode)

        def spy_fsync(f):
            events.append("fsync")
            return real_fsync(f)

        with mock.patch.object(os, "fchmod", side_effect=spy_fchmod), mock.patch.object(
            os, "fsync", side_effect=spy_fsync
        ):
            wt._atomic_write_dir_fd(fd, "article.pdf", _fake_pdf(), mode=0o600)

        assert events == ["fchmod:0o600", "fsync", "fsync"]
        path, err = wt._safe_stat_pdf_dir_fd(fd, str(tmp_path / "atomic"), "article.pdf", 4096)
        assert err == ""
        assert path is not None

        with pytest.raises(ValueError):
            wt._atomic_write_dir_fd(fd, "../escape", b"data")
        with pytest.raises(ValueError):
            wt._atomic_write_dir_fd(fd, "a/b", b"data")
    finally:
        os.close(fd)


def test_atomic_write_dir_fd_unlinks_temp_on_failure(tmp_path: Path):
    sub = tmp_path / "atomic-fail"
    fd = wt._open_private_dir_fd(str(sub), create=True)
    assert fd is not None
    try:
        with mock.patch.object(os, "fsync", side_effect=OSError("disk")):
            with pytest.raises(OSError):
                wt._atomic_write_dir_fd(fd, "article.pdf", _fake_pdf(), mode=0o600)
        assert list(sub.iterdir()) == []
    finally:
        os.close(fd)


def test_rmtree_dir_fd_does_not_follow_symlink_outside(tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()
    keep = outside / "keep.txt"
    keep.write_text("safe", encoding="utf-8")

    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    run = state / "run-old"
    run.mkdir(mode=0o700)
    (run / "link").symlink_to(outside)
    (run / "file").write_text("gone", encoding="utf-8")

    sfd = wt._open_private_dir_fd(str(state), create=False)
    assert sfd is not None
    try:
        wt._rmtree_dir_fd(sfd, "run-old")
    finally:
        os.close(sfd)

    assert not run.exists()
    assert keep.exists()


def test_sweep_orphans_ignores_symlinked_run_dir(tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()
    keep = outside / "keep.txt"
    keep.write_text("keep", encoding="utf-8")

    w, _ = _make_wiley(tmp_path, _ConnFactory(lambda rec: (404, {}, b"")))
    sym_run = Path(w.config.state_dir) / "run-sym"
    sym_run.symlink_to(outside)
    w.sweep_orphans(min_age_s=0.0)
    assert keep.exists()
    assert sym_run.is_symlink()


# ---- JSON & input validation -----------------------------------------------


def test_parse_strict_json_bounded_guards():
    assert wt._parse_strict_json_bounded(b"") == {}
    assert wt._parse_strict_json_bounded(None) == {}
    assert wt._parse_strict_json_bounded(b'{"a": [1, 2, true]}') == {"a": [1, 2, True]}

    deep = b"[" * 40 + b"1" + b"]" * 40
    with pytest.raises(ValueError):
        wt._parse_strict_json_bounded(deep, max_depth=32)

    # Very deep nesting is rejected iteratively without RecursionError.
    huge_deep = b"[" * 5000 + b"]" * 5000
    with pytest.raises(ValueError):
        wt._parse_strict_json_bounded(huge_deep, max_depth=32)

    for bad in (b'{"a": NaN}', b'{"a": Infinity}', b'{"a": -Infinity}', b'{"a": 1, "a": 2}'):
        with pytest.raises(ValueError):
            wt._parse_strict_json_bounded(bad)

    with pytest.raises(ValueError):
        wt._parse_strict_json_bounded(b'{"a": "x"}', max_bytes=4)

    with pytest.raises(UnicodeDecodeError):
        wt._parse_strict_json_bounded(b"\xff\xfe")

    with pytest.raises(ValueError):
        wt._parse_strict_json_bounded(b'{"a": "\\ud800"}')


# ---- HTTP / TLS / URL / SOCKS5 hardening -----------------------------------


def test_validate_http_url_and_headers():
    assert wt._validate_http_url("https://onlinelibrary.wiley.com/doi/10.1002/anie.1") == (
        "https",
        "onlinelibrary.wiley.com",
        443,
    )
    assert wt._validate_http_url("http://example.com/a") == ("http", "example.com", 80)

    for bad in (
        "ftp://example.com/a",
        "javascript:alert(1)",
        "https://user:pass@example.com/a",
        "https://example.com/a\r\nb",
        "https://example.com/a\x00b",
        "https://example.com/a\u200bb",
        "https://example.com/a\u2028b",
        "https://example.com/a\\b",
        "https://example.com/" + "a" * 5000,
    ):
        assert wt._validate_http_url(bad) is None, bad

    assert wt._validate_outbound_headers({"User-Agent": "ok", "Accept": "application/pdf"})
    assert not wt._validate_outbound_headers({"User-Agent": "bad\r\nX-Evil: 1"})
    assert not wt._validate_outbound_headers({"User-Agent": "bad\u200b"})
    assert not wt._validate_outbound_headers({"Bad:Name": "ok"})

    stripped = wt._strip_sensitive_headers(
        {
            "Wiley-TDM-Client-Token": "tok",
            "Authorization": "Bearer x",
            "Cookie": "a=1",
            "Accept": "application/pdf",
        },
        cross_origin=True,
    )
    assert stripped == {"Accept": "application/pdf"}

    same_stripped = wt._strip_sensitive_headers(
        {"Wiley-TDM-Client-Token": "tok", "Accept": "application/pdf"},
        cross_origin=False,
    )
    assert same_stripped == {"Accept": "application/pdf"}

    hdrs, ok = wt._collect_response_headers([("Location", "https://a.example/1"), ("Location", "https://b.example/2")])
    assert not ok
    assert hdrs == {}

    _, ct_ok = wt._collect_response_headers([("Content-Type", "application/pdf"), ("Content-Type", "text/html")])
    assert not ct_ok


def test_make_strict_ssl_context():
    ctx = wt._make_strict_ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_loopback_and_socks5_validation_and_handshake():
    assert wt._is_loopback_ip("127.0.0.1")
    assert wt._is_loopback_ip("::1")
    assert not wt._is_loopback_ip("::1%lo")
    assert not wt._is_loopback_ip("::ffff:127.0.0.1")
    assert not wt._is_loopback_ip(" 127.0.0.1 ")
    assert not wt._is_loopback_ip("10.0.0.1")

    with pytest.raises(ValueError):
        wt.socks5_connect("127.0.0.1", "18830", "api.wiley.com", 443, 2.0)
    with pytest.raises(ValueError):
        wt.socks5_connect("127.0.0.1", 18830, "api.wiley.com", 443.5, 2.0)
    with pytest.raises(ValueError):
        wt.socks5_connect("127.0.0.1", 18830, "api.wiley.com", 443, float("inf"))
    with pytest.raises(ValueError):
        wt.socks5_connect("127.0.0.1\u200b", 18830, "api.wiley.com", 443, 2.0)

    received: dict[str, object] = {}
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _serve():
        conn, _ = srv.accept()
        try:
            received["greet"] = conn.recv(3)
            conn.sendall(b"\x05\x00")
            hdr = conn.recv(4)
            dlen = conn.recv(1)[0]
            dhost = conn.recv(dlen).decode("ascii")
            dport = struct.unpack("!H", conn.recv(2))[0]
            received["req"] = (hdr, dhost, dport)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        finally:
            conn.close()
            srv.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    sock = wt.socks5_connect("127.0.0.1", port, "api.wiley.com", 443, 2.0)
    sock.close()
    t.join(timeout=5.0)
    assert received["greet"] == b"\x05\x01\x00"
    assert received["req"] == (b"\x05\x01\x00\x03", "api.wiley.com", 443)


def test_download_pdf_rejects_crlf_location_and_ambiguous_redirect(tmp_path: Path):
    primary = _Reply(403, {}, b"blocked")
    body = json.dumps({"url": "https://onlinelibrary.wiley.com/doi/pdf/10.1002/anie.4701250"}).encode()

    sf_crlf = _ConnFactory(lambda rec: (302, [("Location", "https://s3.amazonaws.com/a\r\nX-Inject: 1")], b""))
    w1, _ = _make_wiley(tmp_path / "c1", sf_crlf)
    assert w1.maybe_fetch("POST", "/v2/scrape", body, primary, "HTTP 403", _Reply)[2] == "invalid-url"

    sf_dup = _ConnFactory(
        lambda rec: (
            302,
            [("Location", "https://s3.amazonaws.com/a"), ("Location", "https://s3.amazonaws.com/b")],
            b"",
        )
    )
    w2, _ = _make_wiley(tmp_path / "c2", sf_dup)
    assert w2.maybe_fetch("POST", "/v2/scrape", body, primary, "HTTP 403", _Reply)[2] == "invalid-headers"

    sf_ok = _ConnFactory(lambda rec: (200, {"Content-Type": "application/pdf"}, _fake_pdf()))
    w3, tok = _make_wiley(tmp_path / "c3", sf_ok)
    rep, backend, _ = w3.maybe_fetch("POST", "/v2/scrape", body, primary, "HTTP 403", _Reply)
    assert backend == "wiley-tdm"
    assert rep is not None
    doc = json.loads(rep.body.decode("utf-8"))
    assert doc["data"]["metadata"]["title"] == "SafeTitle"
    assert tok not in rep.body.decode("utf-8")


def test_build_wiley_tdm_sanitizes_log_and_rejects_bad_unicode(tmp_path: Path):
    log = io.StringIO()
    bad_mode = _join("bad\x1b[31m", "token=", "leakValue99")
    assert wt.build_wiley_tdm({"FIRECRAWL_ROUTER_WILEY_TDM": bad_mode}, log=log) is None
    logged = log.getvalue()
    assert "\x1b" not in logged
    assert "leakValue99" not in logged

    assert (
        wt.build_wiley_tdm(
            {
                "FIRECRAWL_ROUTER_WILEY_TDM": "on",
                "FIRECRAWL_ROUTER_WILEY_STATE_DIR": str(tmp_path / "bad\u202e"),
            },
            log=io.StringIO(),
        )
        is None
    )


def test_main_handles_help_and_keyboard_interrupt():
    assert wt.main(["--help"]) == 0
    with mock.patch("argparse.ArgumentParser.parse_args", side_effect=KeyboardInterrupt):
        assert wt.main([]) == 130


# ---- Linear O(N) sanitize_diagnostic() probes ------------------------------


def test_sanitize_diagnostic_core_webhook_ovh_extra():
    cases = [
        ("openai", _join("sk", "-proj-", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"), "AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
        ("anthropic", _join("sk", "-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"), "AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
        ("ghp", _join("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"), "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"),
        ("ghpat", _join("github", "_pat_", "11ABCDEFG0_aBcDeFgHiJkLmNoPqRsTuV"), "11ABCDEFG0_aBcDeFgHiJkLmNoPqRsTuV"),
        ("aws", _join("AK", "IA", "IOSFODNN7EXAMPLE"), "IOSFODNN7EXAMPLE"),
        ("gcp", _join("AI", "za", "SyA1234567890abcdefGHIJKLMNOPQRSTUV"), "SyA1234567890abcdefGHIJKLMNOPQRSTUV"),
        ("slack_tok", _join("xo", "xb-", "123456789012-abcdefghij"), "abcdefghij"),
        ("stripe", _join("sk", "_live_", "1234567890abcdef12345678"), "1234567890abcdef12345678"),
        ("jwt", _join("eyJ", "hbGciOiJIUzI1NiJ9", ".", "eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0", ".", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"), "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
        ("slack_wh", _join("https://hooks.slack", ".com/services/", "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX"), "XXXXXXXXXXXXXXXXXXXX"),
        ("discord_wh", _join("https://discord", ".com/api/webhooks/123456789/", "abcdefghijklmno_pqrstuvwxyz"), "abcdefghijklmno_pqrstuvwxyz"),
        ("teams_wh", _join("https://org.webhook.office", ".com/webhookb2/", "abc123def456ghi789"), "abc123def456ghi789"),
        ("telegram_wh", _join("https://api.telegram", ".org/bot", "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw", "/sendMessage"), "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"),
        ("zapier_wh", _join("https://hooks.zapier", ".com/hooks/catch/", "123456/abcdef12/"), "abcdef12"),
        ("gchat_wh", _join("https://chat.googleapis", ".com/v1/spaces/", "AAAABBBBCCCC/messages?token=tok98765"), "tok98765"),
        ("mm_wh", _join("https://chat.example", ".org/hooks/", "abcdefghijklmnopqrstuvwx"), "abcdefghijklmnopqrstuvwx"),
        ("ovh_app", _join("X-Ov", "h-Appli", "cation", ": ", "ovhA", "ppSe", "cret", "9988"), _join("ovhA", "ppSe", "cret", "9988")),
        ("ovh_cons", _join("X-Ov", "h-Con", "sumer", ": ", "ovhC", "onsSe", "cret", "7766"), _join("ovhC", "onsSe", "cret", "7766")),
        ("ovh_sig", _join("X-Ov", "h-Sig", "nature", ": ", "$", "1$", "01234567", "89abcdef", "01234567", "89abcdef", "01234567"), _join("01234567", "89abcdef", "01234567", "89abcdef", "01234567")),
        ("ovh_sig_bare", _join("$", "1$", "0123456789abcdef0123456789abcdef01234567"), "0123456789abcdef0123456789abcdef01234567"),
        ("ovh_kv", _join("OVH_", "CONS", "UMER_", "KEY", "=", "ovhc", "k1234", "5678", "90ab"), _join("ovhc", "k1234", "5678", "90ab")),
        ("wiley_hdr", _join("Wiley-", "TDM-", "Cli", "ent-", "Tok", "en", ": ", "12345678", "-1234-", "4123-", "8123-", "123456", "789abc"), _join("12345678", "-1234-", "4123-", "8123-", "123456", "789abc")),
        ("wiley_kv", _join("WILEY_", "TDM_", "TOK", "EN", "=", "12345678", "-1234-", "4123-", "8123-", "123456", "789abc"), _join("12345678", "-1234-", "4123-", "8123-", "123456", "789abc")),
        ("pem_rsa", _join("-----BEG", "IN RSA PRI", "VATE KEY-----\n", "MIIEowIBAAKCAQEAtestbody\n", "-----END RSA PRI", "VATE KEY-----"), "MIIEowIBAAKCAQEAtestbody"),
        ("pem_trunc", _join("err: -----BEG", "IN OPENSSH PRI", "VATE KEY-----\n", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU="), "b3BlbnNzaC1rZXktdjE"),
        ("pgp_priv", _join("-----BEG", "IN PGP PRI", "VATE KEY BLOCK-----\n", "lQOYBGtestbody\n", "-----END PGP PRI", "VATE KEY BLOCK-----"), "lQOYBGtestbody"),
        ("ppk_full", _join("PuTTY-User-Key-", "File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\nAAABBBCCC\nPrivate-MAC: ", "deadbeef1234"), "deadbeef1234"),
        ("ppk_hash_only", _join("Private-Hash: ", "0123456789abcdef9988"), "0123456789abcdef9988"),
        ("ppk_mac_only", _join("Private-MAC: ", "fedcba98765432101122"), "fedcba98765432101122"),
        ("ppk_lines_only", _join("Private-Lines: 2\n", "SECRETBLOBLINE1\n", "SECRETBLOBLINE2\nComment: ok"), "SECRETBLOBLINE1"),
    ]
    der_raw = bytes.fromhex(_join("302e020100300506", "032b657004220420")) + bytes(range(32))
    der_b64 = base64.b64encode(der_raw).decode("ascii")
    cases.append(("der_b64_ed25519", der_b64, der_b64[24:40]))
    cases.append(("der_hex_ed25519", der_raw.hex(), der_raw.hex()[32:48]))

    for name, raw, secret in cases:
        out = wt.sanitize_diagnostic(raw)
        assert secret not in out, (name, out)
        assert wt.sanitize_diagnostic(out) == out, (name, out)


def test_sanitize_diagnostic_url_encoding_basic_crlf_and_trail_cli():
    cases = [
        ("https_slashes1", _join("https:///user", ":s3cr3tPass", "@api.example.com/x"), "s3cr3tPass"),
        ("https_slashes2", _join("https:////user", ":s3cr3tPass", "@api.example.com/x"), "s3cr3tPass"),
        ("https_slashes3", _join("https:\\\\user", ":s3cr3tPass", "@api.example.com/x"), "s3cr3tPass"),
        ("slash_at1", _join("//user", ":s3cr3tPass", "@api.example.com/x"), "s3cr3tPass"),
        ("slash_at2", _join("https:/user", ":s3cr3tPass", "@api.example.com/x"), "s3cr3tPass"),
        ("slash_at3", _join("https:///@", "s3cr3tTok", "@api.example.com/x"), "s3cr3tTok"),
        ("slash_at4", _join("https://host/@", "s3cr3tTok", "@evil.example.com/x"), "s3cr3tTok"),
        ("slash_at5", _join("https://user:s3cr3t/Pass", "@api.example.com/x"), "s3cr3t"),
        ("slash_at6", _join("https://user:s3cr3t\\", "@api.example.com/x"), "s3cr3t"),
        ("eq_dbl_open1", _join("token=[[", "s3cr3tVal99", "]]"), "s3cr3tVal99"),
        ("eq_dbl_open2", _join("password={{", "s3cr3tVal99", "}}"), "s3cr3tVal99"),
        ("eq_dbl_open3", _join("api_key=((", "s3cr3tVal99", "))"), "s3cr3tVal99"),
        ("eq_dbl_open4", _join("secret=<<", "s3cr3tVal99", ">>"), "s3cr3tVal99"),
        ("eq_dbl_open5", _join('token=""', "s3cr3tVal99", '""'), "s3cr3tVal99"),
        ("eq_dbl_open6", _join("url=[[https://", "u:s3cr3tPass", "@host.example]]"), "s3cr3tPass"),
        ("eq_dbl_open7", _join("url==//", "u:s3cr3tPass", "@host.example"), "s3cr3tPass"),
        ("brack_dbl_slash1", _join("[//", "u:s3cr3tPass", "@host.example]"), "s3cr3tPass"),
        ("brack_dbl_slash2", _join("[[//", "u:s3cr3tPass", "@host.example]]"), "s3cr3tPass"),
        ("brack_dbl_slash3", _join("(//", "u:s3cr3tPass", "@host.example)"), "s3cr3tPass"),
        ("brack_dbl_slash4", _join("https://", "u:s3cr3tPass", "@[::1]:443/x"), "s3cr3tPass"),
        ("https_bare_at1", _join("https:", "u:s3cr3tPass", "@host.example/x"), "s3cr3tPass"),
        ("https_bare_at2", _join("https:", "s3cr3tTok", "@host.example/x"), "s3cr3tTok"),
        ("https_bare_at3", _join("http:", "u:s3cr3tPass", "@host.example"), "s3cr3tPass"),
        ("pct_mixed1", _join("https%3a%2F%2fu%3A", "s3cr3tPass", "%40host.example"), "s3cr3tPass"),
        ("pct_mixed2", _join("https://u:%70", "assWord99", "%40host.example"), "assWord99"),
        ("pct_mixed3", _join("https%253a%252F%252Fu%253A", "s3cr3tPass", "%2540host.example"), "s3cr3tPass"),
        ("Basic_1", _join("Basic", "_", "dXNlcjpwYXNzMTIz"), "dXNlcjpwYXNzMTIz"),
        ("Basic_2", _join("Authorization: ", "Basic", "_", "dXNlcjpwYXNzMTIz"), "dXNlcjpwYXNzMTIz"),
        ("Basic_3", _join("Basic", "=", "dXNlcjpwYXNzMTIz"), "dXNlcjpwYXNzMTIz"),
        ("Basic_4", _join("Basic", "%20", "dXNlcjpwYXNzMTIz"), "dXNlcjpwYXNzMTIz"),
        ("Basic_5", _join("Basic", "%2520", "dXNlcjpwYXNzMTIz"), "dXNlcjpwYXNzMTIz"),
        ("enc1_kv", _join("q=api_key%3D", "s3cr3tVal99", "%26ok%3D1"), "s3cr3tVal99"),
        ("enc2_kv", _join("q=api_key%253D", "s3cr3tVal99", "%2526ok%253D1"), "s3cr3tVal99"),
        ("enc1_bearer", _join("Authorization%3A%20", "Bearer%20", "s3cr3tTok99"), "s3cr3tTok99"),
        ("enc2_bearer", _join("Authorization%253A%2520", "Bearer%2520", "s3cr3tTok99"), "s3cr3tTok99"),
        ("enc2_bearer3", _join("Authorization%253A%2520", "Bearer%252520", "s3cr3tTok99"), "s3cr3tTok99"),
        ("enc1_cookie", _join("Cookie%3A%20sid%3D", "s3cr3tSid99", "%3B%20theme%3Ddark"), "s3cr3tSid99"),
        ("enc2_cookie", _join("Cookie%253A%2520sid%253D", "s3cr3tSid99", "%253B%2520theme%253Ddark"), "s3cr3tSid99"),
        ("crlf_hdr1", _join("Authorization: ", "Bearer ", "s3cr3tTok99", "\r\nX-Ok: 1"), "s3cr3tTok99"),
        ("crlf_hdr2", _join("Authorization: ", "Bearer\r\n ", "s3cr3tTok99", "\r\nX-Ok: 1"), "s3cr3tTok99"),
        ("crlf_hdr3", _join("Cookie: sid=", "s3cr3tSid99", "\r\n b=2\r\nX-Ok: 1"), "s3cr3tSid99"),
        ("crlf_hdr4", _join("X-Api-Key: ", "s3cr3tKey1", "\r\n\tcontinuedSec2\r\nX-Ok: 1"), "continuedSec2"),
        ("crlf_hdr5", _join("Authorization: ", "Bearer ", "s3cr3tTok99", "\rX-Ok: 1"), "s3cr3tTok99"),
        ("crlf_hdr_enc1", _join("Authorization%3A%20", "Bearer%20", "s3cr3tTok99", "%0D%0AX-Ok%3A%201"), "s3cr3tTok99"),
        ("crlf_hdr_enc2", _join("Cookie%253A%2520sid%253D", "s3cr3tSid99", "%250D%250AX-Ok%253A%25201"), "s3cr3tSid99"),
        ("trail_cli1", _join("cmd --token ", "cliSecVal1"), "cliSecVal1"),
        ("trail_cli2", _join("cmd --token=", "cliSecVal2", ", next"), "cliSecVal2"),
        ("trail_cli3", _join('cmd --api-key "', "cliSecVal3 spaced", '"'), "cliSecVal3"),
        ("trail_cli4", _join("cmd --password '", "cliSecVal4 spaced", "'"), "cliSecVal4"),
        ("trail_cli5", _join("curl -u ", "alice:cliPass5", " https://example.com"), "cliPass5"),
        ("trail_cli6", _join("curl --proxy-user=", "bob:cliPass6", "; done"), "cliPass6"),
        ("trail_cli7", _join("mysql -p ", "cliPass7"), "cliPass7"),
        ("zero_width_split", _join("sk", "\u200b-proj-\u200c", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"), "AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
    ]
    for name, raw, secret in cases:
        out = wt.sanitize_diagnostic(raw)
        assert secret not in out, (name, out)
        assert wt.sanitize_diagnostic(out) == out, (name, out)

    crlf_out = wt.sanitize_diagnostic(_join("Authorization: ", "Bearer ", "s3cr3tTok99", "\r\nX-Ok: 1"))
    assert "X-Ok: 1" in crlf_out
    assert wt.sanitize_diagnostic(_join("prefix ", "sk", "-proj-", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"), max_len=15) == "prefix [REDACTE"


def test_sanitize_diagnostic_26_ansi_and_9_pres():
    ansi_cases = [
        "\x1b[31mred\x1b[0m",
        "\x1b[1;38;5;196mbold\x1b[m",
        "\x1b[38;2;255;0;128mtc\x1b[0m",
        "\x1b[?25lhide\x1b[?25h",
        "\x1b[?1049halt\x1b[?1049l",
        "\x1b[2Jclear\x1b[H",
        "\x1b[10;20fpos",
        "\x1b[Kerase",
        "\x1b]0;window title\x07ok",
        "\x1b]2;title\x1b\\ok",
        "\x1b]8;;https://evil.example\x07link\x1b]8;;\x07",
        "\x1b]8;id=1;https://evil.example\x1b\\link\x1b]8;;\x1b\\",
        "\x1b]52;c;c2VjcmV0\x07ok",
        "\x1bP1$r0m\x1b\\dcs",
        "\x1bPtmux;\x1b\x1b[31m\x1b\\tmux",
        "\x1bXsos payload\x1b\\sos",
        "\x1b^pm payload\x1b\\pm",
        "\x1b_apc payload\x1b\\apc",
        "\x1b(Bascii",
        "\x1b)0line",
        "\x1b#8align",
        "\x1bOPf1",
        "\x1bNss2",
        "\x1b7save\x1b8rest",
        "\x9b31mc1csi\x9b0m",
        "\x9d0;c1osc\x9cc1ok",
    ]
    assert len(ansi_cases) == 26
    for ac in ansi_cases:
        out = wt.sanitize_diagnostic(ac)
        for bad in ("\x1b", "\x9b", "\x9d", "\x9c", "\x07", "evil.example", "c2VjcmV0", "payload", "window title"):
            assert bad not in out, (ac, out)
        assert wt.sanitize_diagnostic(out) == out

    pres_cases = [
        "HTTP 403 Forbidden after 10.2s",
        "wiley-tdm 8pp",
        "https://onlinelibrary.wiley.com/doi/pdf/10.1002/anie.4701250",
        "https://api.wiley.com/onlinelibrary/tdm/v1/articles/10.1002%2Fanie.4701250",
        "Basic authentication required",
        "Bearer token missing",
        "mysql -h db.internal -p 3306 --token-file /etc/tok",
        _join("ssh-ed25519 ", "AAAAC3NzaC1lZDI1NTE5AAAAIMockPublicKeyNotPrivate", " user@host"),
        "café α² + ½β\nline2",
    ]
    assert len(pres_cases) == 9
    for pc in pres_cases:
        out = wt.sanitize_diagnostic(pc)
        assert out == pc
        assert wt.sanitize_diagnostic(out) == out


def test_sanitize_diagnostic_linear_50k_100k_timings():
    adversarial = {
        "plain_100k": "hello world error 403 " * 4600,
        "https_rep_80k": "https://" * 10000,
        "https_a_80k": "https://" + "a" * 80000,
        "https_at_80k": "https://u:p@host.example " * 3200,
        "slashes_80k": "//a" * 27000,
        "ansi_csi_100k": "\x1b[" + "1;" * 50000,
        "ansi_osc_100k": "\x1b]" + "a" * 100000,
        "pem_unterm_80k": _join("-----BEG", "IN PRI", "VATE KEY----- ") * 3000,
        "ppk_unterm_80k": _join("PuTTY-User-Key-", "File-3: ssh-ed25519 ") * 2500,
        "sk_80k": "sk-" + "a" * 80000,
        "pct_90k": "%20" * 30000,
        "pct2_100k": "%25" * 33000,
        "unicode_cf_100k": "\u200b" * 100000,
        "cookie_100k": "Cookie: " + "a=1; " * 20000,
        "eq_open_80k": "token=" + "[" * 80000,
        "bearer_80k": "Bearer " * 11500,
        "kv_rep_80k": "api_key=abc123; " * 5000,
    }
    for name, payload in adversarial.items():
        best = float("inf")
        out = ""
        for _ in range(3):
            t0 = time.perf_counter()
            out = wt.sanitize_diagnostic(payload)
            best = min(best, time.perf_counter() - t0)
        assert best < 0.05, f"{name} best-of-3 took {best:.4f}s"
        assert wt.sanitize_diagnostic(out) == out, f"{name} not idempotent"
