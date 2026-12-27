"""Security hardening tests for bin/firecrawl_wiley_tdm.py."""

from __future__ import annotations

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
if str(REPO / "lib") not in sys.path:
    sys.path.insert(0, str(REPO / "lib"))
import ade_diag_redact  # noqa: E402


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
        self.closed = False

    def getheaders(self):
        return self._headers

    def getheader(self, name: str, default=None):
        return self._hdr_map.get(name.lower(), default)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def close(self) -> None:
        self.closed = True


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

    # Intermediate user-owned symlinks are also rejected.
    parent_link = tmp_path / "parent-link"
    parent_link.symlink_to(target)
    assert wt._open_private_dir_fd(str(parent_link / "child"), create=True) is None


def test_open_private_dir_fd_macos_root_alias(tmp_path: Path):
    target = tmp_path / "state"
    target.mkdir(mode=0o700)
    real_open = os.open
    private_dir = tmp_path / "private"
    private_dir.mkdir(mode=0o700)

    def _fake_open(path, flags, mode=0o777, *, dir_fd=None):
        if dir_fd is not None and path == "var" and mode == 0o777:
            raise OSError(40, "Too many levels of symbolic links")
        if dir_fd is not None and path == "private":
            return real_open(str(private_dir), flags)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    # First verify non-root /var symlink is rejected even on darwin.
    fake_nonroot = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 1000, 0, 0, 0, 0, 0))
    with (
        mock.patch.object(sys, "platform", "darwin"),
        mock.patch.object(os, "open", side_effect=_fake_open),
        mock.patch.object(os, "lstat", return_value=fake_nonroot),
        mock.patch.object(os, "readlink", return_value="private/var"),
    ):
        assert wt._open_private_dir_fd("/var/state", create=False) is None

    # Root-owned /var -> private/var alias is traversed safely.
    fake_root = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
    priv_holder = {"fd": -1}

    def _fake_open_ok(path, flags, mode=0o777, *, dir_fd=None):
        if path == "var" and dir_fd is not None:
            if dir_fd == priv_holder["fd"]:
                return real_open(str(target), flags)
            raise OSError(40, "Too many levels of symbolic links")
        if path == "private" and dir_fd is not None:
            fd = real_open(str(private_dir), flags)
            priv_holder["fd"] = fd
            return fd
        if path == "state" and dir_fd is not None:
            return real_open(str(target), flags)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    with (
        mock.patch.object(sys, "platform", "darwin"),
        mock.patch.object(os, "open", side_effect=_fake_open_ok),
        mock.patch.object(os, "lstat", return_value=fake_root),
        mock.patch.object(os, "readlink", return_value="private/var"),
    ):
        fd = wt._open_private_dir_fd("/var/state", create=False)
        assert fd is not None
        os.close(fd)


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


def test_socks_request_closes_response_on_invalid_headers(tmp_path: Path):
    created: list[_FakeHTTPResponse] = []

    class _TrackingFactory:
        def __call__(self, host, port=443, **kwargs):
            class _Conn:
                def request(self, method, target, headers=None):
                    pass

                def getresponse(self):
                    r = _FakeHTTPResponse(
                        302,
                        [("Location", "https://a.example/1"), ("Location", "https://b.example/2")],
                        b"",
                    )
                    created.append(r)
                    return r

                def close(self):
                    pass

            return _Conn()

    w, _ = _make_wiley(tmp_path, _TrackingFactory())
    status, hdrs, data, err = w._socks_request(
        "https://api.wiley.com/onlinelibrary/tdm/v1/articles/10.1002%2Fanie.1",
        headers={"User-Agent": "test"},
        max_bytes=1024,
        deadline=time.monotonic() + 5.0,
    )
    assert (status, hdrs, data, err) == (0, {}, None, "invalid-headers")
    assert len(created) == 1
    assert created[0].closed is True


def test_build_wiley_tdm_sanitizes_log_and_rejects_bad_unicode(tmp_path: Path):
    log = io.StringIO()
    bad_mode = _join("bad\x1b[31m ", "tok", "en=", "leakvalue99")
    assert wt.build_wiley_tdm({"FIRECRAWL_ROUTER_WILEY_TDM": bad_mode}, log=log) is None
    logged = log.getvalue()
    assert "\x1b" not in logged
    assert "leakvalue99" not in logged.lower()
    assert "[REDACTED]" in logged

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


# ---- Shared ade_diag_redact delegation & Wiley-specific checks -------------


def test_sanitize_diagnostic_delegates_to_shared_redactor(monkeypatch: pytest.MonkeyPatch):
    assert wt._shared_sanitize_diagnostic is ade_diag_redact.sanitize_diagnostic

    calls: list[tuple[object, int | None, bool]] = []

    def _spy(value, *, max_len=None, single_line=True):
        calls.append((value, max_len, single_line))
        return "delegated [REDACTED]"

    monkeypatch.setattr(wt, "_shared_sanitize_diagnostic", _spy)
    assert wt.sanitize_diagnostic("probe", max_len=64) == "delegated [REDACTED]"
    assert wt.sanitize_diagnostic("probe2") == "delegated [REDACTED]"
    assert calls == [("probe", 64, True), ("probe2", None, True)]


def test_sanitize_diagnostic_wiley_module_cases():
    synthetic_uuid = _join("12345678", "-1234-", "4123-", "8123-", "123456", "789abc")
    cases = [
        ("wiley_hdr", _join("Wiley-TDM-Client-", "Token: ", synthetic_uuid), synthetic_uuid),
        ("wiley_hdr_dq", _join('Wiley-TDM-Client-', 'Token: "', synthetic_uuid, '"'), synthetic_uuid),
        ("wiley_hdr_sq", _join("Wiley-TDM-Client-", "Token: '", synthetic_uuid, "'"), synthetic_uuid),
        ("wiley_hdr_unclosed", _join('Wiley-TDM-Client-', 'Token: "', synthetic_uuid), synthetic_uuid),
        ("wiley_hdr_json", _join(r'{\"Wiley-TDM-Client-', r'Token\": \"', synthetic_uuid, r'\"}'), synthetic_uuid),
        ("wiley_kv", _join("WILEY_TDM_", "TOKEN=", synthetic_uuid), synthetic_uuid),
        ("wiley_ansi", _join("err\x1b[31m ", "to", "ken=", "aaaa1111bbbb"), "aaaa1111bbbb"),
        ("bearer_hdr_unclosed", _join("Authorization: ", "Bea", "rer ", '"aaaa1111bbbb'), "aaaa1111bbbb"),
        ("bearer_kv_unclosed", _join("bea", "rer=", '"aaaa1111bbbb'), "aaaa1111bbbb"),
        ("split_sk", _join("sk", "-", "a" * 24), "a" * 24),
        ("split_ghp", _join("gh", "p_", "a" * 24), "a" * 24),
        ("split_user", _join("cu", "rl ", "-", "u ", "user:aaaa1111"), "aaaa1111"),
    ]
    for name, raw, secret in cases:
        out = wt.sanitize_diagnostic(raw)
        assert secret not in out, (name, out)
        assert "\x1b" not in out, (name, out)
        assert wt.sanitize_diagnostic(out) == out, (name, out)

    benign = "https://api.wiley.com/onlinelibrary/tdm/v1/articles/10.1002%2Fanie.4701250"
    assert wt.sanitize_diagnostic(benign) == benign
    assert wt.sanitize_diagnostic("wiley-tdm 8pp") == "wiley-tdm 8pp"
    # Shared redactor collapses newlines to single line and avoids splitting [REDACTED].
    assert wt.sanitize_diagnostic("line1\nline2") == "line1 line2"
    truncated = wt.sanitize_diagnostic(_join("prefix ", "sk", "-", "a" * 24), max_len=15)
    assert "REDACTE" not in truncated
    assert truncated.endswith("...")
