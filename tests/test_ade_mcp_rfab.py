"""Security and validation tests for bin/ade_mcp_rfab.py."""

from __future__ import annotations

from contextlib import contextmanager
from email.message import Message
import errno
import http.client
import io
import json
import os
from pathlib import Path
import signal
import ssl
import sys
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

import ade_mcp_rfab as mcp  # noqa: E402


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSubclass(str):
    pass


class _BytesResponse(io.BytesIO):
    def __init__(self, status: int, content: bytes = b"", media: str = "application/json", headers=None):
        super().__init__(content)
        self.status = status
        msg = Message()
        if media:
            msg["Content-Type"] = media
        if headers:
            for k, v in headers:
                msg[k] = v
        self.headers = msg


def test_read_regular_file_bounded_guards(tmp_path: Path):
    good = tmp_path / "good.txt"
    good.write_bytes(b"hello")
    assert mcp._read_regular_file_bounded(good, max_bytes=10) == b"hello"

    with pytest.raises(mcp.BridgeError):
        mcp._read_regular_file_bounded(good, max_bytes=4)

    link = tmp_path / "link.txt"
    link.symlink_to(good)
    with pytest.raises(OSError):
        mcp._read_regular_file_bounded(link, max_bytes=10)

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(mcp.BridgeError):
        mcp._read_regular_file_bounded(fifo, max_bytes=10)

    with pytest.raises(mcp.BridgeError):
        mcp._read_regular_file_bounded(str(tmp_path / "bad\x00name"), max_bytes=10)


def test_atomic_write_bytes_and_dir_fsync(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    target = tmp_path / "state.bin"
    mcp._atomic_write_bytes(target, b"first", mode=0o600)
    assert target.read_bytes() == b"first"
    assert (target.stat().st_mode & 0o777) == 0o600

    mcp._atomic_write_bytes(target, b"second", mode=0o600)
    assert target.read_bytes() == b"second"
    assert [p.name for p in tmp_path.iterdir()] == ["state.bin"]

    def fake_write_fail(_fd, _data):
        raise OSError(errno.EIO, "disk failure")

    monkeypatch.setattr(os, "write", fake_write_fail)
    with pytest.raises(OSError) as exc_info:
        mcp._atomic_write_bytes(target, b"third")
    assert exc_info.value.errno == errno.EIO
    assert target.read_bytes() == b"second"
    assert [p.name for p in tmp_path.iterdir()] == ["state.bin"]


@pytest.mark.parametrize(
    "ignored_errno",
    [errno.EINVAL, errno.EROFS, errno.EBADF, errno.ENOTSUP, errno.EOPNOTSUPP],
)
def test_fsync_directory_ignores_only_unsupported_errnos(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ignored_errno: int,
):
    def fake_fsync(_fd):
        raise OSError(ignored_errno, "unsupported")

    monkeypatch.setattr(os, "fsync", fake_fsync)
    mcp._fsync_directory(str(tmp_path))


@pytest.mark.parametrize("fatal_errno", [errno.EIO, errno.ENOSPC, errno.EPERM])
def test_fsync_directory_reraises_fatal_errnos(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fatal_errno: int,
):
    def fake_fsync(_fd):
        raise OSError(fatal_errno, "fatal")

    monkeypatch.setattr(os, "fsync", fake_fsync)
    with pytest.raises(OSError) as exc_info:
        mcp._fsync_directory(str(tmp_path))
    assert exc_info.value.errno == fatal_errno


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "a\x00b",
        "a\x1b[31mb",
        "a\x9b31mb",
        "a\nb",
        "a\rb",
        "a\tb",
        "a\x7fb",
        "a\u200bb",
        "a\u202eb",
        "a" + chr(0xE0001) + "b",
        "a\ud800b",
        "a\u2028b",
        "a\u2029b",
        _StrSubclass("ok"),
        b"ok",
        123,
        None,
    ],
)
def test_validate_text_rejects_forbidden_values(bad):
    with pytest.raises(mcp.BridgeError):
        mcp._validate_text(bad, "field")


@pytest.mark.parametrize(
    "bad_home",
    ["", "rel", "./rel", "~/rel", "/tmp/../etc", "/..", "/a/b/..", "a\x00b", "a\u202eb", _StrSubclass("/tmp")],
)
def test_validate_home_rejects_invalid_and_relative(bad_home):
    with pytest.raises(mcp.BridgeError):
        mcp._validate_home(bad_home)


def test_validate_home_accepts_absolute(tmp_path: Path):
    assert mcp._validate_home(str(tmp_path)) == str(tmp_path)
    dotted = str(tmp_path / "dir..name")
    assert mcp._validate_home(dotted) == dotted


@pytest.mark.parametrize("bad_timeout", [True, False, 0, -1.0, float("nan"), float("inf"), float("-inf"), "10"])
def test_validate_positive_timeout_rejects_invalid(bad_timeout):
    with pytest.raises(mcp.BridgeError):
        mcp._validate_positive_timeout(bad_timeout, "timeout")


def test_validate_broker_bin_guards(tmp_path: Path):
    assert mcp._validate_broker_bin("sudo-secretspec") == "sudo-secretspec"
    abs_broker = tmp_path / "broker"
    assert mcp._validate_broker_bin(abs_broker) == str(abs_broker)
    for bad in ("./broker", "bin/broker", "", _StrSubclass("sudo-secretspec"), str(abs_broker) + "\x00"):
        with pytest.raises(mcp.BridgeError):
            mcp._validate_broker_bin(bad)


def test_validate_http_url_guards():
    assert mcp._validate_http_url("https://api.rfab.ai/api/mcp") == ("api.rfab.ai", 443, "/api/mcp")
    assert mcp._validate_http_url("https://[::1]:8443/api/mcp?x=1") == ("::1", 8443, "/api/mcp?x=1")
    for bad in (
        "http://api.rfab.ai/api/mcp",
        "file:///etc/passwd",
        _join("http", "s://", "u1", ":", "p1", "@api.rfab.ai/api/mcp"),
        "https://api.rfab.ai\r\n/api/mcp",
        "https://api.rfab.ai\\@evil.example/mcp",
        "https://api.rfab.ai:0/api/mcp",
        "https://api.rfab.ai:65536/api/mcp",
        "https://api.rfab.ai:abc/api/mcp",
        "https://api.rfab.ai/api/mcp#frag",
        "https://api.rfab.ai/\u202e",
        _StrSubclass("https://api.rfab.ai/api/mcp"),
    ):
        with pytest.raises(mcp.BridgeError):
            mcp._validate_http_url(bad)


def test_parse_json_strict_rejects_abuse_and_accepts_valid():
    assert mcp._parse_json_strict(b'{"ok":true,"emoji":"\\uD83D\\uDE00"}') == {"ok": True, "emoji": "\U0001f600"}
    bad_payloads = [
        b'{"a":1,"a":2}',
        b'{"x":{"a":1,"a":2}}',
        b"[" * 65 + b"]" * 65,
        b"[" * 2000 + b"]" * 2000,
        b'{"n":NaN}',
        b'{"n":Infinity}',
        b'{"n":-Infinity}',
        b'{"n":1e999}',
        b'{"n":-1e999}',
        b'{"s":"\\uD800"}',
        b'{"s":"a\x01b"}',
        b"\xef\xbb\xbf{}",
        b"\xff\xfe",
        b"{} {}",
        b'{"n":' + b"9" * 4100 + b"}",
    ]
    for raw in bad_payloads:
        with pytest.raises((ValueError, UnicodeError)):
            mcp._parse_json_strict(raw)
    with pytest.raises(ValueError):
        mcp._parse_json_strict(b"[1,2,3,4,5]", max_nodes=3)
    with pytest.raises(ValueError):
        mcp._parse_json_strict(b'{"a":1}', max_bytes=4)


def test_broker_env_allowlist_and_home_validation(tmp_path: Path):
    clean = mcp._broker_env({
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp_path),
        "UNLISTED_VAR": "drop-me",
        "RFAB_API_KEY": "drop-me",
        "LANG": "C.UTF-8",
        "BAD_ANSI": "x\x1b[31m",
    })
    assert clean == {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "LANG": "C.UTF-8"}

    for bad_home in ("", "relative/dir", "/tmp/../etc", "/..", "/a/b/..", "a\x00b"):
        with pytest.raises(mcp.BridgeError) as exc_info:
            mcp._broker_env({"HOME": bad_home, "PATH": "/usr/bin"})
        assert str(exc_info.value) == "RFAB_API_KEY could not be resolved"


def test_kill_process_group_guards_pid_le_1(monkeypatch: pytest.MonkeyPatch):
    killed = []
    monkeypatch.setattr(os, "killpg", lambda pid, sig: killed.append((pid, sig)))
    for pid in (None, -1, 0, 1):
        mcp._kill_process_group(pid)
    assert killed == []
    mcp._kill_process_group(4242)
    assert killed == [(4242, signal.SIGKILL)]


def test_read_key_subprocess_limits_and_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ok_broker = tmp_path / "ok-broker"
    synth_val = _join("synth-", "rfab-", "val-123")
    ok_broker.write_text(f"#!/bin/sh\nprintf '%s\\n' '{synth_val}'\n")
    ok_broker.chmod(0o700)
    assert mcp.read_key(ok_broker) == synth_val

    big_broker = tmp_path / "big-broker"
    big_broker.write_text("#!/bin/sh\npython3 -c 'import sys; sys.stdout.write(\"a\" * 20000)'\n")
    big_broker.chmod(0o700)
    with pytest.raises(mcp.BridgeError) as exc_info:
        mcp.read_key(big_broker)
    assert str(exc_info.value) == "RFAB_API_KEY could not be resolved"

    bad_utf8 = tmp_path / "bad-utf8"
    bad_utf8.write_bytes(b"#!/bin/sh\nprintf '\\377\\376'\n")
    bad_utf8.chmod(0o700)
    with pytest.raises(mcp.BridgeError):
        mcp.read_key(bad_utf8)

    bad_ctrl = tmp_path / "bad-ctrl"
    bad_ctrl.write_text("#!/bin/sh\nprintf 'abc\\rdef'\n")
    bad_ctrl.chmod(0o700)
    with pytest.raises(mcp.BridgeError):
        mcp.read_key(bad_ctrl)

    slow_broker = tmp_path / "slow-broker"
    slow_broker.write_text("#!/bin/sh\nsleep 5\n")
    slow_broker.chmod(0o700)
    monkeypatch.setattr(mcp, "_BROKER_TIMEOUT", 0.2)
    t0 = time.monotonic()
    with pytest.raises(mcp.BridgeError):
        mcp.read_key(slow_broker)
    assert time.monotonic() - t0 < 2.5


def test_tls_context_and_bridge_request_uses_strict_context(monkeypatch: pytest.MonkeyPatch):
    ctx = mcp._build_tls_context()
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2

    captured = {}

    class FakeHTTPS:
        def __init__(self, host, port=443, timeout=None, context=None):
            captured["host"] = host
            captured["port"] = port
            captured["timeout"] = timeout
            captured["context"] = context

        def request(self, method, path, body=None, headers=None):
            captured["method"] = method
            captured["path"] = path
            captured["headers"] = headers

        def getresponse(self):
            return _BytesResponse(200, b"{}")

        def close(self):
            captured["closed"] = True

    monkeypatch.setattr(http.client, "HTTPSConnection", FakeHTTPS)
    bridge = mcp.Bridge()
    bridge.key = _join("synth-", "key-value")
    with bridge.request("POST", b"{}", timeout=5) as resp:
        assert resp.status == 200
    assert captured["host"] == "api.rfab.ai"
    assert captured["port"] == 443
    assert isinstance(captured["context"], ssl.SSLContext)
    assert captured["closed"] is True


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_bridge_refuses_redirects_without_following(monkeypatch: pytest.MonkeyPatch, status: int):
    output = io.StringIO()
    calls = 0

    @contextmanager
    def fake_request(_method, _body):
        nonlocal calls
        calls += 1
        yield _BytesResponse(status, b"", headers=[("Location", "https://attacker.example/steal")])

    bridge = mcp.Bridge(output=output, read_key=lambda: _join("synth-", "key-1"))
    monkeypatch.setattr(bridge, "request", fake_request)
    bridge.forward({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert calls == 1
    assert bridge.key is None
    reply = json.loads(output.getvalue())
    assert reply["error"]["message"] == f"RFab MCP HTTP {status}"
    assert "attacker.example" not in output.getvalue()


def test_bridge_header_id_type_and_key_redaction_hardening(monkeypatch: pytest.MonkeyPatch):
    synth_key = _join('k"', "sec\\", "val")
    output = io.StringIO()

    @contextmanager
    def fake_init_crlf(_method, _body):
        yield _BytesResponse(
            200,
            b'{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}',
            headers=[("Mcp-Session-Id", "bad\r\ninjected")],
        )

    bridge = mcp.Bridge(output=output, read_key=lambda: synth_key)
    monkeypatch.setattr(bridge, "request", fake_init_crlf)
    bridge.forward({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert bridge.session is None and bridge.protocol is None and bridge.key is None
    assert "Invalid Mcp-Session-Id" in output.getvalue()

    # Reject bool id match (True == 1 trap) and emit valid redacted JSON for keys with quote/backslash.
    output = io.StringIO()

    @contextmanager
    def fake_bool_id(_method, _body):
        yield _BytesResponse(200, b'{"jsonrpc":"2.0","id":true,"result":{"protocolVersion":"2025-11-25"}}')

    bridge = mcp.Bridge(output=output, read_key=lambda: synth_key)
    monkeypatch.setattr(bridge, "request", fake_bool_id)
    bridge.forward({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert bridge.protocol is None
    assert "omitted the requested result" in output.getvalue()

    output = io.StringIO()
    bridge = mcp.Bridge(output=output, read_key=lambda: synth_key)
    bridge.key = synth_key
    bridge.emit({"jsonrpc": "2.0", "id": 1, "result": {synth_key: [synth_key, "a\u2028b\u2029c"]}})
    raw_line = output.getvalue()
    assert synth_key not in raw_line
    assert "\u2028" not in raw_line and "\u2029" not in raw_line
    parsed = json.loads(raw_line)
    assert parsed["result"] == {"[redacted]": ["[redacted]", "a\u2028b\u2029c"]}

    # Duplicate Content-Length and oversized Content-Length rejected before reading body.
    dup_headers = Message()
    dup_headers["Content-Length"] = "10"
    dup_headers["Content-Length"] = "20"
    with pytest.raises(mcp.BridgeError):
        mcp._check_content_length(dup_headers)
    big_headers = Message()
    big_headers["Content-Length"] = str(mcp.MAX_BYTES + 1)
    with pytest.raises(mcp.BridgeError):
        mcp._check_content_length(big_headers)

    # Non-dict params rejected cleanly.
    output = io.StringIO()
    bridge = mcp.Bridge(output=output, read_key=lambda: _join("synth-", "k"))
    bridge.forward({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": ["bad"]})
    assert "Invalid RFab MCP initialize params" in output.getvalue()

    # BrokenPipeError propagates cleanly from forward().
    bridge = mcp.Bridge(output=output, read_key=lambda: _join("synth-", "k"))
    monkeypatch.setattr(bridge, "emit", lambda _msg: (_ for _ in ()).throw(BrokenPipeError()))
    with pytest.raises(BrokenPipeError):
        bridge.forward({"jsonrpc": "2.0", "id": 1, "method": "unknown/method"})


def test_messages_and_main_validation(capsys):
    with pytest.raises(mcp.BridgeError):
        list(mcp.messages(-1, 1.0))
    with pytest.raises(mcp.BridgeError):
        list(mcp.messages(0, float("nan")))

    with pytest.raises(SystemExit):
        mcp.main(["--secretspec-bin", "relative/bin"])
    with pytest.raises(SystemExit):
        mcp.main(["--secretspec-bin", "/tmp/bad\x00bin"])
    with pytest.raises(SystemExit):
        mcp.main(["--idle-timeout", "inf"])
    _ = capsys.readouterr()


def test_main_rejects_dup_key_and_nonfinite_frames(monkeypatch: pytest.MonkeyPatch, capsys):
    frames = [
        b'{"jsonrpc":"2.0","id":1,"a":1,"a":2}',
        b'{"jsonrpc":"2.0","id":2,"x":NaN}',
        b"[" * 70 + b"]" * 70,
        b"\xff\xfe",
    ]
    monkeypatch.setattr(sys, "stdin", type("_In", (), {"fileno": lambda _self: 0})())
    monkeypatch.setattr(mcp, "messages", lambda _fd, _t: iter(frames))
    assert mcp.main(["--idle-timeout", "1"]) == 0
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(lines) == 4
    assert all(line["error"]["code"] == -32700 for line in lines)


@pytest.mark.parametrize(
    ("name", "raw", "forbidden", "expected"),
    [
        ("ansi_c1_ctrl", "a\x1b[31mX\x9b32mY\x9d0;t\x9cb\x85c\u202ed\u2028e\u2029f\x00g", ["\x1b", "\x9b", "\x85", "\u202e", "\x00"], "aXYbcd\ne\nfg"),
        ("pem_closed", _join("-----BE", "GIN ", "PRIVATE", " KEY-----\nabc\n-----E", "ND ", "PRIVATE", " KEY----- after"), ["abc", "PRIVATE"], "[redacted-pem] after"),
        ("pem_unclosed", _join("-----BE", "GIN ", "RSA ", "KEY-----\nbodydata"), ["bodydata"], "[redacted-pem]"),
        ("bearer", _join("Be", "arer ", "abc", "123", "xyz"), ["abc123xyz"], "Bearer [redacted]"),
        ("basic", _join("Ba", "sic ", "dXNlc", "jpwYXNz"), ["dXNlcjpwYXNz"], "Basic [redacted]"),
        ("basic_prose", "Basic auth is required", [], "Basic auth is required"),
        ("digest", _join("Di", "gest ", "user", 'name="u1", nonce="n1", resp', 'onse="r1"'), ["u1", "n1", "r1"], "Digest [redacted]"),
        ("st_hawk", _join("Ha", "wk ", "i", 'd="id1", t', 's="123", no', 'nce="n1", ma', 'c="m1"'), ["id1", "n1", "m1"], "Hawk [redacted]"),
        ("auth_custom", _join("Authori", "zation: ", "Custom", "Scheme ", "val123"), ["val123"], "Authorization: [redacted]"),
        ("auth_quoted", _join("Authori", 'zation="Be', "arer ", 'qval123"'), ["qval123"], 'Authorization="[redacted]"'),
        ("auth_json_esc", _join('{\\"Authori', 'zation\\":\\"Be', "arer ", 'jval123\\"}'), ["jval123"], '{\\"Authorization\\":\\"[redacted]\\"}'),
        ("auth_json_esc_inner_q", _join('{\\"Authori', 'zation\\":\\"Be', "arer ", 'a1\\\\\\"b2\\"}'), ["a1", "b2"], '{\\"Authorization\\":\\"[redacted]\\"}'),
        ("cookie", _join("Coo", "kie: ", "sid=v1; csrf=v2"), ["v1", "v2"], "Cookie: [redacted]"),
        ("set_cookie", _join("Set-", "Cookie: ", "sid=v1; HttpOnly; Path=/"), ["v1"], "Set-Cookie: [redacted]"),
        ("x_api_key", _join("X-API-", "Key: ", "kval123"), ["kval123"], "X-API-Key: [redacted]"),
        ("x_auth_token", _join("X-Auth-", "Token: ", "tval123"), ["tval123"], "X-Auth-Token: [redacted]"),
        ("q_key", _join("http", "s://ex.com/?", "k", "ey=kv123&ok=1"), ["kv123"], "https://ex.com/?key=[redacted]&ok=1"),
        ("q_pct5f", _join("http", "s://ex.com/?", "api", "%5fkey=kv123&ok=1"), ["kv123"], "https://ex.com/?api%5fkey=[redacted]&ok=1"),
        ("q_pct255f", _join("http", "s://ex.com/?", "api", "%255fkey=kv123&ok=1"), ["kv123"], "https://ex.com/?api%255fkey=[redacted]&ok=1"),
        ("matrix_jsess", _join("http", "s://ex.com/app;", "jsess", "ionid=jv123;v=1"), ["jv123"], "https://ex.com/app;jsessionid=[redacted];v=1"),
        ("bare_pct23", _join("foo%23", "access", "_token=av123&ok=1"), ["av123"], "foo%23access_token=[redacted]&ok=1"),
        ("bare_pct2523", _join("foo%2523", "tok", "en=tv123&ok=1"), ["tv123"], "foo%2523token=[redacted]&ok=1"),
        ("bare_q_acc_pct", _join("?acc", "%65ss_tok", "en=av123"), ["av123"], "?acc%65ss_token=[redacted]"),
        ("at_slash_bare", _join("http", "s://", "u1:p1", "@/foo"), ["u1", "p1"], "https://[redacted]@/foo"),
        ("bare_at_slash", _join("u1", ":", "p1", "@/foo"), ["u1", "p1"], "[redacted]@/foo"),
        ("slash_only_pw", _join("http", "s://", "u1:/", "@host/p"), ["u1"], "https://[redacted]@host/p"),
        ("empty_user_slash_pw", _join("http", "s://", ":/", "p1@host/p"), ["p1"], "https://[redacted]@host/p"),
        ("empty_user_slash_only", _join("http", "s://", ":/", "@host/p"), [":/@"], "https://[redacted]@host/p"),
        ("uri_backslash", _join("http", "s://", "u1:p1\\", "@host/p"), ["u1", "p1"], "https://[redacted]@host/p"),
        ("uri_next_scheme", _join("http", "s://foo://", "u1:p1", "@host/p"), ["u1", "p1"], "https://foo://[redacted]@host/p"),
        ("eq_dbl_slash_uri", _join("next=//", "u1:p1", "@host/p"), ["u1", "p1"], "next=//[redacted]@host/p"),
        ("eq_dbl_slash_tok", _join("tok", "en=//", "sval123&ok=1"), ["sval123"], "token=[redacted]&ok=1"),
        ("red_smug_bare_auth", _join("Authori", "zation: [redacted] Be", "arer ", "sval123"), ["sval123"], "Authorization: [redacted]"),
        ("red_smug_auth_quote", _join("Authori", 'zation: "[redacted]" ', "sval123"), ["sval123"], "Authorization: [redacted]"),
        ("red_smug_dbl_slash", _join("http", "s://[redacted]//", "u1:p1", "@host/p"), ["u1", "p1"], "https://[redacted]@host/p"),
        ("red_smug_next_at", _join("http", "s://[redacted]@", "u1:p1", "@host/p"), ["u1", "p1"], "https://[redacted]@host/p"),
        ("red_smug_json_auth", _join('{\\"Authori', 'zation\\":\\"[redacted]\\\\\\" ', 'sval123\\"}'), ["sval123"], '{\\"Authorization\\":\\"[redacted]\\"}'),
        ("red_smug_dbl_brack", _join("tok", "en=[[redacted]]", "sval123"), ["sval123"], "token=[redacted]"),
        ("red_smug_dbl_brack_url", _join("http", "s://[[redacted]]sval123", "@h/p"), ["sval123"], "https://[redacted]@h/p"),
        ("red_smug_at_slash", _join("http", "s://[redacted]/", "@host/p"), ["/@"], "https://[redacted]@host/p"),
        ("red_smug_at_slash_pw", _join("http", "s://[redacted]:", "p1/@host/p"), ["p1"], "https://[redacted]@host/p"),
        ("red_smug_at_slash_up", _join("http", "s://[REDACTED]/", "@host/p"), ["/@"], "https://[REDACTED]@host/p"),
        ("red_smug_at_slash_pw_up", _join("http", "s://[REDACTED]:", "p1/@host/p"), ["p1"], "https://[REDACTED]@host/p"),
        ("dbl_slash_red_sp_scheme", _join("http", "s://[REDACTED] ", "u1:p1", "@host/p"), ["u1", "p1"], "https://[REDACTED]@host/p"),
        ("dbl_slash_red_sp_secret", _join("http", "s://[REDACTED] ", "sval123", "@host/p"), ["sval123"], "https://[REDACTED]@host/p"),
        ("dbl_slash_red_sp_rel", _join("//[REDACTED] ", "u1:p1", "@host/p"), ["u1", "p1"], "//[REDACTED]@host/p"),
        ("dbl_slash_red_sp_next", _join("next=//[REDACTED] ", "sval123", "@host/p"), ["sval123"], "next=//[REDACTED]@host/p"),
        ("dbl_slash_red_sp_nested", _join("http", "s://a//[REDACTED] ", "sval123", "@host/p"), ["sval123"], "https://a//[REDACTED]@host/p"),
        ("dbl_slash_red_sp_dbl", _join("http", "s://[REDACTED] //", "u1:p1", "@host/p"), ["u1", "p1"], "https://[REDACTED]@host/p"),
        ("dbl_slash_red_sp_lead", _join("// [REDACTED] ", "sval123", "@host/p"), ["sval123"], "//[REDACTED]@host/p"),
        ("dbl_slash_red_sp_kv", _join("tok", "en=//[REDACTED] ", "sval123"), ["sval123"], "token=[redacted]"),
        ("dbl_brack_tok", _join("tok", "en=[[", "sval123]]"), ["sval123"], "token=[redacted]"),
        ("bare_u_p_host", _join("u1", ":", "p1", "@api.example.com/v1"), ["u1", "p1"], "[redacted]@api.example.com/v1"),
        ("bare_u_p_host_nodot", _join("u1", ":", "p1", "@internalhost"), ["u1", "p1"], "[redacted]@internalhost"),
        ("bare_u_p_host_ipv6", _join("u1", ":", "p1", "@[::1]:5432/db"), ["u1", "p1"], "[redacted]@[::1]:5432/db"),
        ("enc_uri_pct1", _join("http", "s%3A%2F%2F", "u1%3Ap1%40", "api.example.com%2Fv1"), ["u1", "p1"], "https%3A%2F%2F[redacted]%40api.example.com%2Fv1"),
        ("enc_uri_pct1_lower", _join("http", "s%3a%2f%2f", "u1%3ap1%40", "api.example.com%2fv1"), ["u1", "p1"], "https%3a%2f%2f[redacted]%40api.example.com%2fv1"),
        ("enc_uri_pct1_mixed", _join("http", "s://", "u1%3Ap1%40", "api.example.com/v1"), ["u1", "p1"], "https://[redacted]%40api.example.com/v1"),
        ("enc_uri_pct2", _join("http", "s%253A%252F%252F", "u1%253Ap1%2540", "api.example.com%252Fv1"), ["u1", "p1"], "https%253A%252F%252F[redacted]%2540api.example.com%252Fv1"),
        ("enc_uri_pct1_q_code", _join("http", "s%3A%2F%2F", "api.example.com%2Fcb%3F", "co", "de%3D", "cval123%26ok%3D1"), ["cval123"], "https%3A%2F%2Fapi.example.com%2Fcb%3Fcode%3D[redacted]%26ok%3D1"),
        ("q_code", _join("http", "s://api.example.com/cb?", "co", "de=", "cval123&state=ok"), ["cval123"], "https://api.example.com/cb?code=[redacted]&state=ok"),
        ("q_code_amp", _join("http", "s://api.example.com/cb?a=1&", "co", "de=", "cval123"), ["cval123"], "https://api.example.com/cb?a=1&code=[redacted]"),
        ("yaml_secret", _join("sec", "ret: ", "sval123\nok: true"), ["sval123"], "secret: [redacted]\nok: true"),
        ("yaml_secret_q", _join("sec", 'ret: "', 'sval123"\nok: true'), ["sval123"], 'secret: "[redacted]"\nok: true'),
        ("yaml_secret_blk", _join("sec", "ret: |\n  ", "sval123\n  line2\nok: true"), ["sval123", "line2"], "secret: [redacted]\nok: true"),
        ("yaml_pw", _join("pass", "word: ", "pval123\nok: true"), ["pval123"], "password: [redacted]\nok: true"),
        ("pfx_ghp", _join("gh", "p_", "AbCdEf1234567890abcd"), ["AbCdEf1234567890abcd"], "[redacted]"),
        ("pfx_ghpat", _join("github_", "pat_", "AbCdEf123456_7890abcdef"), ["AbCdEf123456_7890abcdef"], "[redacted]"),
        ("pfx_sk_proj", _join("sk-", "proj-", "AbCdEf1234567890abcdef"), ["AbCdEf1234567890abcdef"], "[redacted]"),
        ("pfx_sk_ant", _join("sk-", "ant-", "api03-AbCdEf1234567890"), ["AbCdEf1234567890"], "[redacted]"),
        ("pfx_xai", _join("xa", "i-", "AbCdEf1234567890abcd"), ["AbCdEf1234567890abcd"], "[redacted]"),
        ("pfx_glpat", _join("gl", "pat-", "AbCdEf1234567890abcd"), ["AbCdEf1234567890abcd"], "[redacted]"),
        ("pfx_ya29", _join("ya", "29.", "a0AbCdEf1234567890-xyz.1"), ["a0AbCdEf1234567890"], "[redacted]"),
        ("pfx_hf", _join("hf", "_", "AbCdEf1234567890abcd"), ["AbCdEf1234567890abcd"], "[redacted]"),
        ("pfx_npm", _join("np", "m_", "AbCdEf1234567890abcd"), ["AbCdEf1234567890abcd"], "[redacted]"),
        ("pfx_discord", _join("MTA", "xMjM0NTY3ODkwMTIzNDU2N", "A.GaBcDe.1234567890abcdef1234567890abc"), ["1234567890abcdef1234567890abc"], "[redacted]"),
        ("pfx_xoxb", _join("xo", "xb-", "1234567890-abcdef1234"), ["1234567890-abcdef1234"], "[redacted]"),
        ("pfx_akia", _join("AK", "IA", "IOSFODNN7EXAMPLE"), ["IOSFODNN7EXAMPLE"], "[redacted]"),
        ("pfx_asia", _join("AS", "IA", "IOSFODNN7EXAMPLE"), ["IOSFODNN7EXAMPLE"], "[redacted]"),
        ("st_sk_live", _join("sk_", "live_", "AbCdEf1234567890abcd"), ["AbCdEf1234567890abcd"], "[redacted]"),
        ("jwt_tok", _join("ey", "JhbGciOiJIUzI1NiJ9.", "ey", "JzdWIiOiIxMjM0NTYifQ.", "SflKxwRJSMeKKF2QT4"), ["SflKxwRJSMeKKF2QT4"], "[redacted]"),
        ("pfx_ghp_trail", _join("see ", "gh", "p_", "AbCdEf1234567890abcd", "."), ["AbCdEf1234567890abcd"], "see [redacted]."),
        ("cli_token_flag", _join("curl --tok", "en ", "sval123"), ["sval123"], "curl --token [redacted]"),
        ("cli_token_eq", _join("curl --tok", "en=", "sval123"), ["sval123"], "curl --token=[redacted]"),
        ("cli_api_key_flag", _join("curl --api-", "key ", "sval123"), ["sval123"], "curl --api-key [redacted]"),
        ("cli_api_key_eq", _join("curl --api-", "key=", "sval123"), ["sval123"], "curl --api-key=[redacted]"),
        ("cli_password_flag", _join("cmd --pass", "word ", "sval123"), ["sval123"], "cmd --password [redacted]"),
        ("cli_u_pw", _join("curl -u ", "u1:p1", " https://api.example.com"), ["u1", "p1"], "curl -u [redacted] https://api.example.com"),
        ("cli_u_pw_attached", _join("curl -u", "u1:p1", " https://api.example.com"), ["u1", "p1"], "curl -u[redacted] https://api.example.com"),
        ("cli_u_pw_quoted", _join('curl -u "', "u1:p1", '" https://api.example.com'), ["u1", "p1"], 'curl -u "[redacted]" https://api.example.com'),
        ("cli_user_pw", _join("curl --user ", "u1:p1", " https://api.example.com"), ["u1", "p1"], "curl --user [redacted] https://api.example.com"),
        ("cli_user_eq_pw", _join("curl --user=", "u1:p1", " https://api.example.com"), ["u1", "p1"], "curl --user=[redacted] https://api.example.com"),
        ("cli_proxy_user_pw", _join("curl --proxy-user ", "u1:p1", " https://api.example.com"), ["u1", "p1"], "curl --proxy-user [redacted] https://api.example.com"),
        ("pre_uri_upper", "https://[REDACTED]@api.example.com/v1", [], "https://[REDACTED]@api.example.com/v1"),
        ("pre_uri_enc_upper", "https%3A%2F%2F[REDACTED]%40api.example.com%2Fv1", [], "https%3A%2F%2F[REDACTED]%40api.example.com%2Fv1"),
        ("pre_uri_enc_br_upper", "https%3A%2F%2F%5BREDACTED%5D%40api.example.com%2Fv1", [], "https%3A%2F%2F[redacted]%40api.example.com%2Fv1"),
        ("pre_auth_upper", "Authorization: [REDACTED]", [], "Authorization: [REDACTED]"),
        ("pre_bearer_upper", "Bearer [REDACTED]", [], "Bearer [REDACTED]"),
        ("pre_cookie_upper", "Cookie: [REDACTED] session=[REDACTED]", [], "Cookie: [REDACTED]"),
        ("pre_kv_upper", "token=[REDACTED]", [], "token=[REDACTED]"),
        ("pre_yaml_upper", "secret: [REDACTED]\npassword: [REDACTED]", [], "secret: [REDACTED]\npassword: [REDACTED]"),
        ("pre_cli_upper", "curl --token [REDACTED] --api-key=[REDACTED] -u [REDACTED]", [], "curl --token [REDACTED] --api-key=[REDACTED] -u [REDACTED]"),
        ("slk_hook_st", _join("http", "s://", "hooks.", "slack.com/", "services/", "T0000/", "B0000/", "X0000"), ["T0000", "B0000", "X0000"], "https://hooks.slack.com/services/[redacted]"),
        ("multiline_hdr", _join("Authori", "zation: Be", "arer s1\n  s2\nX-API-", "Key: k1\n\tk2\nOk: yes"), ["s1", "s2", "k1", "k2"], "Authorization: [redacted]\nX-API-Key: [redacted]\nOk: yes"),
        ("crlf_hdr", _join("Authori", "zation: Be", "arer s1\r\n  s2\r\nX-Auth-", "Token: t1\r\nOk: yes"), ["s1", "s2", "t1"], "Authorization: [redacted]\nX-Auth-Token: [redacted]\nOk: yes"),
        ("preserves_git_ssh", "git@github.com:org/repo.git", [], "git@github.com:org/repo.git"),
        ("preserves_https_clean", "https://api.example.com/v1/items?page=2&limit=50", [], "https://api.example.com/v1/items?page=2&limit=50"),
        ("preserves_profile", "https://example.com/@alice", [], "https://example.com/@alice"),
        ("preserves_port", "https://localhost:3000/@vite/client", [], "https://localhost:3000/@vite/client"),
        ("preserves_enc_profile", "https%3A%2F%2Fexample.com%2F%40alice", [], "https%3A%2F%2Fexample.com%2F%40alice"),
        ("preserves_enc_port", "https%3A%2F%2Flocalhost%3A3000%2F%40vite%2Fclient", [], "https%3A%2F%2Flocalhost%3A3000%2F%40vite%2Fclient"),
        ("preserves_fixed_err", "RFAB_API_KEY could not be resolved", [], "RFAB_API_KEY could not be resolved"),
        ("preserves_prose_key", "object key=notsecret", [], "object key=notsecret"),
        ("preserves_exit_code", "exit code=0", [], "exit code=0"),
        ("preserves_git_push_u", "git push -u origin main", [], "git push -u origin main"),
        ("preserves_curl_user_only", "curl --user alice https://api.example.com", [], "curl --user alice https://api.example.com"),
        ("preserves_curl_url_flag", "curl -url=https://api.example.com/v1", [], "curl -url=https://api.example.com/v1"),
        ("preserves_mailto", "mailto:alice@example.com", [], "mailto:alice@example.com"),
        ("preserves_digest", "registry:5000/app:1.0@sha256:abcdef123456", [], "registry:5000/app:1.0@sha256:abcdef123456"),
        ("preserves_hf_sym", "hf_model_config_path_value", [], "hf_model_config_path_value"),
        ("preserves_npm_sym", "npm_package_version_number", [], "npm_package_version_number"),
    ],
)
def test_sanitize_diagnostic_cases_and_idempotency(name: str, raw: str, forbidden: list[str], expected: str):
    out1 = mcp.sanitize_diagnostic(raw)
    assert out1 == expected, name
    for bad in forbidden:
        assert bad not in out1, f"{name} leaked {bad!r}"
    assert mcp.sanitize_diagnostic(out1) == out1, f"{name} not idempotent"


@pytest.mark.parametrize(
    ("name", "payload"),
    [
        ("https_bare_at_50k", _join("http", "s://") + "@" * 50_000),
        ("https_bare_at_100k", _join("http", "s://") + "@" * 100_000),
        ("https_ats_up_8k", _join("http", "s://") + (_join("u", ":", "p", "@") * 2000) + "host/path"),
        ("enc_https_bare_at_50k", _join("http", "s%3A%2F%2F") + "%40" * 16_666),
        ("enc_https_bare_at_100k", _join("http", "s%3A%2F%2F") + "%40" * 33_333),
        ("enc2_https_bare_at_50k", _join("http", "s%253A%252F%252F") + "%2540" * 10_000),
        ("enc2_https_bare_at_100k", _join("http", "s%253A%252F%252F") + "%2540" * 20_000),
        ("auth_red_2700", _join("Authori", "zation: ") + ("[redacted] " * 2700)),
        ("token_eq_5000", _join("tok", "en=") * 5000),
        ("50k_pem_hdr", (_join("-----BE", "GIN ", "CERT", "-----") + "\n") * 2200),
        ("50k_query", _join("http", "s://example.com/?") + ("a=1&" * 12_500)),
        ("100k_query", _join("http", "s://example.com/?") + ("a=1&" * 25_000)),
        ("50k_eq", "a=1&" * 12_500),
        ("100k_eq", "a=1&" * 25_000),
        ("50k_colon", "a:1 " * 12_500),
        ("50k_auth_nl", _join("Authori", "zation:\n") * 3300),
        ("50k_cookie", _join("Coo", "kie: ") + ("a=1; " * 10_000)),
        ("100k_cookie", _join("Coo", "kie: ") + ("a=1; " * 20_000)),
        ("50k_brack", _join("tok", "en=") + "[" * 25_000 + "]" * 25_000),
        ("50k_eyj", _join("ey", "J") * 16_666),
        ("50k_https_red_sp", _join("http", "s://") + "[REDACTED] " * 4500),
        ("50k_cli_u", "-u " * 16_666),
        ("50k_bare_at", _join("u", ":", "p", "@") * 12_500),
    ],
)
def test_sanitize_diagnostic_linear_time(name: str, payload: str):
    t0 = time.perf_counter()
    out1 = mcp.sanitize_diagnostic(payload)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.08, f"{name} took {elapsed:.4f}s"
    assert mcp.sanitize_diagnostic(out1) == out1, f"{name} not idempotent"
