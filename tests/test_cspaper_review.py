from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / "skills/cspaper-review/scripts/review.py"


def load_client():
    spec = spec_from_file_location("cspaper_review_client", SCRIPT)
    client = module_from_spec(spec)
    spec.loader.exec_module(client)
    return client


@pytest.mark.parametrize("confirmed", [False, True])
def test_same_pdf_and_template_do_not_submit_twice(tmp_path, monkeypatch, confirmed):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("CSPAPER_API_KEY", "csp_live_test")
    pdf = b"%PDF-1.7\nexample"
    args = SimpleNamespace(
        pdf=tmp_path / "draft.pdf", agent="example", confirm_upload=sha256(pdf).hexdigest()
    )
    args.pdf.write_bytes(pdf)
    calls = []

    def post(method, path, body, headers):
        calls.append((method, path))
        if not confirmed:
            raise TimeoutError
        return {"job_id": "review-123", "status": "PENDING"}

    client = load_client()
    monkeypatch.setattr(client, "request", post)
    if confirmed:
        client.submit(args)
    else:
        with pytest.raises(TimeoutError):
            client.submit(args)

    receipt = client.receipt_path(args.confirm_upload, args.agent)
    assert receipt.stat().st_mode & 0o777 == 0o600
    record = json.loads(receipt.read_text())
    assert record["status"] == ("PENDING" if confirmed else "SUBMISSION_UNCONFIRMED")
    assert record.get("job_id") == ("review-123" if confirmed else None)

    fresh_client = load_client()
    monkeypatch.setattr(fresh_client, "request", post)
    args.pdf = tmp_path / "renamed.pdf"
    args.pdf.write_bytes(pdf)
    with pytest.raises(ValueError, match="review already attempted"):
        fresh_client.submit(args)
    assert calls == [("POST", "/api/platform/review")]


# --- Hardening tests (assembled dynamically to avoid literal secret patterns) ---


def _join(*parts: str) -> str:
    return "".join(parts)


def _dummy_key() -> str:
    return _join("csp_", "live_", "test_", "123456")


def _dummy_digest() -> str:
    return sha256(b"%PDF-1.7\nexample").hexdigest()


class _FakeHeaders:
    def __init__(self, mapping=None):
        self._mapping = mapping or {}

    def get_all(self, name):
        value = self._mapping.get(name)
        if value is None:
            return None
        return value if isinstance(value, list) else [value]


class _FakeResponse:
    def __init__(self, status=200, chunks=None, headers=None):
        self.status = status
        self._chunks = list(chunks if chunks is not None else [b'{"data":{"job_id":"j1"}}'])
        self.headers = _FakeHeaders(headers)
        self.closed = False

    def read(self, _amt=-1):
        if not self._chunks:
            return b""
        return self._chunks.pop(0)

    def close(self):
        self.closed = True


class _FakeConnection:
    def __init__(self, response=None, error=None):
        self.response = response or _FakeResponse()
        self.error = error
        self.closed = False
        self.requests = []

    def request(self, method, path, body=None, headers=None):
        self.requests.append((method, path, body, headers))
        if self.error is not None:
            raise self.error

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


def test_python310_ast_valid():
    import ast

    for rel in ("skills/cspaper-review/scripts/review.py", "tests/test_cspaper_review.py"):
        src = (Path(__file__).resolve().parents[1] / rel).read_text(encoding="utf-8")
        ast.parse(src, filename=rel, feature_version=(3, 10))


def test_safe_io_rejects_symlinks_fifos_dirs_and_oversize(tmp_path):
    import os
    from unittest.mock import patch

    client = load_client()
    digest = _dummy_digest()

    target = tmp_path / "real.pdf"
    target.write_bytes(b"%PDF-1.7\nreal")
    pdf_link = tmp_path / "link.pdf"
    pdf_link.symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        client._read_regular_bytes(pdf_link, 1024, "PDF file")

    fifo = tmp_path / "pipe.pdf"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        client._read_regular_bytes(fifo, 1024, "PDF file")

    subdir = tmp_path / "folder.pdf"
    subdir.mkdir()
    with pytest.raises(ValueError, match="regular file"):
        client._read_regular_bytes(subdir, 1024, "PDF file")

    big = tmp_path / "big.pdf"
    big.write_bytes(b"%PDF-1.7\n" + b"x" * 100)
    with pytest.raises(ValueError, match="size limit"):
        client._read_regular_bytes(big, 32, "PDF file")

    # Output refuses existing symlink for both create and replace modes.
    out_link = tmp_path / "out.md"
    out_target = tmp_path / "keep.md"
    out_target.write_text("keep", encoding="utf-8")
    out_link.symlink_to(out_target)
    with pytest.raises(FileExistsError):
        client.save_file(out_link, "new\n", replace=False)
    with pytest.raises(ValueError, match="regular file"):
        client.save_file(out_link, "new\n", replace=True)
    assert out_target.read_text(encoding="utf-8") == "keep"

    # Symlinked state directory under HOME is rejected.
    home = tmp_path / "home"
    home.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (home / ".local").symlink_to(outside)
    with patch.dict(os.environ, {"HOME": str(home), "CSPAPER_API_KEY": _dummy_key()}):
        pdf = tmp_path / "d.pdf"
        pdf.write_bytes(b"%PDF-1.7\nexample")
        args = SimpleNamespace(pdf=pdf, agent="tpl", confirm_upload=digest)
        with pytest.raises(ValueError, match="symlinks"):
            client.submit(args)

    # Atomic replace preserves 0o600 mode and rejects surrogates / oversize.
    dest = tmp_path / "state.json"
    client.save_file(dest, "{}\n")
    assert dest.stat().st_mode & 0o777 == 0o600
    client.save_file(dest, '{"ok":true}\n', replace=True)
    assert dest.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ValueError, match="surrogate"):
        client.save_file(tmp_path / "bad.md", "hi\ud800")
    with pytest.raises(ValueError, match="size limit"):
        client.save_file(tmp_path / "huge.md", "a" * 100, max_bytes=10)


def test_strict_json_guards():
    client = load_client()
    assert client._loads_json_strict(b'{"a": 1}') == {"a": 1}
    with pytest.raises(ValueError, match="size limit"):
        client._loads_json_strict(b'{"a": 1}', max_bytes=4)
    with pytest.raises(ValueError, match="digit limit"):
        client._loads_json_strict('{"n": ' + "9" * 1001 + "}")
    with pytest.raises(ValueError, match="non-standard"):
        client._loads_json_strict('{"n": NaN}')
    with pytest.raises(ValueError, match="non-standard"):
        client._loads_json_strict('{"n": Infinity}')
    with pytest.raises(ValueError, match="finite"):
        client._loads_json_strict('{"n": 1e500}')
    with pytest.raises(ValueError, match="duplicate"):
        client._loads_json_strict('{"a": 1, "a": 2}')
    with pytest.raises(ValueError, match="nesting depth"):
        client._loads_json_strict("[" * 40 + "]" * 40)
    with pytest.raises(ValueError, match="UTF-8"):
        client._loads_json_strict(b"\xff\xfe")
    with pytest.raises(ValueError, match="surrogate"):
        client._loads_json_strict('{"a": "\ud800"}')
    assert client._is_strict_int(1) is True
    assert client._is_strict_int(True) is False
    assert client._is_strict_int(False) is False


def test_http_guards_and_resource_cleanup(monkeypatch):
    import os
    import ssl
    from unittest.mock import patch

    client = load_client()
    created = []

    def make_conn(conn):
        def _factory(host, port=443, timeout=60, context=None):
            assert host == "cspaper.org"
            assert port == 443
            assert context.verify_mode == ssl.CERT_REQUIRED
            assert context.check_hostname is True
            assert context.minimum_version >= ssl.TLSVersion.TLSv1_2
            created.append((timeout, conn))
            return conn

        return _factory

    # Reject bad method, path, header override, CRLF, and bool/non-finite timeout.
    for bad_method, bad_path in (
        ("PUT", client.REVIEW_PATH),
        ("POST", "/api/platform/reviews/job1"),
        ("GET", "//evil.example/api/platform/reviews/job1"),
        ("GET", "/api/platform/reviews/job1?next=http://evil"),
        ("GET", "/api/platform/reviews/job1#frag"),
        ("GET", "/api/platform/reviews/../secret"),
    ):
        with patch.dict(os.environ, {"CSPAPER_API_KEY": _dummy_key()}):
            with pytest.raises(ValueError):
                client.request(bad_method, bad_path)

    for bad_hdrs in (
        {_join("X-API-", "Key"): "other"},
        {"Host": "evil.example"},
        {"X-Test\r\nBad": "val"},
        {"X-Test": "val\r\ninjected"},
    ):
        with patch.dict(os.environ, {"CSPAPER_API_KEY": _dummy_key()}):
            with pytest.raises(ValueError):
                client.request("POST", client.REVIEW_PATH, headers=bad_hdrs)

    for bad_timeout in (True, False, 0, -1, float("nan"), float("inf"), 999.0):
        with patch.dict(os.environ, {"CSPAPER_API_KEY": _dummy_key()}):
            with pytest.raises(ValueError, match="timeout"):
                client.request("POST", client.REVIEW_PATH, timeout=bad_timeout)

    # Redirect refused without following or echoing Location.
    redir_resp = _FakeResponse(status=302, headers={"Location": "https://evil.example/leak"})
    redir_conn = _FakeConnection(response=redir_resp)
    monkeypatch.setattr(client, "HTTPSConnection", make_conn(redir_conn))
    with patch.dict(os.environ, {"CSPAPER_API_KEY": _dummy_key()}):
        with pytest.raises(ValueError, match="redirect") as exc_info:
            client.request("GET", "/api/platform/reviews/job-1")
    assert "evil.example" not in str(exc_info.value)
    assert redir_resp.closed and redir_conn.closed

    # Bool status rejected.
    bool_resp = _FakeResponse(status=True)
    bool_conn = _FakeConnection(response=bool_resp)
    monkeypatch.setattr(client, "HTTPSConnection", make_conn(bool_conn))
    with patch.dict(os.environ, {"CSPAPER_API_KEY": _dummy_key()}):
        with pytest.raises(ValueError, match="invalid HTTP status"):
            client.request("GET", "/api/platform/reviews/job-1")
    assert bool_resp.closed and bool_conn.closed

    # Content-Length overflow, invalid, and conflicting rejected.
    for cl in (str(client.RESPONSE_LIMIT + 1), "abc", ["10", "20"]):
        cl_resp = _FakeResponse(status=200, headers={"Content-Length": cl})
        cl_conn = _FakeConnection(response=cl_resp)
        monkeypatch.setattr(client, "HTTPSConnection", make_conn(cl_conn))
        with patch.dict(os.environ, {"CSPAPER_API_KEY": _dummy_key()}):
            with pytest.raises(ValueError):
                client.request("GET", "/api/platform/reviews/job-1")
        assert cl_resp.closed and cl_conn.closed

    # Chunked oversize body rejected.
    chunk_resp = _FakeResponse(
        status=200,
        chunks=[b"x" * (client.RESPONSE_LIMIT // 2 + 1), b"x" * (client.RESPONSE_LIMIT // 2 + 1)],
    )
    chunk_conn = _FakeConnection(response=chunk_resp)
    monkeypatch.setattr(client, "HTTPSConnection", make_conn(chunk_conn))
    with patch.dict(os.environ, {"CSPAPER_API_KEY": _dummy_key()}):
        with pytest.raises(ValueError, match="size limit"):
            client.request("GET", "/api/platform/reviews/job-1")
    assert chunk_resp.closed and chunk_conn.closed

    # Valid call closes response and connection, pops API key, and parses strict JSON.
    ok_resp = _FakeResponse(status=200, chunks=[b'{"data":{"job_id":"job-1","status":"PENDING"}}'])
    ok_conn = _FakeConnection(response=ok_resp)
    monkeypatch.setattr(client, "HTTPSConnection", make_conn(ok_conn))
    env = {"CSPAPER_API_KEY": _dummy_key()}
    with patch.dict(os.environ, env, clear=False):
        data = client.request("GET", "/api/platform/reviews/job-1", timeout=15)
        assert "CSPAPER_API_KEY" not in os.environ
    assert data == {"job_id": "job-1", "status": "PENDING"}
    assert ok_resp.closed and ok_conn.closed


def test_input_home_path_validation_and_keyboard_interrupt(tmp_path, monkeypatch, capsys):
    from unittest.mock import patch

    client = load_client()
    digest = _dummy_digest()

    for bad_home in (
        "",
        "relative/path",
        "/tmp/../evil",
        "/" + "a" * client.MAX_HOME_LEN,
        "/" + "\u00e9" * (client.MAX_HOME_LEN // 2 + 5),
        "/tmp/bad\x00dir",
        "/tmp/bad\u202edir",
        "/tmp/bad\ud800dir",
    ):
        with patch.object(client.os, "environ", {"HOME": bad_home}):
            with pytest.raises(ValueError):
                client.receipt_path(digest, "valid")

    for bad_path in (
        "../outside.pdf",
        "-leading.pdf",
        str(tmp_path / "-flag.pdf"),
        str(tmp_path / "bad\x07.pdf"),
        str(tmp_path / "bad\u202e.pdf"),
        str(tmp_path / "bad\ud800.pdf"),
        "/" + "x" * client.MAX_PATH_LEN,
    ):
        with pytest.raises(ValueError):
            client._validate_path(bad_path, "PDF path")

    for bad_agent in ("", "-bad", "..", "bad/id", "a" * 129, "bad\u202eid"):
        with pytest.raises(ValueError):
            client._validate_agent(bad_agent)

    # status() validates non-str status and surrogate result.
    state = tmp_path / "receipt.json"
    state.write_text('{"job_id":"job-1"}\n', encoding="utf-8")
    out = tmp_path / "review.md"
    monkeypatch.setattr(client, "request", lambda *_a, **_k: {"status": True, "result": "ok"})
    with pytest.raises(ValueError, match="unknown job status"):
        client.status(SimpleNamespace(state=state, output=out))
    monkeypatch.setattr(client, "request", lambda *_a, **_k: {"status": "COMPLETED", "result": "hi\ud800"})
    with pytest.raises(ValueError, match="surrogate"):
        client.status(SimpleNamespace(state=state, output=out))

    # main() maps KeyboardInterrupt -> 130 and sanitizes ValueError messages.
    pdf = tmp_path / "draft.pdf"
    pdf.write_bytes(b"%PDF-1.7\nexample")
    secret_tok = _join("csp_", "live_", "secret999")

    def raise_kb(_args):
        raise KeyboardInterrupt

    def raise_val(_args):
        raise ValueError(_join("\x1b[31mboom ", secret_tok, "\x1b[0m"))

    monkeypatch.setattr(client, "submit", raise_kb)
    monkeypatch.setattr("sys.argv", ["review.py", "submit", str(pdf), "--agent", "tpl"])
    assert client.main() == 130

    monkeypatch.setattr(client, "submit", raise_val)
    assert client.main() == 1
    err = capsys.readouterr().err
    assert secret_tok not in err
    assert "\x1b" not in err
    assert "[REDACTED]" in err


def _assert_redacted_and_idempotent(client, sample: str, secrets: tuple[str, ...]) -> str:
    out = client.sanitize_diagnostic(sample)
    for sec in secrets:
        assert sec not in out, f"leaked {sec!r} in {out!r}"
    assert client.sanitize_diagnostic(out) == out, f"not idempotent: {out!r}"
    return out


def test_sanitizer_all_classes_and_idempotency():
    client = load_client()

    # ANSI, OSC, DCS, CSI, bidi, controls, and lone surrogates.
    ansi = (
        "\x1b]0;title\x07\x1bP1$t\x1b\\\x90x\x9c\x1b[31merr\x1b[0m"
        "\u202e\u200b\x00\x7f\ud800\udfff\x1b]unterm"
    )
    cleaned = client.sanitize_diagnostic(ansi)
    assert cleaned == "err"
    assert client.sanitize_diagnostic(cleaned) == cleaned

    # PEM and PPK (CR, literal \r, headerless, MAC-only, bad_tail, JSON-escaped quote).
    pem_body = _join("MII", "EowIBAAK", "CAQEA", "xyz123456")
    pem = _join("-" * 5, "BE", "GIN PRI", "VATE ", "KEY", "-" * 5, "\n", pem_body, "\n", "-" * 5, "E", "ND PRI", "VATE ", "KEY", "-" * 5)
    _assert_redacted_and_idempotent(client, pem, (pem_body,))

    ppk_b64 = "QUFBQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo="
    ppk_mac = _join("dead", "beef", "0123", "4567", "89ab", "cdef")
    ppk_cr = _join(
        "Pu", "TTY-User-", "Key-File-2: ssh-rsa\r",
        "Encryp", "tion: none\r",
        "Private-", "Lines: 1\r",
        ppk_b64, "\r",
        "Private-", "MAC: ", ppk_mac,
    )
    _assert_redacted_and_idempotent(client, ppk_cr, (ppk_b64, ppk_mac))

    ppk_lit_r = _join(
        "Pu", "TTY-User-", "Key-File-2: ssh-rsa\\r",
        "Encryp", "tion: none\\r",
        "Private-", "Lines: 1\\r",
        ppk_b64, "\\r",
        "Private-", "MAC: bad!tail\\\"",
    )
    _assert_redacted_and_idempotent(client, ppk_lit_r, (ppk_b64, "bad!tail"))

    ppk_headerless = _join("Public-", "Lines: 1\n", ppk_b64, "\nPrivate-", "Lines: 1\n", ppk_b64, "\nPrivate-", "MAC: ", ppk_mac)
    _assert_redacted_and_idempotent(client, ppk_headerless, (ppk_b64, ppk_mac))

    ppk_mac_only = _join(ppk_b64, "\nPrivate-", "MAC: ", ppk_mac)
    _assert_redacted_and_idempotent(client, ppk_mac_only, (ppk_b64, ppk_mac))

    ppk_bad_tail = _join("Private-", "Hash: nothex!garbage_tail")
    _assert_redacted_and_idempotent(client, ppk_bad_tail, ("nothex!garbage_tail",))

    # der_b64_pkcs8_80 excluding '=' from lookbehind.
    der_blob = _join("M", "II", "A" * 78)
    _assert_redacted_and_idempotent(client, der_blob, (der_blob,))
    _assert_redacted_and_idempotent(client, _join("data=", der_blob), (der_blob,))

    # Provider keys & webhooks.
    age_val = _join("AGE-", "SEC", "RET-", "KEY-1", "QWERTYUIOPASDFGHJKLZX")
    _assert_redacted_and_idempotent(client, age_val, (age_val,))

    csp_val = _join("csp_", "live_", "abcdEFGH12345678")
    _assert_redacted_and_idempotent(client, csp_val, (csp_val,))

    slack_tok = _join("xo", "xb-", "12345-", "67890-", "abcdefgh")
    _assert_redacted_and_idempotent(client, slack_tok, (slack_tok,))

    slack_wh_short = _join("https://", "hoo", "ks.", "sla", "ck.com/", "ser", "vices/T1/B2/ab3")
    _assert_redacted_and_idempotent(client, slack_wh_short, ("T1/B2/ab3",))

    slack_gov = _join("https://", "hoo", "ks.", "sla", "ck-g", "ov.com/", "ser", "vices/T123/B456/govXYZ")
    _assert_redacted_and_idempotent(client, slack_gov, ("govXYZ",))

    disc_tok = _join("tok", "ABC", "def", "123")
    rel_tok = _join("rel", "ABC", "def", "123")
    disc_full = _join("https://", "dis", "cord.com/api/", "web", "hooks/123456789/", disc_tok)
    disc_rel = _join("/api/v10/", "web", "hooks/123456789/", rel_tok)
    disc_pct = _join("/api%2f", "web", "hooks%2f123456789%2f", rel_tok)
    _assert_redacted_and_idempotent(client, disc_full, (disc_tok,))
    _assert_redacted_and_idempotent(client, disc_rel, (rel_tok,))
    _assert_redacted_and_idempotent(client, disc_pct, (rel_tok,))

    gh_val = _join("g", "hp_", "12345", "67890", "abcde", "fghij", "KLMNO", "PQRST")
    aws_val = _join("AK", "IA", "IOSF", "ODNN", "7EXA", "MPLE")
    _assert_redacted_and_idempotent(client, gh_val, (gh_val,))
    _assert_redacted_and_idempotent(client, aws_val, (aws_val,))

    # digest, digest_standalone, dbl_bracket_digest.
    dig_resp = _join("abcdef", "012345", "6789")
    hdr_dig = _join("Authori", "zation: Di", "gest user", 'name="alice", re', 'alm="r", respo', 'nse="', dig_resp, '"')
    _assert_redacted_and_idempotent(client, hdr_dig, (dig_resp, "alice"))
    stand_dig = _join("Di", "gest user", 'name="bob", respo', 'nse="', dig_resp, '"')
    _assert_redacted_and_idempotent(client, stand_dig, (dig_resp, "bob"))
    dbl_dig = _join("[[Di", "gest user", "name=carol, respo", "nse=", dig_resp, "]]")
    out_dbl = _assert_redacted_and_idempotent(client, dbl_dig, (dig_resp, "carol"))
    assert "[[" not in out_dbl

    # env_tok, env_export_tok, quoted export, yaml_pw, json_tok, json_pw, json_esc_kv.
    sec_a = _join("val", "_9988_", "xyz")
    _assert_redacted_and_idempotent(client, _join("MY_", "TO", "KEN=", sec_a), (sec_a,))
    _assert_redacted_and_idempotent(client, _join("export MY_", "TO", "KEN=", sec_a), (sec_a,))
    _assert_redacted_and_idempotent(client, _join('export "MY_', "TO", "KEN=", sec_a, '"'), (sec_a,))
    _assert_redacted_and_idempotent(client, _join("export 'MY_", "TO", "KEN=", sec_a, "'"), (sec_a,))
    _assert_redacted_and_idempotent(client, _join("db_", "pass", "word: ", sec_a), (sec_a,))
    _assert_redacted_and_idempotent(client, _join('{"', "to", 'ken":"', sec_a, '"}'), (sec_a,))
    _assert_redacted_and_idempotent(client, _join('{"', "data", "base_", "pass", 'word":"', sec_a, '"}'), (sec_a,))
    _assert_redacted_and_idempotent(client, _join('{\\"', "api_", "key", '\\":\\"', sec_a, '\\"}'), (sec_a,))
    assert client.sanitize_diagnostic(_join("to", "ken_count=42")) == _join("to", "ken_count=42")

    # cli_u, cli_u_spaced, cli_u_quoted, trail_brack, and git_push_u preservation.
    cli_sec = _join("s3cr", "3t_cli")
    _assert_redacted_and_idempotent(client, _join("cmd ", "-u ", "alice", ":", cli_sec), (cli_sec,))
    _assert_redacted_and_idempotent(client, _join("cmd ", "-u  ", "alice", " : ", cli_sec), (cli_sec,))
    _assert_redacted_and_idempotent(client, _join("cmd ", "-u ", '"alice', ":", cli_sec, ' extra"'), (cli_sec,))
    _assert_redacted_and_idempotent(client, _join("cmd ", "-u", "'alice", ":", cli_sec, "'"), (cli_sec,))
    _assert_redacted_and_idempotent(client, _join('cmd --user="alice', ":", cli_sec, '"'), (cli_sec,))
    br_cli = _assert_redacted_and_idempotent(client, _join("[cu", "rl -u ", "alice", ":", cli_sec, "]"), (cli_sec,))
    assert br_cli.startswith("[") and br_cli.endswith("]]")
    git_push = "git push -u origin HEAD:refs/heads/main"
    assert client.sanitize_diagnostic(git_push) == git_push

    # crlf_hdr, OVH headers, hdr_x_auth_token_nocolon, smuggling, prose_bearer, prose_tok.
    ovh_sec = _join("ovh", "_9988_", "sig")
    crlf = _join("ok\r\nAuthori", "zation: Bea", "rer ", sec_a, "\r\nnext")
    _assert_redacted_and_idempotent(client, crlf, (sec_a,))
    crlf_enc = _join("ok%0d%0aAuthori", "zation:%20Bea", "rer%20", sec_a, "%0d%0anext")
    _assert_redacted_and_idempotent(client, crlf_enc, (sec_a,))
    for ovh_name in (_join("Appli", "cation"), _join("Consu", "mer"), _join("Signa", "ture"), _join("To", "ken")):
        _assert_redacted_and_idempotent(client, _join("X-Ovh-", ovh_name, ": ", ovh_sec), (ovh_sec,))
        _assert_redacted_and_idempotent(client, _join("X-Ovh-", ovh_name, " ", ovh_sec), (ovh_sec,))
    _assert_redacted_and_idempotent(client, _join("X-Auth-", "Token ", sec_a), (sec_a,))
    _assert_redacted_and_idempotent(client, _join("Authori", "zation: Bea", "rer [REDACTED] ", sec_a), (sec_a,))
    br_auth = _assert_redacted_and_idempotent(
        client, _join("[Authori", "zation: Bea", "rer ", sec_a, "]"), (sec_a,)
    )
    assert br_auth.endswith("]]")
    br_bearer = _assert_redacted_and_idempotent(client, _join("[Bea", "rer ", sec_a, "]"), (sec_a,))
    assert br_bearer.endswith("]]")
    _assert_redacted_and_idempotent(client, _join("sent bea", "rer ", sec_a), (sec_a,))
    _assert_redacted_and_idempotent(client, _join("using to", "ken is ", sec_a), (sec_a,))
    for prose_ok in (
        _join("to", "ken is expired"),
        _join("to", "ken arrived"),
        _join("to", "ken items"),
    ):
        assert client.sanitize_diagnostic(prose_ok) == prose_ok

    # trail_q_dot_space, dbl_slash_eq_red_sp, red_smug_pct_slash, red_at_bare_tok,
    # https_sp_at, enc1/enc2_userinfo_pw/_upper, slash_only_pw_bare, at_slash_bare*.
    ui_pw = _join("pw", "9988", "zz")
    q_res = _assert_redacted_and_idempotent(
        client,
        _join("https://user:", ui_pw, "@example.com/p?", "to", "ken=", sec_a, ". Next"),
        (ui_pw, sec_a),
    )
    assert ". Next" in q_res
    _assert_redacted_and_idempotent(client, _join("https://=[REDACTED] ", ui_pw, "@example.com/"), (ui_pw,))
    _assert_redacted_and_idempotent(client, _join("err [REDACTED]%2F", sec_a), (sec_a,))
    _assert_redacted_and_idempotent(client, _join("to", "ken=[REDACTED]%2f", sec_a), (sec_a,))
    _assert_redacted_and_idempotent(client, _join("[[REDACTED]%252f", sec_a, "]"), (sec_a,))
    assert client.sanitize_diagnostic("https://example.com/[REDACTED]/path") == (
        "https://example.com/[REDACTED]/path"
    )
    mid_word = _join("foo[REDACTED]%2f", sec_a)
    assert client.sanitize_diagnostic(mid_word) == mid_word
    _assert_redacted_and_idempotent(client, _join("[REDACTED]@", ui_pw, "@example.com/"), (ui_pw,))
    _assert_redacted_and_idempotent(client, _join("https:// user:", ui_pw, "@example.com/"), (ui_pw,))
    _assert_redacted_and_idempotent(client, _join("https://user: ", ui_pw, "@example.com/"), (ui_pw,))
    _assert_redacted_and_idempotent(client, _join("https%3a%2f%2fuser%3a", ui_pw, "%40example.com"), (ui_pw,))
    _assert_redacted_and_idempotent(client, _join("https%3A%2F%2Fuser%3A", ui_pw, "%40example.com"), (ui_pw,))
    _assert_redacted_and_idempotent(client, _join("https%253a%252f%252fuser%253a", ui_pw, "%2540example.com"), (ui_pw,))
    _assert_redacted_and_idempotent(client, _join("https%253A%252F%252Fuser%253A", ui_pw, "%2540example.com"), (ui_pw,))
    _assert_redacted_and_idempotent(client, _join("//", ui_pw, "@example.com/"), (ui_pw,))
    _assert_redacted_and_idempotent(client, _join("/:", ui_pw, "@example.com/"), (ui_pw,))
    _assert_redacted_and_idempotent(client, _join(ui_pw, "@/bare"), (ui_pw,))
    _assert_redacted_and_idempotent(client, _join("https://", ui_pw, "@/bare"), (ui_pw,))
    _assert_redacted_and_idempotent(client, _join("https%3a%2f%2f", ui_pw, "%40%2fbare"), (ui_pw,))
    _assert_redacted_and_idempotent(client, _join(ui_pw, "%2540%252fbare"), (ui_pw,))
    assert client.sanitize_diagnostic("see https://example.com and email alice@example.com") == (
        "see https://example.com and email alice@example.com"
    )
    assert client.sanitize_diagnostic("https://[REDACTED]@example.com") == "https://[REDACTED]@example.com"

    # Non-splitting truncation (UTF-8 multibyte, combining marks, [REDACTED]).
    assert client._truncate_safe("ab[REDACTED]cd", 8) == "ab..."
    assert client._truncate_safe("ae\u0301bcd", 5) == "a..."
    assert client._truncate_safe("\u00e9\u00e9\u00e9\u00e9", 10, max_bytes=6) == "\u00e9..."

    # Wave 2 regressions: red_smug_tok_sp, eq_dbl_slash_red_red_sp, slash_only_pw_bare,
    # red_at_bare_tok, and trail_cli (, / ; / .).
    w2_sec = _join("w2", "_sec_", "9988")
    tok_word = _join("to", "ken")
    red = _join("[RED", "ACTED]")
    _assert_redacted_and_idempotent(client, _join(tok_word, "=", red, " ", w2_sec), (w2_sec,))
    _assert_redacted_and_idempotent(client, _join(tok_word, " = ", red, " ", w2_sec), (w2_sec,))
    _assert_redacted_and_idempotent(client, _join(tok_word, "=", red, " ", red, " ", w2_sec), (w2_sec,))
    _assert_redacted_and_idempotent(
        client, _join("https://example.com/p?", tok_word, "=", red, " ", w2_sec), (w2_sec,)
    )
    _assert_redacted_and_idempotent(client, _join("err ", tok_word, " ", red, " ", w2_sec), (w2_sec,))
    dot_tok = _assert_redacted_and_idempotent(
        client, _join(tok_word, "=", red, " ", w2_sec, ". Next"), (w2_sec,)
    )
    assert dot_tok.endswith(". Next")
    assert client.sanitize_diagnostic(_join(tok_word, "=", red, " expired")) == _join(
        tok_word, "=", red, " expired"
    )
    assert client.sanitize_diagnostic(_join(tok_word, "=", red, " status=401")) == _join(
        tok_word, "=", red, " status=401"
    )
    assert client.sanitize_diagnostic(_join(tok_word, "=", red, " ", tok_word, "=", red)) == _join(
        tok_word, "=", red, " ", tok_word, "=", red
    )
    assert client.sanitize_diagnostic(_join("model=", red, " ", w2_sec)) == _join(
        "model=", red, " ", w2_sec
    )

    _assert_redacted_and_idempotent(
        client, _join("https://=", red, " ", red, " ", w2_sec, "@example.com/p"), (w2_sec,)
    )
    _assert_redacted_and_idempotent(
        client, _join("https://=", red, red, " ", w2_sec, "@example.com/p"), (w2_sec,)
    )
    _assert_redacted_and_idempotent(
        client, _join("https://= ", red, " ", red, " ", w2_sec, "@example.com/p"), (w2_sec,)
    )
    _assert_redacted_and_idempotent(
        client, _join("https://", red, " ", red, " ", w2_sec, "@example.com/p"), (w2_sec,)
    )
    _assert_redacted_and_idempotent(
        client, _join("url=//", red, " ", red, " ", w2_sec, "@example.com/p"), (w2_sec,)
    )
    _assert_redacted_and_idempotent(client, _join("https://=", red, " ", red, " ", w2_sec), (w2_sec,))
    _assert_redacted_and_idempotent(
        client, _join("https://=", red, " ", red, " user: ", w2_sec, "@example.com/p"), (w2_sec,)
    )
    assert client.sanitize_diagnostic(
        _join("https://", red, " and email alice@example.com")
    ) == _join("https://", red, " and email alice@example.com")

    _assert_redacted_and_idempotent(client, _join("/", w2_sec, "@example.com/p"), (w2_sec,))
    _assert_redacted_and_idempotent(client, _join("%2f", w2_sec, "%40example.com/p"), (w2_sec,))
    _assert_redacted_and_idempotent(client, _join("%252f", w2_sec, "%2540example.com/p"), (w2_sec,))
    _assert_redacted_and_idempotent(client, _join("see /", w2_sec, "@example.com/p"), (w2_sec,))
    _assert_redacted_and_idempotent(client, _join("/", w2_sec, "@", w2_sec, "2"), (w2_sec,))
    assert client.sanitize_diagnostic(_join("/", red, "@example.com/p")) == _join(
        "/", red, "@example.com/p"
    )
    assert client.sanitize_diagnostic("/@example.com/p") == "/@example.com/p"
    assert client.sanitize_diagnostic("/mailto:alice@example.com") == "/mailto:alice@example.com"

    _assert_redacted_and_idempotent(client, _join(red, "@", w2_sec), (w2_sec,))
    _assert_redacted_and_idempotent(client, _join(red, "%40", w2_sec), (w2_sec,))
    _assert_redacted_and_idempotent(client, _join(red, "%2540", w2_sec), (w2_sec,))
    _assert_redacted_and_idempotent(client, _join("https://", red, "@", w2_sec), (w2_sec,))
    _assert_redacted_and_idempotent(client, _join(red, "@", w2_sec, "/p"), (w2_sec,))
    _assert_redacted_and_idempotent(client, _join("foo@", red, "@", w2_sec), (w2_sec,))
    for host_url in (
        _join("https://", red, "@example.com/p"),
        _join("https://", red, "@sub.example.com:8443/p"),
        _join("https://", red, "@localhost:8080/p"),
        _join("https://", red, "@127.0.0.1:8080/p"),
        _join("https://", red, "@db:5432/app"),
        _join(red, "@/bare"),
    ):
        assert client.sanitize_diagnostic(host_url) == host_url

    assert _assert_redacted_and_idempotent(
        client, _join("cu", "rl -u alice:", cli_sec, ","), (cli_sec,)
    ) == _join("cu", "rl -u ", red, ",")
    assert _assert_redacted_and_idempotent(
        client, _join("cu", "rl -u alice:", cli_sec, ";"), (cli_sec,)
    ) == _join("cu", "rl -u ", red, ";")
    assert _assert_redacted_and_idempotent(
        client, _join("cu", "rl -u alice:", cli_sec, "."), (cli_sec,)
    ) == _join("cu", "rl -u ", red, ".")
    assert _assert_redacted_and_idempotent(
        client, _join("cu", "rl -u alice:", cli_sec, "; done"), (cli_sec,)
    ) == _join("cu", "rl -u ", red, "; done")
    assert _assert_redacted_and_idempotent(
        client, _join("[cu", "rl -u alice:", cli_sec, ",]"), (cli_sec,)
    ) == _join("[cu", "rl -u ", red, ",]")
    assert _assert_redacted_and_idempotent(
        client, _join("cu", "rl -ualice:", cli_sec, ","), (cli_sec,)
    ) == _join("cu", "rl -u", red, ",")
    assert _assert_redacted_and_idempotent(
        client, _join("cu", "rl --user=alice:", cli_sec, ";"), (cli_sec,)
    ) == _join("cu", "rl --user=", red, ";")


def test_sanitizer_50k_linear_timings():
    import statistics
    import time

    client = load_client()
    red = _join("[RED", "ACTED]")
    tok_word = _join("to", "ken")

    def _median3(sample: str) -> tuple[float, str]:
        timings = []
        out = ""
        for _ in range(3):
            t0 = time.perf_counter()
            out = client.sanitize_diagnostic(sample, max_len=client.MAX_DIAGNOSTIC_LEN)
            timings.append(time.perf_counter() - t0)
        return statistics.median(timings), out

    n = 50_000
    cases = {
        "open_brackets": "[" * n,
        "brackets_red": "[" * (n // 2) + red + "]" * (n // 2 - 10),
        "at_runs": "a@" * (n // 2),
        "p40_runs": "a%40" * (n // 4),
        "p2540_runs": "a%2540" * (n // 6),
        "dbl_slash": "//" * (n // 2),
        "dbl_slash_at": ("//" * (n // 2)) + "@",
        "https_sp": "https://a" + (" " * n),
        "https_ats_sp": ("https://a " + "@ " * (n // 2))[:n],
        "backslashes": "\\" * n,
        "esc_quotes": '\\"' * (n // 2),
        "osc_unterm": "\x1b]a" * (n // 3),
        "csi_runs": "\x1b[31m" * (n // 5),
        "der_prefix": _join("=M", "II", "A" * 75) * (n // 79),
        "mii_runs": _join("M", "II") * (n // 3),
        "digest_spam": _join("Di", "gest ") * (n // 7),
        "ppk_spam": _join("Pu", "TTY-User-", "Key-File-2:\r") * (n // 22),
        "ppk_lit_spam": _join("Pu", "TTY-User-", "Key-File-2:\\r") * (n // 23),
        "pem_spam": _join("-" * 5, "BE", "GIN ") * (n // 11),
        "kv_spam": '{"a":1},' * (n // 8),
        "eq_spam": "model=x " * (n // 8),
        "cli_u_spam": "-u a " * (n // 5),
        "quote_open": _join(tok_word, '="') + ("a" * n),
        "smug_pct_spam": _join(red, "%2fa ") * (n // 15),
        "eq_red_red": "https://=" + (red + " ") * ((n - 10) // (len(red) + 1)) + "@",
        "kv_red_spam": (_join(tok_word, "=", red, " ") * (n // 18))[:n],
        "red_at_spam": ((red + "@a ") * (n // 13))[:n],
        "slash_at_spam": ("/a@b " * (n // 5))[:n],
        "age_spam": _join("AGE-", "SEC") * (n // 7),
        "slack_spam": _join("sla", "ck ") * (n // 6),
        "webhook_spam": _join("web", "hooks ") * (n // 9),
    }
    for name, sample in cases.items():
        dt, out = _median3(sample)
        assert dt < 0.30, f"{name} median-of-3 took {dt:.4f}s"
        assert client.sanitize_diagnostic(out, max_len=client.MAX_DIAGNOSTIC_LEN) == out

    # Confirm linear scaling (4x input should stay well below quadratic ~16x growth).
    ladders = {
        "https_ats_sp": lambda k: ("https://a " + "@ " * (k // 2))[:k],
        "eq_red_red": lambda k: "https://=" + (red + " ") * ((k - 10) // (len(red) + 1)) + "@",
        "slash_at_spam": lambda k: ("/a@b " * (k // 5))[:k],
    }
    for name, builder in ladders.items():
        t10, _ = _median3(builder(10_000))
        t40, _ = _median3(builder(40_000))
        assert t40 < max(t10 * 7.0, 0.05), f"{name} scaled poorly: 10k={t10:.4f}s 40k={t40:.4f}s"
