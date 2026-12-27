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


@pytest.mark.parametrize("bad_status", [None, 123, "bad status!", "a" * 65])
def test_submit_persists_job_id_before_rejecting_invalid_status(tmp_path, monkeypatch, bad_status):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("CSPAPER_API_KEY", _dummy_key())
    pdf = tmp_path / "draft.pdf"
    pdf.write_bytes(b"%PDF-1.7\nexample")
    digest = sha256(pdf.read_bytes()).hexdigest()
    args = SimpleNamespace(pdf=pdf, agent="example", confirm_upload=digest)

    client = load_client()
    monkeypatch.setattr(client, "request", lambda *_a, **_k: {"job_id": "review-123", "status": bad_status})
    with pytest.raises(ValueError, match="invalid job status"):
        client.submit(args)

    receipt = client.receipt_path(digest, args.agent)
    assert receipt.stat().st_mode & 0o777 == 0o600
    record = json.loads(receipt.read_text(encoding="utf-8"))
    assert record["job_id"] == "review-123"
    assert record["status"] == "STATUS_UNKNOWN"

    out = tmp_path / "review.md"
    monkeypatch.setattr(client, "request", lambda *_a, **_k: {"status": "COMPLETED", "result": "ok"})
    assert client.status(SimpleNamespace(state=receipt, output=out)) == 0
    assert out.read_text(encoding="utf-8") == "ok\n"


def test_input_bad_char_categories_and_allowed_text():
    client = load_client()
    for ch in ("\x00", "\x1f", "\x7f", "\u00ad", "\u2028", "\u2029", "\u202e", "\ud800", "\U00013430", "\U000e0020"):
        assert client._has_input_bad_char(f"ok{ch}x") is True
    for text in ("plain-id_1.0", "caf\u00e9", "/tmp/draft.pdf"):
        assert client._has_input_bad_char(text) is False


def _load_isolated_review(tmp_path, monkeypatch, *, marker_source=None, ade_root=None):
    """Load a copied review.py outside the repo tree without access to lib/ade_diag_redact.py."""
    import builtins
    import shutil
    import sys

    script_dir = tmp_path / "isolated" / "skills" / "cspaper-review" / "scripts"
    script_dir.mkdir(parents=True, exist_ok=True)
    copy_path = script_dir / "review.py"
    shutil.copy2(SCRIPT, copy_path)
    if marker_source is not None:
        (script_dir.parent / ".skill-everywhere").write_text(
            f"source={marker_source}\n", encoding="utf-8"
        )
    if ade_root is None:
        monkeypatch.delenv("ADE_ROOT", raising=False)
    else:
        monkeypatch.setenv("ADE_ROOT", str(ade_root))

    repo_lib = str(Path(__file__).resolve().parents[1] / "lib")
    monkeypatch.setattr(sys, "path", [p for p in sys.path if Path(p or ".").resolve() != Path(repo_lib).resolve()])
    monkeypatch.delitem(sys.modules, "ade_diag_redact", raising=False)
    real_import = builtins.__import__

    if marker_source is None and ade_root is None:
        def _block_shared(name, globals=None, locals=None, fromlist=(), level=0):
            if name == "ade_diag_redact":
                raise ImportError("blocked for isolated fallback test")
            return real_import(name, globals, locals, fromlist, level)

        monkeypatch.setattr(builtins, "__import__", _block_shared)

    mod_name = f"cspaper_review_isolated_{abs(hash(str(copy_path)))}"
    spec = spec_from_file_location(mod_name, copy_path)
    mod = module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_sanitize_diagnostic_delegates_to_shared_ade_diag_redact(monkeypatch):
    import sys

    repo_lib = Path(__file__).resolve().parents[1] / "lib"
    if str(repo_lib) not in sys.path:
        sys.path.insert(0, str(repo_lib))
    import ade_diag_redact as shared

    client = load_client()
    assert Path(client._shared_sanitize_diagnostic.__code__.co_filename).resolve() == (
        repo_lib / "ade_diag_redact.py"
    ).resolve()
    assert client.MAX_DIAGNOSTIC_LEN == shared.DEFAULT_MAX_LEN
    assert client._REDACTED == shared.REDACTED

    calls = []
    real_shared = client._shared_sanitize_diagnostic

    def _spy(value, *, max_len=None, max_bytes=None, single_line=True):
        calls.append((value, max_len, max_bytes, single_line))
        return real_shared(value, max_len=max_len, max_bytes=max_bytes, single_line=single_line)

    monkeypatch.setattr(client, "_shared_sanitize_diagnostic", _spy)
    assert client.sanitize_diagnostic("plain\nmsg", max_len=120, max_bytes=200, single_line=False) == "plain\nmsg"
    assert calls == [("plain\nmsg", 120, 200, False)]

    # CSPaper-specific key prefix scrubbing (including ANSI inside key and truncation safety).
    csp_val = _join("csp_", "live_", "abcd1234efgh5678")
    out_csp = client.sanitize_diagnostic(_join("\x1b[31merr ", csp_val, "\x1b[0m"))
    assert csp_val not in out_csp
    assert out_csp == "err [REDACTED]"
    assert client.sanitize_diagnostic(out_csp) == out_csp

    out_ansi_mid = client.sanitize_diagnostic(_join("csp_", "live_", "\x1b[31m", "abcd1234"))
    assert out_ansi_mid == "[REDACTED]"

    pad_csp = _join("a" * 498, " ", "csp_", "live_", "abcd1234")
    trunc_csp = client.sanitize_diagnostic(pad_csp, max_len=512)
    assert "abcd1234" not in trunc_csp
    assert len(trunc_csp) <= 512
    assert trunc_csp.endswith("[REDACTED]...")
    assert client.sanitize_diagnostic(trunc_csp, max_len=512) == trunc_csp

    # Smoke test shared redactor with low-entropy Gitleaks-clean fixtures.
    red = _join("[RED", "ACTED]")
    sec = _join("val", "_0011_", "test")
    gh_val = _join("gh", "p_", "aaaa1111bbbb2222cccc3333")
    sk_val = _join("sk", "-", "aaaa1111bbbb2222cccc3333")
    cli_short = _join("cu", "rl ", "-u", " user:", sec)
    cli_long = _join("cu", "rl ", "--", "user", '=user:', sec)
    samples = [
        (gh_val, (gh_val,)),
        (sk_val, (sk_val,)),
        (cli_short, (sec,)),
        (cli_long, (sec,)),
        (_join('{"', "to", 'ken":"', sec, '"}'), (sec,)),
        (_join('{\\"', "api_", "key", '\\":\\"', sec, '\\"}'), (sec,)),
        (_join("https://user:", sec, "@example.com/p"), (sec,)),
    ]
    for sample, secrets in samples:
        out = client.sanitize_diagnostic(sample)
        for item in secrets:
            assert item not in out, f"leaked {item!r} in {out!r}"
        assert red in out
        assert client.sanitize_diagnostic(out) == out

    git_push = "git push -u origin HEAD:refs/heads/main"
    assert client.sanitize_diagnostic(git_push) == git_push


def test_standalone_fallback_candidate_resolution_and_isolation(tmp_path, monkeypatch):
    repo_root = Path(__file__).resolve().parents[1]
    repo_lib = (repo_root / "lib").resolve()

    via_marker = _load_isolated_review(
        tmp_path / "m", monkeypatch, marker_source=repo_root / "skills" / "cspaper-review"
    )
    assert str(repo_lib) in [str(Path(p).resolve()) for p in via_marker._candidate_lib_dirs()]
    assert Path(via_marker._shared_sanitize_diagnostic.__code__.co_filename).resolve() == (
        repo_lib / "ade_diag_redact.py"
    ).resolve()

    via_env = _load_isolated_review(tmp_path / "e", monkeypatch, ade_root=repo_root)
    assert str(repo_lib) in [str(Path(p).resolve()) for p in via_env._candidate_lib_dirs()]
    assert Path(via_env._shared_sanitize_diagnostic.__code__.co_filename).resolve() == (
        repo_lib / "ade_diag_redact.py"
    ).resolve()

    isolated = _load_isolated_review(tmp_path / "iso", monkeypatch)
    assert isolated._shared_sanitize_diagnostic is isolated._fallback_sanitize_diagnostic


def test_standalone_fallback_quoted_and_unclosed_secrets_and_linear_time(tmp_path, monkeypatch):
    import statistics
    import time

    isolated = _load_isolated_review(tmp_path, monkeypatch)
    assert isolated._shared_sanitize_diagnostic is isolated._fallback_sanitize_diagnostic

    red = _join("[RED", "ACTED]")
    sec = _join("demo", "_sec_", "0011")
    csp_val = _join("csp_", "live_", "demo0011")
    gh_val = _join("gh", "p_", "aaaa1111bbbb2222cccc3333")
    sk_val = _join("sk", "-", "aaaa1111bbbb2222cccc3333")
    pem_body = _join("body", "0011", "demo")
    pem = _join(
        "-----", "BE", "GIN PRI", "VATE KEY", "-----\n",
        pem_body, "\n-----", "E", "ND PRI", "VATE KEY", "-----",
    )
    bearer = _join("Bea", "rer")
    tok_key = _join("to", "ken")
    api_key = _join("api_", "key")
    pwd_key = _join("pass", "word")
    tool = _join("cu", "rl")
    usr_flag = _join("--", "user")
    cli_short = _join(tool, " ", "-u", " user:", sec)
    cli_long = _join(tool, " ", usr_flag, "=user:", sec)
    git_push = "git push -u origin HEAD:refs/heads/main"
    usr_agent = _join(tool, " ", usr_flag, "-agent", " app:1.0")

    cases = [
        # Single-quoted, double-quoted, JSON-escaped quoted, escaped inner quote, and unclosed quoted.
        (_join(bearer, " '", sec, " part2'"), (sec, "part2"), f"{bearer} '{red}'"),
        (_join(bearer, ' "', sec, ' part2"'), (sec, "part2"), f'{bearer} "{red}"'),
        (_join(bearer, ' \\"', sec, ' part2\\"'), (sec, "part2"), f'{bearer} \\"{red}\\"'),
        (_join(bearer, ' "a\\"', sec, '"'), (sec,), f'{bearer} "{red}"'),
        (_join(bearer, ' "', sec, " unclosed"), (sec, "unclosed"), f'{bearer} "{red}"'),
        (_join(bearer, " '", sec, " unclosed"), (sec, "unclosed"), f"{bearer} '{red}'"),
        (_join(bearer, ' \\"', sec, " unclosed"), (sec, "unclosed"), f'{bearer} \\"{red}\\"'),
        (_join(bearer, ' "', sec, "\nnext"), (sec,), f'{bearer} "{red}" next'),
        (_join(tok_key, "='", sec, " part2'"), (sec, "part2"), f"{tok_key}='{red}'"),
        (_join('{"', tok_key, '": "', sec, ' part2"}'), (sec, "part2"), f'{{"{tok_key}": "{red}"}}'),
        (_join('{"', tok_key, '":\n"', sec, '"}'), (sec,), f'{{"{tok_key}": "{red}"}}'),
        (_join('{"', tok_key, '"\n:\n"', sec, '"}'), (sec,), f'{{"{tok_key}" : "{red}"}}'),
        (_join(tok_key, "=\n", sec), (sec,), f"{tok_key}= {red}"),
        (_join('{\\"', api_key, '\\":\\"', sec, ' part2\\"}'), (sec, "part2"), f'{{\\"{api_key}\\":\\"{red}\\"}}'),
        (_join('{\\"', tok_key, '\\":\\"', sec, '\\\\\\"', sec, '\\"}'), (sec,), f'{{\\"{tok_key}\\":\\"{red}\\"}}'),
        (_join(tok_key, '="', sec, " unclosed"), (sec, "unclosed"), f'{tok_key}="{red}"'),
        (_join(tok_key, "='", sec, " unclosed"), (sec, "unclosed"), f"{tok_key}='{red}'"),
        (_join('\\"', tok_key, '\\":\\"', sec, " unclosed"), (sec, "unclosed"), f'\\"{tok_key}\\":\\"{red}\\"'),
        (_join(tok_key, "=", sec), (sec,), f"{tok_key}={red}"),
        # Provider keys, URL userinfo (incl. RFC 3986 sub-delims & redacted brackets), PEM, and ANSI/control/bidi/surrogate stripping.
        (csp_val, (csp_val,), red),
        (gh_val, (gh_val,), red),
        (sk_val, (sk_val,), red),
        (_join("https://user:", sec, "@example.com/p"), (sec,), f"https://{red}@example.com/p"),
        (_join("https://user:a,b;c(d)@example.com/p"), ("a,b;c(d)",), f"https://{red}@example.com/p"),
        (_join("https://user:", gh_val, "_tail@example.com/p"), (gh_val, "_tail"), f"https://{red}@example.com/p"),
        (pem, (pem_body,), red),
        ("\x1b]0;t\x07\x1b[31mok\x1b[0m\u202e\x00\ud800", ("\x1b", "\u202e", "\ud800"), "ok"),
        # CLI user and credential flags (short, long, attached, quoted, escaped, array, multi-colon, placeholders).
        (cli_short, (sec,), _join(tool, " ", "-u", " user:", red)),
        (cli_long, (sec,), _join(tool, " ", usr_flag, "=user:", red)),
        (_join(tool, " ", usr_flag, " user:", sec), (sec,), _join(tool, " ", usr_flag, " user:", red)),
        (_join(tool, " -su user:", sec), (sec,), _join(tool, " -su user:", red)),
        (_join(tool, " -uuser:", sec), (sec,), _join(tool, " -uuser:", red)),
        (_join(tool, ' -u "user:', sec, ' part2"'), (sec, "part2"), _join(tool, ' -u "user:', red, '"')),
        (_join(tool, " ", usr_flag, '="user:', sec, ' part2"'), (sec, "part2"), _join(tool, " ", usr_flag, '="user:', red, '"')),
        (_join(tool, " -u 'user:", sec, "'"), (sec,), _join(tool, " -u 'user:", red, "'")),
        (_join(tool, ' -u \\"user:', sec, '\\"'), (sec,), _join(tool, ' -u \\"user:', red, '\\"')),
        (_join('["', "-u", '", "user:', sec, '"]'), (sec,), _join('["', "-u", '", "user:', red, '"]')),
        (_join(tool, " -u user:part1:", sec), ("part1", sec), _join(tool, " -u user:", red)),
        (_join(tool, " -u user:"), (), _join(tool, " -u user:")),
        (_join(tool, " -u user:", red), (), _join(tool, " -u user:", red)),
        (_join(tool, " -u user:null"), (), _join(tool, " -u user:null")),
        (git_push, (), git_push),
        (usr_agent, (), usr_agent),
        (_join("--", tok_key, " ", sec), (sec,), _join("--", tok_key, " ", red)),
        (_join("--", tok_key, "=", sec), (sec,), _join("--", tok_key, "=", red)),
        (_join("--", pwd_key, " ", sec), (sec,), _join("--", pwd_key, " ", red)),
        (_join("--", pwd_key, "=", sec), (sec,), _join("--", pwd_key, "=", red)),
        (_join("--", tok_key, ' "', sec, ' p2"'), (sec, "p2"), _join("--", tok_key, ' "', red, '"')),
        (_join("--", tok_key, " ", red), (), _join("--", tok_key, " ", red)),
        (_join("--", tok_key, " --verbose"), (), _join("--", tok_key, " --verbose")),
    ]
    for sample, forbidden, expected in cases:
        out = isolated.sanitize_diagnostic(sample)
        assert out == expected, f"for {sample!r}: got {out!r}, expected {expected!r}"
        for item in forbidden:
            assert item not in out, f"leaked {item!r} in {out!r}"
        assert isolated.sanitize_diagnostic(out) == out

    # single_line=False preserves newlines without fabricating closing quotes and still redacts newline KV.
    unclosed_ml = _join(tok_key, '="', sec, "\nnext")
    ml_out = isolated.sanitize_diagnostic(unclosed_ml, single_line=False)
    assert ml_out == f'{tok_key}="{red}\nnext'
    assert isolated.sanitize_diagnostic(ml_out, single_line=False) == ml_out

    kv_nl_ml = _join('{"', tok_key, '":\n"', sec, '"}')
    kv_nl_out = isolated.sanitize_diagnostic(kv_nl_ml, single_line=False)
    assert kv_nl_out == f'{{"{tok_key}":\n"{red}"}}'
    assert sec not in kv_nl_out
    assert isolated.sanitize_diagnostic(kv_nl_out, single_line=False) == kv_nl_out

    # Non-splitting truncation for [REDACTED] and UTF-8 / combining characters.
    assert isolated._truncate_safe_len(f"ab{red}cd", max_len=8) == "ab..."
    assert isolated._truncate_safe_len("ae\u0301bcd", max_len=5) == "a..."
    assert isolated._truncate_safe_len("\u00e9\u00e9\u00e9\u00e9", max_len=10, max_bytes=6) == "\u00e9..."

    # Bool max_len / max_bytes rejected; non-positive returns empty.
    with pytest.raises(TypeError):
        isolated.sanitize_diagnostic("ok", max_len=True)
    with pytest.raises(TypeError):
        isolated.sanitize_diagnostic("ok", max_bytes=False)
    assert isolated.sanitize_diagnostic("ok", max_len=0) == ""

    # Linear-time check on 50k adversarial unclosed/backslash/quote/CLI/URL inputs (zero ReDoS).
    n = 50_000
    adv_cases = {
        "bearer_open_dq": _join(bearer, ' "') + ("a" * n),
        "bearer_open_sq": _join(bearer, " '") + ("a" * n),
        "bearer_bs_quotes": _join(bearer, ' "') + ('\\"' * (n // 2)),
        "kv_open_esc": _join('\\"', tok_key, '\\":\\"') + ("\\" * n),
        "kv_esc_quotes": _join(tok_key, '="') + ('\\"' * (n // 2)),
        "kv_spam": _join(tok_key, '="x" ') * (n // 10),
        "kv_nl_spam": _join(tok_key, ':\n"x"\n') * (n // 10),
        "cli_short_flags": "-" + ("s" * n) + "u a:b",
        "cli_user_spaces": _join(usr_flag) + (" " * n) + "a:b",
        "cli_tok_spaces": _join("--", tok_key) + (" " * n) + "x",
        "url_subdelims": "https://u:" + (",;" * (n // 2)) + "@example.com/",
    }
    for name, sample in adv_cases.items():
        timings = []
        out = ""
        for _ in range(3):
            t0 = time.perf_counter()
            out = isolated.sanitize_diagnostic(sample, max_len=isolated.MAX_DIAGNOSTIC_LEN)
            timings.append(time.perf_counter() - t0)
        med = statistics.median(timings)
        assert med < 0.30, f"{name} median-of-3 took {med:.4f}s"
        assert isolated.sanitize_diagnostic(out, max_len=isolated.MAX_DIAGNOSTIC_LEN) == out
