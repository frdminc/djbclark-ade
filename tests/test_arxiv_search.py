"""Unit tests for skills/arxiv-search/scripts/arxiv_search.py."""

from __future__ import annotations

import ast
import importlib.util
import io
import json
import math
import os
import shutil
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
import warnings
import xml.etree.ElementTree as ET
from email.message import Message
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_DIR = REPO_ROOT / "skills" / "arxiv-search"
SCRIPT = SKILL_DIR / "scripts" / "arxiv_search.py"
if str(REPO_ROOT / "lib") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "lib"))
import ade_diag_redact

SPEC = importlib.util.spec_from_file_location("arxiv_search", SCRIPT)
assert SPEC and SPEC.loader
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


def _join(*parts: str) -> str:
    return "".join(parts)


ERROR_FEED = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>ArXiv Query: max_results=-1</title>
  <entry>
    <id>https://arxiv.org/api/errors#max_results_negative</id>
    <title>Error</title>
    <summary>max_results must be &gt;= 0</summary>
  </entry>
</feed>
"""

VALID_FEED = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:arxiv="http://arxiv.org/schemas/atom">
  <entry>
    <id>https://arxiv.org/abs/2601.01234v1</id>
    <title>Sample Paper</title>
    <summary>Short abstract.</summary>
    <published>2026-01-05T00:00:00Z</published>
    <updated>2026-01-05T00:00:00Z</updated>
    <author><name>Ada Lovelace</name></author>
    <link title="pdf" href="https://arxiv.org/pdf/2601.01234v1"/>
    <arxiv:primary_category term="cs.SE"/>
    <category term="cs.SE"/>
  </entry>
</feed>
"""


class _FakeResponse:
    def __init__(self, chunks: list[bytes], *, url: str = mod.API_URL, headers: dict[str, str] | None = None):
        self._chunks = list(chunks)
        self._url = url
        self.headers = Message()
        if headers:
            for k, v in headers.items():
                self.headers[k] = v
        self.closed = False

    def read(self, _n: int = -1) -> bytes:
        if self._chunks:
            return self._chunks.pop(0)
        return b""

    def geturl(self) -> str:
        return self._url

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class _FakeOpener:
    def __init__(self, resp: _FakeResponse):
        self._resp = resp
        self.calls: list[tuple[urllib.request.Request, float]] = []

    def open(self, req: urllib.request.Request, timeout: float = 0.0) -> _FakeResponse:
        self.calls.append((req, timeout))
        return self._resp


def test_parse_rejects_arxiv_error_entry():
    with pytest.raises(mod.ArxivApiError, match="max_results must be >= 0"):
        mod.parse(ERROR_FEED)


def test_main_exits_nonzero_on_arxiv_error_entry(monkeypatch, capsys):
    monkeypatch.setattr(mod, "fetch", lambda *_a, **_kw: ERROR_FEED)
    monkeypatch.setattr(sys, "argv", ["arxiv_search.py", "tendcf"])
    rc = mod.main()
    assert rc == 6
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "arXiv API error" in captured.err


def test_main_rejects_invalid_max_without_fetching(monkeypatch):
    called = []
    monkeypatch.setattr(mod, "fetch", lambda *a, **kw: called.append((a, kw)) or VALID_FEED)
    for bad in ("-1", "0", "2001"):
        monkeypatch.setattr(sys, "argv", ["arxiv_search.py", "tendcf", "--max", bad])
        with pytest.raises(SystemExit) as exc:
            mod.main()
        assert exc.value.code == 2
    assert called == []


def test_main_parses_valid_paper_feed(monkeypatch, capsys):
    monkeypatch.setattr(mod, "fetch", lambda *_a, **_kw: VALID_FEED)
    monkeypatch.setattr(sys, "argv", ["arxiv_search.py", "tendcf", "--max", "5"])
    assert mod.main() == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["results"][0]["id"] == "2601.01234v1"
    assert payload["results"][0]["primary_category"] == "cs.SE"


def test_validate_api_url_and_result_url():
    assert mod.validate_api_url("https://export.arxiv.org/api/query?search_query=all:ml")
    assert mod.validate_api_url("https://export.arxiv.org:443/api/query")

    bad_urls = [
        "",
        "http://export.arxiv.org/api/query",
        "file:///etc/passwd",
        "ftp://export.arxiv.org/api/query",
        "https://evil.example/api/query",
        "https://export.arxiv.org./api/query",
        "https://export.arxiv.org:8443/api/query",
        "https://export.arxiv.org:abc/api/query",
        _join("https://user:", "pass", "@export.arxiv.org/api/query"),
        "https://export.arxiv.org/api/query#frag",
        "https://export.arxiv.org/api\\query",
        "https://export.arxiv.org/api/query\r\nX-Test: 1",
        "https://export.arxiv.org/api/query\u202e",
        "https://export.arxiv.org/api/query\ud800",
        "https://export.arxiv.org/api/query?" + ("a" * mod.MAX_URL_LEN),
    ]
    for url in bad_urls:
        with pytest.raises(mod.ArxivSecurityError):
            mod.validate_api_url(url)

    assert mod.validate_result_url("https://arxiv.org/abs/2601.01234v1") == "https://arxiv.org/abs/2601.01234v1"
    assert mod.validate_result_url("http://arxiv.org/pdf/2601.01234v1") == "http://arxiv.org/pdf/2601.01234v1"
    for bad_res in (
        "javascript:alert(1)",
        "data:text/html,hi",
        "file:///etc/passwd",
        _join("https://u:", "p", "@arxiv.org/pdf/1"),
        "https://arxiv.org/pdf/1\nfoo",
        "https://arxiv.org/pdf/1\\2",
    ):
        assert mod.validate_result_url(bad_res) == ""


def test_safe_redirect_handler_and_opener():
    handler = mod._SafeRedirectHandler(max_redirects=2)
    req = urllib.request.Request(
        mod.API_URL + "?search_query=all:ml",
        headers={"User-Agent": mod.USER_AGENT, _join("Author", "ization"): _join("Bea", "rer ", "dropme")},
    )
    fp = io.BytesIO(b"")
    nxt = handler.redirect_request(req, fp, 302, "Found", Message(), "/api/query?start=1")
    assert nxt.full_url == "https://export.arxiv.org/api/query?start=1"
    assert list(nxt.header_items()) == [("User-agent", mod.USER_AGENT)]

    nxt2 = handler.redirect_request(nxt, fp, 301, "Moved", Message(), "https://export.arxiv.org/api/query?start=2")
    assert nxt2.full_url == "https://export.arxiv.org/api/query?start=2"

    with pytest.raises(mod.ArxivSecurityError, match="too many redirects"):
        handler.redirect_request(nxt2, fp, 302, "Found", Message(), "https://export.arxiv.org/api/query?start=3")

    for target in (
        "http://export.arxiv.org/api/query",
        "https://169.254.169.254/latest/meta-data/",
        "//evil.example/api/query",
        "file:///etc/passwd",
        "https://export.arxiv.org:8443/api/query",
        _join("https://u:", "p", "@export.arxiv.org/api/query"),
    ):
        h = mod._SafeRedirectHandler()
        with pytest.raises(mod.ArxivSecurityError):
            h.redirect_request(req, fp, 302, "Found", Message(), target)

    loop_h = mod._SafeRedirectHandler()
    r1 = loop_h.redirect_request(req, fp, 307, "Temp", Message(), "https://export.arxiv.org/api/query?b=1")
    with pytest.raises(mod.ArxivSecurityError, match="loop"):
        loop_h.redirect_request(r1, fp, 307, "Temp", Message(), req.full_url)

    status_h = mod._SafeRedirectHandler()
    with pytest.raises(mod.ArxivSecurityError, match="status"):
        status_h.redirect_request(req, fp, 304, "Not Modified", Message(), "https://export.arxiv.org/api/query?c=1")

    opener = mod._build_safe_opener()
    handler_types = {type(h).__name__ for h in opener.handlers}
    assert "HTTPSHandler" in handler_types
    assert "_SafeRedirectHandler" in handler_types
    assert "HTTPHandler" not in handler_types
    assert "FileHandler" not in handler_types
    assert "FTPHandler" not in handler_types
    assert "DataHandler" not in handler_types
    assert "ProxyHandler" not in handler_types


def test_fetch_guards_and_bounded_read(monkeypatch):
    resp = _FakeResponse(
        [VALID_FEED[:40].encode("utf-8"), VALID_FEED[40:].encode("utf-8")],
        headers={"Content-Length": str(len(VALID_FEED.encode("utf-8")))},
    )
    opener = _FakeOpener(resp)
    monkeypatch.setattr(mod, "_build_safe_opener", lambda: opener)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        out = mod.fetch("all:tendcf", 5, "relevance", timeout=12.5)
    assert out == VALID_FEED
    assert resp.closed is True
    assert not [w for w in caught if issubclass(w.category, ResourceWarning)]
    assert len(opener.calls) == 1
    req, tout = opener.calls[0]
    assert req.full_url.startswith("https://export.arxiv.org/api/query?")
    assert tout == 12.5
    assert req.get_header("User-agent") == mod.USER_AGENT

    # Oversized Content-Length
    resp_cl = _FakeResponse([b"ok"], headers={"Content-Length": "100"})
    monkeypatch.setattr(mod, "_build_safe_opener", lambda: _FakeOpener(resp_cl))
    with pytest.raises(ValueError, match="maximum allowed size"):
        mod.fetch("all:ml", 1, "relevance", max_bytes=16)
    assert resp_cl.closed is True

    # Conflicting Content-Length headers
    resp_dup = _FakeResponse([b"ok"])
    resp_dup.headers.add_header("Content-Length", "2")
    resp_dup.headers.add_header("Content-Length", "4")
    monkeypatch.setattr(mod, "_build_safe_opener", lambda: _FakeOpener(resp_dup))
    with pytest.raises(ValueError, match="conflicting"):
        mod.fetch("all:ml", 1, "relevance", max_bytes=16)

    # Non-numeric / overly long Content-Length
    for bad_cl in ("abc", "9" * 25):
        resp_bad = _FakeResponse([b"ok"], headers={"Content-Length": bad_cl})
        monkeypatch.setattr(mod, "_build_safe_opener", lambda r=resp_bad: _FakeOpener(r))
        with pytest.raises(ValueError, match="invalid Content-Length"):
            mod.fetch("all:ml", 1, "relevance", max_bytes=16)

    # Lying Content-Length with oversized stream
    resp_stream = _FakeResponse([b"x" * 10, b"y" * 10], headers={"Content-Length": "5"})
    monkeypatch.setattr(mod, "_build_safe_opener", lambda: _FakeOpener(resp_stream))
    with pytest.raises(ValueError, match="maximum allowed size"):
        mod.fetch("all:ml", 1, "relevance", max_bytes=16)

    # Redirected final URL escaped allow-list
    resp_esc = _FakeResponse([b"ok"], url="https://evil.example/data")
    monkeypatch.setattr(mod, "_build_safe_opener", lambda: _FakeOpener(resp_esc))
    with pytest.raises(mod.ArxivSecurityError):
        mod.fetch("all:ml", 1, "relevance")

    # Input validation
    for bad_max in (True, False, 0, -1, 2001, 1.5, "5"):
        with pytest.raises(mod.ArxivInputError):
            mod.fetch("all:ml", bad_max, "relevance")
    for bad_to in (True, False, 0, -1.0, math.nan, math.inf, mod.MAX_TIMEOUT + 1, "10"):
        with pytest.raises(mod.ArxivInputError):
            mod.fetch("all:ml", 1, "relevance", timeout=bad_to)
    with pytest.raises(mod.ArxivInputError):
        mod.fetch("all:ml", 1, "bogus")
    with pytest.raises(mod.ArxivInputError):
        mod.fetch("all:ml", 1, "relevance", max_bytes=True)
    with pytest.raises(mod.ArxivSecurityError):
        mod.fetch("all:ml", 1, "relevance", api_url="http://export.arxiv.org/api/query")


def test_xml_safety_and_sanitization():
    sec = _join("S3c", "r3t", "Api", "999")
    bad_xmls = [
        '<!DOCTYPE feed SYSTEM "http://evil.example/a.dtd"><feed/>',
        (
            '<!DOCTYPE lolz ['
            '<!ENTITY lol "lol">'
            '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;">'
            ']><feed>&lol2;</feed>'
        ),
        '<!DOCTYPE foo [<!ENTITY % pe SYSTEM "file:///etc/passwd"> %pe;]><feed/>',
        '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE foo><feed/>',
        '<!ENTITY foo "bar"><feed/>',
        '<!NOTATION foo SYSTEM "bar"><feed/>',
        "<a>" * (mod.MAX_XML_DEPTH + 1) + "</a>" * (mod.MAX_XML_DEPTH + 1),
        "<feed>\x00</feed>",
        "<feed>\ud800</feed>",
        "<feed><unclosed></feed>",
        "",
        "   ",
    ]
    for xml in bad_xmls:
        with pytest.raises(ET.ParseError):
            mod.parse(xml)

    # Oversized XML, too many elements, too many attrs, too much text
    with pytest.raises(ET.ParseError, match="maximum allowed size"):
        mod.parse(VALID_FEED, max_bytes=20)
    with pytest.raises(ET.ParseError, match="element count"):
        mod._parse_xml_safe("<feed>" + ("<a/>" * 5) + "</feed>", max_elements=4)
    attrs = " ".join(f'a{i}="1"' for i in range(5))
    with pytest.raises(ET.ParseError, match="attribute count"):
        mod._parse_xml_safe(f"<feed {attrs}/>", max_attrs=4)
    with pytest.raises(ET.ParseError, match="text exceeds"):
        mod._parse_xml_safe("<feed>" + ("x" * 20) + "</feed>", max_text_chars=10)

    # Escaped DOCTYPE/ENTITY text and CDATA inside summary are benign data.
    benign_feed = """<?xml version="1.0" encoding="UTF-8"?>
<a:feed xmlns:a="http://www.w3.org/2005/Atom" xmlns:arxiv="http://arxiv.org/schemas/atom">
  <a:entry>
    <a:id>http://arxiv.org/abs/2601.99999v1</a:id>
    <a:title>Title\u202e\u200b</a:title>
    <a:summary><![CDATA[<!DOCTYPE html>]]> &lt;!ENTITY x&gt;</a:summary>
    <a:author><a:name>Grace\u2066 Hopper</a:name></a:author>
    <a:link title="pdf" href="javascript:alert(1)"/>
    <arxiv:primary_category term="cs.CR"/>
    <a:category term="cs.CR"/>
  </a:entry>
</a:feed>
"""
    rows = mod.parse(benign_feed)
    assert len(rows) == 1
    assert rows[0]["title"] == "Title"
    assert rows[0]["authors"] == ["Grace Hopper"]
    assert "<!DOCTYPE html>" in rows[0]["abstract"]
    assert "<!ENTITY x>" in rows[0]["abstract"]
    assert rows[0]["abs_url"] == "http://arxiv.org/abs/2601.99999v1"
    assert rows[0]["pdf_url"] == ""
    assert rows[0]["id"] == "2601.99999v1"
    assert mod._clean("\x1b[31mTitle\x1b[0m\x07\u202e") == "Title"

    # Error feed secrets are redacted in ArxivApiError.
    secret_err_feed = _join(
        '<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><entry>',
        "<id>https://arxiv.org/api/errors#auth</id><title>Err</title>",
        "<summary>bad ", "Author", "ization: ", "Bea", "rer ", sec, "</summary>",
        "</entry></feed>",
    )
    with pytest.raises(mod.ArxivApiError) as exc:
        mod.parse(secret_err_feed)
    assert sec not in str(exc.value)
    assert _join("[", "RED", "ACTED", "]") in str(exc.value)


def test_safe_file_io_helpers(tmp_path, monkeypatch):
    target = tmp_path / "papers.json"
    payload = b'{"count": 0}\n'
    mod.write_atomic_bytes(target, payload)
    assert mod.read_bounded_bytes(target) == payload
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert list(tmp_path.iterdir()) == [target]

    # Overwrite preserves atomic cleanliness
    mod.write_atomic_bytes(target, b"updated", mode=0o640)
    assert mod.read_bounded_bytes(target) == b"updated"
    assert stat.S_IMODE(target.stat().st_mode) == 0o640

    # Size caps and bool guards
    with pytest.raises(ValueError, match="maximum allowed size"):
        mod.read_bounded_bytes(target, max_bytes=3)
    with pytest.raises(ValueError, match="maximum allowed size"):
        mod.write_atomic_bytes(target, b"1234", max_bytes=3)
    with pytest.raises(mod.ArxivInputError):
        mod.read_bounded_bytes(target, max_bytes=True)
    with pytest.raises(mod.ArxivInputError):
        mod.write_atomic_bytes(target, b"x", mode=True)

    # Path validation
    for bad_path in ("", ".", "-flag", "a/../b", "a\\..\\b", "bad\x00name", "bad\nname", "bad\u202ename", "bad\ud800"):
        with pytest.raises(mod.ArxivSecurityError):
            mod.validate_path(bad_path)
    with pytest.raises(mod.ArxivSecurityError):
        mod.validate_path("relative/file.txt", require_absolute=True)

    # Symlink rejection
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(OSError):
        mod.read_bounded_bytes(link)
    with pytest.raises(mod.ArxivSecurityError):
        mod.write_atomic_bytes(link, b"nope")

    # Hardlink rejection
    hard = tmp_path / "hard.json"
    os.link(target, hard)
    with pytest.raises(mod.ArxivSecurityError):
        mod.read_bounded_bytes(target)
    with pytest.raises(mod.ArxivSecurityError):
        mod.write_atomic_bytes(target, b"nope")
    hard.unlink()

    # Directory rejection
    with pytest.raises(mod.ArxivSecurityError):
        mod.read_bounded_bytes(tmp_path)
    with pytest.raises(mod.ArxivSecurityError):
        mod.write_atomic_bytes(tmp_path, b"nope")

    # Temp cleanup on replace failure
    other = tmp_path / "clean.json"

    def _boom(_src: object, _dst: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError, match="replace failed"):
        mod.write_atomic_bytes(other, b"data")
    assert not other.exists()
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]


def test_build_query_and_cli_validation(monkeypatch, capsys):
    assert mod.build_query(None, None, None, None) == "all:*"
    assert mod.build_query("graph neural", "cs.LG", "2025-01-01", "2025-12-31") == (
        "all:graph AND all:neural AND cat:cs.LG AND submittedDate:[202501010000 TO 202512312359]"
    )
    assert mod.build_query('"exact phrase"', None, None, None) == 'all:"exact phrase"'
    assert mod.build_query("   ", "cs.AI", None, None) == "cat:cs.AI"

    for bad_args in (
        {"terms": "bad\x00q", "category": None, "date_from": None, "date_to": None},
        {"terms": "bad\u202eq", "category": None, "date_from": None, "date_to": None},
        {"terms": "bad\ud800q", "category": None, "date_from": None, "date_to": None},
        {"terms": "q" * (mod.MAX_QUERY_LEN + 1), "category": None, "date_from": None, "date_to": None},
        {"terms": "ok", "category": "cs.LG;rm", "date_from": None, "date_to": None},
        {"terms": "ok", "category": None, "date_from": "2025-1-1", "date_to": None},
        {"terms": "ok", "category": None, "date_from": "2025-02-30", "date_to": None},
        {"terms": "ok", "category": None, "date_from": "2025-05-02", "date_to": "2025-05-01"},
    ):
        with pytest.raises(mod.ArxivInputError):
            mod.build_query(**bad_args)

    # Extra --max edge cases
    for bad in ("+5", "1_0", " 5", "abc", "\u0662", "9" * 5000):
        with pytest.raises(SystemExit) as exc:
            mod.main(["tendcf", "--max", bad])
        assert exc.value.code == 2

    # Whitespace-only query without category
    with pytest.raises(SystemExit) as exc:
        mod.main(["   "])
    assert exc.value.code == 2

    # Control char in CLI query -> exit 2
    assert mod.main(["bad\x00query"]) == 2
    assert "invalid input" in capsys.readouterr().err

    # KeyboardInterrupt -> 130
    def _interrupt(*_a: object, **_kw: object) -> str:
        raise KeyboardInterrupt()

    monkeypatch.setattr(mod, "fetch", _interrupt)
    assert mod.main(["tendcf"]) == 130
    assert "interrupted" in capsys.readouterr().err

    # HTTPError closes fp and exits 4 with sanitized stderr
    fp = io.BytesIO(b"err")
    sec = _join("S3c", "r3t", "Http", "444")

    def _http_err(*_a: object, **_kw: object) -> str:
        raise urllib.error.HTTPError(
            mod.API_URL, 503, _join("Author", "ization: ", "Bea", "rer ", sec), Message(), fp
        )

    monkeypatch.setattr(mod, "fetch", _http_err)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        rc = mod.main(["tendcf"])
    assert rc == 4
    assert fp.closed is True
    assert not [w for w in caught if issubclass(w.category, ResourceWarning)]
    assert "HTTP 503" in capsys.readouterr().err

    # URLError with embedded secret is redacted
    def _url_err(*_a: object, **_kw: object) -> str:
        raise urllib.error.URLError(_join("https://alice:", sec, "@export.arxiv.org/api/query"))

    monkeypatch.setattr(mod, "fetch", _url_err)
    assert mod.main(["tendcf"]) == 4
    err_out = capsys.readouterr().err
    assert sec not in err_out
    assert "alice" not in err_out

    # Parse error exits 5
    monkeypatch.setattr(mod, "fetch", lambda *_a, **_kw: "<!DOCTYPE x><feed/>")
    assert mod.main(["tendcf"]) == 5
    assert "malformed arXiv response" in capsys.readouterr().err




# ---- Shared ade_diag_redact delegation and standalone fallback --------------


def _fresh_copy_probe(skill_copy: Path, cwd: Path, env: dict[str, str], body: str) -> subprocess.CompletedProcess[str]:
    script = skill_copy / "scripts" / "arxiv_search.py"
    code = (
        "import importlib.util\n"
        f"sp = importlib.util.spec_from_file_location('arxiv_copy', {str(script)!r})\n"
        "m = importlib.util.module_from_spec(sp)\n"
        "sp.loader.exec_module(m)\n" + body
    )
    return subprocess.run(
        [sys.executable, "-I", "-c", code],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def test_python310_syntax_and_no_suppressions():
    src = SCRIPT.read_text(encoding="utf-8")
    ast.parse(src, feature_version=(3, 10))
    for marker in ("type: ignore", "noqa", "nosec", "lgtm", "codeql", "pragma: no cover"):
        assert marker not in src.lower(), marker


def test_sanitize_diagnostic_delegates_to_shared_redactor(monkeypatch):
    assert mod._shared_sanitize_diagnostic is ade_diag_redact.sanitize_diagnostic

    calls: list[tuple[object, int | None, bool]] = []

    def _spy(value, *, max_len=None, single_line=True):
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", _spy)
    assert mod.sanitize_diagnostic("probe", max_len=64) == "delegated"
    assert mod.sanitize_diagnostic("probe2") == "delegated"
    assert calls == [("probe", 64, True), ("probe2", mod.MAX_DIAGNOSTIC_LEN, True)]


def test_shared_redactor_integration_smoke():
    sec = _join("S3c", "r3t", "Val", "987", "xyz")
    red = _join("[", "RED", "ACTED", "]")
    for raw in (
        _join("https://alice:", sec, "@export.arxiv.org/api/query"),
        _join("Author", "ization: ", "Bea", "rer ", sec),
        _join("tok", "en=", sec),
        _join("cu", "rl -", "u alice:", sec, " https://example.com"),
        _join("{\"pass", "word\": \"", sec, "\"}"),
        _join("\x1b[31mBea", "rer ", sec, "\x1b[0m"),
    ):
        out = mod.sanitize_diagnostic(raw)
        assert sec not in out, (raw, out)
        assert "\x1b" not in out
        assert red in out
        assert mod.sanitize_diagnostic(out) == out

    for text in (
        "arXiv API returned HTTP 503",
        "contact alice@example.com for details",
        "https://export.arxiv.org/api/query?search_query=all:ml",
        "python -u app.py && git push -u origin main",
    ):
        assert mod.sanitize_diagnostic(text) == text

    truncated = mod.sanitize_diagnostic("abcd " + red + " tail", max_len=12)
    assert len(truncated) <= 12
    assert "[REDA" not in truncated
    assert mod.sanitize_diagnostic(b"ok\xff " + _join("Bea", "rer ").encode() + sec.encode()) == (
        "ok\ufffd " + _join("Bea", "rer ") + red
    )
    assert mod.sanitize_diagnostic(None) == ""
    assert mod.sanitize_diagnostic("x" * 5000, max_len=40).endswith("...")


def test_unicode_category_checks_replace_regex_ranges():
    for bad in (
        "\x00", "\t", "\n", "\r", "\x1f", "\x7f", "\x85", "\x9f", "\u00ad", "\u0600", "\u061c", "\u200b",
        "\u200f", "\u2028", "\u2029", "\u202e", "\u2060", "\u2066", "\u206f", "\ufeff", "\ufff9",
        "\U000e0001", "\U000e0020", "\ud800", "\udfff",
    ):
        assert mod._has_bad_input_char(f"a{bad}b"), repr(bad)
    for ok in ("plain ascii", "caf\u00e9", "\u65e5\u672c\u8a9e", "emoji \U0001f600", "a-b_c.d/e?f=g&h", ""):
        assert not mod._has_bad_input_char(ok), repr(ok)

    # Display cleaning keeps TAB/LF but drops controls, Cf, and surrogates (including non-BMP Cf).
    assert mod._strip_controls_and_ansi("a\tb\nc\x00d\u200be\u202ef\ufeffg\U000e0001h\ud800i") == "a\tb\ncdefghi"
    assert mod._strip_controls_and_ansi("\x1b]0;title\x07hi\x9b31mx\x9b0m") == "hix"
    assert mod._strip_controls_and_ansi("a\r\nb\rc\u2028d\u2029e") == "a\nb\nc\nd\ne"


def test_fallback_sanitizer_redacts_and_is_idempotent():
    fb = mod._fallback_sanitize_diagnostic
    sec = _join("S3c", "r3t", "Val", "987", "xyz")
    sec2 = _join("Q9w", "E8r", "T7y", "U6i", "543")
    red = _join("[", "RED", "ACTED", "]")
    cases = [
        ("url_userinfo", _join("https://alice:", sec, "@export.arxiv.org/api"), [sec, "alice"]),
        ("bearer_hdr", _join("Author", "ization: ", "Bea", "rer ", sec), [sec]),
        ("bearer_dq_unclosed", _join("Author", "ization: ", "Bea", "rer \"", sec), [sec]),
        ("bearer_bare", _join("Bea", "rer ", sec), [sec]),
        ("bearer_kv_unclosed", _join("bea", "rer=\"", sec), [sec]),
        ("cookie_hdr", _join("Coo", "kie: ", sec, "\nnext line"), [sec]),
        ("kv", _join("tok", "en=", sec), [sec]),
        ("kv_dq", _join("api_", "key=\"", sec, "\" tail"), [sec]),
        ("kv_sq", _join("pass", "word='", sec, "' tail"), [sec]),
        ("kv_dq_inner_escape", _join("sec", "ret=\"", sec, "\\\"", sec2, "\""), [sec, sec2]),
        ("kv_json", _join("{\"api_", "key\": \"", sec, "\"}"), [sec]),
        ("kv_json_escaped", _join("{\\\"pass", "word\\\":\\\"", sec, "\\\"}"), [sec]),
        ("kv_unclosed_newline", _join("api_", "key=\"", sec, "\ntail"), [sec]),
        ("cli_u", _join("cu", "rl -", "u alice:", sec, " https://example.com"), [sec]),
        ("cli_user_eq", _join("cu", "rl --user=alice:", sec, " https://example.com"), [sec]),
        ("cli_token", _join("cu", "rl --tok", "en ", sec), [sec]),
        ("cli_password_eq", _join("tool --pass", "word=", sec), [sec]),
        ("cli_header", _join("cu", "rl -H \"Author", "ization: Bea", "rer ", sec, "\" https://x.test"), [sec]),
        ("slack", _join("https://hooks.sla", "ck.com/ser", "vices/T12/B34/AbCd12"), ["AbCd12"]),
        ("ghp", _join("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2"), ["a1B2c3D4e5F6g7H8i9J0k1L2"]),
        ("akia", _join("AK", "IA", "IOSFODNN7EXAMPLE"), ["IOSFODNN7EXAMPLE"]),
        ("ansi_then_kv", _join("err\x1b[31m tok", "en=", sec, "\x1b[0m"), [sec]),
    ]
    for name, raw, forbidden in cases:
        once = fb(raw, max_len=None, single_line=True)
        for bad in forbidden:
            assert bad not in once, f"{name}: leaked {bad!r} in {once!r}"
        assert red in once, name
        assert "\x1b" not in once, name
        assert fb(once, max_len=None, single_line=True) == once, f"{name}: not idempotent"

    for text in (
        _join("Bea", "rer authentication is required"),
        _join("tok", "en expired, please re-authenticate"),
        "contact alice@example.com for details",
        "python -u app.py && sort -u items.txt",
        "git push -u origin main",
        _join("tok", "en=", red, " --verbose"),
        _join("api_", "key=\"\""),
        _join("pass", "word=''"),
        "https://export.arxiv.org/api/query?search_query=all:ml",
    ):
        assert fb(text, max_len=None, single_line=True) == text, text

    assert fb(None) == ""
    assert fb("x", max_len=0) == ""
    assert fb(b"ok\xff") == "ok\ufffd"
    assert fb("a\n\tb   c") == "a b c"
    assert fb("a\nb", single_line=False) == "a\nb"
    with pytest.raises(TypeError):
        fb("x", max_len=True)
    with pytest.raises(TypeError):
        fb("x", max_len="5")


def test_fallback_sanitizer_atomic_truncation_and_url_scheme_bound():
    fb = mod._fallback_sanitize_diagnostic
    red = _join("[", "RED", "ACTED", "]")
    for limit in range(3, 30):
        out = fb("abcd " + red + " tail", max_len=limit)
        assert len(out) <= limit
        assert "[" not in out.replace(red, "") and "]" not in out.replace(red, "")
    assert fb("x" * 100, max_len=10) == "xxxxxxx..."
    assert fb("x" * 100, max_len=2) == "xx"

    # URL scheme labels are bounded to 16 chars, so a very long alphabetic run before :// stays linear.
    long_scheme = "a" * 60_000 + "://user@host"
    start = time.perf_counter()
    out = fb(long_scheme, max_len=None)
    assert time.perf_counter() - start < 1.0
    assert out.endswith("://" + red + "@host") or "user" not in out


def test_fallback_sanitizer_timings_linear():
    fb = mod._fallback_sanitize_diagnostic
    red = _join("[", "RED", "ACTED", "]")
    payloads = (
        ("ansi_csi", "\x1b[" * 25_000),
        ("brackets", "[" * 50_000),
        ("kv_brackets", _join("tok", "en=") + "[" * 50_000),
        ("bearer_brackets", _join("Bea", "rer ") + "[" * 50_000),
        ("unclosed_dq", _join("api_", "key=\"") + "a\\" * 25_000),
        ("unclosed_escaped", _join("{\\\"api_", "key\\\":\\\"") + "a\\\\" * 12_000),
        ("userinfo_rep", _join("https", "://", "u:p@h ") * 7_000),
        ("bare_at", _join("https", "://") + "@" * 50_000 + "example.com"),
        ("kv_chain", _join("tok", "en=a ") + (red + " b ") * 3_800),
        ("cli_rep", _join("cu", "rl -", "u a:b ") * 8_000),
        ("header_rep", _join("Coo", "kie: ", "abc; ") * 8_000),
        ("webhook_rep", _join("/api/web", "hooks/") * 3_500),
        ("newline_rep", _join("tok", "en=\"x\n") * 8_000),
    )
    for name, data in payloads:
        elapsed = min(_time_call(lambda d=data: fb(d, max_len=None)) for _ in range(3))
        assert elapsed < 0.5, f"{name} took {elapsed:.4f}s"

    base = _join("Bea", "rer ") + "[" * 10_000
    t_small = max(min(_time_cpu_call(lambda: fb(base, max_len=None)) for _ in range(3)), 1e-4)
    t_large = min(_time_cpu_call(lambda: fb(base * 5, max_len=None)) for _ in range(3))
    assert t_large / t_small < 15.0, f"scaling {t_large:.4f}s / {t_small:.4f}s"


def _time_call(fn) -> float:
    start = time.perf_counter()
    fn()
    return time.perf_counter() - start


def _time_cpu_call(fn) -> float:
    start = time.process_time()
    fn()
    return time.process_time() - start


def test_copied_skill_install_standalone_and_marker_resolution(tmp_path: Path):
    base_env = {k: v for k, v in os.environ.items() if k not in ("ADE_ROOT", "PYTHONPATH")}
    sec = "sk" + "-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
    body = (
        "{assert}\n"
        f"out = m.sanitize_diagnostic('Author' + 'ization: Bea' + 'rer ' + {sec!r})\n"
        f"assert {sec!r} not in out and '[REDACTED]' in out, out\n"
        "print('PROBE_OK')\n"
    )

    # 1. Isolated copy without repo lib/, .skill-everywhere, or ADE_ROOT uses the standalone fallback.
    iso = tmp_path / "workflows" / "arxiv-iso"
    shutil.copytree(SKILL_DIR, iso)
    probe = _fresh_copy_probe(
        iso, tmp_path, base_env, body.replace("{assert}", "assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic")
    )
    assert probe.returncode == 0, probe.stderr
    assert "PROBE_OK" in probe.stdout

    # 2. Relative marker (as written by bin/skill-everywhere) is ignored and falls back safely.
    rel = tmp_path / "workflows" / "arxiv-rel"
    shutil.copytree(SKILL_DIR, rel)
    (rel / ".skill-everywhere").write_text("source=djbclark-ade/skills/arxiv-search\n", encoding="utf-8")
    probe = _fresh_copy_probe(
        rel, tmp_path, base_env, body.replace("{assert}", "assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic")
    )
    assert probe.returncode == 0, probe.stderr

    # 3. Absolute marker pointing at the source skill resolves the shared redactor.
    marked = tmp_path / "workflows" / "arxiv-marked"
    shutil.copytree(SKILL_DIR, marked)
    (marked / ".skill-everywhere").write_text(f"source={SKILL_DIR}\n", encoding="utf-8")
    probe = _fresh_copy_probe(
        marked, tmp_path, base_env, body.replace("{assert}", "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic")
    )
    assert probe.returncode == 0, probe.stderr

    # 4. A symlinked marker is never followed.
    linked = tmp_path / "workflows" / "arxiv-linked"
    shutil.copytree(SKILL_DIR, linked)
    real_marker = tmp_path / "real-marker"
    real_marker.write_text(f"source={SKILL_DIR}\n", encoding="utf-8")
    (linked / ".skill-everywhere").symlink_to(real_marker)
    probe = _fresh_copy_probe(
        linked, tmp_path, base_env, body.replace("{assert}", "assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic")
    )
    assert probe.returncode == 0, probe.stderr

    # 5. A marker with a control character in its source is ignored.
    ctrl = tmp_path / "workflows" / "arxiv-ctrl"
    shutil.copytree(SKILL_DIR, ctrl)
    (ctrl / ".skill-everywhere").write_text(f"source={SKILL_DIR}\u202e\n", encoding="utf-8")
    probe = _fresh_copy_probe(
        ctrl, tmp_path, base_env, body.replace("{assert}", "assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic")
    )
    assert probe.returncode == 0, probe.stderr

    # 6. ADE_ROOT resolves the shared redactor; a relative ADE_ROOT does not.
    env_copy = tmp_path / "workflows" / "arxiv-env"
    shutil.copytree(SKILL_DIR, env_copy)
    probe = _fresh_copy_probe(
        env_copy,
        tmp_path,
        {**base_env, "ADE_ROOT": str(REPO_ROOT)},
        body.replace("{assert}", "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic"),
    )
    assert probe.returncode == 0, probe.stderr
    probe = _fresh_copy_probe(
        env_copy,
        tmp_path,
        {**base_env, "ADE_ROOT": "relative/root"},
        body.replace("{assert}", "assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic"),
    )
    assert probe.returncode == 0, probe.stderr

    # 7. A repo checkout resolves the shared redactor without any marker or env.
    probe = _fresh_copy_probe(
        SKILL_DIR, tmp_path, base_env, body.replace("{assert}", "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic")
    )
    assert probe.returncode == 0, probe.stderr


def test_load_shared_redactor_returns_fallback_when_import_fails(monkeypatch, tmp_path):
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "ade_diag_redact.py").write_text("raise ImportError('boom')\n", encoding="utf-8")
    monkeypatch.setattr(mod, "_candidate_lib_dirs", lambda: [str(lib)])
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.delitem(sys.modules, "ade_diag_redact", raising=False)
    try:
        assert mod._load_shared_redactor() is mod._fallback_sanitize_diagnostic
    finally:
        sys.modules["ade_diag_redact"] = ade_diag_redact


# ---- Socket / response closing ----------------------------------------------


def test_http_error_body_closed_by_fetch_and_main(monkeypatch, capsys):
    fp = io.BytesIO(b"server said no")

    class _Opener:
        def open(self, _req, timeout=0.0):
            raise urllib.error.HTTPError(mod.API_URL, 503, "unavailable", Message(), fp)

    monkeypatch.setattr(mod, "_build_safe_opener", lambda: _Opener())
    with pytest.raises(urllib.error.HTTPError):
        mod.fetch("all:ml", 1, "relevance")
    assert fp.closed is True

    fp2 = io.BytesIO(b"again")

    class _Opener2:
        def open(self, _req, timeout=0.0):
            raise urllib.error.HTTPError(mod.API_URL, 429, "slow down", Message(), fp2)

    monkeypatch.setattr(mod, "_build_safe_opener", lambda: _Opener2())
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        assert mod.main(["tendcf"]) == 4
    assert fp2.closed is True
    assert not [w for w in caught if issubclass(w.category, ResourceWarning)]
    assert "HTTP 429" in capsys.readouterr().err


def test_rejected_redirect_closes_response_body():
    req = urllib.request.Request(mod.API_URL + "?search_query=all:ml", headers={"User-Agent": mod.USER_AGENT})
    for target, code in (
        ("http://export.arxiv.org/api/query", 302),
        ("https://evil.example/api/query", 302),
        ("", 302),
        ("https://export.arxiv.org/api/query?a=1", 304),
    ):
        fp = io.BytesIO(b"redirect body")
        handler = mod._SafeRedirectHandler()
        with pytest.raises(mod.ArxivSecurityError):
            handler.redirect_request(req, fp, code, "msg", Message(), target)
        assert fp.closed is True, (target, code)

    # Too many redirects and loops also close the body; accepted redirects leave it for urllib to drain.
    handler = mod._SafeRedirectHandler(max_redirects=1)
    ok_fp = io.BytesIO(b"")
    nxt = handler.redirect_request(req, ok_fp, 302, "Found", Message(), "https://export.arxiv.org/api/query?b=1")
    assert nxt.full_url.endswith("b=1")
    assert ok_fp.closed is False
    over_fp = io.BytesIO(b"")
    with pytest.raises(mod.ArxivSecurityError, match="too many"):
        handler.redirect_request(nxt, over_fp, 302, "Found", Message(), "https://export.arxiv.org/api/query?c=1")
    assert over_fp.closed is True

    loop_handler = mod._SafeRedirectHandler()
    first = loop_handler.redirect_request(req, io.BytesIO(b""), 307, "T", Message(), "https://export.arxiv.org/api/query?d=1")
    loop_fp = io.BytesIO(b"")
    with pytest.raises(mod.ArxivSecurityError, match="loop"):
        loop_handler.redirect_request(first, loop_fp, 307, "T", Message(), req.full_url)
    assert loop_fp.closed is True

    # None / already-closed bodies never raise from the cleanup path.
    mod._close_quietly(None)
    closed = io.BytesIO(b"")
    closed.close()
    mod._close_quietly(closed)

    class _Boom:
        def close(self) -> None:
            raise OSError("close failed")

    mod._close_quietly(_Boom())
