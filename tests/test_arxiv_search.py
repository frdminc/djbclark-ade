"""Unit tests for skills/arxiv-search/scripts/arxiv_search.py."""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import math
import os
import stat
import sys
import time
import urllib.error
import urllib.request
import warnings
import xml.etree.ElementTree as ET
from email.message import Message
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "skills" / "arxiv-search" / "scripts" / "arxiv_search.py"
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


def test_redacts_all_secret_classes_and_is_idempotent():
    sec = _join("S3c", "r3t", "Val", "987", "xyz")
    sec2 = _join("Q9w", "E8r", "T7y", "U6i", "543")
    red = _join("[", "RED", "ACTED", "]")
    der_real = base64.b64encode(
        bytes.fromhex("308204be020100300d06092a864886f70d0101010500") + b"\x22" * 80
    ).decode("ascii")
    pem_multi = _join(
        "-----", "BE", "GIN ", "OPEN", "SSH ", "PRI", "VATE ", "KEY", "-----\n",
        sec, "\n", sec2, "\n-----", "E", "ND ", "OPEN", "SSH ", "PRI", "VATE ", "KEY", "-----",
    )
    ppk_cr = _join(
        "PuT", "TY-", "User-", "Key-", "File-3: ssh-ed25519\rEncryption: none\rComment: ",
        sec, "\rPublic-Lines: 1\rAAAAC3Nza\rPrivate-Lines: 1\r", sec2, "\rPrivate-MAC: deadbeef0123",
    )
    ppk_esc_cr = _join(
        '{"ppk":"', "PuT", "TY-", "User-", "Key-", "File-2: ssh-rsa\\rEncryption: none\\rComment: ",
        sec, "\\rPrivate-Lines: 1\\r", sec2, "\\rPrivate-MAC: cafe0123", '"}',
    )
    cases = [
        ("pem_multi", pem_multi, [sec, sec2]),
        ("ppk_cr", ppk_cr, [sec, sec2, "deadbeef0123"]),
        ("ppk_esc_cr", ppk_esc_cr, [sec, sec2, "cafe0123"]),
        ("der_b64_pkcs8_80", _join("key=", "MIIE", "vQIB", "A" * 72), [_join("MIIE", "vQIB", "A" * 20)]),
        ("der_b64_pkcs8_80_pad", _join("key=", "MIIE", "vQIB", "A" * 70, "=="), [_join("MIIE", "vQIB", "A" * 20)]),
        ("der_real_key", _join("key=", der_real), [der_real[:24]]),
        ("slack_wh_short", _join("https://hooks.sla", "ck.com/ser", "vices/T12/B34/AbCd12"), ["AbCd12", "T12"]),
        ("slack_gov", _join("https://hooks.sla", "ck-gov.com/ser", "vices/T12345678/B12345678/", sec), [sec, "T12345678"]),
        ("slack_gov_pct", _join("https://hooks.sla", "ck-gov.com%2Fser", "vices%2FT123456%2FB123456%2F", sec), [sec, "T123456"]),
        ("discord_v10", _join("https://dis", "cord.com/api/v10/web", "hooks/123456/", sec), [sec, "123456"]),
        ("discord_unver", _join("https://dis", "cordapp.com/api/web", "hooks/123456/", sec), [sec, "123456"]),
        ("gh_pat", _join("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2"), ["a1B2c3D4e5F6g7H8i9J0k1L2"]),
        ("aws_akia", _join("AK", "IA", "IOSFODNN7EXAMPLE"), ["IOSFODNN7EXAMPLE"]),
        ("env_tok", _join("GITHUB", "_TOKEN=", sec), [sec]),
        ("env_export_tok", _join("export ", "API_", "TOK", "EN=", sec), [sec]),
        ("yaml_pw", _join("pass", "word: ", sec, " morepw"), [sec, "morepw"]),
        ("json_tok", _join('{"to', 'ken": "', sec, '"}'), [sec]),
        ("json_pw", _join('{"pass', 'word": "', sec, '"}'), [sec]),
        ("json_esc_kv", _join('{\\"pass', 'word\\":\\"', sec, '\\"}'), [sec]),
        ("json_esc_inner_q", _join('{\\"to', 'ken\\": \\"ab\\\\\\"', sec, '\\"}'), [sec]),
        ("cli_u", _join("cu", "rl -", "u alice:", sec, " https://example.com"), [sec, "alice"]),
        ("cli_u_spaced", _join("cu", "rl -", "u alice : ", sec, " https://example.com"), [sec, "alice"]),
        ("cli_u_quoted", _join("cu", "rl -", 'u "alice:', sec, '" https://example.com'), [sec, "alice"]),
        ("crlf_hdr_real", _join("X-Auth-", "Tok", "en: ", sec, "\r\nCoo", "kie: ", sec2), [sec, sec2]),
        ("crlf_hdr_esc", _join("X-Auth-", "Tok", "en: ", sec, "\\r\\nCoo", "kie: ", sec2), [sec, sec2]),
        ("hdr_x_auth_token_nocolon", _join("X-Auth-", "Tok", "en ", sec), [sec]),
        ("ovh_app_hdr", _join("X-Ovh-", "Application: ", sec), [sec]),
        ("ovh_app_nocolon", _join("X-Ovh-", "Application ", sec), [sec]),
        ("ovh_consumer", _join("X-Ovh-", "Consumer: ", sec), [sec]),
        ("ovh_sig", _join("X-Ovh-", "Sig", "nature: $1$", sec), [sec]),
        ("ovh_env", _join("OVH_APPLICATION_", "KEY=", sec), [sec]),
        ("trail_q_dot_space_kv", _join("to", "ken=", sec, "?. "), [sec]),
        ("trail_q_dot_space_hdr", _join("Bea", "rer ", sec, "?. "), [sec]),
        ("trail_q_dot_space_wh", _join("https://hooks.sla", "ck.com/ser", "vices/T1/B2/", sec, "?. "), [sec]),
        ("dbl_slash_eq_red_sp_red", _join("to", "ken=//", red, " ", red), []),
        ("dbl_slash_eq_red_sp_sec", _join("to", "ken=//", red, " ", sec, " ", red), [sec]),
        ("dbl_slash_eq_sec_only", _join("to", "ken=// ", sec), [sec]),
        ("red_at_bare_tok_sp", _join(red, " @", sec), [sec]),
        ("red_at_bare_tok_both_sp", _join(red, " @ ", sec), [sec]),
        ("red_at_bare_tok_eof", _join(red, " ", sec, "@"), [sec]),
        ("red_at_bare_tok_kv", _join("to", "ken=", red, "@", sec), [sec]),
        ("https_sp_at_after", _join("https", ":// ", sec, "@example.com"), [sec]),
        ("https_sp_at_before", _join("https", "://", sec, " @example.com"), [sec]),
        ("https_sp_at_user", _join("https", "://alice:", sec, " @example.com"), ["alice", sec]),
        ("enc2_userinfo_pw", _join("https", "%253a%252f%252falice%253a", sec, "%2540example.com%252fp"), [sec, "alice"]),
        ("enc2_userinfo_pw_upper", _join("https", "%253A%252F%252Falice%253A", sec, "%2540example.com%252FP"), [sec, "alice"]),
        ("slash_only_pw_bare_eof", _join("alice", ":/@"), ["alice"]),
        ("slash_only_pw_bare_pct", _join("alice", ":/%40"), ["alice"]),
        ("slash_only_pw_bare_sp", _join("alice", ": /@db"), ["alice"]),
        ("slash_only_pw_bare_dbl", _join("alice", "://@example.com"), ["alice"]),
        ("at_slash_bare_uri", _join("https", "://@/", sec), [sec]),
        ("at_slash_bare_uri_multi", _join("https", "://///", sec, "@/"), [sec]),
        ("at_slash_bare_pct_uri", _join("https", "%3a%2f%2f%40%2f", sec), [sec]),
        ("at_slash_bare_pct2_uri", _join("https", "%253a%252f%252f%2540%252f", sec), [sec]),
        ("at_slash_bare_raw_lead", _join("@/", sec), [sec]),
        ("at_slash_bare_raw_trail", _join(sec, "@/"), [sec]),
        ("at_slash_bare_raw_pct", _join(sec, "%40%2f"), [sec]),
        ("dbl_bracket_digest", _join("Di", "gest [", red, "] ", sec), [sec]),
        ("dbl_bracket_digest_only", _join("Di", "gest [", red, "]"), []),
        ("age_secret_41", _join("AGE-", "SEC", "RET-", "KEY-1", "Q" * 25), ["Q" * 20]),
        ("age_secret_59", _join("AGE-", "SEC", "RET-", "KEY-1", "P" * 59), ["P" * 20]),
        ("age_secret_lower", _join("age-", "sec", "ret-", "key-1", "z" * 41), ["z" * 20]),
        ("discord_rel", _join("/api/web", "hooks/123456789012345678/", sec), [sec, "123456789012345678"]),
        ("discord_rel_v9", _join("/api/v9/web", "hooks/123456789012345678/", sec), [sec, "123456789012345678"]),
        ("discord_rel_short", _join("/api/web", "hooks/12/AbCd12"), ["AbCd12", "12"]),
        ("discord_rel_pct", _join("%2fapi%2fv10%2fweb", "hooks%2f12345%2f", sec), [sec, "12345"]),
        ("ppk_partial_hdrless", _join("Public-", "Lines: 1\\nAAAAC3Nza\\nPrivate-", "Lines: 1\\n", sec), [sec]),
        ("ppk_v2_n_bad_tail_hdrless", _join("Private-", "Lines: 1\\n", sec, "\\nPrivate-", "MAC: deadbeefXYZ"), [sec, "deadbeefXYZ"]),
        (
            "ppk_v3_r_only_hdrless",
            _join(
                "Encryption: none\\rComment: ", sec,
                "\\rPublic-", "Lines: 1\\rAAAAC3\\rPrivate-", "Lines: 1\\r", sec2,
                "\\rPrivate-", "MAC: cafe0123",
            ),
            [sec, sec2, "cafe0123"],
        ),
        ("ppk_v3_r_only_mac", _join("AAAA", sec, "\\rPrivate-", "MAC: deadbeef0123"), [sec, "deadbeef0123"]),
        ("ppk_v3_r_only_mac_hash", _join("AAAA", sec, "\\rPrivate-", "Hash: deadbeef0123"), [sec, "deadbeef0123"]),
        ("red_smug_at_slash_sp", _join("https", "://", red, "@ /", sec, "@example.com/p"), [sec]),
        ("red_smug_at_slash_pct", _join("https", "://", red, "%2f@/", sec, "@example.com/p"), [sec]),
        ("red_smug_at_slash_pct2", _join("https", "://", red, "%252f%2540", sec), [sec]),
        ("red_smug_at_slash_kv", _join("to", "ken=", red, "@/", sec), [sec]),
        ("red_smug_at_slash_rev", _join(sec, " @/ ", red), [sec]),
        ("slash_only_pw_bare_spcol", _join("alice", " :/@db"), ["alice"]),
        ("slash_only_pw_bare_dblcol", _join("alice", ":://@example.com"), ["alice"]),
        ("slash_only_pw_bare_sp_sl", _join("alice", ": / @db"), ["alice"]),
        ("slash_only_pw_bare_sec", _join("alice", ":/@", sec), ["alice", sec]),
        ("at_slash_bare_uri_noslash", _join("https", "://@", sec, "/"), [sec]),
        ("at_slash_bare_uri_sp", _join("https", "://@ / ", sec), [sec]),
        ("at_slash_bare_uri_path", _join("https", "://example.com/", sec, "@/"), [sec]),
        ("at_slash_bare_pct_uri_noslash", _join("https", "%3a%2f%2f%40", sec, "%2f"), [sec]),
        ("at_slash_bare_pct_uri_sp", _join("https", "%3a%2f%2f%40 %2f", sec), [sec]),
        ("at_slash_bare_raw_slash", _join("/", sec, "@/"), [sec]),
        ("at_slash_bare_raw_sp", _join(sec, " @/"), [sec]),
        ("at_slash_bare_raw_aftsp", _join(sec, "@ /"), [sec]),
        ("red_at_bare_tok_tight", _join(red, "@", sec), [sec]),
        ("red_at_bare_tok_pct", _join(red, "%40", sec), [sec]),
        ("red_at_bare_tok_trail_sp", _join(red, " ", sec, " @"), [sec]),
        ("red_at_bare_tok_chain", _join(red, " @ ", sec, " @example.com"), [sec]),
        ("https_sp_at_colon_sp", _join("https", "://alice: ", sec, "@example.com"), ["alice", sec]),
        ("https_sp_at_colon_both_sp", _join("https", "://alice: ", sec, " @example.com"), ["alice", sec]),
        ("https_sp_at_two_tok", _join("https", "://alice ", sec, "@example.com"), ["alice", sec]),
    ]
    for name, inp, forbidden in cases:
        once = mod.sanitize_diagnostic(inp, max_len=None)
        twice = mod.sanitize_diagnostic(once, max_len=None)
        for bad in forbidden:
            assert bad not in once, f"{name}: leaked {bad!r} in {once!r}"
        assert once == twice, f"{name}: not idempotent: {once!r} != {twice!r}"
        assert "]]" not in once, f"{name}: double closing bracket in {once!r}"

    # Bracketed CLI/scheme forms preserve the outer closing bracket idempotently.
    for inp, expected in (
        (_join("[cu", "rl -", "u ", red, "]"), _join("[cu", "rl -", "u ", red, "]")),
        (_join("[cu", "rl -", "u alice:", sec, "]"), _join("[cu", "rl -", "u ", red, "]")),
        (_join("[cu", "rl -", "u ", sec, "]"), _join("[cu", "rl -", "u ", red, "]")),
        (_join("[Bea", "rer ", red, "]"), _join("[Bea", "rer ", red, "]")),
        (_join("[Author", "ization: ", "Bea", "rer ", red, "]"), _join("[Author", "ization: ", "Bea", "rer ", red, "]")),
        (_join("cu", "rl -", "u ", red, "]"), _join("cu", "rl -", "u ", red, "]")),
    ):
        once = mod.sanitize_diagnostic(inp, max_len=None)
        twice = mod.sanitize_diagnostic(once, max_len=None)
        assert once == expected, f"bracket form {inp!r} -> {once!r} != {expected!r}"
        assert twice == expected, f"bracket form not idempotent: {once!r} != {twice!r}"

    assert "MIIE" in mod.sanitize_diagnostic(_join("key=", "MIIE", "AAAA", "A" * 71), max_len=None)
    assert "MIIE" not in mod.sanitize_diagnostic(_join("key=", "MIIE", "AAAA", "A" * 72), max_len=None)


def test_strips_ansi_osc_csi_bidi_controls_surrogates_and_preserves_prose():
    red = _join("[", "RED", "ACTED", "]")
    sec = _join("S3c", "r3t", "Val", "123")
    samples = (
        ("\x1b[31mhi\x1b[0m", "hi"),
        ("\x9b31mhi\x9b0m", "hi"),
        ("\x1b]0;title\x07hi", "hi"),
        ("\x1b]0;title\x1b\\hi", "hi"),
        ("\x1b(Bhi", "hi"),
        ("\u202ehi\u202c", "hi"),
        ("\x00\x07\x08\x0b\x0c\x0e\x0f\x7f\x85\u200b\ufeff\ud800\udfffhi", "hi"),
        (_join("Be\x1b[31marer ", sec), _join("Bea", "rer ", red)),
    )
    for raw, expected in samples:
        assert mod.sanitize_diagnostic(raw) == expected

    preserved = (
        _join("Bea", "rer authentication is required for this endpoint"),
        _join("tok", "en expired, please re-authenticate"),
        _join("Di", "gest authentication failed with exit_code=1"),
        "https://example.com/docs/@alice/guide?page=2",
        "https://example.com:8443/@alice/post",
        "contact alice@example.com for details",
        "see https://example.com contact alice@example.com",
        "email:alice@example.com",
        "python -u app.py && sort -u items.txt",
        "git push -u origin main",
        "git@github.com:org/repo.git",
        '{"a":["' + red + '"]}',
        _join("X-Auth-", "Tok", "en is missing"),
        _join("X-Ovh-", "Timestamp: 1700000000"),
        _join("the tok", "en / key is missing"),
        _join("the tok", "en count is 42 items"),
        _join("tok", "en=", red, " --verbose"),
        _join("my-tok", "en=keep"),
        "Encryption: AES-256\\nComment: benign note",
        "https://@example.com/path",
    )
    for text in preserved:
        assert mod.sanitize_diagnostic(text) == text

    truncated = mod.sanitize_diagnostic("abcd " + red + " tail", max_len=12)
    assert len(truncated) <= 12
    assert "[REDA" not in truncated
    assert mod.sanitize_diagnostic(
        b"ok\xff " + _join("Bea", "rer ").encode() + sec.encode()
    ) == "ok\ufffd " + _join("Bea", "rer ") + red


def _median_sanitize_time(data: str, trials: int = 3) -> float:
    samples = []
    for _ in range(trials):
        start = time.perf_counter()
        mod.sanitize_diagnostic(data, max_len=None)
        samples.append(time.perf_counter() - start)
    samples.sort()
    return samples[len(samples) // 2]


def test_sanitizer_50k_timings_bounded():
    red = _join("[", "RED", "ACTED", "]")
    payloads = (
        ("ansi_csi", "\x1b[" * 25_000),
        ("brackets", "[" * 50_000),
        ("tok_brackets", _join("tok", "en=") + "[" * 50_000),
        ("digest_brackets", _join("Di", "gest ") + "[" * 50_000),
        ("digest_dbl_brackets", _join("Di", "gest ") + "[[" * 25_000),
        ("colon_dbl_open", _join("tok", "en:") + "[[" * 25_000),
        ("eq_dbl_open", _join("tok", "en=") + "[[" * 25_000),
        ("https_ats_sp", _join("https", "://") + "@ " * 25_000 + "example.com"),
        ("https_bare_at", _join("https", "://") + "@" * 50_000 + "example.com"),
        ("https_pct_at", _join("https", "://") + "%252f%2540" * 5_000 + "example.com"),
        ("at_slash", "@/" * 25_000),
        ("tok_pct_slash", _join("tok", "en=") + "%2f" * 16_666),
        ("tok_red_chain", _join("tok", "en=a ") + (red + " b ") * 3_800),
        ("json_esc", _join('{\\"tok', 'en\\":\\"abc\\"} ') * 2_777),
        ("userinfo_rep", _join("https", "://", "u:p@h ") * 7_000),
        ("pem_rep", _join("-----", "BE", "GIN ", "PRI", "VATE ", "KEY", "-----\n") * 3_500),
        ("digest_unclosed", _join("Di", 'gest response="a') * 5_000),
        ("der_a_run", "A" * 50_000),
        ("der_m_run", "M" * 50_000),
        ("der_eq_chunks", ("M" * 60 + "=") * 800),
        ("sl_red_space", "/ " + (red + " ") * 4_500),
        ("red_at_sp", red + " " + "@ " * 10_000),
        ("https_long_ui", _join("https", "://") + "a" * 49_980 + "@example.com"),
        ("dbl_red_rep", ("[" + red + "]") * 4_166),
        ("ppk_priv_rep", _join("Private-", "Lines: 1\\n") * 2_500),
        ("webhook_rep", _join("/api/web", "hooks/") * 3_500),
    )
    for name, data in payloads:
        elapsed = _median_sanitize_time(data)
        assert elapsed < 0.30, f"{name} median took {elapsed:.4f}s"

    # Confirm O(N) scaling (5x input should stay well below quadratic 25x).
    t_small = max(_median_sanitize_time(_join("https", "://") + "%252f%2540" * 1_000 + "example.com"), 1e-4)
    t_large = _median_sanitize_time(_join("https", "://") + "%252f%2540" * 5_000 + "example.com")
    assert t_large / t_small < 10.0, f"https_pct_at scaling {t_large:.4f}s / {t_small:.4f}s"
