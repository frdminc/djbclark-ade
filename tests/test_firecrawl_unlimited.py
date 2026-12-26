"""The unlimited-only selector: fail-closed strict mode, counters, default path unchanged, the MCP tool."""
import hashlib
import http.client
import http.server
import importlib.machinery
import importlib.util
import io
import json
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(name, rel):
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / "bin" / rel))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    loader.exec_module(mod)
    return mod


fr = _load("firecrawl_router_unl", "firecrawl-router")
fu = sys.modules["firecrawl_unlimited"]
mcp = _load("firecrawl_unlimited_mcp", "firecrawl-unlimited-mcp")

SENTINEL = "zq7-sentinel-query-text"


class Upstream:
    """Records every request; a strict-mode test must leave `seen` empty."""

    def __init__(self):
        self.seen = []
        up = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def _any(self):
                n = int(self.headers.get("Content-Length") or 0)
                if n:
                    self.rfile.read(n)
                up.seen.append((self.command, self.path))
                body = json.dumps({"success": True, "data": {"web": [{"url": "https://x.test/", "title": "t",
                                                                     "description": "d"}]}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _any

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def close(self):
        self.srv.shutdown()


def make_corpus(path, *, provenance="test fixture", authorized="yes", mode=0o600):
    con = sqlite3.connect(path)
    con.execute("CREATE VIRTUAL TABLE corpus USING fts5(url UNINDEXED, title, body)")
    con.execute("CREATE TABLE corpus_meta(key TEXT PRIMARY KEY, value TEXT)")
    con.executemany("INSERT INTO corpus VALUES (?,?,?)", [
        ("https://docs.example/ade", "ADE guide", "The agent development environment routes search locally."),
        ("https://docs.example/fts", "FTS5 notes", "SQLite FTS5 gives ranked full text search without a server."),
    ])
    if provenance is not None:
        con.execute("INSERT INTO corpus_meta VALUES ('provenance', ?)", (provenance,))
    if authorized is not None:
        con.execute("INSERT INTO corpus_meta VALUES ('reuse_authorized', ?)", (authorized,))
    con.commit()
    con.close()
    os.chmod(path, mode)


class StrictBase(unittest.TestCase):
    corpus_name = "corpus.db"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.corpus_path = os.path.join(self.tmp.name, self.corpus_name)
        self.p, self.f = Upstream(), Upstream()
        self.addCleanup(self.p.close)
        self.addCleanup(self.f.close)
        self.log = io.StringIO()
        self.start_router(self.corpus_path)

    def start_router(self, corpus_path):
        unl = fu.Unlimited(corpus_path)
        self.router = fr.Router(fr.Backend("primary", self.p.base, "pk"), fr.Backend("fallback", self.f.base, "fk"),
                                timeout=5, token="tok", log=self.log, unlimited=unl)
        self.srv = fr.serve(self.router, "127.0.0.1:0")
        self.addCleanup(self.srv.shutdown)

    def req(self, method, path, body=None, headers=None, raw=None, token="tok"):
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=10)
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        hdrs = [("Content-Type", "application/json")] + ([("Authorization", f"Bearer {token}")] if token else [])
        hdrs += list(headers or [])
        conn.putrequest(method, path)
        for k, v in hdrs:
            conn.putheader(k, v)
        conn.putheader("Content-Length", str(len(data or b"")))
        conn.endheaders(data)
        resp = conn.getresponse()
        text = resp.read()
        out = (resp.status, dict(resp.getheaders()), json.loads(text or b"null"))
        conn.close()
        return out

    def assert_no_upstream(self):
        self.assertEqual(self.p.seen, [])
        self.assertEqual(self.f.seen, [])


class PolicyTable(unittest.TestCase):
    def test_only_local_sources_are_unlimited(self):
        self.assertEqual(fu.UNLIMITED_PROVIDERS, {"local-corpus", "local-snapshot"})

    def test_limited_and_unverified_sources_are_excluded(self):
        for p in ("searxng-web", "google-cse-widget", "wikimedia", "github-search", "brave-api", "parallel", "exa",
                  "firecrawl-cloud", "alexandria", "live-publisher-fetch", "research-engines", "developer-bangs"):
            self.assertNotIn(p, fu.UNLIMITED_PROVIDERS, p)
        self.assertEqual(fu.PROVIDER_POLICY["brave-api"][0], fu.BOTH)
        self.assertEqual(fu.PROVIDER_POLICY["alexandria"][0], fu.UNVERIFIED)

    def test_default_providers_for_routes(self):
        self.assertEqual(fu.default_provider("/v2/search"), "searxng-web")
        self.assertEqual(fu.default_provider("/v2/search/developer"), "github-search")
        self.assertEqual(fu.default_provider("/v2/scrape"), "live-publisher-fetch")
        self.assertEqual(fu.default_provider("/v2/agent"), "firecrawl-cloud")

    def test_fts_match_is_literal(self):
        self.assertEqual(fu.fts_match('a OR "b" NEAR(c)'), '"a" "OR" """b""" "NEAR(c)"')


class StrictServing(StrictBase):
    def test_hit_is_served_locally_with_policy_headers(self):
        make_corpus(self.corpus_path)
        st, hdrs, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "fts5 search"})
        self.assertEqual(st, 200)
        self.assertEqual(hdrs["X-Firecrawl-Provider-Policy"], "unlimited")
        self.assertEqual(hdrs["X-Firecrawl-Backend"], "local-unlimited")
        self.assertEqual(doc["data"]["web"][0]["url"], "https://docs.example/fts")
        self.assertEqual(doc["provenance"], "test fixture")
        self.assert_no_upstream()

    def test_v2_search_with_header_is_served_locally(self):
        make_corpus(self.corpus_path)
        st, _, doc = self.req("POST", "/v2/search", {"query": "agent"}, [("X-Firecrawl-Providers", "unlimited")])
        self.assertEqual(st, 200)
        self.assertEqual(doc["data"]["web"][0]["source"], "local-corpus")
        self.assert_no_upstream()

    def test_v1_search_with_body_field_is_served_locally(self):
        make_corpus(self.corpus_path)
        st, _, doc = self.req("POST", "/v1/search", {"query": "agent", "providers": "unlimited"})
        self.assertEqual(st, 200)
        self.assertTrue(doc["data"]["web"])
        self.assert_no_upstream()

    def test_local_miss_is_200_with_coverage_notice(self):
        make_corpus(self.corpus_path)
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "nonexistentterm"})
        self.assertEqual(st, 200)
        self.assertEqual(doc["data"]["web"], [])
        self.assertIn("coverage notice", doc["warning"])
        self.assert_no_upstream()

    def test_bangs_and_fts_syntax_are_literal_and_do_not_error(self):
        make_corpus(self.corpus_path)
        for q in ("!g agent", 'agent OR "x', "NEAR(agent", "agent*", "col:agent", "-agent", "(((", '"'):
            st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": q})
            self.assertEqual(st, 200, q)
            self.assertIsInstance(doc["data"]["web"], list)
        self.assert_no_upstream()

    def test_limit_is_honored_and_bounded(self):
        make_corpus(self.corpus_path)
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "search", "limit": 1})
        self.assertEqual((st, len(doc["data"]["web"])), (200, 1))
        for bad in (0, 21, "5", True, 1.5, None):
            self.assertEqual(self.req("POST", fu.UNLIMITED_ROUTE, {"query": "a", "limit": bad})[0], 400, bad)
        self.assert_no_upstream()

    def test_corpus_is_never_written(self):
        make_corpus(self.corpus_path)
        before = hashlib.sha256(Path(self.corpus_path).read_bytes()).hexdigest()
        self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assertEqual(hashlib.sha256(Path(self.corpus_path).read_bytes()).hexdigest(), before)
        self.assertEqual(sorted(os.listdir(self.tmp.name)), [self.corpus_name])  # no -wal / -journal


class StrictFailsClosed(StrictBase):
    def assert_no_route(self, st, doc, want_status=503):
        self.assertEqual(st, want_status)
        self.assertEqual(doc["code"], "no_unlimited_route")
        self.assertTrue(doc["error"].startswith("no unlimited route"))
        self.assert_no_upstream()

    def test_no_corpus_file(self):
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "a"})
        self.assert_no_route(st, doc)
        self.assertEqual(doc["reason"], "corpus-unreadable")

    def test_no_corpus_configured(self):
        self.start_router("")
        st, _, doc = self.req("POST", "/v2/search", {"query": "a"}, [("X-Firecrawl-Providers", "unlimited")])
        self.assert_no_route(st, doc)
        self.assertEqual(doc["reason"], "no-corpus-configured")

    def test_unauthorized_or_unprovenanced_corpus_is_ineligible(self):
        for kw in ({"authorized": None}, {"authorized": "no"}, {"provenance": None}, {"provenance": "  "}):
            if os.path.exists(self.corpus_path):
                os.chmod(self.corpus_path, 0o600)
                os.remove(self.corpus_path)
            make_corpus(self.corpus_path, **kw)
            st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
            self.assert_no_route(st, doc)
            self.assertEqual(doc["reason"], "corpus-not-authorized", kw)

    def test_group_writable_corpus_is_untrusted(self):
        make_corpus(self.corpus_path, mode=0o660)
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assert_no_route(st, doc)
        self.assertEqual(doc["reason"], "corpus-untrusted-file")

    def test_not_a_database_is_unreadable(self):
        Path(self.corpus_path).write_text("not sqlite")
        os.chmod(self.corpus_path, 0o600)
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assert_no_route(st, doc)
        self.assertEqual(doc["reason"], "corpus-unreadable")

    def test_bad_selector_values_never_run_ordinary_search(self):
        make_corpus(self.corpus_path)
        for value in ("limited", "", "Unlimited", "unlimited ,x", "all"):
            st, _, doc = self.req("POST", "/v2/search", {"query": "a"}, [("X-Firecrawl-Providers", value)])
            self.assertEqual((st, doc["reason"]), (400, "bad-selector-value"), value)
        for value in ("limited", None, ["unlimited"]):
            st, _, doc = self.req("POST", "/v2/search", {"query": "a", "providers": value})
            self.assertEqual((st, doc["reason"]), (400, "bad-selector-value"), value)
        self.assert_no_upstream()

    def test_duplicate_selector_header_is_refused(self):
        make_corpus(self.corpus_path)
        st, _, doc = self.req("POST", "/v2/search", {"query": "a"},
                              [("X-Firecrawl-Providers", "unlimited"), ("x-firecrawl-providers", "unlimited")])
        self.assertEqual((st, doc["reason"]), (400, "bad-selector-value"))
        self.assert_no_upstream()

    def test_header_and_body_must_agree(self):
        make_corpus(self.corpus_path)
        st, _, doc = self.req("POST", "/v2/search", {"query": "a", "providers": "limited"},
                              [("X-Firecrawl-Providers", "unlimited")])
        self.assertEqual((st, doc["reason"]), (400, "bad-selector-value"))
        self.assert_no_upstream()

    def test_selector_on_other_routes_is_refused_not_forwarded(self):
        make_corpus(self.corpus_path)
        for method, path in (("POST", "/v2/scrape"), ("POST", "/v2/search/developer"), ("POST", "/v2/crawl"),
                             ("GET", "/v2/crawl/abc"), ("POST", "/v2/agent"), ("POST", "/v2/map"),
                             ("GET", "/v2/search")):
            st, _, doc = self.req(method, path, {"url": "https://example.com"} if method == "POST" else None,
                                  [("X-Firecrawl-Providers", "unlimited")])
            self.assertEqual((st, doc["reason"]), (400, "unsupported-route"), path)
        self.assert_no_upstream()

    def test_unsupported_fields_are_refused(self):
        make_corpus(self.corpus_path)
        for extra in ({"scrapeOptions": {"formats": ["markdown"]}}, {"sources": ["news"]}, {"lang": "en"},
                      {"categories": ["github"]}, {"url": "https://example.com"}):
            st, _, doc = self.req("POST", "/v2/search", {"query": "agent", **extra},
                                  [("X-Firecrawl-Providers", "unlimited")])
            self.assertEqual((st, doc["reason"]), (400, "unsupported-field"), extra)
        self.assert_no_upstream()

    def test_bad_bodies(self):
        make_corpus(self.corpus_path)
        for raw in (b"", b"not json", b"[]", b'"x"'):
            st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, raw=raw)
            self.assertEqual((st, doc["reason"]), (400, "bad-body"), raw)
        for q in (None, "", "   ", 5, "x" * 513):
            st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": q})
            self.assertEqual((st, doc["reason"]), (400, "bad-query"), q)
        self.assert_no_upstream()

    def test_unknown_ade_routes_never_forward(self):
        for method, path in (("GET", "/ade/v1/other"), ("POST", "/ade/"), ("GET", "/ade/v1/search/unlimited/x")):
            st, _, doc = self.req(method, path)
            self.assertEqual(st, 404, path)
        self.assert_no_upstream()

    def test_auth_is_still_required(self):
        make_corpus(self.corpus_path)
        st, _, _ = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"}, token="bad")
        self.assertEqual(st, 401)
        self.assert_no_upstream()

    def test_backend_error_is_a_local_error_not_a_fallback(self):
        make_corpus(self.corpus_path)
        with unittest.mock.patch.object(fu.Corpus, "search", side_effect=sqlite3.OperationalError("boom")):
            st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assertEqual((st, doc["code"]), (500, "local_error"))
        self.assert_no_upstream()

    def test_missing_module_fails_closed(self):
        with unittest.mock.patch.object(fr, "_UNLIMITED_MOD", None):
            router = fr.Router(fr.Backend("primary", self.p.base, ""), None, timeout=5, token="tok", log=io.StringIO())
            self.assertIsNone(router.unlimited)
            for headers, path, body in (({"X-Firecrawl-Providers": "unlimited"}, "/v2/search", b'{"query":"a"}'),
                                        ({}, "/v2/search", b'{"query":"a","providers":"unlimited"}'),
                                        ({}, "/ade/v1/search/unlimited", b"{}")):
                reply, backend = router.handle("POST", path, headers, body)
                self.assertEqual((reply.status, backend), (503, "local-unlimited"))
        self.assert_no_upstream()

    def test_strict_mode_opens_no_network_connection(self):
        make_corpus(self.corpus_path)
        unl = fu.Unlimited(self.corpus_path)

        def deny(*_a, **_k):
            raise AssertionError("strict mode touched the network")

        with unittest.mock.patch.object(socket.socket, "connect", deny), \
                unittest.mock.patch.object(socket, "getaddrinfo", deny):
            st, _, _ = unl.handle("POST", fu.UNLIMITED_ROUTE, {}, b'{"query":"agent"}')
            self.assertEqual(st, 200)
            st, _, _ = unl.handle("POST", "/v2/scrape", {"X-Firecrawl-Providers": "unlimited"}, b"{}")
            self.assertEqual(st, 400)


class RequestTargetTricks(StrictBase):
    """Adversary M1/L2 (2026-12-04): odd spellings of /ade and body selectors must never reach an upstream."""

    def test_ade_path_spellings_stay_local(self):
        make_corpus(self.corpus_path)
        for path in ("//ade/v1/search/unlimited", "/ade;x/v1/search/unlimited", "/./ade/v1/search/unlimited",
                     "/%61de/v1/search/unlimited", "/v2/../ade/v1/search/unlimited", "/ade", "/ADE/v1/other",
                     "/%2561de/v1/search/unlimited", "/ade/v1/search/unlimited#x",
                     "/ade/v1/search/unlimited/", "/x/%2e%2e/ade/v1/other"):
            st, hdrs, _ = self.req("POST", path, {"query": "agent"})
            self.assertIn(st, (200, 404), path)
            self.assertEqual(hdrs.get("X-Firecrawl-Backend"), "local-unlimited", path)
        self.assert_no_upstream()

    def test_decoded_delimiters_do_not_hide_the_route(self):
        make_corpus(self.corpus_path)
        for path in ("/x%3F/../v2/search", "/%23/../v2/search", "/x%3Fy%23z/../v2/search", "/v2/search%00"):
            st, hdrs, _ = self.req("POST", path, {"query": "agent", "providers": "unlimited"})
            self.assertEqual((st, hdrs.get("X-Firecrawl-Backend")), (200, "local-unlimited"), path)
        for path in ("/%3F/../ade/v1/search/unlimited", "/%23/../ade/v1/search/unlimited"):
            st, hdrs, _ = self.req("POST", path, {"query": "agent"})
            self.assertEqual((st, hdrs.get("X-Firecrawl-Backend")), (200, "local-unlimited"), path)
        self.assert_no_upstream()

    def test_body_selector_with_odd_search_paths_stays_local(self):
        make_corpus(self.corpus_path)
        for path in ("/v2/search#x", "/v2/search;a=b", "//v2/search", "/v2/./search", "/v2/%73earch", "/v2/search/"):
            st, hdrs, _ = self.req("POST", path, {"query": "agent", "providers": "unlimited"})
            self.assertEqual((st, hdrs.get("X-Firecrawl-Backend")), (200, "local-unlimited"), path)
        self.assert_no_upstream()

    def test_body_selector_on_other_content_routes_is_refused(self):
        make_corpus(self.corpus_path)
        for path in ("/v2/search/developer", "/v2/scrape", "/v2/map", "/v1/crawl", "/v2/extract"):
            st, _, doc = self.req("POST", path, {"url": "https://example.com", "providers": "unlimited"})
            self.assertEqual((st, doc["reason"]), (400, "unsupported-route"), path)
        self.assert_no_upstream()

    def test_escaped_key_spelling_is_still_the_selector(self):
        make_corpus(self.corpus_path)
        st, hdrs, _ = self.req("POST", "/v2/search", raw=b'{"query":"agent","provid\\u0065rs":"unlimited"}')
        self.assertEqual((st, hdrs.get("X-Firecrawl-Backend")), (200, "local-unlimited"))
        self.assert_no_upstream()

    def test_deeply_nested_body_is_a_local_4xx(self):
        make_corpus(self.corpus_path)
        sel = [("X-Firecrawl-Providers", "unlimited")]
        st, _, doc = self.req("POST", "/v2/search", raw=b"[" * 20000, headers=sel)
        self.assertEqual((st, doc["reason"]), (400, "unparseable-body"))
        st, _, doc = self.req("POST", "/v2/search", raw=json.dumps({"query": "a" * 70000}).encode(), headers=sel)
        self.assertEqual((st, doc["reason"]), (413, "bad-body"))
        self.assert_no_upstream()

    def test_unreadable_content_bodies_are_refused_not_forwarded(self):
        import gzip
        make_corpus(self.corpus_path)
        gz = gzip.compress(b'{"query":"agent","providers":"unlimited"}')
        st, _, doc = self.req("POST", "/v2/search", raw=gz, headers=[("Content-Encoding", "gzip")])
        self.assertEqual((st, doc["reason"]), (400, "encoded-body"))
        deep = b'{"providers":"unlimited","x":' + b"[" * 1200 + b"]" * 1200 + b"}"
        st, _, doc = self.req("POST", "/v2/search", raw=deep)  # Python may parse it (then the extra field) or not
        self.assertEqual(st, 400)
        self.assertIn(doc["reason"], ("unparseable-body", "unsupported-field"))
        for path in ("/v2/scrape", "/v2/map"):
            st, _, doc = self.req("POST", path, raw=b"{not json")
            self.assertEqual((st, doc["reason"]), (400, "unparseable-body"), path)
        self.assert_no_upstream()
        # identity encoding and non-content routes are unchanged
        st, hdrs, _ = self.req("POST", "/v2/search", {"query": "plain"}, [("Content-Encoding", "identity")])
        self.assertEqual(hdrs["X-Firecrawl-Backend"], "primary")
        self.req("POST", "/v2/agent", raw=b"{not json")
        self.assertEqual(len(self.p.seen), 2)  # unparseable non-content bodies still forward unchanged

    def test_encoded_dots_cannot_hide_an_ade_or_search_route(self):
        make_corpus(self.corpus_path)
        for path in ("/ade/%252e%252e/v1/search/unlimited", "/ade/%2e%2e/v1/other", "/v2/%252e%252e/ade/v1/x"):
            st, hdrs, _ = self.req("POST", path, {"query": "agent"})  # no selector but the path itself
            self.assertEqual(hdrs.get("X-Firecrawl-Backend"), "local-unlimited", path)
            self.assertIn(st, (200, 400, 404), path)
        self.assert_no_upstream()

    def test_body_selector_on_any_route_is_refused_locally(self):
        make_corpus(self.corpus_path)
        for path in ("/v2/agent", "/v2/monitor", "/v1/anything"):
            st, _, doc = self.req("POST", path, {"prompt": "x", "providers": "unlimited"})
            self.assertEqual((st, doc["reason"]), (400, "unsupported-route"), path)
        self.assert_no_upstream()

    def test_canonical_route(self):
        self.assertEqual(fu.canonical_route("/V2//./x/../Search/?a=b#c"), "/v2/search")
        self.assertEqual(fu.canonical_route("/%61de;p/v1"), "/ade/v1")

    def test_default_paths_still_forward(self):
        for path in ("/v2/search", "/v2/crawl/0b8e1f2a-1111-4222-8333-944445555666", "/v2/scrape?x=1"):
            self.req("POST", path, {"query": "plain"})
        self.assertEqual(len(self.p.seen), 3)


class CorpusHardening(StrictBase):
    def test_symlinked_corpus_is_refused(self):
        real = os.path.join(self.tmp.name, "real.db")
        make_corpus(real)
        os.symlink(real, self.corpus_path)
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assertEqual((st, doc["reason"]), (503, "corpus-untrusted-file"))
        self.assert_no_upstream()

    def test_group_writable_parent_directory_is_refused(self):
        make_corpus(self.corpus_path)
        os.chmod(self.tmp.name, 0o770)
        self.addCleanup(os.chmod, self.tmp.name, 0o700)
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assertEqual((st, doc["reason"]), (503, "corpus-untrusted-file"))

    def test_wal_mode_corpus_is_refused_and_untouched(self):
        make_corpus(self.corpus_path)
        con = sqlite3.connect(self.corpus_path)
        con.execute("PRAGMA journal_mode=WAL")
        con.close()
        os.chmod(self.corpus_path, 0o600)
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assertEqual((st, doc["reason"]), (503, "corpus-not-rollback-journal"))

    def test_runaway_meta_view_hits_the_deadline(self):
        con = sqlite3.connect(self.corpus_path)
        con.execute("CREATE VIRTUAL TABLE corpus USING fts5(url UNINDEXED, title, body)")
        con.execute("CREATE VIEW corpus_meta AS WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) "
                    "SELECT 'provenance' AS key, count(*) AS value FROM c")
        con.commit()
        con.close()
        os.chmod(self.corpus_path, 0o600)
        with unittest.mock.patch.object(fu, "DEADLINE_S", 0.2):
            st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assertEqual((st, doc["reason"]), (503, "corpus-unreadable"))


class CountersAndDefault(StrictBase):
    def test_counters_book_attempts_and_refusals_without_query_text(self):
        make_corpus(self.corpus_path)
        self.req("POST", fu.UNLIMITED_ROUTE, {"query": SENTINEL})
        self.req("POST", "/v2/search", {"query": SENTINEL, "lang": "en"}, [("X-Firecrawl-Providers", "unlimited")])
        self.req("POST", "/v2/scrape", {"url": f"https://example.com/{SENTINEL}"},
                 [("X-Firecrawl-Providers", "unlimited")])
        st, _, doc = self.req("GET", fu.COUNTERS_ROUTE)
        self.assertEqual(st, 200)
        provs = doc["providers"]
        self.assertEqual(provs["local-corpus"]["attempts"], 1)
        self.assertEqual(provs["searxng-web"]["strict_refusals"], 1)
        self.assertEqual(provs["live-publisher-fetch"]["strict_refusals"], 1)
        self.assertEqual(provs["local-corpus"]["classification"], "unlimited")
        self.assertEqual(doc["refusal_reasons"], {"unsupported-field": 1, "unsupported-route": 1})
        self.assertNotIn(SENTINEL, json.dumps(doc))
        self.assertNotIn(SENTINEL, self.log.getvalue())
        self.assert_no_upstream()

    def test_counters_route_is_get_only(self):
        self.assertEqual(self.req("POST", fu.COUNTERS_ROUTE, {})[0], 405)

    def test_no_selector_forwards_unchanged_and_counts_default_attempts(self):
        st, hdrs, doc = self.req("POST", "/v2/search", {"query": "plain"})
        self.assertEqual((st, hdrs["X-Firecrawl-Backend"]), (200, "primary"))
        self.assertEqual(self.p.seen, [("POST", "/v2/search")])
        self.assertEqual(self.f.seen, [])
        self.assertNotIn("X-Firecrawl-Provider-Policy", hdrs)
        counters = self.router.unlimited.counters.snapshot()["providers"]
        self.assertEqual(counters["searxng-web"]["attempts"], 1)
        self.assertEqual(counters["firecrawl-cloud"]["attempts"], 0)
        self.assertEqual(counters["local-corpus"]["attempts"], 0)

    def test_default_router_without_unlimited_arg_still_fails_closed(self):
        router = fr.Router(fr.Backend("primary", self.p.base, ""), None, timeout=5, token="", log=io.StringIO())
        reply, backend = router.handle("POST", "/v2/search", {"X-Firecrawl-Providers": "unlimited"}, b'{"query":"a"}')
        self.assertEqual((reply.status, backend), (503, "local-unlimited"))
        self.assertEqual(self.p.seen, [])


class McpTool(StrictBase):
    def env(self):
        return {"FIRECRAWL_API_URL": self.router.public_base, "FIRECRAWL_API_KEY": "tok"}

    def call(self, args, env=None):
        msg = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
               "params": {"name": "unlimited_search", "arguments": args}}
        return mcp.handle(msg, env or self.env())["result"]

    def test_initialize_and_list(self):
        init = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, {})
        self.assertIn("tools", init["result"]["capabilities"])
        self.assertEqual(init["result"]["protocolVersion"], mcp.PROTOCOL_VERSION)
        old = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                          "params": {"protocolVersion": "2025-06-18"}}, {})
        self.assertEqual(old["result"]["protocolVersion"], "2025-06-18")
        tools = mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, {})["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], ["unlimited_search"])
        schema = tools[0]["inputSchema"]
        self.assertEqual(schema["required"], ["query"])
        self.assertFalse(schema["additionalProperties"])
        self.assertNotIn("providers", schema["properties"])
        self.assertIsNone(mcp.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}, {}))
        self.assertEqual(mcp.handle({"jsonrpc": "2.0", "id": 3, "method": "nope"}, {})["error"]["code"], -32601)

    def test_call_served_locally(self):
        make_corpus(self.corpus_path)
        res = self.call({"query": "agent"})
        self.assertFalse(res["isError"])
        self.assertEqual(json.loads(res["content"][0]["text"])["data"]["web"][0]["source"], "local-corpus")
        self.assert_no_upstream()

    def test_no_corpus_is_a_tool_error_not_a_fallback(self):
        res = self.call({"query": "agent"})
        self.assertTrue(res["isError"])
        self.assertIn("no unlimited route", res["content"][0]["text"])
        self.assert_no_upstream()

    def test_extra_arguments_and_unknown_tool(self):
        res = self.call({"query": "agent", "providers": "limited"})
        self.assertTrue(res["isError"])
        self.assertIn("unsupported argument", res["content"][0]["text"])
        bad = mcp.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "firecrawl_search"}}, {})
        self.assertEqual(bad["error"]["code"], -32602)
        self.assert_no_upstream()

    def test_environment_proxies_are_ignored(self):
        make_corpus(self.corpus_path)
        dead = {"http_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9",
                "all_proxy": "http://127.0.0.1:9", "ALL_PROXY": "http://127.0.0.1:9", "no_proxy": "", "NO_PROXY": ""}
        with unittest.mock.patch.dict(os.environ, dead):
            res = self.call({"query": "agent"})
        self.assertFalse(res["isError"], res)
        self.assertIn("local-corpus", res["content"][0]["text"])

    def test_non_loopback_router_url_is_refused(self):
        for url in ("https://api.firecrawl.dev", "http://example.com", "http://u:p@127.0.0.1:1", ""):
            res = self.call({"query": "agent"}, {"FIRECRAWL_API_URL": url, "FIRECRAWL_API_KEY": "tok"})
            self.assertTrue(res["isError"], url)
            self.assertIn("no unlimited route", res["content"][0]["text"])

    def test_unreachable_router_is_a_tool_error(self):
        res = self.call({"query": "agent"}, {"FIRECRAWL_API_URL": "http://127.0.0.1:9", "FIRECRAWL_API_KEY": "t"})
        self.assertTrue(res["isError"])
        self.assertIn("no unlimited route", res["content"][0]["text"])


def _join(*parts):
    return "".join(parts)


class IoJsonAndValidationHardening(StrictBase):
    def test_fifo_corpus_does_not_block_and_is_refused(self):
        os.mkfifo(self.corpus_path, 0o600)
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assertEqual((st, doc["reason"]), (503, "corpus-untrusted-file"))
        self.assert_no_upstream()

    def test_symlinked_parent_directory_is_refused(self):
        real_dir = os.path.join(self.tmp.name, "real_dir")
        os.mkdir(real_dir, 0o700)
        real_db = os.path.join(real_dir, "corpus.db")
        make_corpus(real_db)
        link_dir = os.path.join(self.tmp.name, "link_dir")
        os.symlink(real_dir, link_dir)
        self.start_router(os.path.join(link_dir, "corpus.db"))
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assertEqual((st, doc["reason"]), (503, "corpus-untrusted-file"))
        self.assert_no_upstream()

    def test_wal_and_symlink_sidecars_are_refused(self):
        make_corpus(self.corpus_path)
        wal_path = self.corpus_path + "-wal"
        Path(wal_path).write_bytes(b"wal")
        os.chmod(wal_path, 0o600)
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assertEqual((st, doc["reason"]), (503, "corpus-not-rollback-journal"))
        os.remove(wal_path)

        target = os.path.join(self.tmp.name, "other")
        Path(target).write_bytes(b"x")
        shm_path = self.corpus_path + "-shm"
        os.symlink(target, shm_path)
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assertEqual((st, doc["reason"]), (503, "corpus-untrusted-file"))
        self.assert_no_upstream()

    def test_empty_file_and_oversized_meta_and_bad_meta_types(self):
        Path(self.corpus_path).write_bytes(b"")
        os.chmod(self.corpus_path, 0o600)
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assertEqual((st, doc["reason"]), (503, "corpus-unreadable"))
        os.remove(self.corpus_path)

        con = sqlite3.connect(self.corpus_path)
        con.execute("CREATE VIRTUAL TABLE corpus USING fts5(url UNINDEXED, title, body)")
        con.execute("CREATE TABLE corpus_meta(key TEXT PRIMARY KEY, value TEXT)")
        con.executemany(
            "INSERT INTO corpus_meta VALUES (?, ?)",
            [(f"k{i}", "v") for i in range(fu.MAX_META_ROWS + 1)],
        )
        con.commit()
        con.close()
        os.chmod(self.corpus_path, 0o600)
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assertEqual((st, doc["reason"]), (503, "corpus-unreadable"))
        os.remove(self.corpus_path)

        con = sqlite3.connect(self.corpus_path)
        con.execute("CREATE VIRTUAL TABLE corpus USING fts5(url UNINDEXED, title, body)")
        con.execute("CREATE TABLE corpus_meta(key TEXT PRIMARY KEY, value BLOB)")
        con.execute("INSERT INTO corpus_meta VALUES ('provenance', ?)", (b"bytes",))
        con.execute("INSERT INTO corpus_meta VALUES ('reuse_authorized', 'yes')")
        con.commit()
        con.close()
        os.chmod(self.corpus_path, 0o600)
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assertEqual((st, doc["reason"]), (503, "corpus-not-authorized"))

    def test_result_url_filtering_and_sanitization(self):
        con = sqlite3.connect(self.corpus_path)
        con.execute("CREATE VIRTUAL TABLE corpus USING fts5(url UNINDEXED, title, body)")
        con.execute("CREATE TABLE corpus_meta(key TEXT PRIMARY KEY, value TEXT)")
        con.execute("INSERT INTO corpus_meta VALUES ('provenance', 'safe\x1b[31m fixture')")
        con.execute("INSERT INTO corpus_meta VALUES ('reuse_authorized', 'yes')")
        con.executemany(
            "INSERT INTO corpus VALUES (?, ?, ?)",
            [
                ("javascript:alert(1)", "badjs", "agent bad"),
                ("data:text/html,x", "baddata", "agent bad"),
                ("file:///etc/hosts", "badfile", "agent bad"),
                ("https://example.com:99999/p", "badport", "agent bad"),
                ("https://docs.example/ok", "good\u202etitle", "agent\x1b[31m ok"),
            ],
        )
        con.commit()
        con.close()
        os.chmod(self.corpus_path, 0o600)
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent"})
        self.assertEqual(st, 200)
        self.assertEqual(doc["provenance"], "safe fixture")
        self.assertEqual([r["url"] for r in doc["data"]["web"]], ["https://docs.example/ok"])
        self.assertEqual(doc["data"]["web"][0]["title"], "goodtitle")
        self.assertEqual(doc["data"]["web"][0]["description"], "agent ok")

    def test_unsafe_corpus_path_chars_rejected_before_strip(self):
        for bad in ("\x00", "\n", "\r", "\x85", "\u2028", "\u2029", "\u202e", "\ud800"):
            raw = self.corpus_path + bad
            unl = fu.build_unlimited({"FIRECRAWL_ROUTER_UNLIMITED_CORPUS": raw})
            st, _, bytes_doc = unl.handle("POST", fu.UNLIMITED_ROUTE, {}, b'{"query":"agent"}')
            doc = json.loads(bytes_doc)
            self.assertEqual((st, doc["reason"]), (503, "corpus-untrusted-file"), repr(bad))
        self.assertEqual(fu.build_unlimited(None).corpus.path, "")
        self.assertEqual(fu.build_unlimited({"FIRECRAWL_ROUTER_UNLIMITED_CORPUS": 123}).corpus.path, "")

    def test_non_finite_json_and_duplicate_keys_rejected(self):
        make_corpus(self.corpus_path)
        for bad in (
            b'{"query":"agent","limit":NaN}',
            b'{"query":"agent","limit":Infinity}',
            b'{"query":"agent","limit":-Infinity}',
            b'{"query":"a","query":"b"}',
        ):
            st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, raw=bad)
            self.assertEqual((st, doc["reason"]), (400, "bad-body"), bad)
        for dup in (
            b'{"query":"a","providers":"unlimited","providers":"limited"}',
            b'{"query":"a","providers":"limited","providers":"unlimited"}',
        ):
            st, _, doc = self.req("POST", "/v2/search", raw=dup)
            self.assertEqual((st, doc["reason"]), (400, "bad-selector-value"), dup)
        self.assert_no_upstream()

    def test_strict_type_checks_and_zero_prod_assert(self):
        make_corpus(self.corpus_path)
        unl = fu.Unlimited(self.corpus_path)
        self.assertEqual(fu.canonical_routes(123), ["/"])
        self.assertEqual(fu.fts_match(123), "")
        self.assertEqual(fu.selector_state("not-mapping", "/v2/search", b"{}"), (True, "bad-selector-value"))
        self.assertEqual(fu.selector_state({b"X": "v"}, "/v2/search", None), (True, "bad-selector-value"))
        self.assertEqual(
            fu.selector_state({fu.SELECTOR_HEADER: 123}, "/v2/search", None),
            (True, "bad-selector-value"),
        )
        self.assertEqual(fu.selector_state({}, "/v2/search", "not-bytes"), (True, "unparseable-body"))
        self.assertEqual(fu.selector_state({}, "/v2/search\x85", None), (True, "bad-selector-value"))
        self.assertEqual(fu.selector_state({}, "/v2/search\u2028", None), (True, "bad-selector-value"))
        self.assertEqual(fu.selector_state({}, "/v2/search\u2029", None), (True, "bad-selector-value"))
        self.assertEqual(fu.selector_state({}, "/" + "a" * (fu.MAX_PATH_CHARS + 1), None), (True, "bad-selector-value"))

        class _BoolInt(int):
            pass

        self.assertEqual(
            unl.handle("POST", fu.UNLIMITED_ROUTE, {}, json.dumps({"query": "a", "limit": True}).encode())[0], 400
        )
        st, _, raw_doc = unl.handle(
            "POST", fu.UNLIMITED_ROUTE, {}, json.dumps({"query": "a\u2028b"}).encode()
        )
        self.assertEqual((st, json.loads(raw_doc)["reason"]), (400, "bad-query"))
        st, _, raw_doc = unl.handle(
            "POST", fu.UNLIMITED_ROUTE, {}, json.dumps({"query": "a\x00b"}).encode()
        )
        self.assertEqual((st, json.loads(raw_doc)["reason"]), (400, "bad-query"))
        st, _, raw_doc = unl.handle("POST", "/v2/search\u2029", {}, b'{"query":"a"}')
        self.assertEqual((st, json.loads(raw_doc)["reason"]), (400, "unsupported-route"))
        st, _, raw_doc = unl.handle("POST", fu.UNLIMITED_ROUTE, {}, "not-bytes")
        self.assertEqual((st, json.loads(raw_doc)["reason"]), (400, "unparseable-body"))
        with unittest.mock.patch.object(fu, "UNLIMITED_PROVIDERS", frozenset()):
            st, _, raw_doc = unl.handle("POST", fu.UNLIMITED_ROUTE, {}, b'{"query":"agent"}')
        self.assertEqual((st, json.loads(raw_doc)["reason"]), (503, "provider-not-unlimited"))
        with unittest.mock.patch.object(fu, "DEADLINE_S", float("nan")):
            with self.assertRaises(fu.Ineligible) as ctx:
                fu.Corpus(self.corpus_path).search('"agent"', 1)
            self.assertEqual(ctx.exception.reason, "corpus-unreadable")
        with self.assertRaises(fu.Ineligible) as ctx:
            fu.Corpus(self.corpus_path, uid=True).search('"agent"', 1)
        self.assertEqual(ctx.exception.reason, "corpus-untrusted-file")
        with self.assertRaises(fu.Ineligible) as ctx:
            fu.Corpus(self.corpus_path).search('"agent"', _BoolInt(1))
        self.assertEqual(ctx.exception.reason, "corpus-unreadable")

    def test_unsupported_field_key_is_sanitized_and_oversized_skips_json(self):
        make_corpus(self.corpus_path)
        bad_key = _join("k_\x1b[31m\u2028", "AK", "IA", "IOSFODNN7EXAMPLE")
        st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, {"query": "agent", bad_key: 1})
        self.assertEqual((st, doc["reason"]), (400, "unsupported-field"))
        self.assertNotIn("\x1b", doc["error"])
        self.assertNotIn("\u2028", doc["error"])
        self.assertNotIn("IOSFODNN7EXAMPLE", doc["error"])

        with unittest.mock.patch.object(fu, "_parse_json_strict", side_effect=AssertionError("should skip parse")):
            sel = {fu.SELECTOR_HEADER: "unlimited"}
            self.assertEqual(fu.selector_state(sel, "/v2/search", b"x" * (fu.MAX_BODY_BYTES + 1)), (True, ""))
        self.assertEqual(
            fu.selector_state({}, "/v2/agent", b'{"providers":"u",' + b"a" * fu.MAX_INSPECT_BODY_BYTES + b"}"),
            (True, "unparseable-body"),
        )

    def test_json_preparse_gate_rejects_abuse_before_json_loads(self):
        rejected = [
            ("byte_ovf", b" " * (fu.MAX_INSPECT_BODY_BYTES + 1)),
            ("depth_65_arr", b"[" * 65 + b"]" * 65),
            ("depth_65_obj", b'{"a":' * 65 + b"1" + b"}" * 65),
            ("node_bomb", b"[" + b"0," * (fu.MAX_JSON_NODES + 1) + b"0]"),
            ("int_4301", b'{"n":' + b"9" * 4301 + b"}"),
            ("float_ovf", b'{"x":1e309}'),
            ("float_neg_ovf", b'{"x":-1e309}'),
            ("surrogate_hi", b'{"x":"\\uD800"}'),
            ("surrogate_lo", b'{"x":"\\uDC00"}'),
            ("surrogate_end", b'{"x":"\\udfff"}'),
            ("surrogate_key", b'{"\\uD800":1}'),
            ("surrogate_raw", b'{"x":"\xed\xa0\x80"}'),
            ("nan_const", b'{"x":NaN}'),
            ("inf_const", b'{"x":Infinity}'),
            ("neginf_const", b'{"x":-Infinity}'),
            ("trailing_tok", b'{"x":1} {}'),
            ("unclosed_obj", b'{"x":1'),
        ]
        for name, raw in rejected:
            with self.subTest(name=name), unittest.mock.patch.object(json, "loads", wraps=json.loads) as spy:
                with self.assertRaises(ValueError):
                    fu._parse_json_strict(raw)
                self.assertEqual(spy.call_count, 0, name)

        accepted = [
            ("depth_64", b"[" * 64 + b"]" * 64),
            ("int_4300", b'{"n":' + b"9" * 4300 + b"}"),
            ("escaped_bs_u", b'{"x":"\\\\uD800"}'),
            ("escaped_key", b'{"provid\\u0065rs":"unlimited"}'),
            ("finite_floats", b'{"a":1e308,"b":1e-500}'),
        ]
        for name, raw in accepted:
            with self.subTest(name=name), unittest.mock.patch.object(json, "loads", wraps=json.loads) as spy:
                fu._parse_json_strict(raw)
                self.assertEqual(spy.call_count, 1, name)
                self.assertIs(spy.call_args.kwargs.get("parse_float"), fu._parse_finite_float)

        make_corpus(self.corpus_path)
        for bad in (b'{"query":' + b"[" * 65 + b"]" * 65 + b"}", b'{"query":"a","x":1e309}', b'{"query":"\\uD800"}'):
            st, _, doc = self.req("POST", fu.UNLIMITED_ROUTE, raw=bad)
            self.assertEqual((st, doc["reason"]), (400, "bad-body"), bad)
            self.assertEqual(fu.selector_state({}, "/v2/search", bad), (True, "unparseable-body"))
        self.assert_no_upstream()


class DiagnosticSanitizer(unittest.TestCase):
    def test_redacts_secret_patterns_and_is_idempotent(self):
        s = fu.sanitize_diagnostic
        cases = [
            ("uri_std", _join("ht", "tps://", "alice", ":", "pw_z9q!", "@example.com/path"), "pw_z9q!"),
            ("uri_user_only", _join("ht", "tps://", "tok_z9q123", "@example.com/p"), "tok_z9q123"),
            ("uri_colon_pw", _join("ht", "tps://", ":", "pw_z9q2", "@example.com/p"), "pw_z9q2"),
            ("uri_slash_only_pw", _join("ht", "tps://", "alice", ":/", "@example.com/p"), "alice:/"),
            ("uri_multi_slash_pw", _join("ht", "tps://", "alice", ":///", "@example.com/p"), "alice:///"),
            ("uri_pw_with_slash", _join("ht", "tps://", "alice", ":sec_z9/ret", "@example.com/p"), "sec_z9/ret"),
            ("uri_pg", _join("post", "gres://", "dbu", ":dbp_z9", "@db.internal:5432/app"), "dbp_z9"),
            ("uri_redis", _join("red", "is://", ":rdp_z9", "@cache.internal:6379/0"), "rdp_z9"),
            ("uri_amqp", _join("am", "qp://", "qu", ":qp_z9", "@mq.internal/"), "qp_z9"),
            ("uri_smug_at", _join("ht", "tps://", "u:[RED", "ACTED]@real_z9", "@example.com/p"), "real_z9"),
            ("uri_smug_colon", _join("ht", "tps://", "[RED", "ACTED]:real_z9b", "@example.com/p"), "real_z9b"),
            ("uri_pct_pw_slash", _join("ht", "tps://", "u:p_z9%2Fq", "@example.com/p"), "p_z9%2Fq"),
            ("uri_pct_at", _join("ht", "tps://", "u:p_z9c", "%40example.com/p"), "p_z9c"),
            ("uri_eq_ss", _join("next=//", "u:p_z9d", "@evil.test/x"), "p_z9d"),
            ("uri_eq_pct_ss", _join("next=%2F%2F", "u%3Ap_z9e", "%40evil.test/x"), "p_z9e"),
            ("uri_eq_pct2_ss", _join("next=%252F%252F", "u%253Ap_z9f", "%2540evil.test/x"), "p_z9f"),
            ("uri_enc_eq_ss", _join("next%3D//", "u:p_z9g", "@evil.test/x"), "p_z9g"),
            ("q_next_pct1", _join("ht", "tps://app.test/cb?next=ht", "tps%3A%2F%2F", "u%3Ap_z9h", "%40evil.test%2Fok"), "p_z9h"),
            ("q_next_pct1_slash", _join("ht", "tps://app.test/cb?next=ht", "tps%3A%2F%2F", "u%3A%2F", "%40evil.test%2Fok"), "u%3A%2F"),
            ("q_next_pct2", _join("ht", "tps://app.test/cb?next=ht", "tps%253A%252F%252F", "u%253Ap_z9i", "%2540evil.test"), "p_z9i"),
            ("q_next_pct2_slash", _join("ht", "tps://app.test/cb?next=ht", "tps%253A%252F%252F", "u%253A%252F", "%2540evil.test"), "u%253A%252F"),
            ("bare_q_next_enc", _join("?next=", "u_z9j%3Ap_z9j", "%40evil.test"), "p_z9j"),
            ("bare_q_next_enc2", _join("?next=", "u_z9k%253Ap_z9k", "%2540evil.test"), "p_z9k"),
            ("bare_q_next_raw", _join("?next=", "u_z9l:p_z9l", "@evil.test"), "p_z9l"),
            ("bare_q_next_no_q", _join("next=", "u_z9m%3Ap_z9m", "%40evil.test"), "p_z9m"),
            ("uri_nested_q", _join("ht", "tps://a.test/?x=ht", "tps://u_n:p_z9n@b.test&ok=1"), "p_z9n"),
            ("uri_pw_post_slash", _join("ht", "tps://u:p_z9o/@h.test/posts/@bob"), "p_z9o"),
            ("at_slash_bare", _join("u", ":", "z9atbare", "@s/w@evil.example.test/p"), "z9atbare"),
            ("at_slash_bare_pw", _join("u", ":", "z9atbpw", "/w@evil.example.test/p"), "z9atbpw"),
            ("q_pct5f", _join("ht", "tps://app.example.test/?api", "%5F", "key", "=z9p5f"), "z9p5f"),
            ("q_pct255f", _join("ht", "tps://app.example.test/?api", "%255F", "key", "=z9p255f"), "z9p255f"),
            ("matrix_jsess", _join("/app;jsess", "ionid", "=z9jsess;v=1"), "z9jsess"),
            ("matrix_jsess_enc", _join("/app%3Bjsess", "ionid", "%3Dz9jsess2%3Bv=1"), "z9jsess2"),
            ("bare_pct23_id", _join("%23id_to", "ken%3D", "z9p23id"), "z9p23id"),
            ("bare_pct2523_id", _join("%2523id_to", "ken%253D", "z9p2523id"), "z9p2523id"),
            ("bare_q_acc_pct", _join("?access%5Fto", "ken%3D", "z9bqacc5f"), "z9bqacc5f"),
            ("bare_q_acc_pct_3f", _join("%3Faccess%5Fto", "ken%3D", "z9bqacc3f"), "z9bqacc3f"),
            ("bare_q_acc_pct_25", _join("%253Faccess%255Fto", "ken%253D", "z9bqacc25"), "z9bqacc25"),
            ("auth_b_hdr", _join("Auth", "orization: ", "Bea", "rer z9tokabc"), "z9tokabc"),
            ("auth_b_smug", _join("Auth", "orization: ", "Bea", "rer [RED", "ACTED]z9smug"), "z9smug"),
            ("auth_ba_hdr", _join("Auth", "orization: ", "Bas", "ic z9baval123"), "z9baval123"),
            ("auth_ba_smug", _join("Auth", "orization: ", "Bas", "ic [RED", "ACTED]z9bsmug"), "z9bsmug"),
            ("auth_quoted", _join("Auth", "orization", ": ", "Bea", "rer ", '"z9aqtok"'), "z9aqtok"),
            ("auth_quoted_esc", _join("Auth", "orization", ": ", "Bea", "rer ", '"z9a\\"qesc"'), "qesc"),
            ("auth_json_raw", _join('{"Auth', 'orization"', ": ", '"Bea', 'rer lowercasez9"}'), "lowercasez9"),
            ("auth_json_esc", _join('{\\"Auth', 'orization\\"', ": ", '\\"Bea', 'rer z9aje1\\", \\"ok\\": 1}'), "z9aje1"),
            ("auth_json_nested", _join('{\\"Auth', 'orization\\"', ": ", '\\"Bea', 'rer \\\\\\"z9ajn\\\\\\"\\", \\"ok\\": 1}'), "z9ajn"),
            ("auth_hawk", _join("Auth", "orization", ": ", "Ha", 'wk id="z9hawk", mac="z9hmac"'), "z9hmac"),
            ("auth_custom", _join("Auth", "orization", ": ", "Custom", "Scheme z9cust"), "z9cust"),
            ("pauth_hawk", _join("Proxy-Auth", "orization", ": ", "Ha", 'wk id="z9phawk", mac="z9phmac"'), "z9phmac"),
            ("pauth_custom", _join("Proxy-Auth", "orization", ": ", "Custom", "Scheme z9pcust"), "z9pcust"),
            ("proxy_auth", _join("Proxy-Auth", "orization: ", "Bas", "ic z9proxyval"), "z9proxyval"),
            ("eq_dbl_slash_url", _join("ht", "tps://a.example.test/?next=//", "u", ":", "z9eds1", "@evil.example.test/p"), "z9eds1"),
            ("eq_dbl_slash_next", _join("next=//", "u", ":", "z9eds2", "@evil.example.test/p"), "z9eds2"),
            ("eq_dbl_slash_bare", _join("//", "u", ":", "z9eds3", "@evil.example.test/p"), "z9eds3"),
            ("eq_dbl_slash_bare_tok", _join("to", "ken", "=//", "z9eds4"), "z9eds4"),
            ("red_smug_auth", _join("Auth", "orization", ": ", "[RED", "ACTED] ", "z9rsa1"), "z9rsa1"),
            ("red_smug_auth_b", _join("Auth", "orization", ": ", "Bea", "rer ", "[RED", "ACTED] ", "z9rsa2"), "z9rsa2"),
            ("red_smug_auth_rb", _join("Auth", "orization", ": ", "[RED", "ACTED] ", "Bea", "rer ", "z9rsa3"), "z9rsa3"),
            ("red_smug_bare_auth", _join("Bea", "rer ", "[RED", "ACTED] ", "z9rsba1"), "z9rsba1"),
            ("red_smug_bare_basic", _join("Bas", "ic ", "[RED", "ACTED] ", "z9rsbb1"), "z9rsbb1"),
            ("red_smug_scheme", _join("[RED", "ACTED]://", "u", ":", "z9rss1", "@evil.example.test/p"), "z9rss1"),
            ("red_smug_pauth", _join("Proxy-Auth", "orization", ": ", "[RED", "ACTED] ", "z9rsp1"), "z9rsp1"),
            ("red_smug_json_auth", _join('{"Auth', 'orization"', ": ", '"[RED', 'ACTED] z9rsj1"}'), "z9rsj1"),
            ("red_smug_dbl_slash", _join("ht", "tps://", "[RED", "ACTED]//", "z9rsd1", "@evil.example.test/p"), "z9rsd1"),
            ("red_smug_dbl_slash_enc", _join("ht", "tps%3A%2F%2F", "[RED", "ACTED]%2F%2F", "z9rsd2", "%40evil.example.test%2Fp"), "z9rsd2"),
            ("red_smug_dbl_brack", _join("[[RED", "ACTED]] ", "to", "ken", "=", "z9rsdb1"), "z9rsdb1"),
            ("red_smug_auth_quote", _join("Auth", "orization", ": ", '"[RED', 'ACTED]" ', "z9rsaq1"), "z9rsaq1"),
            ("red_smug_auth_quote_b", _join("Auth", "orization", ": ", "Bea", "rer ", '"[RED', 'ACTED]" ', "z9rsaq2"), "z9rsaq2"),
            ("dig_hdr", _join("Auth", "orization: ", "Dig", "est user", 'name="alice_z9", resp', 'onse="r_z9val"'), "r_z9val"),
            ("dig_smug", _join("Dig", "est user", 'name="[RED', 'ACTED]z9du", resp', 'onse="[RED', 'ACTED]z9dr"'), "z9dr"),
            ("sigv4_hdr", _join("AWS4-HMAC-SHA256 Cred", "ential=FAKE", "ID1/20261221/u/s/a", "ws4_req, Signa", "ture=deadz9sig"), "deadz9sig"),
            ("sigv4_smug", _join("AWS4-HMAC-SHA256 Cred", "ential=[RED", "ACTED]z9cred/2026/u/s/a, Signa", "ture=[RED", "ACTED]z9ssig"), "z9ssig"),
            ("sigv4_query", _join("X-Amz-Cred", "ential=z9qcred&X-Amz-Signa", "ture=z9qsig"), "z9qsig"),
            ("x_api_key_hdr", _join("X-API-", "Key: z9apikeyval"), "z9apikeyval"),
            ("cookie_hdr", _join("Coo", "kie: sid=z9cookieval; csrf=z9csrfval"), "z9cookieval"),
            ("pem_block", _join("-----BEG", "IN RSA PRIV", "ATE KEY----- !not_b64_z9pem! -----E", "ND RSA PRIV", "ATE KEY-----"), "not_b64_z9pem"),
            ("pem_unterm", _join("-----BEG", "IN PRIV", "ATE KEY----- !not_b64_z9upem!"), "not_b64_z9upem"),
            ("aws_k1", _join("AK", "IA", "000011112222Z9AB"), "000011112222Z9AB"),
            ("aws_k2", _join("AS", "IA", "000011112222Z9CD"), "000011112222Z9CD"),
            ("gh_classic", _join("gh", "p_", "1234567890abcdefghijZ9"), "1234567890abcdefghijZ9"),
            ("gh_fine", _join("github_", "pat_", "11ABCDEFG_1234567890z9"), "1234567890z9"),
            ("llm_sk", _join("sk-", "proj-", "abcdefghijklmnopZ9"), "abcdefghijklmnopZ9"),
            ("firecrawl_k", _join("fc-", "0123456789abcdefghijZ9"), "0123456789abcdefghijZ9"),
            ("google_k", _join("AI", "za", "0123456789abcdefghijklmnopqrZ9"), "abcdefghijklmnopqrZ9"),
            ("slack_k", _join("xo", "xb-", "1234567890-z9slack"), "z9slack"),
            ("kv_pw", _join("pass", "word=z9secretpw"), "z9secretpw"),
            ("kv_pw_smug", _join("pass", "word=[RED", "ACTED]z9pwsmug"), "z9pwsmug"),
            ("kv_json_key", _join('{"api_', 'key": "z9jsonkey"}'), "z9jsonkey"),
            ("kv_enc_tok", _join("next=a%3Fto", "ken%3Dz9enctok%26ok%3D1"), "z9enctok"),
            ("jwt_shape", _join("eyJhbGciOi", "Jub25lIn0", ".eyJzdWIiOi", "J6OXN1YiJ9", ".z9sig"), "z9sig"),
            ("ansi_smug_key", _join("AK\x1b[31m", "IA", "000011112222Z9EF"), "Z9EF"),
            ("zwsp_smug_key", _join("gh\u200b", "p_", "1234567890abcdefghiZ92"), "abcdefghiZ92"),
        ]
        self.assertGreaterEqual(len(cases), 46)
        for name, raw, leak in cases:
            with self.subTest(name=name):
                out = s(raw)
                self.assertNotIn(leak, out)
                if "[[REDACTED]]" not in raw:
                    self.assertNotIn("]]", out)
                self.assertEqual(s(out), out)

    def test_strips_ansi_control_bidi_and_line_separators(self):
        s = fu.sanitize_diagnostic
        cases = [
            ("csi_sgr", "\x1b[31;1mhello\x1b[0m", "hello"),
            ("csi_8bit", "\x9b32mok\x9b0m", "ok"),
            ("csi_unterm", "a\x1b[31;1", "a"),
            ("osc_bel", "a\x1b]0;spoof\x07b", "ab"),
            ("osc_st", "a\x1b]52;c;abcd\x1b\\b", "ab"),
            ("osc_8bit_st", "a\x1b]0;t\x9cb", "ab"),
            ("osc_8bit", "a\x9d0;title\x07b", "ab"),
            ("osc_unterm", "a\x1b]0;unterminated", "a"),
            ("dcs_st", "a\x1bP+q544e\x1b\\b", "ab"),
            ("dcs_8bit", "a\x90+q54\x9cb", "ab"),
            ("dcs_unterm", "a\x1bP+quntermdcs", "a"),
            ("sos_st", "a\x1bXsosbody\x1b\\b", "ab"),
            ("pm_st", "a\x1b^pmbody\x1b\\b", "ab"),
            ("apc_st", "a\x1b_apcbody\x1b\\b", "ab"),
            ("esc_charset", "a\x1b(Bb", "ab"),
            ("esc_ss2", "a\x1bNb", "ab"),
            ("esc_bare", "abc\x1b", "abc"),
            ("nul_bel_bs", "a\x00\x07\x08b", "ab"),
            ("c0_cr", "a\rb", "ab"),
            ("c0_vt_ff", "a\x0bb\x0cc", "abc"),
            ("crlf_tab", "a\r\nb\tc", "a b c"),
            ("nel_x85", "a\x85b", "ab"),
            ("ls_u2028", "a\u2028b", "ab"),
            ("ps_u2029", "a\u2029b", "ab"),
            ("bidi_rlo", "a\u202eb\u202cc", "abc"),
            ("bidi_isolates", "a\u2066b\u2069\u200b\ufeffc", "abc"),
        ]
        self.assertGreaterEqual(len(cases), 22)
        for name, raw, want in cases:
            with self.subTest(name=name):
                out = s(raw)
                self.assertEqual(out, want)
                self.assertEqual(s(out), out)

    def test_preserves_benign_strings_and_handles_limits(self):
        s = fu.sanitize_diagnostic
        benign = [
            "test fixture",
            "https://docs.example/fts",
            "https://mastodon.social/@alice",
            "https://example.com:8080/@alice",
            "http://[::1]:8080/@alice/repo",
            _join("Ba", "sic usage guide for SQLite FTS5"),
            _join("The bea", "rer of good news and Dig", "est summary"),
            "0b8e1f2a-1111-4222-8333-944445555666",
            "https://app.example/search?email=alice%40example.com&q=fts5",
        ]
        for raw in benign:
            self.assertEqual(s(raw), raw)
        for bad in (None, 123, b"bytes", True):
            self.assertEqual(s(bad), "")
        self.assertEqual(s("abcdefghij", limit=4), "abcd")
        self.assertEqual(s("abcdefghij", limit=0), "")
        long_secret = "x" * 10 + _join("AK", "IA", "000011112222Z9XY")
        self.assertNotIn("Z9XY", s(long_secret, limit=15))

    def test_adversarial_50k_to_66k_inputs_stay_linear(self):
        import time

        s = fu.sanitize_diagnostic
        payloads = [
            ("uri_no_at", "https://" + "a" * 60000),
            ("uri_colon_no_at", "https://u:" + "a" * 60000),
            ("uri_repeat_scheme_at", "https://a/" * 6000 + "@"),
            ("uri_repeat_http_colon_at", "http://" * 8000 + "@"),
            ("uri_repeat_pct1_at", "https%3A%2F%2Fa%2F" * 3200 + "%40"),
            ("uri_repeat_pct2_at", "https%253A%252F%252Fa%252F" * 2200 + "%2540"),
            ("uri_slash_pw_long_at", "https://u:" + "p/" * 30000 + "@h"),
            ("eq_param_spam_at", "next=a%3A" * 6000 + "%40h"),
            ("pem_begin_spam", _join("-----BEG", "IN PRIV", "ATE KEY-----") * 2000),
            ("csi_unterm_spam", "\x1b[1;31;42" * 6000),
            ("osc_unterm_long", "\x1b]0;" + "x" * 60000),
            ("osc_repeat_unterm", "\x1b]0;ab" * 9000),
            ("dcs_unterm_long", "\x1bP+q" + "x" * 60000),
            ("bidi_spam", "\u202e\u200b\u2066\u2028" * 14000),
            ("sk_prefix_spam", "sk-" * 20000),
            ("jwt_dot_spam", "eyJaaaaaaaa." * 5000),
            ("kv_quote_spam", _join("pass", 'word="') * 6000),
            ("digest_spam", _join("Dig", "est ", "a=b," * 15000)),
            ("auth_nl_spam", _join("Auth", "orization: Bea", "rer a\n") * 2300),
            ("auth_q_unterm_spam", _join("Auth", 'orization: "') * 3500),
            ("bare_colon_sl_spam", "a:1/" * 13000 + "@h"),
            ("bare_p_sl_spam", "a:b/" * 13000 + "@h"),
        ]
        self.assertGreaterEqual(len(payloads), 18)
        for name, payload in payloads:
            with self.subTest(name=name):
                t0 = time.perf_counter()
                out = s(payload)
                dt = time.perf_counter() - t0
                self.assertIs(type(out), str)
                self.assertLess(dt, 0.1, f"{name} took {dt:.4f}s")


if __name__ == "__main__":
    unittest.main()
