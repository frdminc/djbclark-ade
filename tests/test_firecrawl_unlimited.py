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


if __name__ == "__main__":
    unittest.main()
