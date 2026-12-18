"""firecrawl_unlimited — the "unlimited-only" search selector for bin/firecrawl-router.

Operator ruling 2026-12-04: djbclark-ade owns a way for an agent to ask for ONLY providers that are
neither rate-limited nor count-limited, enforced here BEFORE the router dispatches anything. The
classification below is the one in the search design report (firecrawl-hyades docs/search-design.md,
"Provider policy"); it is not a second one. A figure that is missing or an access that is unverified
means "excluded from unlimited mode".

Contract (first reversible release):
  * Selector: header `X-Firecrawl-Providers: unlimited` or body field `"providers": "unlimited"` on a
    search route, or the ADE-owned route POST /ade/v1/search/unlimited. Any selector the router cannot
    serve here (other value, duplicate header, other route, unsupported field) is a 4xx. Nothing that
    carries a selector, and nothing under /ade/, is ever forwarded upstream.
  * Strict mode answers only from an authorized local SQLite FTS5 corpus (FIRECRAWL_ROUTER_UNLIMITED_CORPUS).
    No corpus, an unauthorized corpus or an unreadable one: 503 "no unlimited route", never a fallback.
    A genuine local miss is HTTP 200 with `data.web: []` and a coverage notice.
  * Query text is local search input only: each whitespace token is a quoted FTS5 phrase, so bangs and
    FTS operators are literal. No refresh, embedding, rerank or scrape runs.
  * Counters per provider (attempts, strict refusals) live in memory and never hold query text.

Corpus file contract (read-only open, never written, never refreshed by a lookup):
  CREATE VIRTUAL TABLE corpus USING fts5(url UNINDEXED, title, body);
  CREATE TABLE corpus_meta(key TEXT PRIMARY KEY, value TEXT);
  corpus_meta must carry `provenance` (non-empty text) and `reuse_authorized` = 'yes'; otherwise the
  corpus is ineligible. The file must be a regular file owned by this user and not group/other writable.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import threading
import time
import urllib.parse

SELECTOR_HEADER = "X-Firecrawl-Providers"
SELECTOR_VALUE = "unlimited"
POLICY_HEADER = "X-Firecrawl-Provider-Policy"
UNLIMITED_ROUTE = "/ade/v1/search/unlimited"
COUNTERS_ROUTE = "/ade/v1/counters"
LOCAL_PROVIDER = "local-corpus"
BACKEND_NAME = "local-unlimited"

DEFAULT_LIMIT = 5
MAX_LIMIT = 20
MAX_QUERY_CHARS = 512
MAX_TOKENS = 32
DEADLINE_S = 5.0
SNIPPET_CHARS = 400
MAX_BODY_BYTES = 65536
ALLOWED_FIELDS = frozenset({"query", "limit", "providers"})
SEARCH_ROUTES = ("/v1/search", "/v2/search")

UNLIMITED = "unlimited"
RATE = "rate-limited"
COUNT = "count-limited"
BOTH = "rate-and-count-limited"
UNVERIFIED = "unverified"

# provider id -> (classification, why). Only UNLIMITED entries may ever be served by strict mode.
PROVIDER_POLICY: dict[str, tuple[str, str]] = {
    "local-corpus": (UNLIMITED, "authorized local SQLite FTS5 corpus; no upstream call on a hit or a miss"),
    "local-snapshot": (UNLIMITED, "authorized same-host snapshot; lookup never triggers a refresh"),
    "live-publisher-fetch": (UNVERIFIED, "no search-provider charge, but publishers can throttle; exact limits vary"),
    "searxng-web": (RATE, "engines inherit upstream throttles; CAPTCHA, 403 and 429 observed"),
    "google-cse-widget": (RATE, "observed 429 on the server-side widget endpoint, threshold unpublished"),
    "wikimedia": (RATE, "10/min unidentified, 200/min with a compliant User-Agent"),
    "developer-bangs": (RATE, "per-endpoint quotas, several unpublished"),
    "research-engines": (RATE, "OpenAlex, Crossref and Marginalia throttles"),
    "github-search": (RATE, "REST search 30/min authenticated, 10/min unauthenticated, code about 9-10/min"),
    "brave-api": (BOTH, "50 QPS, USD 5 per 1000, monthly credit, ledger cap"),
    "parallel": (BOTH, "600 search POSTs/min, per-1000 pricing"),
    "exa": (BOTH, "per-plan QPS and per-1000 pricing"),
    "firecrawl-cloud": (BOTH, "credit-metered plans with rate limits"),
    "alexandria": (UNVERIFIED, "per-capability units and a separate upstream; figures unverified"),
}
UNLIMITED_PROVIDERS = frozenset(p for p, (cls, _) in PROVIDER_POLICY.items() if cls == UNLIMITED)

# Router backend name -> the provider its default route reaches (for default-mode attempt counters).
BACKEND_PROVIDER = {"primary": "searxng-web", "fallback": "firecrawl-cloud"}


def _normalize(p: str) -> str:
    segs: list[str] = []
    for seg in p.replace("\\", "/").split("/"):
        seg = seg.split(";", 1)[0].strip()
        if seg in ("", "."):
            continue
        if seg == "..":
            if segs:
                segs.pop()
            continue
        segs.append(seg)
    return "/" + "/".join(segs).lower()


def canonical_routes(path: str) -> list[str]:
    """Every route an upstream might read from a request target: the raw target normalized after 0..5 rounds of
    percent-decoding (a server that decodes once, twice or never must not see something strict mode did not).
    '#' and '?' are split once, on the raw target only; a decoded one is data. The last entry is the deepest."""
    p = path.split("#", 1)[0].split("?", 1)[0]
    routes = [_normalize(p)]
    for _ in range(5):
        q = urllib.parse.unquote(p).replace("\x00", "")
        if q == p:
            break
        p = q
        r = _normalize(p)
        if r not in routes:
            routes.append(r)
    return routes


def canonical_route(path: str) -> str:
    """The deepest-decoded route, used to SERVE a request that strict mode already owns (forwarding keeps the raw
    target; whether strict mode applies is decided over `canonical_routes`, so a trick can only land a request in
    strict mode, never around it)."""
    return canonical_routes(path)[-1]


def is_ade_route(path: str) -> bool:
    return any((r + "/").startswith("/ade/") for r in canonical_routes(path))


def default_provider(path: str) -> str:
    """The provider the DEFAULT route would use for `path`; strict refusals are booked against it."""
    route = canonical_route(path)
    for cand in canonical_routes(path):  # a content route under ANY decoding counts as one
        if cand.endswith("/search") or any(cand.endswith(x) or f"{x}/" in cand
                                           for x in ("/scrape", "/crawl", "/map", "/extract", "/batch/scrape")):
            route = cand
            break
    if route.endswith("/search/developer"):
        return "github-search"
    if route.endswith("/search"):
        return "searxng-web"
    if any(route.endswith(s) or f"{s}/" in route for s in ("/scrape", "/crawl", "/map", "/extract", "/batch/scrape")):
        return "live-publisher-fetch"
    return "firecrawl-cloud"


class Counters:
    """Per-provider attempts and strict refusals. In memory only; never keys or text from a request."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._attempts: dict[str, int] = {}
        self._refusals: dict[str, int] = {}
        self._reasons: dict[str, int] = {}
        self.since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def attempt(self, provider: str) -> None:
        with self._lock:
            self._attempts[provider] = self._attempts.get(provider, 0) + 1

    def refusal(self, provider: str, reason: str) -> None:
        with self._lock:
            self._refusals[provider] = self._refusals.get(provider, 0) + 1
            self._reasons[reason] = self._reasons.get(reason, 0) + 1

    def snapshot(self) -> dict:
        with self._lock:
            ids = set(PROVIDER_POLICY) | set(self._attempts) | set(self._refusals)
            providers = {}
            for p in sorted(ids):
                cls = PROVIDER_POLICY.get(p, (UNVERIFIED, ""))[0]
                providers[p] = {"classification": cls, "attempts": self._attempts.get(p, 0),
                                "strict_refusals": self._refusals.get(p, 0)}
            return {"since": self.since, "providers": providers, "refusal_reasons": dict(sorted(self._reasons.items()))}


def _json(status: int, doc: dict, extra: dict | None = None) -> tuple[int, dict, bytes]:
    headers = {"Content-Type": "application/json", POLICY_HEADER: SELECTOR_VALUE, **(extra or {})}
    return status, headers, json.dumps(doc).encode()


def no_route(code: str, message: str, status: int = 503) -> tuple[int, dict, bytes]:
    return _json(status, {"success": False, "code": "no_unlimited_route", "reason": code,
                          "error": f"no unlimited route: {message}"})


class Ineligible(Exception):
    """The corpus cannot be used for strict mode; `reason` is a fixed code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Corpus:
    """A read-only FTS5 corpus. One lookup checks eligibility and searches on ONE connection and never writes."""

    def __init__(self, path: str, uid: int | None = None) -> None:
        self.path = path
        self.uid = os.getuid() if uid is None else uid

    def _vet(self) -> os.stat_result:
        if not self.path:
            raise Ineligible("no-corpus-configured")
        try:
            st = os.lstat(self.path)  # a symlink is refused, never followed
            parent = os.lstat(os.path.dirname(os.path.abspath(self.path)))
        except OSError:
            raise Ineligible("corpus-unreadable") from None
        if not stat.S_ISREG(st.st_mode) or st.st_uid != self.uid or st.st_mode & 0o022:
            raise Ineligible("corpus-untrusted-file")
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != self.uid or parent.st_mode & 0o022:
            raise Ineligible("corpus-untrusted-file")
        return st

    def search(self, match: str, limit: int) -> tuple[str, list[dict]]:
        """(provenance, results). Raises Ineligible for a corpus that may not be used and sqlite3.Error for a
        backend failure on an eligible one."""
        before = self._vet()
        try:
            with open(self.path, "rb") as fh:  # SQLite header bytes 18-19 are 2 for WAL: refuse before any open
                head = fh.read(20)
        except OSError:
            raise Ineligible("corpus-unreadable") from None
        if len(head) >= 20 and 2 in (head[18], head[19]):
            raise Ineligible("corpus-not-rollback-journal")
        uri = "file:" + urllib.parse.quote(os.path.abspath(self.path)) + "?mode=ro"
        try:
            con = sqlite3.connect(uri, uri=True, timeout=2.0)
        except sqlite3.Error:
            raise Ineligible("corpus-unreadable") from None
        try:
            end = time.monotonic() + DEADLINE_S

            def _stop() -> int:
                return 1 if time.monotonic() > end else 0

            con.set_progress_handler(_stop, 10000)
            after = os.lstat(self.path)
            if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
                raise Ineligible("corpus-untrusted-file")
            try:
                con.execute("PRAGMA query_only = ON")
                mode = str(con.execute("PRAGMA journal_mode").fetchone()[0]).lower()
                meta = dict(con.execute("SELECT key, value FROM corpus_meta").fetchall())
            except sqlite3.Error:
                raise Ineligible("corpus-unreadable") from None
            if mode != "delete":  # a WAL file can make even a read-only open touch -shm: never written means never
                raise Ineligible("corpus-not-rollback-journal")
            prov = str(meta.get("provenance") or "").strip()
            if not prov or str(meta.get("reuse_authorized") or "").strip().lower() != "yes":
                raise Ineligible("corpus-not-authorized")
            rows = con.execute(
                "SELECT url, title, snippet(corpus, 2, '', '', ' … ', 48) FROM corpus "
                "WHERE corpus MATCH ? ORDER BY rank LIMIT ?", (match, limit)).fetchall()
        finally:
            con.close()
        return prov, [{"url": u, "title": t, "description": (d or "")[:SNIPPET_CHARS], "source": LOCAL_PROVIDER}
                      for u, t, d in rows]


_TOKEN_RE = re.compile(r"\S+")


def fts_match(query: str) -> str:
    """Every whitespace token becomes a quoted phrase, so FTS5 syntax, bangs and operators are literal."""
    toks = _TOKEN_RE.findall(query)[:MAX_TOKENS]
    return " ".join('"' + t.replace('"', '""') + '"' for t in toks)


def selector_state(headers: dict, path: str, body: bytes | None) -> tuple[bool, str]:
    """(selected, problem). `problem` is non-empty for a selector that is present but not exactly
    "unlimited"; the caller must refuse it. Header names are matched case-insensitively and the
    handler joins repeated headers with ", ", which can never equal the exact value. A `providers`
    body key counts as the selector on every content route (search, developer search, scrape, crawl,
    map, extract), so it can never ride through to a limited provider."""
    values = [v for k, v in headers.items() if k.lower() == SELECTOR_HEADER.lower()]
    selected = bool(values)
    problem = ""
    if selected and (len(values) != 1 or values[0] != SELECTOR_VALUE):
        problem = "bad-selector-value"
    if body:
        content = default_provider(path) != "firecrawl-cloud"
        # A content-route body we cannot read as plain JSON could still carry the selector once the upstream
        # decodes it (gzip, or nesting deeper than Python allows): refuse it locally rather than forward it.
        enc = [v.strip().lower() for k, v in headers.items() if k.lower() == "content-encoding"]
        if content and any(e not in ("", "identity") for e in enc):
            return True, "encoded-body"
        try:
            doc = json.loads(body)
        except (ValueError, RecursionError):
            doc = None
            if content:
                return True, "unparseable-body"
        # A top-level `providers` key is the selector on EVERY route, so it can never ride to a provider.
        if isinstance(doc, dict) and "providers" in doc:
            selected = True
            if doc["providers"] != SELECTOR_VALUE or (values and values[0] != SELECTOR_VALUE):
                problem = "bad-selector-value"
    if UNLIMITED_ROUTE in canonical_routes(path):
        selected = True
    return selected, problem


PROBLEM_TEXT = {
    "bad-selector-value": "the selector value must be exactly: unlimited",
    "encoded-body": "a Content-Encoding body cannot be checked for the selector; send plain JSON",
    "unparseable-body": "the body is not JSON this router can check for the selector",
}


class Unlimited:
    def __init__(self, corpus_path: str = "", counters: Counters | None = None, log=None) -> None:
        self.corpus = Corpus(corpus_path)
        self.counters = counters or Counters()
        self.log = log

    def _refuse(self, provider: str, reason: str, message: str, status: int) -> tuple[int, dict, bytes]:
        self.counters.refusal(provider, reason)
        return no_route(reason, message, status)

    def handle(self, method: str, path: str, headers: dict, body: bytes | None) -> tuple[int, dict, bytes]:
        """Serve a selector-bearing request or an /ade/ route. Never returns without answering locally."""
        route = canonical_route(path)
        if route == COUNTERS_ROUTE:
            if method != "GET":
                return no_route("method-not-allowed", "counters are read with GET", 405)
            return _json(200, {"success": True, **self.counters.snapshot()})
        origin = default_provider(path)
        if is_ade_route(path) and route != UNLIMITED_ROUTE:
            return self._refuse(origin, "unknown-ade-route", "unknown ADE route", 404)
        _, problem = selector_state(headers, path, body)
        if problem:
            return self._refuse(origin, problem, PROBLEM_TEXT.get(problem, PROBLEM_TEXT["bad-selector-value"]), 400)
        if route not in (UNLIMITED_ROUTE,) + SEARCH_ROUTES or method != "POST":
            return self._refuse(origin, "unsupported-route",
                                "only authenticated POST /v1/search or /v2/search can be served locally", 400)
        if len(body or b"") > MAX_BODY_BYTES:
            return self._refuse(LOCAL_PROVIDER, "bad-body", "the body is too large", 413)
        try:
            doc = json.loads(body or b"")
        except (ValueError, RecursionError):
            return self._refuse(LOCAL_PROVIDER, "bad-body", "the body must be a JSON object", 400)
        if not isinstance(doc, dict):
            return self._refuse(LOCAL_PROVIDER, "bad-body", "the body must be a JSON object", 400)
        if "providers" in doc and doc["providers"] != SELECTOR_VALUE:
            return self._refuse(origin, "bad-selector-value", "the selector value must be exactly: unlimited", 400)
        extra = sorted(set(doc) - ALLOWED_FIELDS)
        if extra:
            return self._refuse(origin, "unsupported-field",
                                "unsupported field(s): " + ", ".join(str(k)[:40] for k in extra), 400)
        query = doc.get("query")
        limit = doc.get("limit", DEFAULT_LIMIT)
        if not isinstance(query, str) or not query.strip() or len(query) > MAX_QUERY_CHARS:
            return self._refuse(LOCAL_PROVIDER, "bad-query", "query must be 1-512 characters", 400)
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_LIMIT:
            return self._refuse(LOCAL_PROVIDER, "bad-limit", f"limit must be an integer 1-{MAX_LIMIT}", 400)
        assert LOCAL_PROVIDER in UNLIMITED_PROVIDERS  # strict mode serves only an unlimited provider
        try:
            provenance, results = self.corpus.search(fts_match(query), limit)
        except Ineligible as exc:
            return self._refuse(LOCAL_PROVIDER, exc.reason, exc.reason.replace("-", " "), 503)
        except sqlite3.Error as exc:
            self.counters.attempt(LOCAL_PROVIDER)
            return _json(500, {"success": False, "code": "local_error",
                               "error": f"local corpus error: {type(exc).__name__}"})
        self.counters.attempt(LOCAL_PROVIDER)
        out = {"success": True, "data": {"web": results}, "providers": SELECTOR_VALUE, "provenance": provenance}
        if not results:
            out["warning"] = "coverage notice: the authorized local corpus has no match; no upstream provider was used"
        return _json(200, out)


def build_unlimited(env) -> Unlimited:
    return Unlimited((env.get("FIRECRAWL_ROUTER_UNLIMITED_CORPUS") or "").strip())
