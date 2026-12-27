# Unlimited-only search selector (2026-12-04)

**Summary.** An agent can ask for search that uses only providers with no rate limit and no count limit. The Mac-side
router (`bin/firecrawl-router`) enforces it before it dispatches anything: strict mode reads an authorized local
FTS5 corpus and nothing else, and it fails closed. Default behaviour without the selector is unchanged.

Operator ruling 2026-12-04: djbclark-ade owns this selector. Design source: the search design report (firecrawl-hyades
`docs/search-design.md`, "Provider policy" and "Request-level selector"). The classification here is that table, not a
second one; missing figures and unverified access mean "excluded from unlimited mode".

## What shipped

| Piece | Path | Role |
|---|---|---|
| Strict module | `bin/firecrawl_unlimited.py` | classification table, selector parsing, local FTS5 adapter, counters |
| Router hook | `bin/firecrawl-router` (`Router.handle`) | intercepts the selector first; nothing selector-bearing or under `/ade/` is forwarded |
| ADE-owned tool | `bin/firecrawl-unlimited-mcp` | a stdio MCP server with one tool, `unlimited_search`, calling only the router's local route |
| Tests | `tests/test_firecrawl_unlimited.py` | fake upstreams that must stay untouched, egress deny, counters, the MCP tool |

The npm `firecrawl-mcp` is not forked and has no provider filter (checked 2026-12-04). The ADE tool is separate from it
and coexists. Agent-client wiring and any direct-gate rejection of selector-bearing requests belong to the site role.
The 2026-12-26 retirement ruling moves Firecrawl and SearXNG to `bigmac` Kiri/Docker.

## The selector

- Header `X-Firecrawl-Providers: unlimited` on `POST /v1/search` or `/v2/search`, or body field `"providers": "unlimited"`
  there, or `POST /ade/v1/search/unlimited` (what the MCP tool calls). Strict-or-not is decided over every route an upstream might read from the target: the raw target normalized after
  0..5 rounds of percent-decoding (fragment, `;` parameters, repeated or backslash separators and dot segments removed;
  a decoded `#` or `?` is data), so `//ade/...`, `/%61de/...`, `/ade/%252e%252e/...` or `/v2/search#x` land in strict
  mode, never around it. A top-level `providers` body key is a selector on every route (`/v2/agent` included) and gets a
  400 where the route is not served locally. On content routes (search, developer search, scrape, crawl, map, extract) a
  body that cannot be read as plain JSON (a `Content-Encoding` other than identity, or unparseable JSON) is a local 400
  (`encoded-body`, `unparseable-body`), because an upstream might decode what the router cannot; on other routes such a
  body is still forwarded (the header selector covers them).
- The value must be exactly `unlimited`. A repeated header, a different value, a header/body disagreement: HTTP 400
  (`bad-selector-value`). The selector on any other route (scrape, crawl, map, developer search, agent): 400
  (`unsupported-route`). Fields other than `query`, `limit`, `providers`: 400 (`unsupported-field`).
- `limit` is 1-20 (default 5); `query` is 1-512 characters; the body is at most 64 KiB (413).
- Responses carry `X-Firecrawl-Provider-Policy: unlimited` and `X-Firecrawl-Backend: local-unlimited`.

## Fail-closed behaviour

| Situation | Result |
|---|---|
| No corpus configured, file missing or unreadable, untrusted file, no `provenance` or `reuse_authorized = yes` | 503, `code: no_unlimited_route`, a `reason` code |
| Local miss | 200, `data.web: []`, coverage notice |
| Local backend error or timeout | 500 `local_error` (no fallback) |
| `firecrawl_unlimited.py` missing | 503 from the router itself |
| Selector or `/ade/...` route the router cannot serve | 4xx, never forwarded |

The strict path never calls the primary, the fallback, the MIT bridge, the OA or Wiley lanes, the extractor LLMs, or any
cache. Query text is a local search input: each whitespace token is a quoted FTS5 phrase, so bangs and FTS operators are
literal.

## Corpus contract

Set `FIRECRAWL_ROUTER_UNLIMITED_CORPUS` to a SQLite file (the router's environment; unset means every strict request is a 503):

```sql
CREATE VIRTUAL TABLE corpus USING fts5(url UNINDEXED, title, body);
CREATE TABLE corpus_meta(key TEXT PRIMARY KEY, value TEXT);
INSERT INTO corpus_meta VALUES ('provenance', '<where the data came from and its licence>');
INSERT INTO corpus_meta VALUES ('reuse_authorized', 'yes');
```

The file must be a regular file (a symlink is refused) owned by the router's user and not group- or other-writable, in a
directory with the same ownership and permissions, in rollback-journal mode (`journal_mode=DELETE`; a WAL file can make
even a read-only open touch `-shm`, so it is refused as `corpus-not-rollback-journal`). One lookup checks eligibility and
searches on a single read-only connection (`mode=ro`, `query_only`, a 5 s deadline) and compares the file's identity before
and after opening; it never refreshes or writes the corpus. Building and refreshing a corpus is separate work;
choosing one needs the operator's call on provenance and rights (design report, "Provider access and storage").

## Counters

`GET /ade/v1/counters` (same bearer token as everything else) returns, per provider id, its classification, `attempts` and
`strict_refusals`, plus overall refusal reason counts. Counters are in memory (reset on restart) and hold no query text or
keys. Default-path attempts are booked as `searxng-web` (primary) and `firecrawl-cloud` (fallback); a strict refusal is
booked against the provider the default route would have used, or `local-corpus` when the local route itself refused.

## Run it

`firecrawl-router -- bin/firecrawl-unlimited-mcp` starts the router and the tool; the router passes the child its own
loopback `FIRECRAWL_API_URL` and a per-process key. The tool refuses a non-loopback URL.

## Decisions (reversible)

1. A separate ADE tool and `/ade/` route, as the design report recommends for the first release; the HTTP header selector
   on `/v1|v2/search` is accepted too, so a forwarded header can never run an ordinary search.
2. The corpus is one FTS5 file named by an environment variable; the schema above is the interface. Replace it by changing
   `Corpus` only.
3. Counters are in memory only.
4. Not done: a direct-gate reject rule, site-role wiring, a real corpus, `local-snapshot` lookups, a corpus indexer.
