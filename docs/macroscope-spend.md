# Macroscope spend ledger

The one append-only record of Macroscope review spend (operator, 2026-11-22: US$100 in total, non-renewable, billed per
KB of reviewed diff). The requester reads the last running total here before asking for a review and appends one line
after (`skills/macroscope-review`, `docs/review-boundary.md`). Never edit or delete an earlier line; a correction is a new
line that says what it corrects.

This file is public. It records spend only, never a screenshot or copy of the Macroscope billing screen: the true balance
is read by the operator in the Macroscope app (Settings, Billing).

Format, one line per request, newest last:

`date UTC | PR URL | head sha (40 hex) | diff KB | mode | est. cost | running total`

Example shape (not an entry): `2026-11-23T14:05Z | https://github.com/OWNER/REPO/pull/1 | <40 hex> | 30 | balanced | US$1.50 | US$1.50 of US$100`

Master is PR-only, so each ledger append is its own docs PR and the ledger on master can lag. Before a request, the
requester counts the running total as master's last line plus every entry in an open ledger PR. A ledger PR's branch is
named `macroscope-ledger-<date>` (mandatory). List the open PRs that change this file, then read each one's added line:
`gh pr list --state open --limit 100 --json number,headRefName,files --jq '[.[] | select(any(.files[]?; .path == "docs/macroscope-spend.md")) | {number, headRefName}]'`
(`in:path` is not a PR-search qualifier, so filter on the changed files). Merge the ledger PR promptly, before the next request. The first entry replaces the
"No entries yet" line below; later ones append after the last entry, so two in-flight appends conflict on the tail line
and the later one is rebased (a conflict is a signal that someone else already spent: re-add their entry to your total).

## Entries

2026-11-28T19:39Z | https://github.com/frdminc/tendcf/pull/125 | reconciliation (30 automatic PR runs in Nov 2026 before manual-only lock) | n/a | auto | >=US$100.00 | US$100.00 of US$100 (prepaid balance exhausted; manual-only + monthly cap set 2026-12-01)
2026-12-21T02:45Z | n/a | correction: the 2026-11-28 line describes the `frdminc` workspace; the `djbclark` workspace (`GITHUB_USER/131936`, created 2026-12-13) is a separate US$100 prepaid balance | n/a | n/a | n/a | djbclark workspace: US$99.50 available, US$1.10 used (US$0.50 Balanced review, US$0.60 Agent credits) of US$100, read from the API balance endpoint; auto-refill off

## Setup (2026-12-21)

API key `MACROSCOPE_API_KEY` (secretspec, workspace `GITHUB_USER/131936`, 90-day expiry: rotate by early March 2027). REST base
`https://api.macroscope.com/api/v1/workspaces/GITHUB_USER/131936`; read the real balance at `/billing/balance` instead of trusting this file.
Use `sudo-secretspec run --reason ... -- python3 SCRIPT` and never print the key. Workspace repo defaults set through the API:
Correctness manual, Check Run Agents manual, Approvability never, draft-PR review off, fix-PR auto-merge off, cross-repo review off,
detection mode Budget. No repository is connected yet, so per-repo settings (`/repositories/<github id>/settings`) return 404 until the app is installed.

The `frdminc` org workspace (`GITHUB_ORGANIZATION/317366463`) has its own key, `MACROSCOPE_API_KEY_FRDMINC` (secretspec on vps-hub, bigmac, mac;
added 2026-12-21). Read 2026-12-21: balance US$0.00, US$110.28 used, auto-refill off; its repo defaults were locked to the same manual-only
values as the djbclark workspace. The MCP wiring uses only the djbclark key; the frdminc key is for the REST API.

2026-12-21: operator added US$20 to the `frdminc` workspace (available US$19.72 after, API-read). Policy (operator): very sparing use for `frdminc`.
The workspace period spend limit is US$10 (the API minimum), auto-refill is off, repo defaults are manual-only. Review requests there follow `skills/macroscope-review` rules 2 and 3 with the frdminc cap halved
(`bin/macroscope-gate`), which on a US$20 balance admits only small Budget-mode reviews.

**Deliberate-only configuration (2026-12-21, operator: use Macroscope only when it would be of great benefit, not on every PR).** All 144 connected
`frdminc` repositories were audited and set through the API (a second pass found 0 differences): Correctness manual, Check Run Agents manual
(40 repos had it automatic, with draft-PR review on), Approvability never, PR summaries off (23 repos had them on), commit summaries off, draft-PR review off,
fix-PR auto-merge off, request-review off, cross-repo review off. The `djbclark` workspace has no connected repository (the repos moved to `frdminc`), only the
same defaults. The API rate-limits bulk calls (HTTP 429): throttle about 0.6 s per call and retry with backoff, and never read a 429 as "not connected".
Nothing reviews a PR unless an agent or the operator mentions the app on it under `skills/macroscope-review` rules 2 and 3 (any agent, at its option, gated by `bin/macroscope-gate`); the PR-comment request is the only trigger left.

