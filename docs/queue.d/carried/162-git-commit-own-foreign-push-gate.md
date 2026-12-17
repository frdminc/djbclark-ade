---
id: 162
status: open
---
**`git-commit-own` should refuse to push to a remote outside our own namespaces** (2026-12-13 incident, landed 2026-12-17 from an unlanded mac draft): the helper pushes after every commit unless `--no-push` is given. On a branch whose upstream is a third-party repository, two workers ran it without `--no-push`; the push failed only because credentials were refused (HTTP 403 at ref discovery), but the branch name still went out in the push negotiation. Fix: (a) briefs for work that must not be published say `git-commit-own --no-push` in their ground rules; (b) the helper resolves the push remote first and refuses (exit 3, nothing sent) when its host/owner is not one of ours (configurable allowlist, default `github.com/djbclark`, `github.com/frdminc`, `forgejo.mit.edu/djbclark`), with an explicit override flag for a deliberate push elsewhere, instead of relying on credentials to fail.
