# docs/queue.d: the queue, one file per item

`docs/queue.md` is **generated** from these fragments by `bin/ade-queue build` and committed, so readers and links keep
working. Edit a fragment, never `docs/queue.md`; CI (`bin/ade-queue build --check`, job `context-policy`) fails a PR whose
`docs/queue.md` is not what the fragments render. Design: [docs/parallel-dev.md](../parallel-dev.md) section III.

## Layout

```
docs/queue.d/_header.md            the title and intro of docs/queue.md
docs/queue.d/<section>/_section.md the section heading line ("## Carried") and any text under it
docs/queue.d/<section>/<id>-<slug>.md  one item
```

Sections, in file order: `stale` (Stale), `carried` (Carried), `closed` (Closed by the slim-down), `done` (Done before).
Carried renders newest first; the others render oldest first.

## A fragment

```
---
id: 148
status: open
---
**Title** (2026-12-06; operator): what, why it is open, where it lives now.
```

The body is what followed `148. ` in the old file; the generator writes the number. Rules `bin/ade-queue validate` checks:

1. `id` is the number (a letter suffix is allowed: `65a`, `0a`) and the file name starts with it.
2. `status` agrees with the directory: `carried` is `open`, `stale` is `stale`, `closed` is `closed`, `done` is `done`.
3. The body is not empty, does not start with its own number, has no blank lines or `---` lines, indents every continuation
   line, and has no line at column 0 that looks like another item number or a heading.
4. Optional keys: `order` (an integer, default 0; only the migrated legacy order uses it), `files`, `shared`, and `deps` (lists, for
   [slice manifests](../parallel-dev.md) section IV and `bin/ade-ready` section VI; `files` and `shared` hold repo-relative paths or globs with no `..`; a `deps` ref is `<section>:<id>` (`carried:121`) or `slice:<manifest>/<name>`; only its form is checked. An item leaves by deleting its fragment, so `carried:121` blocks while `carried/121-*` exists and is satisfied once it is gone), and `kind` (a lowercase token matching `^[a-z][a-z0-9_-]*$`, such as `docs` or `code`; `bin/ade-ready` treats a dep-free `kind: docs` item without `files` as ready rather than unscoped).
5. An id is unique within its section (the same number may appear in two sections: item 1 exists in Carried-legacy,
   Closed and Done).

## Commands

```
bin/ade-queue new --text '**Title** (date): ...'   next number in Carried, writes the fragment, rebuilds docs/queue.md
                                                    (above every number the section ever held, history included)
bin/ade-queue new --section done --slug short-name --text '...'
bin/ade-queue build                                 write docs/queue.md
bin/ade-queue build --check                         exit 1 and print a diff when docs/queue.md is stale
bin/ade-queue validate                              fragments only
bin/ade-queue split                                 one-off: the original migration of docs/queue.md into fragments
```

Closing an item: delete its fragment (git history keeps it), and add a one-line fragment under `done/` with the next Done number
when the record is worth keeping; moving a fragment between sections would need a new number there, since numbers are per
section. Then `bin/ade-queue build`.

## Open PRs when this landed

A PR that edited `docs/queue.md` directly conflicts with the generated file. Migrate it once: take `docs/queue.md` from the
base, put your item in a fragment (`bin/ade-queue new`, or write `docs/queue.d/carried/<id>-<slug>.md`), run
`bin/ade-queue build`, commit both. An existing item you changed: edit its fragment instead.

Two PRs that each add "the next number" get a failed `validate` on the second (a duplicate id), not a silent clash: renumber
the later one (`git mv`, change `id`). `bin/ade-queue new` also reads the numbers already on `origin/HEAD` to make that rare.
A conflict in `docs/queue.md` itself after a rebase has one resolution: `bin/ade-queue build`.
