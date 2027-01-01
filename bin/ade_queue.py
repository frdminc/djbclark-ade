#!/usr/bin/env python3
"""ade_queue: docs/queue.md rendered from one fragment file per item (2026-12-06; docs/parallel-dev.md section III).

`docs/queue.md` was the hottest list file in the repository: every change that queued, updated or closed an item edited the
same file. The items now live one per file under `docs/queue.d/`, and `docs/queue.md` is generated from them, so readers
and links keep working (the changelog.d precedent: `docs/code-review.md` rule 10).

Layout (stdlib only; runs on Apple's Python 3.9):

    docs/queue.d/_header.md                    title and intro, rendered verbatim at the top
    docs/queue.d/<section>/_section.md         the `## ` heading of one section (and any text under it)
    docs/queue.d/<section>/<ID>-<slug>.md      one item
    docs/queue.d/README.md                     how to add an item (not a fragment)

Sections, in render order: stale, carried, closed, done. Item numbers repeat across sections (Carried 1 and Done 1 are
different items), so the directory is part of the identity and numbers stay as they were. An item file:

    ---
    id: 147
    status: open
    order: 0         # optional integer, default 0: see "Render order"
    files: []        # optional, reserved for slice ownership (docs/parallel-dev.md section IV)
    shared: []       # optional, additive shared paths (docs/parallel-dev.md section IV.2.c)
    deps: []         # optional, reserved: ["carried:121", "slice:MANIFEST/NAME"]
    kind: docs       # optional lowercase token (e.g. docs, code; docs/parallel-dev.md section VI.3)
    ---
    **Title** (date; context): the item's text, one paragraph; continuation lines indented.

`id` is digits with an optional lowercase letter (`147`, `0a`) and must equal the file name's prefix. `status` must agree
with the directory: carried=open, stale=stale, closed=closed, done=done. `order` is an integer, default 0 (omit it).
Lists are written in flow style (`[]`,
`["a", "b"]`); a key outside id/status/order/files/deps/shared/kind is an error, so a typo is caught. The body starts after the closing
`---`; rendered, the item is `<id>. <body>`. A body has no blank lines, no `---` lines, no unindented continuation lines,
and no line at column 0 that looks like an item number or a heading.

Render order: by `order` (lowest first, default 0), and within equal `order` by number: Carried newest first (the order the
file always claimed), every other section oldest first. A new item has no `order`, so it lands at the top of Carried. `order`
exists because the old file's order carried meaning (items queued "at the END of the queue", the legacy 1-64 block): the
migration gives a negative `order` to items that were meant to come before the natural run and a positive one to those
meant to come after it, and nothing else uses it. Items are separated by one blank line. A "generated" comment follows
the header.

usage: ade-queue [--repo DIR] COMMAND
  build [--check]   write docs/queue.md from the fragments (atomic; no write when it is already current);
                    --check writes nothing and exits 1 when docs/queue.md is not what the fragments render
  validate [--check-citations] [--strict-citations]
                    check the fragments alone; --check-citations warns on stderr about queue citations in docs/*.md
                    that are missing or in another section, and --strict-citations makes those warnings exit 1
  split [--from FILE] [--suffix-duplicates]
                    one-off migration: split a queue.md-format file (default docs/queue.md) into docs/queue.d/;
                    refuses when docs/queue.d/ already holds fragments; a number repeated in one section is an
                    error unless --suffix-duplicates gives the later item a letter (65 -> 65a)
  new --text TEXT [--slug S] [--section carried]
                    create the next item as a fragment (next number over this tree and the already-fetched default
                    branch; no network) and rebuild docs/queue.md

exit codes: 0 ok / current; 1 stale (--check) or invalid fragments (every problem is printed, nothing written); 2 usage or
I/O error.
"""
from __future__ import annotations

import argparse
import difflib
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from collections.abc import Sequence

EXIT_OK, EXIT_BAD, EXIT_USAGE = 0, 1, 2

SECTIONS = ("stale", "carried", "closed", "done")
STATUS_OF = {"stale": "stale", "carried": "open", "closed": "closed", "done": "done"}
HEADING_PREFIX = {"stale": "stale", "carried": "carried", "closed": "closed", "done": "done"}
KEYS = ("id", "status", "order", "files", "deps", "shared", "kind")
ID_RE = re.compile(r"^[0-9]+[a-z]?$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
KIND_RE = re.compile(r"^[a-z][a-z0-9_-]*$")
ITEM_LINE_RE = re.compile(r"^([0-9]+[a-z]?)\. (\S.*)$")
DEP_ITEM_RE = re.compile(r"^(stale|carried|closed|done):([0-9]+[a-z]?)$")
DEP_SLICE_RE = re.compile(r"^slice:[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")
CITATION_RE = re.compile(r"\b(Carried|Stale|Closed|Done)\s+#?([0-9]+[a-z]?)(?!-[0-9]{2}(?![0-9]))\b")
FENCE_RE = re.compile(r"^ {0,3}(?:(`{3,})([^`\n]*)|(~{3,})([^\n]*))$")
GENERATED_NOTE = (
    "<!-- Generated by `bin/ade-queue build` from docs/queue.d/. Do not edit this file: add or change a fragment under\n"
    "     docs/queue.d/<section>/ (docs/queue.d/README.md), then run `bin/ade-queue build`. CI runs `build --check`. -->"
)
MAX_SLUG = 48
MAX_DIFF_LINES = 40


class QueueError(Exception):
    """One or more problems; `.problems` is the list that is printed."""

    def __init__(self, problems: Sequence[str]):
        super().__init__("; ".join(problems))
        self.problems = list(problems)


class Item:
    def __init__(self, section: str, id_: str, status: str, files: list[str], deps: list[str], body: str, path: str,
                 order: int = 0, shared: list[str] | None = None, kind: str = ""):
        self.section, self.id, self.status, self.order = section, id_, status, order
        self.files, self.shared, self.deps, self.kind = files, list(shared) if shared else [], deps, kind
        self.body, self.path = body, path

    def key(self) -> tuple[int, str]:
        m = re.match(r"^([0-9]+)([a-z]?)$", self.id)
        return (int(m.group(1)), m.group(2)) if m else (0, self.id)

    def render(self) -> str:
        return "%s. %s" % (self.id, self.body)


# ------------------------------------------------------------------------------------------------
# front matter
# ------------------------------------------------------------------------------------------------

def parse_list(text: str) -> list[str]:
    """`[]`, `[a, b]`, `["a", 'b']` -> list of strings. Raises ValueError."""
    t = text.strip()
    if not (t.startswith("[") and t.endswith("]")):
        raise ValueError("a list is written [a, b] or []")
    inner = t[1:-1].strip()
    out: list[str] = []
    i = 0
    while i < len(inner):
        while i < len(inner) and inner[i] in " \t":
            i += 1
        if i >= len(inner):
            break
        c = inner[i]
        if c in "\"'":
            j = inner.find(c, i + 1)
            if j < 0:
                raise ValueError("unterminated quote")
            out.append(inner[i + 1:j])
            i = j + 1
        else:
            j = i
            while j < len(inner) and inner[j] != ",":
                j += 1
            tok = inner[i:j].strip()
            if not tok or any(ch in tok for ch in "[]\"'"):
                raise ValueError("bad list item %r (quote it)" % tok)
            out.append(tok)
            i = j
        while i < len(inner) and inner[i] in " \t":
            i += 1
        if i < len(inner):
            if inner[i] != ",":
                raise ValueError("expected a comma")
            i += 1
            if not inner[i:].strip():
                raise ValueError("trailing comma")
    return out


def format_list(items: Sequence[str]) -> str:
    def one(s: str) -> str:
        return s if re.match(r"^[A-Za-z0-9_./:*@+-]+$", s) else '"%s"' % s.replace('"', "'")
    return "[" + ", ".join(one(s) for s in items) + "]"


def parse_fragment(text: str, where: str) -> tuple[dict[str, str], str]:
    """Split a fragment into (raw key->value, body). Raises QueueError."""
    lines = text.split("\n")
    if not lines or lines[0].rstrip() != "---":
        raise QueueError(["%s: must start with a `---` front matter line" % where])
    try:
        end = next(i for i in range(1, len(lines)) if lines[i].rstrip() == "---")
    except StopIteration:
        raise QueueError(["%s: front matter is not closed by `---`" % where]) from None
    meta: dict[str, str] = {}
    problems: list[str] = []
    for n, line in enumerate(lines[1:end], 2):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^([a-z_]+):\s*(.*?)\s*$", line)
        if not m:
            problems.append("%s:%d: not a `key: value` line" % (where, n))
            continue
        k, v = m.group(1), m.group(2)
        if k not in KEYS:
            problems.append("%s:%d: unknown key %r (one of %s)" % (where, n, k, ", ".join(KEYS)))
        elif k in meta:
            problems.append("%s:%d: duplicate key %r" % (where, n, k))
        else:
            # a trailing ` # comment` on a list line is allowed
            if k in ("files", "deps", "shared") and "]" in v:
                idx = v.rindex("]")
                tail = v[idx + 1:].strip()
                if not tail or tail.startswith("#"):
                    v = v[:idx + 1]
            meta[k] = v
    if problems:
        raise QueueError(problems)
    body = "\n".join(lines[end + 1:]).strip("\n")
    return meta, body


def check_body(body: str, where: str) -> list[str]:
    problems: list[str] = []
    if not body.strip():
        return ["%s: empty body" % where]
    lines = body.split("\n")
    if ITEM_LINE_RE.match(lines[0]):
        problems.append("%s: the body must not start with its own item number (it is added on render)" % where)
    for n, line in enumerate(lines, 1):
        if not line.strip():
            problems.append("%s: body line %d is blank (an item body is one paragraph with no blank lines)" % (where, n))
            continue
        if line.strip() == "---":
            problems.append("%s: body line %d is a `---` line (not allowed in an item body)" % (where, n))
            continue
        if n > 1 and ITEM_LINE_RE.match(line):
            problems.append("%s: body line %d at column 0 looks like another item number" % (where, n))
        elif re.match(r"^#{1,6} ", line):
            problems.append("%s: body line %d at column 0 looks like a heading" % (where, n))
        elif n > 1 and line[0] not in " \t":
            problems.append("%s: body line %d is not indented (continuation lines must start with a space or tab)" % (where, n))
    return problems


# ------------------------------------------------------------------------------------------------
# reading the tree
# ------------------------------------------------------------------------------------------------

def queue_dir(repo: Path) -> Path:
    return repo / "docs" / "queue.d"


def read_text(path: Path) -> str:
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file: %s" % path)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        return fh.read()


def load(repo: Path) -> tuple[str, dict[str, str], dict[str, list[Item]]]:
    """Return (header, section texts, items by section), validated. Raises QueueError with every problem."""
    docs_dir = repo / "docs"
    qd = queue_dir(repo)
    problems: list[str] = []
    if docs_dir.is_symlink():
        raise QueueError(["%s: a symlink (not followed)" % docs_dir])
    if qd.is_symlink():
        raise QueueError(["%s: a symlink (not followed)" % qd])
    if not qd.is_dir():
        raise QueueError(["%s: no such directory" % qd])
    header_path = qd / "_header.md"
    header = ""
    if header_path.is_symlink():
        problems.append("docs/queue.d/_header.md: a symlink (not followed)")
    elif header_path.is_file():
        try:
            header = read_text(header_path).strip("\n")
        except (OSError, UnicodeDecodeError) as e:
            problems.append("docs/queue.d/_header.md: unreadable (%s)" % e)
    else:
        problems.append("docs/queue.d/_header.md: missing")
    symlinked_entries: set[str] = set()
    for entry in sorted(qd.iterdir()):
        if entry.name == "_header.md":
            continue
        if entry.name.startswith(".") and not entry.name.endswith(".md"):
            continue                                   # .DS_Store, editor swap files (a hidden .md is still reported)
        if entry.is_symlink():
            symlinked_entries.add(entry.name)
            problems.append("docs/queue.d/%s: a symlink (not followed; fragments are regular files)" % entry.name)
        elif entry.is_dir():
            if entry.name not in SECTIONS:
                problems.append("docs/queue.d/%s: not a section directory (one of %s)" % (entry.name, ", ".join(SECTIONS)))
        elif entry.name != "README.md":
            problems.append("docs/queue.d/%s: stray file (fragments live in a section directory)" % entry.name)
    texts: dict[str, str] = {}
    items: dict[str, list[Item]] = {}
    for sec in SECTIONS:
        sdir = qd / sec
        items[sec] = []
        if sdir.is_symlink():
            if sec not in symlinked_entries:
                problems.append("docs/queue.d/%s: a symlink (not followed)" % sec)
            continue
        if not sdir.is_dir():
            problems.append("docs/queue.d/%s: missing section directory" % sec)
            continue
        sp = sdir / "_section.md"
        if sp.is_symlink():
            problems.append("docs/queue.d/%s/_section.md: a symlink (not followed)" % sec)
        elif sp.is_file():
            try:
                texts[sec] = read_text(sp).strip("\n")
            except (OSError, UnicodeDecodeError) as e:
                problems.append("docs/queue.d/%s/_section.md: unreadable (%s)" % (sec, e))
                texts[sec] = ""
            first = texts[sec].split("\n", 1)[0]
            if not first.startswith("## ") or not first[3:].lower().startswith(HEADING_PREFIX[sec]):
                problems.append("docs/queue.d/%s/_section.md: first line must be the `## ` heading of section %s" % (sec, sec))
        else:
            problems.append("docs/queue.d/%s/_section.md: missing" % sec)
        seen: dict[str, str] = {}
        for fp in sorted(sdir.iterdir()):
            rel = "docs/queue.d/%s/%s" % (sec, fp.name)
            if fp.name == "_section.md" or (fp.name.startswith(".") and not fp.name.endswith(".md")):
                continue
            if fp.is_symlink() or not fp.is_file() or not fp.name.endswith(".md"):
                problems.append("%s: not a fragment (a regular .md file; symlinks are not followed)" % rel)
                continue
            try:
                text = read_text(fp)
            except (OSError, UnicodeDecodeError) as e:
                problems.append("%s: unreadable (%s)" % (rel, e))
                continue
            try:
                meta, body = parse_fragment(text, rel)
            except QueueError as e:
                problems.extend(e.problems)
                continue
            before = len(problems)
            id_ = meta.get("id", "")
            if not ID_RE.match(id_):
                problems.append("%s: id %r must be digits with an optional lowercase letter" % (rel, id_))
            m = re.match(r"^([0-9]+[a-z]?)-([a-z0-9][a-z0-9-]*)\.md$", fp.name)
            if not m:
                problems.append("%s: file name must be <id>-<slug>.md (slug: lowercase letters, digits, hyphens)" % rel)
            elif m.group(1) != id_:
                problems.append("%s: file name starts with %s but id is %r" % (rel, m.group(1), id_))
            status = meta.get("status", "")
            if status != STATUS_OF[sec]:
                problems.append("%s: status %r must be %r in section %s" % (rel, status, STATUS_OF[sec], sec))
            order = 0
            if "order" in meta:
                if re.match(r"^-?[0-9]+$", meta["order"]):
                    order = int(meta["order"])
                else:
                    problems.append("%s: order %r must be an integer" % (rel, meta["order"]))
            kind = ""
            if "kind" in meta:
                if KIND_RE.match(meta["kind"]):
                    kind = meta["kind"]
                else:
                    problems.append("%s: kind %r must match %s" % (rel, meta["kind"], KIND_RE.pattern))
            lists: dict[str, list[str]] = {"files": [], "shared": [], "deps": []}
            for k in ("files", "shared", "deps"):
                if k in meta:
                    try:
                        lists[k] = parse_list(meta[k])
                    except ValueError as e:
                        problems.append("%s: %s: %s" % (rel, k, e))
            for k in ("files", "shared"):
                for f in lists[k]:
                    if not f or f != f.strip() or f.startswith("/") or ".." in f.split("/"):
                        problems.append("%s: %s entry %r must be repo-relative, with no `..`" % (rel, k, f))
            for d in lists["deps"]:
                if not d or d != d.strip():
                    problems.append("%s: deps entry %r is empty or padded" % (rel, d))
            problems.extend(check_body(body, rel))
            if id_ in seen:
                problems.append("%s: duplicate id %s in section %s (also %s)" % (rel, id_, sec, seen[id_]))
            seen[id_] = fp.name
            if len(problems) == before:
                items[sec].append(
                    Item(sec, id_, status, lists["files"], lists["deps"], body, rel, order, lists["shared"], kind)
                )
    # Only the form of a ref is checked. An item leaves the queue by deleting its fragment (or by a new Done line with a
    # new number), so `carried:121` must stay valid after carried/121-* is gone: the reader treats a ref as blocking
    # while that fragment exists and as satisfied when it does not (docs/parallel-dev.md section VI).
    for sec in SECTIONS:
        for it in items.get(sec, []):
            for d in it.deps:
                if not (DEP_ITEM_RE.match(d) or DEP_SLICE_RE.match(d)):
                    problems.append("%s: deps entry %r must be `<section>:<id>` or `slice:<manifest>/<name>`" % (it.path, d))
    if problems:
        raise QueueError(problems)
    for sec in SECTIONS:
        items[sec].sort(key=Item.key, reverse=(sec == "carried"))
        items[sec].sort(key=lambda it: it.order)   # stable: equal `order` keeps the number order
    return header, texts, items


def render(header: str, texts: dict[str, str], items: dict[str, list[Item]]) -> str:
    parts = [header, GENERATED_NOTE]
    for sec in SECTIONS:
        block = [texts[sec]] + [it.render() for it in items[sec]]
        parts.append("\n\n".join(block))
    return "\n\n".join(parts) + "\n"


# ------------------------------------------------------------------------------------------------
# build / check
# ------------------------------------------------------------------------------------------------

def atomic_write(path: Path, text: str) -> None:
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            raise OSError("%s is a symlink (not followed)" % path)
        mode = st.st_mode & 0o777
    except FileNotFoundError:
        mode = 0o644                               # mkstemp makes 0600; a generated doc is world-readable like its siblings
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, str(path))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def cmd_build(repo: Path, check: bool) -> int:
    try:
        header, texts, items = load(repo)
    except QueueError as e:
        for p in e.problems:
            print("ade-queue: " + p, file=sys.stderr)
        print("ade-queue: %d problem(s); nothing written" % len(e.problems), file=sys.stderr)
        return EXIT_BAD
    want = render(header, texts, items)
    target = repo / "docs" / "queue.md"
    have: str | None = None
    if target.is_symlink():
        print("ade-queue: %s is a symlink; replace it with a regular file (not followed)" % target, file=sys.stderr)
        return EXIT_USAGE
    if target.exists():
        try:
            have = read_text(target)
        except (OSError, UnicodeDecodeError) as e:
            print("ade-queue: cannot read %s: %s" % (target, e), file=sys.stderr)
            return EXIT_USAGE
    if have == want:
        print("ade-queue: docs/queue.md is current (%d items)" % sum(len(v) for v in items.values()))
        return EXIT_OK
    if check:
        diff = list(difflib.unified_diff((have or "").split("\n"), want.split("\n"),
                                         "docs/queue.md (committed)", "docs/queue.md (rendered)", lineterm="", n=0))
        for line in diff[:MAX_DIFF_LINES]:
            print(line[:200], file=sys.stderr)
        if len(diff) > MAX_DIFF_LINES:
            print("... %d more diff lines" % (len(diff) - MAX_DIFF_LINES), file=sys.stderr)
        print("ade-queue: docs/queue.md is stale: run `bin/ade-queue build` and commit it", file=sys.stderr)
        return EXIT_BAD
    atomic_write(target, want)
    print("ade-queue: wrote docs/queue.md (%d items)" % sum(len(v) for v in items.values()))
    return EXIT_OK


def check_doc_citations(repo: Path, items: dict[str, list[Item]]) -> list[str]:
    """Scan regular `*.md` files directly under `docs/` (excluding generated `docs/queue.md`) for explicit queue
    citations (`Carried`, `Stale`, `Closed`, `Done` + number) that moved sections or are missing. Never follows
    symlinked `docs/` or symlinked files, skips CommonMark fenced code blocks, and ignores ISO dates/timestamps like
    `Done 2026-11` or `Done 2026-11-06T12:00:00Z`."""
    docs_dir = repo / "docs"
    try:
        if not stat.S_ISDIR(docs_dir.lstat().st_mode):
            return []
        entries = sorted(docs_dir.iterdir())
    except OSError:
        return []
    by_sec = {sec: {it.id for it in items.get(sec, ())} for sec in SECTIONS}
    warnings: list[str] = []
    for fp in entries:
        if not fp.name.endswith(".md") or fp.name == "queue.md":
            continue
        try:
            if not stat.S_ISREG(fp.lstat().st_mode):
                continue
            text = read_text(fp)
        except (OSError, UnicodeDecodeError):
            continue
        fence: str | None = None
        for line_no, line in enumerate(text.split("\n"), 1):
            fm = FENCE_RE.match(line)
            if fm:
                marker = fm.group(1) or fm.group(3)
                rest = fm.group(2) if fm.group(1) is not None else fm.group(4)
                if fence is None:
                    fence = marker
                elif marker[0] == fence[0] and len(marker) >= len(fence) and not rest.strip(" \t"):
                    fence = None
                continue
            if fence is not None:
                continue
            for m in CITATION_RE.finditer(line):
                sec_word, id_ = m.group(1), m.group(2)
                sec = sec_word.lower()
                if id_ in by_sec[sec]:
                    continue
                others = [s for s in SECTIONS if s != sec and id_ in by_sec[s]]
                if others:
                    warnings.append(
                        "docs/%s:%d: cites %s %s (not in %s; found in %s)"
                        % (fp.name, line_no, sec_word, id_, sec, ", ".join(others))
                    )
                else:
                    warnings.append(
                        "docs/%s:%d: cites %s %s (not found in docs/queue.d/)"
                        % (fp.name, line_no, sec_word, id_)
                    )
    return sorted(warnings)


def cmd_validate(repo: Path, check_citations: bool = False, strict_citations: bool = False) -> int:
    try:
        _, _, items = load(repo)
    except QueueError as e:
        for p in e.problems:
            print("ade-queue: " + p, file=sys.stderr)
        print("ade-queue: %d problem(s)" % len(e.problems), file=sys.stderr)
        return EXIT_BAD
    print("ade-queue: %d fragments valid" % sum(len(v) for v in items.values()))
    if check_citations or strict_citations:
        warnings = check_doc_citations(repo, items)
        for w in warnings:
            print("ade-queue: " + w, file=sys.stderr)
        if warnings:
            print("ade-queue: %d unresolved citation(s)" % len(warnings), file=sys.stderr)
            if strict_citations:
                return EXIT_BAD
    return EXIT_OK


# ------------------------------------------------------------------------------------------------
# split (one-off migration) and new
# ------------------------------------------------------------------------------------------------

def slugify(body: str) -> str:
    m = re.match(r"^\*\*(.+?)\*\*", body)
    text = m.group(1) if m else body.split("\n", 1)[0]
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    s = s[:MAX_SLUG].strip("-")
    return s or "item"


def section_of_heading(heading: str) -> str | None:
    low = heading[3:].strip().lower()
    for sec in SECTIONS:
        if low.startswith(HEADING_PREFIX[sec]):
            return sec
    return None


def parse_queue_md(text: str, suffix_dups: bool = False, notes: list[str] | None = None
                   ) -> tuple[str, dict[str, str], dict[str, list[tuple[str, str]]]]:
    """Split a queue.md-format text into (header, section texts, {section: [(id, body)]}). Raises QueueError.
    `suffix_dups`: a number that repeats inside one section (the old file had two Carried 65) keeps its first item and
    gives each later one the next letter suffix (`65a`), noted in `notes`; without it a repeat is an error."""
    lines = text.split("\n")
    problems: list[str] = []
    first = next((i for i, l in enumerate(lines) if l.startswith("## ")), None)
    if first is None:
        raise QueueError(["no `## ` section heading found"])
    header = "\n".join(lines[:first]).strip("\n")
    texts: dict[str, str] = {}
    items: dict[str, list[tuple[str, str]]] = {s: [] for s in SECTIONS}
    sec: str | None = None
    pre: list[str] = []
    cur: list[str] | None = None
    cur_id = ""
    pending_blank = 0

    def close() -> None:
        nonlocal cur
        if cur is not None and sec is not None:
            id_ = cur_id
            if suffix_dups and any(i == id_ for i, _ in items[sec]) and id_[-1].isdigit():
                new_id = id_ + "a"
                if notes is not None:
                    notes.append("section %s: second item %s renumbered %s" % (sec, id_, new_id))
                id_ = new_id
            items[sec].append((id_, "\n".join(cur).rstrip()))
        cur = None

    for n, line in enumerate(lines[first:], first + 1):
        if line.startswith("## "):
            close()
            if sec is not None:
                texts[sec] = "\n".join(pre).strip("\n")
            sec = section_of_heading(line)
            if sec is None:
                problems.append("line %d: unknown section heading %r" % (n, line[:60]))
            elif sec in texts:
                problems.append("line %d: section %s appears twice" % (n, sec))
            pre = [line]
            pending_blank = 0
            continue
        m = ITEM_LINE_RE.match(line)
        if m:
            close()
            cur_id = m.group(1)
            cur = [m.group(2)]
            pending_blank = 0
            continue
        if cur is not None:
            if not line.strip():
                pending_blank += 1
                continue
            if line[0] in " \t":
                cur.extend([""] * pending_blank)
                cur.append(line)
                pending_blank = 0
                continue
            close()
        if line.strip():
            if cur is None and any(items[sec or "carried"]):
                problems.append("line %d: text between items that is not an item: %r" % (n, line[:60]))
            pre.append(line)
        else:
            pre.append(line)
        pending_blank = 0
    close()
    if sec is not None:
        texts[sec] = "\n".join(pre).strip("\n")
    for s in SECTIONS:
        if s not in texts:
            problems.append("section %s is missing" % s)
        ids = [i for i, _ in items[s]]
        for dup in sorted({i for i in ids if ids.count(i) > 1}):
            problems.append("section %s: item %s appears more than once" % (s, dup))
    if problems:
        raise QueueError(problems)
    return header, texts, items


def natural_key(id_: str) -> tuple[int, str]:
    m = re.match(r"^([0-9]+)([a-z]?)$", id_)
    return (int(m.group(1)), m.group(2)) if m else (0, id_)


def assign_orders(sec: str, ids: Sequence[str]) -> dict[str, int]:
    """`order` values that make the natural sort reproduce `ids`: the longest contiguous run already in natural order
    keeps 0 (omitted), the items before it get -n..-1 and those after it 1..m, by position."""
    rev = sec == "carried"

    def ok(a: str, b: str) -> bool:
        return (natural_key(a) > natural_key(b)) if rev else (natural_key(a) < natural_key(b))

    best = (0, 0)
    start = 0
    for i in range(1, len(ids) + 1):
        if i == len(ids) or not ok(ids[i - 1], ids[i]):
            if i - start > best[1] - best[0]:
                best = (start, i)
            start = i
    out: dict[str, int] = {}
    lo, hi = best
    for n, i in enumerate(range(0, lo)):
        out[ids[i]] = n - lo
    for n, i in enumerate(range(hi, len(ids)), 1):
        out[ids[i]] = n
    return out


def write_fragment(path: Path, sec: str, id_: str, body: str, order: int = 0) -> None:
    extra = "order: %d\n" % order if order else ""
    text = "---\nid: %s\nstatus: %s\n%s---\n%s\n" % (id_, STATUS_OF[sec], extra, body)
    atomic_write(path, text)


def cmd_split(repo: Path, source: str | None, suffix_dups: bool = False) -> int:
    docs_dir = repo / "docs"
    src = Path(source) if source else docs_dir / "queue.md"
    qd = queue_dir(repo)
    if docs_dir.is_symlink():
        print("ade-queue: %s is a symlink (not followed)" % docs_dir, file=sys.stderr)
        return EXIT_USAGE
    if qd.is_symlink():
        print("ade-queue: %s is a symlink (not followed)" % qd, file=sys.stderr)
        return EXIT_USAGE
    if src.is_symlink():
        print("ade-queue: %s is a symlink; replace it with a regular file (not followed)" % src, file=sys.stderr)
        return EXIT_USAGE
    if qd.exists() and not qd.is_dir():
        print("ade-queue: %s is not a directory" % qd, file=sys.stderr)
        return EXIT_USAGE
    if qd.is_dir() and any(p.name not in ("README.md",) for p in qd.iterdir()):
        print("ade-queue: %s already holds fragments; split is a one-off migration" % qd, file=sys.stderr)
        return EXIT_BAD
    try:
        notes: list[str] = []
        header, texts, items = parse_queue_md(read_text(src), suffix_dups, notes)
    except (OSError, UnicodeDecodeError) as e:
        print("ade-queue: cannot read %s: %s" % (src, e), file=sys.stderr)
        return EXIT_USAGE
    except QueueError as e:
        for p in e.problems:
            print("ade-queue: " + p, file=sys.stderr)
        return EXIT_BAD
    body_problems: list[str] = []
    for sec in SECTIONS:
        for id_, body in items[sec]:
            body_problems.extend(check_body(body, "%s item %s" % (sec, id_)))
    if body_problems:
        for p in body_problems:
            print("ade-queue: " + p, file=sys.stderr)
        return EXIT_BAD
    qd.mkdir(parents=True, exist_ok=True)
    atomic_write(qd / "_header.md", header + "\n")
    count = 0
    for sec in SECTIONS:
        sdir = qd / sec
        sdir.mkdir(exist_ok=True)
        atomic_write(sdir / "_section.md", texts[sec] + "\n")
        orders = assign_orders(sec, [i for i, _ in items[sec]])
        for id_, body in items[sec]:
            write_fragment(sdir / ("%s-%s.md" % (id_, slugify(body))), sec, id_, body, orders.get(id_, 0))
            count += 1
    for note in notes:
        print("ade-queue: note: " + note)
    print("ade-queue: split %s into %d fragments under %s" % (src, count, qd))
    return EXIT_OK


def default_branch_ids(repo: Path, sec: str) -> list[str]:
    """Item ids of `sec` on the already-fetched default branch (no network); [] when git cannot say."""
    try:
        ref = subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "--quiet", "refs/remotes/origin/HEAD"],
                             capture_output=True, text=True, timeout=20, check=False)
        if ref.returncode != 0:
            return []
        out = subprocess.run(["git", "-C", str(repo), "ls-tree", "--name-only", "refs/remotes/origin/HEAD",
                              "docs/queue.d/%s/" % sec], capture_output=True, text=True, timeout=20, check=False)
        if out.returncode != 0:
            return []
        ids = []
        for name in out.stdout.split("\n"):
            m = re.match(r"^([0-9]+[a-z]?)-", name.rsplit("/", 1)[-1])
            if m:
                ids.append(m.group(1))
        return ids
    except (OSError, subprocess.SubprocessError):
        return []


def history_ids(repo: Path, sec: str) -> list[str]:
    """Item ids that `docs/queue.d/<sec>/` ever held in the checked-out history (no network); [] when git cannot say.
    A number freed by deleting its fragment is never handed out again, so a dependency on it does not re-block."""
    try:
        out = subprocess.run(["git", "-C", str(repo), "log", "--format=", "--name-only", "--", "docs/queue.d/%s/" % sec],
                             capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    if out.returncode != 0:
        return []
    ids = []
    for name in out.stdout.split("\n"):
        m = re.match(r"^([0-9]+[a-z]?)-", name.rsplit("/", 1)[-1])
        if m:
            ids.append(m.group(1))
    return ids


def cmd_new(repo: Path, text: str, slug: str | None, sec: str) -> int:
    if sec not in SECTIONS:
        print("ade-queue: --section must be one of %s" % ", ".join(SECTIONS), file=sys.stderr)
        return EXIT_USAGE
    body = text.strip("\n")
    problems = check_body(body, "--text")
    if problems:
        for p in problems:
            print("ade-queue: " + p, file=sys.stderr)
        return EXIT_BAD
    try:
        _, _, items = load(repo)
    except QueueError as e:
        for p in e.problems:
            print("ade-queue: " + p, file=sys.stderr)
        print("ade-queue: fix the fragments before adding one", file=sys.stderr)
        return EXIT_BAD
    nums = [it.key()[0] for it in items[sec]] + [natural_key(i)[0] for i in default_branch_ids(repo, sec) + history_ids(repo, sec)]
    next_id = str(max(nums) + 1 if nums else 1)
    slug = slug or slugify(body)
    if not SLUG_RE.match(slug) or len(slug) > 80:
        print("ade-queue: --slug must be lowercase letters, digits and hyphens", file=sys.stderr)
        return EXIT_USAGE
    target = repo / "docs" / "queue.md"
    if target.is_symlink():
        print("ade-queue: %s is a symlink; replace it with a regular file (not followed)" % target, file=sys.stderr)
        return EXIT_USAGE
    path = queue_dir(repo) / sec / ("%s-%s.md" % (next_id, slug))
    if path.exists() or path.is_symlink():
        print("ade-queue: %s exists" % path, file=sys.stderr)
        return EXIT_BAD
    write_fragment(path, sec, next_id, body)
    print("ade-queue: created %s" % path.relative_to(repo))
    return cmd_build(repo, False)


def default_repo() -> str | None:
    """The repository of the current directory (so a worktree's own copy is edited, never the shared checkout the script
    was launched from); None when the current directory is in no git repository."""
    try:
        r = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, timeout=30, check=False)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ade-queue", description="docs/queue.md rendered from docs/queue.d/ fragments")
    ap.add_argument("--repo", default=default_repo(), help="repository root (default: the git repository of the current directory; the read-only commands (validate, build --check) fall back to this script's checkout, the writing ones refuse)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="write docs/queue.md from the fragments")
    b.add_argument("--check", action="store_true", help="write nothing; exit 1 when docs/queue.md is stale")
    v = sub.add_parser("validate", help="check the fragments alone")
    v.add_argument("--check-citations", action="store_true",
                   help="warn on stderr about queue citations in docs/*.md that do not resolve")
    v.add_argument("--strict-citations", action="store_true",
                   help="exit 1 if unresolved or moved citations are found (implies --check-citations)")
    s = sub.add_parser("split", help="one-off: split a queue.md-format file into fragments")
    s.add_argument("--from", dest="source", default=None, help="file to split (default docs/queue.md)")
    s.add_argument("--suffix-duplicates", action="store_true",
                   help="a number repeated inside one section keeps its first item; later ones get a letter (65 -> 65a)")
    n = sub.add_parser("new", help="add the next item as a fragment and rebuild")
    n.add_argument("--text", required=True, help="the item's text, starting with its **title**")
    n.add_argument("--slug", default=None)
    n.add_argument("--section", default="carried")
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return EXIT_USAGE if e.code not in (0, None) else EXIT_OK
    if a.repo is None:
        if a.cmd in ("split", "new") or (a.cmd == "build" and not a.check):
            print("ade-queue: the current directory is in no git repository; give --repo (a writing command never falls back "
                  "to the checkout this script lives in)", file=sys.stderr)
            return EXIT_USAGE
        a.repo = str(Path(__file__).resolve().parent.parent)
    repo = Path(a.repo).resolve()
    if not repo.is_dir():
        print("ade-queue: --repo %s is not a directory" % a.repo, file=sys.stderr)
        return EXIT_USAGE
    if a.cmd == "build":
        return cmd_build(repo, a.check)
    if a.cmd == "validate":
        return cmd_validate(repo, a.check_citations, a.strict_citations)
    if a.cmd == "split":
        return cmd_split(repo, a.source, a.suffix_duplicates)
    return cmd_new(repo, a.text, a.slug, a.section)


if __name__ == "__main__":
    sys.exit(main())
