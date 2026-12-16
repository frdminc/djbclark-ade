# memory-eval: read-only, zero-token health check for Markdown memory stores (2026-12-14)

`bin/ade-memory-eval` (wrapper, `python3 -I`, `sys.dont_write_bytecode = True`) + `bin/ade_memory_eval.py` (stdlib-only module). Evaluates Markdown memory stores without model calls, network access, or disk writes, and **never prints note text or raw dates** (only scrubbed paths, 1-based line numbers, counts, sizes, ratios, and ages in days).

Prior art: `gizmax/Sandcastle` `memory eval` pattern (inspiration only, clean-room implementation).

```
ade-memory-eval [PATH_OR_GLOB ...] [--home DIR] [--json]
                [--max-age-days 90] [--window-days 90] [--char-limit N]
```

| Flag | Meaning |
|---|---|
| `PATH_OR_GLOB ...` | Explicit file, directory, or Markdown glob pattern(s); omit to discover default stores under `--home` |
| `--home DIR` | Home directory for default store and config discovery (default `~`) |
| `--json` | Emit machine-readable JSON (`version`, `exit`, `config`, `summary`, `stores`, `errors`) |
| `--max-age-days N` | Dated entries older than `N` days count as stale (default `90`) |
| `--window-days N` | Offline Git history window in days (`0` = all history; default `90`) |
| `--char-limit N` | Optional per-file character cap override |

Exit codes: **0** healthy; **1** warnings found; **2** usage or config syntax error (fixed diagnostic, never echoing raw untrusted arguments); **3** missing/unreadable path or file (partial report preserved).

## I. Discovery & root trust rules

All file reads open paths root-relatively (`dir_fd` + `O_NOFOLLOW`), verify `S_ISREG` on the opened descriptor, and read at most `limit + 1` bytes (`4 MiB` notes, `256 KiB` configs). One bounded walker handles directories and Markdown globs and never follows directory or file symlinks beneath a selected root.

When no positional paths/globs are given, stores are discovered under `--home` by walking every intermediate component with `O_NOFOLLOW` (unconfigured ancestor or leaf symlinks are never followed):

1. **Hermes memories** (`<home>/.hermes/memories/` top-level `*.md`, no symlink components): reads plain block-mapping `memory.memory_char_limit` and `memory.user_char_limit` from `<home>/.hermes/config.yaml` (or `.yml`); unsupported YAML syntax (flow mappings, merge keys `<<:`, quoted keys, sequences, non-positive or >9-digit scalars) fails closed with exit `2`. Falls back to `5000` chars only when no config file or limit key is present.
2. **Basic Memory projects** (`<home>/.basic-memory/config.json`, no symlink components to the config): explicitly configured external roots (`projects.<name>.path`); malformed/deep JSON or control characters in paths exit `2`.
3. **Claude project memory dirs** (`<home>/.claude/projects/*/memory`, no symlink components): real non-symlink directories only; symlinks anywhere along `.claude/projects/*/memory` are not followed (configured external roots such as Basic Memory `main` are already scanned directly above).

For non-Hermes `MEMORY.md` files, the default cap is `200` lines unless `--char-limit` is passed.

## II. Metrics & warnings

1. **Staleness & undated ("immortal") share:** parses standalone `§` Hermes entries (inline `§C9` does not split), YAML frontmatter notes (preferring recognized frontmatter date keys `date`/`updated`/`verified`/`created` over arbitrary body dates), or flat bullets / `##`/`###` sections / prose, ignoring fenced code blocks and future dates (`> today + 1d`). Emits `stale_entries_high` (`>= 25%`) and `undated_immortal_high` (`>= 50%`), reporting only `path`, `line`, and `age_days`.
2. **Forgetting health:** runs strictly read-only offline Git (`rev-parse`, `symbolic-ref`, `config`, `ls-tree`, `log`). For all stores, inherited `GIT_*` variables are stripped and `GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, `GIT_NO_LAZY_FETCH=1`, `GIT_NO_REPLACE_OBJECTS=1`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_SYSTEM=/dev/null`, `GIT_CONFIG_GLOBAL=/dev/null`, `XDG_CONFIG_HOME=/dev/null`, `GIT_ATTR_NOSYSTEM=1`, `GIT_LITERAL_PATHSPECS=1`, `GIT_PAGER=cat`, `GIT_ADVICE=0`, and `LC_ALL=C` are set alongside hardened flags (`--no-pager`, `--no-optional-locks`, `--no-replace-objects`, `-c core.hooksPath=/dev/null`, `-c core.fsmonitor=false`, `-c core.useBuiltinFSMonitor=false`, `-c core.attributesFile=/dev/null`, `-c core.commitGraph=false`, `-c core.quotePath=false`, `-c diff.external=`, `-c log.showSignature=false`, `-c log.mailmap=false`, `-c mailmap.file=`, `-c mailmap.blob=`, and `--no-mailmap --no-notes --no-show-signature --no-ext-diff --no-textconv` on `git log`).
   - **Default home-anchored stores:** walk from the verified `--home` anchor component by component via `dir_fd` + `O_NOFOLLOW` to locate the deepest `.git` directory strictly below `--home`. Reject gitfiles, symlinks, `commondir`, `config.worktree`, `reftable/` (and `extensions.refStorage != files`), `objects/info/alternates` (`http-alternates`), loose or packed `refs/replace/`, promisor/partial clones (`extensions.partialclone`, `remote.*.promisor`, `objects/pack/*.promisor`), `[include]`/`[includeIf]`, `core.worktree`, `core.splitindex`, and unsafe/unknown `extensions.*` (allowing only validated `objectformat` in `sha1`/`sha256`, `refstorage = files`, `preciousobjects`, `relativeworktrees`, `noop`, `noop-v1`). Bounded fd-read `.git/config` bytes are parsed via isolated `git config --no-includes --file - --null --list` (with `cwd=/`, never touching the repo) before validating keys in Python. Copy only allow-listed regular metadata files (`HEAD`, optional `packed-refs`, optional `shallow` validated as hex OID lines matching the repo's hash length, `refs/`, `objects/[0-9a-f]{2}/`, and `objects/pack/*.{pack,idx,rev,bitmap,mtimes}`) via plain byte copies into a private `0700` temp directory bounded to **64 MiB** and **10,000 visited entries** (counting files, directories, and skipped entries as visited before sorting), write a synthesized minimal bare `config`, and run every Git command (`--bare`) exclusively against that snapshot so the source repository is never touched or re-resolved. Ordinary hard links (such as shared object inodes from local clones) are accepted without an inode-ownership check because the snapshot copies plain bytes and never writes to the source repository. Any rejection, race, or malformed reply returns `method: "unavailable"` (`reason`: `anchor_unavailable`, `partial_clone`, `git_snapshot_limit`, `git_discovery_failed`, or `git_objects_unavailable`).
   - **Explicit stores & classification:** definite non-Git absence (no `.git` below `--home`, explicit exit `128` `"not a git repository"` with no `.git` marker in `root` or its same-filesystem parents, a verified unborn symbolic branch `refs/heads/*` whose ref does not yet exist, or untracked/gitignored subdirs) reports snapshot statistics (`method: "snapshot", status: "unknown"`, `old_mtime_files`, `fresh_mtime_files`, `median_bytes`) without fabricating a trend or append-only warning. Missing commit objects, incomplete repos with a `.git` marker (e.g. missing `.git/HEAD`), failed/timed-out discovery, or malformed discovery output (anything other than the exact two expected fields) always report `method: "unavailable"` (`git_discovery_failed` or `git_objects_unavailable`), never `snapshot`.
   - Markdown globs scope the Git query to the literal glob root and match historical paths (including both sides of renames, pruning hidden path components identically to the live walker) against the compiled glob matcher so deleted files are counted; malformed glob bracket ranges exit `2` with a fixed diagnostic. Partial/promisor clones report `method: "unavailable", reason: "partial_clone"` without fetching or writing objects. Content-preserving renames are counted as `files_moved` rather than deletions; `append_only` fires when `>= 2` commits add lines with `0` lines and `0` files deleted.
3. **Churn & size-cap pressure:** flags `high_churn` (`>= 5` Git revisions in window), `cap_pressure` (`>= 80%` exact), and `cap_exceeded` (`>= 100%` exact), deciding severity on exact counts and rounding ratios for display only.

## III. Tests

`tests/test_ade_memory_eval.py` (`~/.local/bin/bgrun ./bin/pytest -q tests/test_ade_memory_eval.py`) covers bounded fd-walked Git snapshots (rejection of `commondir`, gitfiles, `reftable/`, alternates, includes, `refs/replace/`, unsafe extensions, and intra-`.git` symlinks; immunity to post-snapshot swaps; shallow clones and bad `.git/shallow` rejection; 64 MiB / 10,000-entry limits including empty ref dirs and skipped pack entries; SHA-256 and ancestor repos; zero writes and unchanged mtimes), `gpg.program` and `~/.gitconfig` isolation, P2 failure vs non-Git snapshot classification (including missing commit objects, missing `.git/HEAD`, unborn branches, and malformed discovery), promisor-clone zero-write verification, symlink isolation, privacy (no note text, raw dates, or raw CLI echoes), strict config rejection, frontmatter date precedence, Git renames, traversal errors, and read-only wrapper execution.
