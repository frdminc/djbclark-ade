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
2. **Forgetting health:** runs strictly read-only offline Git (`rev-parse`, `config`, `ls-files`, `log` with `--no-optional-locks`, `GIT_NO_LAZY_FETCH=1`, `GIT_OPTIONAL_LOCKS=0`, `GIT_LITERAL_PATHSPECS=1`, `--no-ext-diff`, `--no-textconv`, `-M`). Default home-anchored stores launch Git directly from the verified open directory descriptor (`fchdir`) with `GIT_CEILING_DIRECTORIES` pinned to the verified home anchor and fail closed to `method: "unavailable"` if the store or its repository leaves the verified chain. Markdown globs scope the Git query to the literal glob root and match historical paths (including both sides of renames, pruning hidden path components identically to the live walker) against the compiled glob matcher so deleted files are counted; malformed glob bracket ranges exit `2` with a fixed diagnostic. Partial/promisor clones skip Git metrics (`method: "unavailable", reason: "partial_clone"`) without fetching or writing objects. Content-preserving renames are counted as `files_moved` rather than deletions; `append_only` fires when `>= 2` commits add lines with `0` lines and `0` files deleted. Non-Git stores (and untracked/gitignored subdirs inside enclosing repos) report snapshot statistics (`method: "snapshot", status: "unknown"`, `old_mtime_files`, `fresh_mtime_files`, `median_bytes`) without fabricating a trend or append-only warning.
3. **Churn & size-cap pressure:** flags `high_churn` (`>= 5` Git revisions in window), `cap_pressure` (`>= 80%` exact), and `cap_exceeded` (`>= 100%` exact), deciding severity on exact counts and rounding ratios for display only.

## III. Tests

`tests/test_ade_memory_eval.py` (`~/.local/bin/bgrun ./bin/pytest -q tests/test_ade_memory_eval.py`) covers promisor-clone zero-write verification, symlink isolation, privacy (no note text, raw dates, or raw CLI echoes), strict config rejection, frontmatter date precedence, Git renames, snapshot fallback, traversal errors, and read-only wrapper execution.
