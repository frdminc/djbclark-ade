# memory-eval: read-only, zero-token health check for Markdown memory stores (2026-12-14)

`bin/ade-memory-eval` (wrapper, `python3 -I`, `sys.dont_write_bytecode = True`) + `bin/ade_memory_eval.py` (stdlib-only module). Evaluates Markdown memory stores without model calls, network access, or disk writes, and **never prints memory contents** (only scrubbed paths, 1-based line numbers, ISO dates, counts, sizes, and hand-recomputable ratios).

Prior art: `gizmax/Sandcastle` `memory eval` pattern (inspiration only, clean-room implementation).

```
ade-memory-eval [PATH_OR_GLOB ...] [--home DIR] [--json]
                [--max-age-days 90] [--window-days 90]
                [--stale-warn-ratio 0.25] [--undated-warn-ratio 0.50]
                [--churn-revisions 5] [--cap-warn-ratio 0.80]
                [--char-limit N] [--line-limit N] [--byte-limit N]
```

| Flag | Meaning |
|---|---|
| `PATH_OR_GLOB ...` | Explicit file, directory, or glob pattern(s) to evaluate; omit to discover default stores under `--home` |
| `--home DIR` | Home directory for default store and config discovery (default `~`; tests pass an isolated fixture home) |
| `--json` | Emit versioned machine-readable JSON (`version`, `generated_at`, `exit`, `config`, `summary`, `stores`, `errors`) |
| `--max-age-days N` | Dated entries older than `N` days count as stale (default `90`) |
| `--window-days N` | Git history window in days for forgetting health and churn (`0` = all history; default `90`) |
| `--stale-warn-ratio R` | Warn (`stale_entries_high`) when `stale_entries / total_entries >= R` (default `0.25`) |
| `--undated-warn-ratio R` | Warn (`undated_immortal_high`) when `undated_entries / total_entries >= R` (default `0.50`) |
| `--churn-revisions N` | Warn (`high_churn`) when a `.md` file has `>= N` git revisions in the window (`0` disables; default `5`) |
| `--cap-warn-ratio R` | Warn (`cap_pressure`) when a capped file reaches `>= R` of its cap; `>= 1.0` emits `cap_exceeded` (default `0.80`) |
| `--char-limit N` / `--line-limit N` / `--byte-limit N` | Override per-file size cap across all evaluated files |

Exit codes: **0** healthy (no warnings, no errors); **1** one or more warnings found; **2** usage / invalid argument error; **3** missing/unreadable input path, config, or file (partial report still printed).

## I. Default store discovery

When no positional paths/globs are passed, `ade-memory-eval` discovers stores strictly from documented local paths and configs under `--home`, deduplicating symlinked roots by `os.path.realpath` and skipping empty stores (`skipped_empty_stores` in the summary):

1. **Hermes memories** (`<home>/.hermes/memories/` top-level `*.md`, e.g. `MEMORY.md`, `USER.md`): reads `memory.memory_char_limit` and `memory.user_char_limit` from `<home>/.hermes/config.yaml` (or `.yml`) using a non-secret key parser (falls back to `5000` chars when no config file is present).
2. **Basic Memory projects** (`<home>/.basic-memory/config.json`): reads only the `projects` mapping (`projects.<name>.path`), ignoring all credential and endpoint fields.
3. **Claude Code project memory dirs** (`<home>/.claude/projects/*/memory`): deduplicated against Basic Memory roots (for example, `~/.claude/projects/-Users-djbclark/memory` symlinks to `~/ops/site-private-djbclark/memory`).

For non-Hermes `MEMORY.md` files (Claude auto-memory / Basic Memory index), the default cap check is `200` lines unless overridden by `--char-limit` / `--line-limit` / `--byte-limit`.

## II. Metrics & warnings

1. **Staleness & undated ("immortal") facts:**
   - Parses entries without retaining text: standalone `§` delimiter lines (Hermes format; inline prose like `§C9` does not split), YAML frontmatter notes (1 entry per note), else top-level bullets, `##`/`###` sections, or 1 prose entry.
   - Extracts valid non-future ISO dates (`YYYY-MM-DD`, ignoring fenced code blocks and dates beyond `today + 1d` so future target dates do not mask staleness).
   - Emits `stale_entries / total_entries`, `stale_entries / dated_entries`, `undated_entries / total_entries`, and bounded sample locations (`path`, `line`, `date`, `age_days`).
2. **Forgetting health (append-only detection):**
   - **Git-backed stores:** runs read-only `git log` (`-c core.fsmonitor= -c core.fsmonitorHook= -c core.hooksPath=`, stripped `GIT_*` location env, `GIT_TERMINAL_PROMPT=0`) scoped to the store path. Untracked/gitignored directories inside an enclosing git repository (zero tracked `.md` files and zero matching git history) automatically fall back to `mtime_size_trend`. Computes `forgetting_ratio = lines_deleted / (lines_added + lines_deleted)` plus file additions/deletions. Flags `append_only` when `commits_in_window >= 2`, `lines_added > 0`, `lines_deleted == 0`, and `files_deleted == 0`.
   - **Non-git stores (`mtime_size_trend` fallback):** inspects file mtime span and sizes; flags `append_only_suspected` when `>= 5` files span `>= 30d` with `>= 50%` untouched past `--max-age-days` alongside recent (`<= 30d`) modifications.
3. **Churn and size-cap pressure:**
   - **Churn:** counts git revisions and added/deleted lines per `.md` file in `--window-days` (flags `high_churn` at `>= --churn-revisions`); non-git stores report files modified within 7d and 30d.
   - **Size-cap pressure:** compares each capped file against its configured char/line/byte limit (`cap_pressure` at `>= 80%`, `cap_exceeded` at `>= 100%`).

## III. Hygiene & tests

- Non-regular files (FIFOs, devices) and files over `4 MiB` are never opened (`exit 3`, partial report preserved). Directory symlinks are never traversed during recursive walks.
- All emitted paths, store names, and config sources pass through control-character and token-shape scrubbing.
- Tests live in `tests/test_ade_memory_eval.py` (`~/.local/bin/bgrun ./bin/pytest -q tests/test_ade_memory_eval.py`), using isolated git and non-git fixture stores under `tmp_path`.
