# Codex instruction byte budget (`project_doc_max_bytes`, 2026-12-18)

`bin/ade-codex-doc-budget` (wrapper) + `bin/ade_codex_doc_budget.py` (module). Operator, 2026-12-18, after Codex printed
"Combined user instructions use 36852 bytes, above the 32768-byte `project_doc_max_bytes` setting": fix it with headroom and
"we should be automatically detecting and fixing that when it happens". That second sentence is the operator's yes (AGENTS.md
order 11) for a tool that edits the live `~/.codex/config.toml` key `project_doc_max_bytes`, raise-only, and nothing else in that file.

## What Codex counts (read from source, tag `rust-v0.179.0`, same on `main` 2026-12-18)

Sources in `openai/codex` (`codex-rs/`), line numbers at `rust-v0.179.0`:

1. **Global instructions** are not part of the budget. `$CODEX_HOME/AGENTS.override.md`, else `$CODEX_HOME/AGENTS.md` (the first non-blank one, text trimmed), is read whole by
   [`codex-home/src/instructions/mod.rs:43-73`](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/codex-home/src/instructions/mod.rs#L43-L73).
   `CODEX_HOME` defaults to `~/.codex`.
2. **Project instructions** are the only thing `project_doc_max_bytes` truncates. For the working directory Codex finds the project root (nearest ancestor holding a
   `project_root_markers` entry, default `[".git"]`, [`config/src/project_root_markers.rs:5`](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/config/src/project_root_markers.rs#L5)),
   then takes one file per directory from the root down to the cwd: `AGENTS.override.md`, else `AGENTS.md`, else each `project_doc_fallback_filenames` entry
   ([`core/src/agents_md.rs:391-415`](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core/src/agents_md.rs#L391-L415)).
   Files are read in order against a shared `remaining` budget; a file bigger than what is left is **truncated** (`data.truncate(remaining)`) and a later file is **skipped**
   ([`agents_md.rs:167-210`](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core/src/agents_md.rs#L167-L210)).
   Bytes are the file's byte length (UTF-8 decoded lossily); blank files are skipped. `project_doc_max_bytes = 0` turns project docs off, and an `untrusted` project loads none
   ([`agents_md.rs:74-78`](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core/src/agents_md.rs#L74-L78)).
3. **The warning** compares the *combined* text (user + thread + project, with separators) against the same number and only warns; nothing is truncated by it
   ([`core/src/agents_md_manager.rs:138-148`](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core/src/agents_md_manager.rs#L138-L148)):
   ``Combined user instructions use {bytes} bytes, above the {budget}-byte `project_doc_max_bytes` setting. The total includes global and thread instructions.`` Source at 0.179.0 appends
   ` The limit applies only to project files.` (the operator's copy did not show it). Thread instructions come from the host (a ceiling of 10,000 estimated tokens, `agents_md_manager.rs:203`); a plain
   `codex` TUI has none. The combined text joins entries with `\n\n`, and puts `\n\n--- project-doc ---\n\n` before the first project entry (`agents_md.rs:55`, `legacy_text` at `:496`).
4. **Truncation warnings** are separate strings: ``Loaded only {n} of {size} bytes from `<file>` ... under the {limit}-byte project instruction budget`` and
   `... because the {limit}-byte budget was exhausted` (`agents_md.rs:82-87,169-173,186-190`).
5. **Default and profiles.** The default is `32 * 1024` ([`config/src/config_toml.rs:76`](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/config/src/config_toml.rs#L76)); the key is read from the top level of
   `config.toml` only (no profile override was found), so this tool reads and edits only the top-level key.

So on this machine: a 13 KB global doc plus `djbclark-ade/AGENTS.md` (60 KB) is ~73.5 KB combined. At 32768 Codex *truncated the repo doc* at 32 KB (real loss) as well as warning;
at 65536 (the old template value, never applied on Linux hosts) the warning would still fire. The warning alone is cosmetic, the truncation is not, and both vanish below the target.

## Target rule

`target = max(262144, next power of two >= 2 x the largest combined text)`, capped at 1 MiB (`1048576`). "Largest combined" is the maximum over every project row (global bytes +
the project chain's bytes, with separators). If `2 x largest` does not fit the cap, `check` prints a `LOUD` warning naming the project (an instruction file grew absurdly: trim it) and the
target stays at the cap. A limit of `0` is treated as deliberate (project docs off) and is never raised.

## `check` and `fix`

```
ade-codex-doc-budget check [--json] [--no-sessions]
ade-codex-doc-budget fix [--dry-run] [--json]
```

* `check` (read-only, no network): effective limit from `$CODEX_HOME/config.toml` (32768 when the key is absent), the global doc, and one row per project: every
  `[projects."<path>"]` entry that exists and is not `untrusted`, each `git worktree list --porcelain` worktree of those (10 s per-repo timeout, 10 s total wall-time budget across all repos, 64 per repo, 200 rows total), and
  each subdirectory (depth 2, 400 entries, no `.git`/`node_modules`/`graft`/dot dirs) that holds its own instruction file (a cwd there loads the chain). Rows show combined bytes, headroom, and
  `TRUNCATED` (project docs alone exceed the limit) or `warn` (combined exceeds it). It also scans recent session logs (below).
* `fix`: raise-only atomic edit of the one top-level key. It refuses a symlinked `config.toml` (fail closed, exit 2, checked with `lstat` and `O_NOFOLLOW` so a symlink is never replaced with a regular file and nothing is written outside `$CODEX_HOME`), takes an `flock` on `config.toml.ade-lock` beside the file (30 s, `O_NOFOLLOW`), re-reads the config under the lock (`O_NOFOLLOW`), edits the key in place
  (or inserts it before the first table), checks the result with `tomllib` (same dict as before except the one key) in memory and again on the temp file, keeps the file mode, writes a
  backup `config.toml.docbudget-bak-<UTC stamp>` (mode 0600, `O_NOFOLLOW`, `fsync`ed; this tool keeps its 3 newest and never touches other backups), re-checks that `config.toml` is not a symlink, and `os.replace`s a `mkstemp` file made beside it. Idempotent; a value already at or above the target is left alone; malformed TOML is exit 2 with no write. A missing `config.toml` is created with just the key, 0600.
* **Concurrency and accepted lost-update window:** `flock` on `config.toml.ade-lock` serializes concurrent `ade-codex-doc-budget fix` invocations, and `mkstemp` + `fsync` + `os.replace` guarantees that `config.toml` is never partially written or corrupted. External editors (a human editor, Codex itself, or another tool that does not hold `config.toml.ade-lock`) are not serialized by this advisory lock, leaving an accepted narrow lost-update window between reading `config.toml` and `os.replace` if an external writer saves during that window. This trade-off is accepted because `fix` is raise-only (typically a fast no-op once raised), never writes invalid TOML, and writes `config.toml.docbudget-bak-<UTC stamp>` before replacing.
* Exit codes: `check` 0 ok (or `disabled`, or no Codex home), 1 limit below target, 2 error; `fix` 0 (raised, no-op, dry-run, skipped) or 2 error.

### Session-log detection

`check` reads the newest 40 `$CODEX_HOME/sessions/**/*.jsonl` files (walking the date tree newest first, `O_NOFOLLOW`, capped at 1,000 stat entries), at most 1 MiB per file, 16 MiB in all, and 5 s total wall time. JSON lines are parsed with `parse_int=str` and regex integer captures are bounded (`\d{1,20}`) with `ValueError` caught per line so oversized decimal integers (Python's 4,300-digit `int_max_str_digits` limit) never crash `check`. It reports lines whose JSON string *starts with* one of the warnings above (including both `The <N>-byte project instruction budget was exhausted...` and `Skipped project instructions ... because the <N>-byte budget was exhausted...`): file (relative), mtime, kind (`combined-over-budget`, `project-doc-truncated`, `budget-exhausted`), byte counts and limit. No transcript text is returned. Output includes truncation/budget metadata (`truncated`, `stop_reason`: `time_budget` | `byte_budget` | `file_budget` | `head_bytes` | `None`, and `budget`). Caveat: it is best-effort. No warning was present in the 16 local session files on 2026-12-18, so whether the rollout format persists these warnings was not observed; the scan matches on string content, not an event name, so it works whichever way Codex stores them. An old hit does not mean the limit is still low: read `status` first.

## Automation

1. **Daily updater unit** `libexec/ade-updates.d/55-codex-doc-budget` runs `fix` on every host the updater runs on (`ade-sched`, [ade-tool-updates.md](ade-tool-updates.md)):
   `UPDATED` / `WOULD_UPDATE` (`ADE_DRY_RUN=1`) / `SKIPPED` (already fine, or no Codex home) / `FAILED` (unreadable, symlinked, or malformed config), plus `WARNING` lines (e.g. the over-cap one).
2. **`ade-install doctor`** has a `settings codex-doc-budget` row (`observe_codex_doc_budget` in `bin/ade_install.py`): `ok`, `missing` (key absent or below target, which fails
   the doctor exit like other drift; the detail names the fix) or `error` (unreadable or malformed config). A host with no `~/.codex` has no row. Cost is bounded: `observe_codex_doc_budget` calls `check(codex_dir, scan=False)` (skipping session-log reads completely), `enumerate_projects` caps total `git worktree` subprocess wall time at 10 s across all configured projects (200 rows max, 64 worktrees/repo), and nested directory scans are capped at depth 2 and 400 entries per project.
3. **Template** `agents/codex/config.toml.tmpl` carries `project_doc_max_bytes = 262144` with today's measured figures. Linux hosts did not run the template (the live vps-hub config had no key), which is
   why the updater unit, not the template, is the guarantee.
4. **Repo-side early warning:** `bin/instruction-lint` warns (`size`, never an error, so CI is not failed) when one instruction file is 96 KiB or more. The share: 2 x (96 KiB + the ~14 KB global doc) still
   fits 262144, so the warning arrives before the target has to move.
5. **SessionStart hook: evaluated, not added.** Codex reads `config.toml` before SessionStart hooks run, so a hook that raises the limit helps only the next session, and every session would pay a
   process start plus a worktree enumeration. The daily unit plus the doctor row catch the drift without a per-session cost.

First live runs on the hosts whose config is unknown (`mac`, `bigmac`) are the lead's: `ade-codex-doc-budget check --json`, then let the updater unit (or `fix`) run.
