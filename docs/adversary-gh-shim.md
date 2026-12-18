# The `gh` shim: the adversary-marker gate in the `gh` process (mg-52, 2026-11-16)

**Operator ruling (2026-11-16, B2 + B5):** build the `gh` PATH shim, keep the Claude hook as a backstop, and narrow the promise. The
hook (`claude/hooks/adversary_marker_gate.py`, rule 14 of [code-review.md](code-review.md)) read the text of a Bash command, and PR 749
showed that this has no end: twelve review rounds, and since round 9 every block was one more token variant of redirect or assignment
lexing. The shim reads the real thing instead.

## A. What it is

A. `libexec/agent-bin/gh` (POSIX `sh`, marker `# ade-gh-shim:`) and its helper `bin/ade-gh-guard` (python3), modelled on the `paseo` shim
([archived-send-guard.md](archived-send-guard.md) section 2). The shim finds the real `gh` (`ADE_REAL_GH`, else the first executable `gh` on
`PATH` that is no copy of the shim), runs it untouched when no argument is `pr`, `issue`, `api`, `run`, or `release`, and otherwise hands the call to the helper.
The gate applies uniformly across **all** GitHub repositories (including `frdminc/*` and external repos, not only `djbclark-ade`): agents always
record prose adversary verdicts in PR bodies (and fenced examples in local reports) and never post a live APPROVE marker to GitHub. The shim is a backstop against careless text, not a workflow step: an agent's own PR needs no marker and no operator step (AGENTS.md "Master is PR-only"); only the
operator (or operator-directed `bin/ade-merge-ready approve-post`) posts a live marker, for outside or App-pushed PRs.

B. The helper sees the real argv, the real cwd, the real operand files and the real stdin. It finds the write with the hook's own
`gh_invocation`/`is_write` (`pr`/`issue` `create`, `new`, `edit`, `comment`, `review`, `close`, `reopen`, and `pr` `merge`/`revert` since issue #1310; `api` with a body flag) and judges it with
the hook's own `judge(..., argv=words, stdin_path=...)`: directly on the already-expanded process words (2026-11-24, queue #117), so no shell
re-quoting or command-substitution expansion runs on prose containing backticks or `$(...)`.
One module, no copy: a change to the marker rules in the hook is a change to the shim. A stdin the argv reads (`--body-file -`, `-F-`, `--input -`,
`-F body=@-`) is spooled whole (no size cap: the real `gh` submits exactly the bytes the caller sent) into a private temp file, judged via `stdin_path`
(the gate reads no file over `MAX_FILE`, 256 KiB: a stdin larger than that is judged on its first 256 KiB, and still reaches `gh` whole), and handed to the real `gh` as its fd 0.

C. A refusal is exit 4 and one line on stderr; nothing runs. Everything else (an outward write: a child, see E) is `os.execv(real_gh, [real_gh, *argv])`: same argv, stdin,
exit status and environment (the helper pops `ADE_REAL_GH`; only when the real `gh` is itself a script does the shim set `ADE_GH_SHIM_DEPTH`,
a re-entry counter capped at 8, exit 127).

D. Failure modes: it **fails open** on its own failure (no `python3`, no helper, an error before the judgement: the real `gh` runs, one line on
stderr); it **fails closed only** for a write that takes a body that the gate could not read (an exception inside `judge`). A working
directory the shim cannot read (removed, or a parent it may not search) is judged with `/` when the write names no relative file, and
refused when it names one, since that file cannot be judged; the write is recognized by the gate's own parser as well as the loose
pattern, so a flag value between group and verb (`gh pr -R o/r merge`) cannot slip past (Cursor Bugbot, PR 1322). Before the verb
that parser, and the audit's for a `pr` or `issue` verb, follow gh's own (cobra's) rule: every `--flag` and every two-letter `-x` without `=` takes the next word,
except help (and `--version` at the root), an empty word or a bare `-` is skipped, and `--` ends the search (gh then runs no verb), so `gh pr --subject x merge 5 ...` and
`gh pr "" comment ...` are judged, and `gh pr --squash 5 merge` audited, as the writes they are (issue #1323). A verb's own switches (`pr merge -m`/`-r`, `pr review`
`-a`/`-r`) take no value, so a glued fenced example after one (`-m -b"```..."`) is read as an example, not refused.

E. **Write audit (2026-12-05, issue #1297 finding 7).** For an outward write the helper no longer execs: it writes one JSONL line `started`,
runs the real `gh` as a child, and writes one `done` or `failed` line with the exit status (128+N for a signal); a refused write gets one
`refused` line. A `started` with no partner means the write was cut off while in flight (crash, kill, power loss), so the record shows a write
that may or may not have reached GitHub, which an exec'd `gh` never left behind.

- **Writes**: `pr` `create`/`new`, `edit`, `comment`, `review`, `close`, `reopen`, `merge`, `revert`, `ready`, `lock`, `unlock`, `update-branch`;
  `issue` `create`/`new`, `edit`, `comment`, `close`, `reopen`, `delete`, `transfer`, `lock`, `unlock`, `pin`, `unpin`, `develop`; `api` with
  `-X`/`--method` other than `GET`/`HEAD`, or with a field flag (`-f`, `-F`, `--field`, `--raw-field`, `--input`) and no method, as `gh` itself then
  sends `POST`, except `api graphql` whose `query` has no `mutation` anywhere (a GraphQL read; judged on the safe side, so the word in a
  comment or a string also counts, since a document may define a fragment or a query first and a `#` inside a string is not a comment;
  a query from a file or `--input` cannot be judged and is audited). The subcommand must be gh's first positional. Reads are exec'd as before and leave no line. **Scope**: only `pr`, `issue` and `api`
  reach the helper (the shim's rule), so `release`, `repo`, `label`, `secret`, `workflow` and `gist` writes are not audited.
  The file is not rotated yet.
- **Fields**: time (UTC), a pairing `id`, the helper's pid, cwd, `state`, `sub`, `verb` (or the HTTP method), `repo` (`-R`/`--repo`), the target
  number or the `api` endpoint without its query string (positionals are found after the values of the flags that take one, so a
  field value is never logged as the endpoint), and on the end line `exit`. **Never** a title, body, field value or file content.
- **File**: `~/.local/state/djbclark-ade/gh-audit/writes.jsonl` (directory 0700, file 0600), append-only; `ADE_GH_AUDIT_FILE` names another file,
  `ADE_GH_AUDIT=0` turns the audit off (plain exec, as before).
- **Fail open**: an audit that cannot be written, or any failure before the fork (a failed `fork`), prints one
  stderr line and runs `gh` unaudited by plain exec; the audit's own bug never turns a refusal into a run or a run into a refusal. A removed
  working directory is not such a failure: the write is audited with `"cwd": null`.
- **Signals**: the waiter passes `SIGINT`, `SIGQUIT`, `SIGTERM` and `SIGHUP` on to `gh` and stays alive to write the end line (they are
  held from before the `started` line until the waiter's handlers are in place, so none is lost, kills the waiter early or leaves a
  `started` line with no `gh` run, and a ^C landing in the child before `exec`, or in the unaudited fallback, gets the default action,
  not a Python traceback; the terminal's ^C reaches `gh` twice, which is harmless). A ^C that Python takes in the few steps around the
  mask (CPython raises one from inside the masking call itself, right after blocking) restores the caller's mask, read before
  anything is blocked, and kills the helper with SIGINT; no `started` line exists yet then, and the branch that handles it would close
  one with `failed` and `"ran": false` if it did (issue #1323). A failure after the `started` line and before the fork (a failed `fork`)
  is not such a case: it takes the fail-open path above, runs `gh` unaudited and leaves the `started` line unpaired. Once `gh` is
  reaped nothing more is forwarded, and when `gh` died of a signal the waiter kills itself with that signal (a `SIGKILL` included), so the
  caller sees the same death as before (a shell loop of writes still stops on ^C: adversary reviews of PR 1307). Nothing after the fork can
  end in exit 126 ("cannot run"): `gh` ran. **Known difference**: a `SIGKILL` of the waiter alone (a caller's `subprocess` timeout, for example `bin/ade-merge-ready`'s
  180 s merge) no longer stops `gh`, which may still complete the write; the `started` line stays unpaired, the correct reading since the
  outcome is then unknown. A caller that must stop the write kills the process group.
- **Readers**: none yet; `bin/ade-selfeval` (issue #1297 Step B) is the planned one (unpaired `started` lines, repeated `failed` writes).

F. **REST-core quota guard (2026-12-10).** For non-write REST calls (`run list|view|watch|download`, `release list|view`, and unconditional GET `api` calls), `bin/ade-gh-guard` reads the passive REST-core rate-limit ledger written by `bin/ade_gh_cache.py` (`ADE_GH_CACHE_DIR`, default `~/.local/state/djbclark-ade/gh-cache`, mode `0600`, scoped by host + auth fingerprint — zero extra GitHub calls):
- Below **20%** REST core remaining: prints one warning line on stderr for unconditional REST reads and refuses blocking REST `--watch` polling loops (`gh run watch`, exit 4, pointing to `bin/gh-pr-wait`).
- Below **5%** REST core remaining (or whenever `ADE_GH_SHED_REST=1`): sheds non-essential unconditional REST reads (exit 4).
- Conditional `If-None-Match` GETs (`ade_gh_cache.cached_rest_get`, HTTP `304` = `0` quota) are shed only when remaining hits `0`.
- `ADE_GH_ALLOW_LOW_QUOTA=1` overrides shedding. GraphQL (`gh api graphql`, `gh pr checks` / `gh pr checks --watch`), `gh api rate_limit`, `gh event`, `gh auth`, `--help`, alternate hosts (`--hostname` / `-R HOST/O/R`), and outward writes are never shed. Fails open on any local telemetry error.

## B. Install

A. Nothing links the shim into `~/.local/bin`. It guards a `gh` only where `gh` resolves to `libexec/agent-bin`: put that directory first on `PATH`
(`PATH="<checkout>/libexec/agent-bin:$PATH"`), or run `<checkout>/libexec/agent-bin/gh` by its path. The ade-claim plugin's W4
`agent.open.before` hook already prepends this directory to an agent's PATH in `enforce` mode ([git-guard.md](git-guard.md)); with it, the shim
is installed for every agent the plugin opens. The Claude hook stays registered as before (`agents/claude/settings.json.tmpl`).

B. Update path: the shim and helper are files of this checkout (`ade update`, [skill-everywhere.md](skill-everywhere.md)); there is no copy to refresh.

## C. What it never catches

A. The promise is narrow on purpose (rule 14): the gate stops an agent's careless marker text, not deliberate obfuscation. It does not see:
an absolute path to the real `gh`; `curl`, `python` or `node` with a token; the GitHub MCP or the web UI; the owner's own shell and
`bin/ade-merge-ready approve-post` (the operator's route); a `gh alias` that expands to a write (the shim sees the alias name, not its
expansion); a bash process whose startup file rewrites `PATH` (the `paseo` shim has the same limit: `env -u BASH_ENV`, or a PATH kept by the caller);
a marker that sits past the first 256 KiB of a stdin stream (GitHub rejects a body over 65,536 characters, so only a payload padded with other fields can hide one); a marker that a program the shim does not run assembles after `gh` has read its input (a `gh` extension, a pager).

B. The hook still covers a command typed in a Bash tool call that names a `gh` write, through an absolute path or a PATH without the shim, with the
limits listed in rule 14 (PR 749's record holds the lexing rounds; no new lexer work).

## D. Tests

`tests/test_ade_gh_guard.py`: a fake real `gh` that records argv, stdin and environment; pass-through of reads and clean writes (same argv, stdin,
exit status), the marker in each body route (inline, `--body-file`, `-F`, `@file`, `--input`, stdin, JSON payload, GraphQL), recursion and shim-copy
skipping, an environment with no shim variable for a binary `gh`, no `python3`, and a write the gate cannot read; the write audit (started/done pairing, failed with the exit status kept, reads not audited, refused, no body text,
file mode, an unwritable audit that still runs the write, the off switch).
