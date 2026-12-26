# Bash habits gate

As of 2026-11-12, `claude/hooks/bash_habits_gate.py` checks a submitted shell
command before execution. A denial blocks the entire submission: **nothing in
the command ran, including any earlier part**. Fix the offending part and
re-run the whole command. This applies to compound commands separated by `;`
or `&&` as well as single commands.

The denial includes this explanation in Claude's permission decision, Codex's
stderr and Cursor's user/agent messages. Warnings continue to allow execution.
Checks include bare BSD `sed`, recursive `grep`, GNU-only flags on BSD tools
and pipelines that mistake a filter's status for the producing command's.

**Bare `sed` is rewritten, not denied (2026-12-04, Claude Code).** When the only problem is a command-position `sed`
(after `|`, `;`, `&&`, `||`, `$(`, a backtick, `xargs`, `env`, `VAR=x`, ...; never inside quotes, comments, heredoc bodies or
as an argument, and never `/usr/bin/sed`, which stays the deliberate-BSD escape), the hook returns
`hookSpecificOutput.updatedInput` with the whole `tool_input` and `command` changed to `gsed`, plus an
`additionalContext` note saying what was rewritten and to write `gsed` next time. It sets **no `permissionDecision`**
(Claude Code docs, Hooks reference, PreToolUse decision control: with none, the changed input still goes through the normal
permission rules and prompts; `"allow"` would skip the user's prompts, and in auto mode Claude Code may deny a changed call once,
after which the agent re-issues it). The rewrite is made only when
every one of these holds, else the command is denied as before, now with the exact corrected command in the message
(`Re-run this corrected command: ...`): `gsed` is on PATH; the position scan (a length-preserving mask of the raw command)
and the gate's own scan count the same `sed` words and the corrected command has none left; the corrected command passes
every other rule (a command that also trips another rule is denied for that rule, nothing is rewritten); no `sudo` stage
(root's PATH has no Homebrew, so the denial names the absolute `gsed` path); no BSD `sed -i ''` (GNU reads the `''` as the
script, so the denial shows `-i` without it). Codex (`--codex`) and Cursor (`--cursor`) have no input-rewrite output, so they
deny with the corrected command, as does a worktree-isolated sub-agent (cwd under `.claude/worktrees/`: Claude Code's isolation
guard refuses a command a hook changed), a `sed` followed by `(` or in `x=(...)` (function name or array data), an empty-string
`-i` spelling other than a plain `''`, and a command over 100,000 characters (the scan stays bounded). `rtk_hook.py` is a second
PreToolUse hook that returns `updatedInput` for the same call and Claude Code keeps only one result (the last to finish), so
`rtk_hook.py` applies the same `plan_sed_fix` to the command it hands to `rtk` (an rtk rewrite then also carries `gsed`; other
rules' denials still win over both). Agents should still write `gsed` themselves: the rewrite is a safety net, and a client
without hook rewriting (or a command run outside the hook) still hits BSD `sed`.

**Bare BSD tools and bare `open` are rewritten the same way (2026-12-05, Claude Code, PR 2 of the habits-gate work).** The same
mechanism now covers two more refusals whose replacement has the same semantics. Rule 3, a GNU-only option on a bare BSD tool
(`chmod --reference`, `ls --time-style`, `head -n -5`, `date -d`, `cp -t`, `xargs -d`, `find -printf`, `grep -P`, ...): the
command word of each stage that trips (and the `xargs` word when `xargs`' own option trips) becomes its `g` twin (`gchmod`,
`gls`, `ghead`, `gdate`, `gcp`, `gxargs`, `gfind`, `ggrep`), because the agent wrote GNU syntax; a stage that does not trip,
an argument, a quoted word and an explicit `/bin/chmod` are never touched. Rule 6, bare `open` or `/usr/bin/open` (decided
exactly as before: not after `env -i`): the word becomes the absolute path of `bin/open-clean`, found from the hook's own
realpath (`<repo>/bin/open-clean`); it takes `open`'s arguments. `plan_fixes` runs the three planners in turn (sed, GNU,
open) and gives one corrected command; `plan_sed_fix` is unchanged and the other two (`_plan_words`) reuse
`_mask_literals`, `_array_spans` and the cross-check: the position scan and `_gate_modern_counts` (the gate's own scan) must
count the same words, and the corrected command must hold none. The corrected command is checked by every other rule: one
that still trips rule 2, 4, 7, 8, 9, the background rule or the zsh checks is denied for that rule, with "Also use the GNU tool gchmod, not the BSD one" appended. As for `sed`: no `permissionDecision`; Codex, Cursor, a worktree-isolated sub-agent, a `sudo`
stage or a PATH change anywhere earlier in the command (`PATH=...`, `export`/`typeset`/`declare`/`readonly`/`unset PATH`, `env PATH=...`, zsh's `path=(...)`: the absolute g-tool path is named, for `gsed` too, because `shutil.which` says nothing about the PATH a later word runs under), a g-tool that is not installed (`brew install coreutils`,
`findutils` for `gxargs`/`gfind`, `grep` for `ggrep`), an `open-clean` that is not an executable file (the denial names
`~/src/djbclark-ade/bin/open-clean`), array data, `open() { ...; }`, an ambiguous scan (`$((chmod ...))`) and a command over
100,000 characters all deny with the exact corrected command, or with "too complex to rewrite" when none could be built.
`rtk_hook.py` calls the gate's `rewrite_command`, so its `updatedInput` is exactly the gate's (or the command unchanged when the
gate would deny). An absolute g-tool path is written shell-quoted as one word (a path with a space), a quoted `export 'PATH=...'` operand counts as a PATH change like an unquoted one (quoted prose such as `echo 'PATH=x'` does not), and an `open-clean` whose path needs quoting is shown quoted in the denial (the home path only when no executable was found). An `xargs` with an option only BSD xargs has (`-J`, `-R`, `-S`) is never rewritten to `gxargs`; `xargs_args` reads through `timeout`/`gtimeout` like `command_word`, so the unknown-option guard covers `gtimeout 5 gxargs --max-arg=1 open .`; and an `ls` scan treats `2>&1`, `>&2` and `&>f` as redirections, not stage ends. A command over 100,000 characters is rejected before any rewrite scan, and `main` plans once and reuses the plan for the note. Tests never replace PATH: `BASH_HABITS_GATE_G_TOOLS_DIR` names the one directory the g-tools are looked up in and `BASH_HABITS_GATE_OPEN_CLEAN` the `open-clean` path (both are read only while pytest runs, `PYTEST_CURRENT_TEST` set, so a stray variable in a real session changes nothing). A `{` splits a word only where a word starts (a brace group): a `{` glued to a word (`xargs --replace={} open {}`, `-i{}`, `A={}`, `${x}`) stays in it, in the word scan and in the stage split alike, so the inner command is located (adversary PR 2 round 10: splitting there made `}` the "command" and hid the `open`, so the rewrite to `gxargs` ran a denied command). `xargs` value options (`-d`, `-a`, `-E`, `-I`, `--delimiter`, `--arg-file`, `--max-args`, `-0n 1`-style clusters, ...) are known to take the next word (`--replace` and `--eof` do not: GNU takes their value only as `--replace=X` / `--eof=E`, and `-i`/`-e` take an attached value at most, `-I`/`-E` the next word), and `gxargs` is read as `xargs` by every scan (adversary PR 2 round 8: before, `xargs -d , grep -r y .` hid the inner command, and after the `gxargs` rewrite the re-check could not see past it). So the inner `sed`/`open`/`chmod` of `xargs -d , X` is corrected too (not behind `sudo -u USER`: the scan takes `USER` for the command, a known limit of `command_word`, so `xargs -d , sudo -u me open` is neither seen nor rewritten) (`gxargs -d , gsed p`) and an inner `grep -r` is denied. An `xargs` with an option this gate does not know (it may take a value, so the inner command is not located for certain) is never rewritten, by any of the rules (`sed`, GNU-only tools and bare `open` alike): it is denied with "too complex to rewrite". GNU's long-option abbreviations (`--max-arg=1`) count as unknown. Mapping `gxargs` back to `xargs` for the re-check would only re-trip rule 3, so it is not done: the re-check reads past `gxargs` itself. A shell function or alias named like the tool (`chmod() { ...; }`) is bypassed by the `g` rewrite (the definition is untouched); an `ls` that may carry the BSD `-G` (colour; GNU's `-G` is "no group") is not rewritten: the denial shows the `gls` line and says so. "May carry" means an option-looking word with a `G` (`-G`, `-1G`) or any word that is not plainly literal (`"-G"`, `'-G'`, `-$x`, `"$d"`, a glob or `$(...)`), up to the next `;`, `&&`, `||` or pipe and before any `--`.

**A recursive `grep`/`ggrep` is never rewritten, but the denial carries the exact `rg` command when one can be proven (same
date).** `rg` skips hidden, gitignored and binary files and uses Rust's regex dialect, so no rewrite is safe; the denial now says
so (`--hidden --no-ignore` for hidden or ignored files, `--text` for binary ones). When every flag has a proven rg meaning, it adds `Corrected grep stage:
rg ...` for the first grep stage only (the rest of the pipeline or list is yours to keep; the note also names the dialect: `\|` and `\(` are literal in rg, no backreferences; `-c` omits files with no match; `-g` matches the path where `--include` matched the basename): `-r`/`--recursive`/`-E`
dropped; `-R` becomes `--follow` (grep -R follows symlinks, -r does not) and the hint says so; `--exclude-dir=D` becomes `-g '!D/'` (directories only: grep still searches a file named `D`; a slash in `D` leaves the suggestion out; a search path that is itself a directory named `D` is skipped by grep but searched by rg); `-n -i -l -c -w -v -H -o -F` kept; `-L` becomes `--files-without-match` and `-h` becomes `--no-filename` (rg's own `-L`
follows symlinks and `-h` is help); `--include=G` becomes `-g 'G'`; `--exclude=G` leaves the suggestion out (rg's `!G` would also prune a directory named `G`; grep's
`--exclude` skips files only); `fgrep` adds `-F`; plain redirections (`2>&1`, `> file`) pass through, but a list that is not fully carried over (`2>&1 > out.txt`) and a glob whose value starts with `!` (grep reads it literally, rg as an exclusion) leave the exact suggestion out. It needs a pattern and at least one path, the
stage must start with the grep word (no `sudo`, `xargs`, `VAR=x` before it), and any other flag (`-A`, `-e`, `-f`, `-P`, `-s`, `-q`,
`-I`, `--color`, a separate-word `--include G`, an unquoted expansion in a glob) keeps the generic text.

**GitHub watchers (2026-11-14).** `gh run watch` and `gh pr checks --watch` are denied (found through `timeout`, `bg`,
`rtk` (also `rtk proxy`), `sudo -u X`, `env -i`/`env -u X`/`env -C DIR`, `nice -n N`/`nice --adjustment N`, quoted and unquoted assignments after `env`/`sudo` and their options, in any order (`env -i "PATH=$PATH" gh ...`, `env -i A=1 "B=$X" gh ...`; a quoted `"VAR=$?"` is not recognised), combined options ending in a value option (`env -iu X`, `sudo -Hu me`), `command -p`, `exec -a NAME`, a redirection glued to the command word (`gh>log run watch 9`), env prefixes (a wrapper option value that is itself named `gh` is handled: the first four `gh` words are each tried as the command; a real `gh` after four decoys named `gh` is not checked), `-R`, `&&`/`;`/subshells, `do`/`then`, backslash-newline, `$(...)` and backtick
substitutions (also inside double quotes) and the body of `bash -c '...'`; quoted text and heredoc bodies
are data). Why: every agent shares one GitHub token with a 5000/h API quota, and four `gh run watch` at gh's default
3 s interval emptied it from 10:22Z to 11:22Z. The reason names dispatch-footer item 20 and the alternatives: for `github.com` PRs, `gh-pr-wait` or `gh event listen` (GitHub Event Streams SSE, event-driven with slow safety-net re-checks and `>= 60 s` polling fallback; allowed by the gate, 2026-11-25) in the lead's background, while workers still report "CI running" with the run URL and end the turn; otherwise one-shot `gh run view RUN --json status,conclusion`, or a background loop sleeping 60 s or more between one-shot checks. A watcher with `--interval`/`-i` of 60 or more passes (`GH_WATCH_MIN_INTERVAL`): it costs
a few calls a minute, and it is the lead's documented CI wait; the gate cannot count concurrent watchers across commands, so
rule 20 (never park an agent on one) stays a rule. `xargs -P N` / `parallel` around `gh` calls only **warns** (budget in
dispatch-footer item 26). Also unwrapped: `deadline run ... -- gh ...`, `bin/gh-pr-checks`, and a heredoc fed to a shell. Not detected: a `&>`/`>&` redirection among the words (`gh &>log run watch 9`; strip_literals blanks the operator), a watcher
started from a script or inline Python, `ssh host <<EOF`, `bash -c $'...'`, a shell with more than four words before it
(`deadline run --on-expire kill -- bash -c ...`), `$'..\\'..'`, a quoted command word (`gh run 'watch'`, `"gh" run watch`), `timeout -k 10 600 gh ...` (options with values),
a heredoc delimiter with non-word characters (`<<'X-Y'`), a `<<` that is a here-string, shift or quoted/commented text
(it hides the lines after it), substitutions in an unquoted heredoc body, a comment ending in a backslash, a nested `"$(... "x's" ...)"` followed by a single-quoted word (the apostrophe pairs with it), `$(case a in a) ...)`,
a comment holding `)` inside `$(...)`, `eval`, `\\gh`, an alias, flags before the subcommand, `rtk proxy -- gh ...`, `env -S 'gh run watch 9'` (the value is the command), an absolute-path wrapper (`/usr/bin/env -i gh ...`), a placeholder command word (`env -i $GH run watch 9`, ``env -i `which gh` ...``), other wrapper options with values
(`time -p gh`, `stdbuf -o L gh`), a watcher in a `case` branch (`a) gh run watch 9;;`), a function body (`f() { gh run watch "$1"; }`),
`parallel gh run watch ::: 1 2` (only the fan-out warning fires), and the same quota burn by another shape (`watch -n 3 gh run view`, a `gh run view`
loop that sleeps under 60 s). Known false positives (deny side): a compliant watcher after a branch named `env` or `nice` followed by a later word named `gh` (`gh pr checks env -i 60 --watch -R o/gh`), a `bash <<EOF` line, or `bash -c 'gh run watch N'` after a live `$(` in a double-quoted
message, and `| sh` inside a comment after a data heredoc. The 5000/h quota counts REST and GraphQL separately (`gh pr checks` reads GraphQL).

**Unquoted `=word` (2026-11-14, gs-02).** zsh, this Mac's Bash-tool shell, reads an unquoted word that starts with `=` as the
path of a command (`=ls` is `/bin/ls`) and, when there is none, prints `zsh: == not found` and **aborts the rest of a `;`
chain**: `echo ===; next` never ran `next` (the memory note `feedback_zsh_triple_equals_separator.md` did not stop it, so the
gate does). Probed on this Mac: `echo ===`, `echo ==`, `echo =b`, `echo ="x"`, `echo ==$e`, `ls =nonexist`, `[ a == a ]`, `test a == a`
and a `case` pattern `=*)` all fail (a `=word` that resolves, `echo =ls`, expands to its path and runs; it is denied too, as a habit that bites). Denied: any unquoted word of more than one character that starts with `=` and is not `=(`.
Passes: a lone `=`, `=(cmd)` (process substitution), quoted words (`'==='`), `\===`, `a=b`, `x==y` (not checked: zsh expands the
assignment value, rare), `--x=y`, `-d=`, heredoc bodies, comments, and the inside of `[[ ... ]]`, `(( ... ))` and `$(( ... ))`
(write `[ a = b ]` or `[[ a == b ]]`). Use `---` as a separator.

**`$NAME:x` history modifiers (2026-11-21; lows of the PR 909 review folded 2026-11-21).** zsh applies a modifier to a bare `$NAME` (also `$1`, `$@`, `$#`, `$?`) followed by `:` and a
modifier letter, unquoted or double-quoted: `C=<sha>; git push origin $C:refs/heads/ci/x` pushed `<sha>efs/heads/ci/x` (`$C:r`), and
`git show "$h:c..."` ate the `:c`; refspecs, `scp host:path` and rsync targets are all exposed. Modifier set probed with `/bin/zsh -f`:
`a A c e h l P q Q r s t u &` (`&` only inside double quotes; unquoted it is the background operator, already denied), after any run of the prefixes
`f`, `g`, `w`, `F`, and `F` or `W` with a delimited argument (`:gs/a/b/`, `:gr`, `:fr`, `:Fr`, `:F:2:r`, `:W:/:t`; `docker tag x $IMG:frontend` is `:fr`). zsh takes the character after `F` or `W` as the delimiter, whatever it is, and ends the argument at its next copy (`:F-2-r`, `:W.x.t`, `:Wrxrt`; `( [ { <` close with `) ] } >`); a bare `F` is a prefix only when no closing delimiter follows, so `$C:Fr` is `F` then `r` but `$C:Feature` and `$C:Ftest` are plain text. Known gaps, accepted because the forms are rare, not because they are harmless (zsh rewrites each one silently and the gate passes it): a delimiter that is whitespace, `\`, `'`, a backtick or `$` (`"$C:F 2 r"`, `"$C:F'2'r"`, `$C:F$2$r`), and whitespace inside the argument of a double-quoted `"$C:F.2 .r"`; an argument or subscript longer than 256 characters, and more than 8 prefix items before the modifier letter (`$C:ffffffffff`, then `r`), are not followed either (the patterns are bounded so a long run of `$C:F<`, `$C[` or `Ff$C:f` cannot stall the hook). Also reached: parameter flags between `$` and the name
(`$=C:t`, `$~C:t`, `$^C:t`, `$+C:t`, `$#C:t`) and one subscript after it (`$C[1]:r`, `$@[1]:t`). Denied: an unescaped, unquoted or double-quoted `$NAME:` + one
of those. The rule runs for every TUI the gate serves (Bash tool, Codex, Cursor): all use this Mac's zsh, and the hook cannot tell the shell.
The scan follows `$(...)` and backtick bodies as fresh command text, also inside double quotes (so `"$(echo '$C:r')"` passes and
`"$(echo "it's")" $C:r` is denied; 16 nesting levels, then the rest is read flat), and it reads the body of an **unquoted** heredoc (`<<EOF`, `<<-EOF`):
the shell expands `$C:r` there before `bash <<EOF` or `ssh host <<EOF` runs anything, so `git push origin $C:refs/heads/x` inside such a body is denied too (only a
backslash and `$` are special in a body; quotes and `#` are literal). Passes: `${NAME}:x` (write this), single quotes, `\$C:r` (also in a body), comments,
quoted-delimiter heredoc bodies (`<<'EOF'`, `<<"EOF"`), `$$C:r` (the pid, then plain text), `${C:-d}` / `${C:t}` parameter expansions, and
colon forms zsh leaves alone (`$C::`, `$C:-`, `$C:/`, `$C:p`, `$C:x`, `$C:S`, `$C:g:o:r`, digits, a prefix with nothing after it such as `$C:f`, `$C:Wr` or `$C:F:r`, `$1[1]:r`, `${C}[1]:r`), so `scp $HOST:path .` is not denied (`:p` is not applied).
Known gap: `<<\EOF` (backslash-quoted delimiter) is not recognised as a heredoc by the shared introducer scan, so its literal body is scanned as commands and a `$C:r` in it is denied.
**Time budget, fail closed.** A hook that is killed by its timeout (60 s in older Claude Code docs, 600 s in the current ones; the hook entry sets none) lets the command run unchecked, and so does a hook that exits 1. So `main()` runs `check` through `check_within_budget`: the check runs in a forked child that reports over a pipe, and the parent waits at most `BUDGET_SECONDS` (20 s; override with the environment variable `BASH_HABITS_GATE_BUDGET`, in seconds, for tests; a larger value, `inf` and `1e400` are clamped to `BUDGET_MAX`, 45 s, and `0`, a negative number, `nan` and text give the default) and then kills the child and **denies** the command (all three forms: Claude Code, `--codex`, `--cursor`) with "the habits gate exceeded its time budget ... split or simplify the command". A fork is used because a signal timer only fires if the regex engine polls for signals and a watchdog thread cannot run while one C-level `re` call holds the GIL; a child can always be killed. The child also arms SIGALRM at its default action for the budget + 2 s, so a hook parent killed from outside never leaves it running; if that alarm fires before the parent's deadline (a stopped or heavily loaded parent) or the child crashes, the parent denies (a budget or "could not finish checking" reason) instead of raising. The cost is about 2 ms per call (measured: 0.04 ms in-process vs 1.7 ms with the fork for `git status`). One hook run has one deadline: `main()` and `rewrite_command` take it once and pass it to both scans (the command, then its rewrite), the second gets only the time left, and none left is the same deny as any expired budget. Without `os.fork` or when forking fails, the check runs in-process with no budget. Three rounds of PR 918 each found a quadratic scan; the budget is the backstop for the next one, and for `$((` x 2000 (6 KB), which was already slow on master (`_is_arithmetic_expansion` has no limit) and now ends in a deny after the budget.
The Codex argv form `bash -lc ...` is judged like the rest even though bash would leave `$C:r` alone (writing `${C}:` costs nothing).

**Backtick or `$(` in a double-quoted `paseo send` or `ade-worker-run` argument (2026-11-14, gs-02; extended to `ade-worker-run` 2026-11-28).** The shell runs that text before paseo or `ade-worker-run` starts:
a worker's `"... the `foo` call ..."` ran `foo` and the message or brief arrived with a hole in it. Denied for `paseo [opts] send`,
`paseo agent send`, and `ade-worker-run` (`paseo` or `ade-worker-run` must be the command word, after `VAR=x` assignments, a shell keyword (`if`, `then`, `do`) or a known wrapper such as `env -u X`, `timeout`, `gtimeout`, `bg`, `sudo`, `deadline run --`, `ssh host`, `flock F`, `watch -n N`, `direnv exec .`, `op run --` (the `SEND_WRAPPERS` set), a `case` command or a case-arm pattern word (`x) paseo send ...`; gs-03, 2026-11-15) or `{paseo` (no space after the brace); a token that is data for another command, `ls paseo send "$(date)"` or `env printf '%s\n' ade-worker-run "$(date)"`, is not matched, and a `{}` placeholder is a word, not a group brace), when any double-quoted word after the
command/verb holds an unescaped backtick or `$(`; an unquoted `${ID}`, `$(cat id)` or backtick target before the message is read as part of
its word, so it does not hide the send; the body of every `$(...)`, `<(...)`, `>(...)` and backtick span (quoted or not) is checked as a command line of
its own, so `r=$(paseo send --json ab "...`x`...")` is denied too. Passes: single quotes, `"\`x\`"` and `"\$(x)"` (escaped, literal), arithmetic
`"$((n*2))"` (unless it holds a substitution), `--prompt-file FILE` for `paseo send` (write it with `cat > FILE <<'EOF'`; `--prompt-file -` reads a
file named `-`, not stdin), `--brief-file PATH` (or `--brief-file -` for stdin) before `--` for `ade-worker-run`, python argv, a substitution in some other command (`echo "`date`"; paseo send ab ok`), and a command
that starts with `echo`, `printf`, `print`, `rg`, `grep`, `git`, `cat`, `gh` or `jq` (`echo paseo send "$(date)"` only prints text). Known false
positives: a wrapper or case arm lets the scan look past a data word (`case $a in x) ls paseo send "`y`"`; the `x) echo` case-arm instance from the rv-733 review (B2d) is the same class, `ssh host ls paseo send "`x`"`, `watch ... paseo send ...`, `op item get paseo send "$(x)"`, `f() echo paseo send ...`, a `$(cmd) ls paseo send ...`), a deliberate `"$(cat FILE)"` or `"$(paseo ls ...)"` target is denied too (assign it first: `ID=$(cat f); paseo send "$ID" ...`);
a redirect target `> "$(mktemp)"` after the send. Not detected: `bash -c 'paseo send ...'`, a wrapper missing from `SEND_WRAPPERS`, `P=paseo; $P send`, a send built by a script or
`eval`, unquoted backticks inside a message word, and a quote the scanner cannot pair (it fails open). Pre-existing, not changed here:
a here-string (`cat <<< x`) is read as an unterminated heredoc by the older heredoc checks. The old session-finder relay shim is gone, so
`relay.py` is no longer matched. `BASH_HABITS_GATE_OFF=1` is the operator's escape hatch and takes effect only in the TUI's own
environment, not as a command prefix.

**Platform (2026-12-17).** Rule 1 (bare `sed`), rule 3 (GNU-only options on BSD tools, including the BSD-xargs and BSD-`ls` special cases of the rewrite) and rule 6 (bare `open` to `bin/open-clean`, which exits 2 off macOS) hold only on macOS, where `sys.platform == "darwin"` (`_bsd_userland()` in `bash_habits_gate.py`). On Linux the tools are GNU: `stat -c`, `ls --time-style=...` and bare `sed` pass untouched and nothing is rewritten to a `g` twin or to `open-clean` where none exists. `BASH_HABITS_PLATFORM=darwin|linux` overrides the decision (the test suite pins `darwin`). Every other rule is about zsh or our policies and applies on every platform.

**Job-control background `&` (2026-11-15, bh-bg).** Denied: a lone `&` that ends a simple command (`cmd &`, `cmd & next`, `cmd &` before a newline, `)` or `}`), including `nohup cmd &`, `setsid cmd &`, `( cmd & )` and `$(cmd &)`. Why: on 2026-11-15 a `python3 wait_check.py > out 2>&1 &` inside a foreground Bash call was orphaned (ppid 1) and untracked; `~/CLAUDE.md` item 33 requires the Bash tool's `run_in_background: true` parameter, which tracks the job and notifies on exit. The reason says so and that nothing ran. The `nohup`/`setsid`/subshell forms are denied on purpose: the tracked route is `run_in_background`. Never denied: `&&`, `2>&1`, `>&2`, `&>file`, `&>>file`, `|&`, `<&3`, `${x//&/y}`, `[[ a && b ]]`, `$((a & b))`, `\&`, anything in quotes (`'a&b'`, `$'..&..'`, a URL in quotes), heredoc bodies, comments, and text such as `kill %1` or `disown` in a string. An unquoted URL query (`curl http://h/x?a=1&b=2`) is denied: the shell backgrounds it, so quote it. The check runs after the per-stage checks, so a more specific reason (bare `open`) wins. No opt-out beyond the operator's `BASH_HABITS_GATE_OFF=1`. Exempt: a command whose every `&` is followed later in the same command by a `wait` builtin (`a & b & wait`, bounded fan-out); a trailing `&` after the last `wait` is still denied. The exemption is textual: `( cmd & ); wait`, `a & wait $!` and `x & (wait)` also pass (the `wait` may not reach the job), and `a & b && wait` is denied. Case-arm terminators `;&` and `;;&` are not backgrounds. The reason names the call's `timeout` (at most 7200000 ms, default 30 min stops the job) and, for longer jobs, CI, a `bin/ade-sched` one-shot or a Paseo terminal; TUIs without `run_in_background` (Codex, Pi) are not gated and keep `nohup sh -c '...' &`. Also not detected: `screen -dm`, `tmux new -d`, `launchctl submit`. Not detected: a `&` built by `eval` or a script, `bash -c '... &'`, `coproc`, a `&` in a `$(...)` inside double quotes (`echo "$(sleep 5 &)"`) or `${y:-$(...&)}`, and the older heredoc mis-scans. Known false positives (rare): `$(( (6 & 3) + 1 ))`, `$(( x & $(cmd) ))`, `$[6&3]`, a body with `&` under a `<<\EOF` heredoc. Dispatch-footer rule 10 now names `run_in_background` instead of `nohup ... &`.

## Foreground waits (operator, 2026-12-24)

"Make sure that always happens for everything using djbclark-ade": no agent holds its turn waiting. The gate denies a
foreground command that polls in a loop (a `sleep` of 5 s or more per pass), sleeps more than 60 s in total, or runs a
command that blocks by design (`gh run watch`, `gh pr checks --watch`, `gh event listen`, `gh-pr-wait`, `paseo wait`,
`tail -f`). It passes a call inside a Claude Code sub-agent (hook
input `agent_id`; footer rule 5 keeps its bounded foreground wait), a call with `run_in_background: true`, a command that backgrounds itself, and
`bin/ade-wake-when -- CMD`, which returns at once and sends the calling Paseo agent one queued message when CMD ends.
Pi has no shell hook, so `pi-extensions/wait-guard` asks the gate (`--pi`, this rule only) before every `bash` call,
calls made from codemode included. `BASH_HABITS_WAIT_OFF=1` turns off this rule alone. Not covered: OpenCode,
Grok and Hermes sessions, and waits written inside another language (`python -c 'time.sleep(600)'`).

Prior art (Google search through `agy`, 2026-12-24): Claude Code has `run_in_background` and the `Monitor` tool; Pi has
third-party background-task packages with exit wakeups (`@aliou/pi-processes`, `@esso0428/pi-patty-bg-tasks`);
`maximkm/rooster` is a Temporal-backed wake engine; Codex and Cursor lack a dependable wake on background exit
(openai/codex#33712). No shared off-the-shelf blocker covers our agents, and Paseo's heartbeat is a timer, not a wake on
exit, hence one rule in this gate plus `ade-wake-when`, which works in any Paseo agent without third-party code.
