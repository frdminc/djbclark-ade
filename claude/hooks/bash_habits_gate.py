#!/usr/bin/env python3
"""PreToolUse (Bash): deny six shell mistakes that recur, and warn on two more (2026-10-18).

1. Bare `sed` (rewrite to `gsed`, else deny). On this Mac it is BSD sed; GNU `gsed` is the rule (2026-10-15: a BSD
   `sed -i` broke an edit; home CLAUDE.md item 1). An explicit `/usr/bin/sed` is a deliberate
   BSD choice (root/NOPASSWD scripts) and passes. Since 2026-12-04 Claude Code gets `updatedInput` (command with each
   command-position `sed` changed to `gsed`, no `permissionDecision`, so the normal permission prompts still apply) plus an
   `additionalContext` note; Codex/Cursor, a missing `gsed`, `sudo`, BSD `-i ''`, an ambiguous scan or another tripped rule
   deny, naming the corrected command (`plan_sed_fix`, `_resolve_fixes`; docs/bash-habits-gate.md).
2. A display filter's exit status read as the command's (deny). `cmd | tail -2 && next` hands
   `&&` tail's status, which is always 0: on 2026-10-18 a refused `git merge --ff-only ... |
   tail -2 && git push` still pushed. Same for `||`, and for `$?` read right after the pipeline.
   Filters whose status is the point (rg, grep, jq, awk) pass, as does any command that sets
   `pipefail` or reads PIPESTATUS.
3. A GNU-only option on a bare BSD tool (rewrite to the `g` tool, else deny). `chmod --reference=a b; mv -f b a` on 2026-10-18:
   BSD chmod rejected the option, the `mv` still ran and a live hook lost its execute bit. The
   table below lists only options probed to fail on this Mac (chmod, chown, cp, mv, rm, mkdir,
   touch, ln, wc, cut, tr, du, df, stat, date, readlink, realpath take no long option at all; ls,
   head, tail, xargs, grep and find have a short list); `--help`/`--version` and anything not
   probed pass. The reason names the g-prefixed tool (`gchmod`); `/bin/chmod` also passes. Since 2026-12-05 Claude Code gets
   `updatedInput` with each stage that trips rewritten to its `g` twin (`chmod` -> `gchmod`, an `xargs` whose own option trips ->
   `gxargs`), under the same conditions as rule 1 (`plan_fixes`, `_plan_words`, `_resolve_fixes`); else the denial names the
   exact corrected command.
4. A recursive grep (deny). On 2026-10-22 `/usr/bin/grep -rl` walked `~/src` and `~/ops`
   for 38 minutes at one core while the machine was swapping. BSD `grep` and `ggrep` both
   walk every file; content search is `rg -n -l PAT PATH` with a real scope (setup-modern-cli).
   A filename uses `plocate -i NAME` when `/opt/homebrew/var/lib/plocate/plocate.db` is fresh
   enough (nightly 03:30). `ggrep` stays for one file that needs a GNU flag. A pipe or a
   single file with no `-r`/`-R` passes. Never rewritten (`rg` skips hidden, ignored and binary files and reads another regex
   dialect); since 2026-12-05 the denial names the exact `rg` command when every flag has a proven rg meaning (`_rg_equivalent`).
5. `sudo -n` without `-k` (warning only). A cached ticket (sudoers.d/10-timestamp-global makes
   it machine-wide) lets `sudo -n` run anything, so it proves nothing about a NOPASSWD rule:
   on 2026-10-18 a "narrow rule" check passed for a command the rule never allowed.
   `sudo -k -n CMD` ignores the cache without clearing it (man sudo, -k with a command).
6. Bare `open` (deny, 2026-11-02). macOS `open` hands the caller's whole environment to the app
   it starts: an agent's `open -a` left CLAUDE_CODE_CHILD_SESSION in Quicksilver, then Ghostty and
   every shell in it. The command word `open` or `/usr/bin/open` (any pipeline segment, past
   VAR=x, `env`, `sudo`, `xargs`, `timeout`) is denied and bin/open-clean is named. `env -i ...
   open` and `open-clean` pass; so do `xdg-open`, `opencode`, `open` as an argument or in quotes. Since 2026-12-05 Claude Code gets
   `updatedInput` with that word changed to the absolute path of bin/open-clean (found from this file's realpath), under the
   same conditions as rule 1; else the denial names the exact corrected command.
   macOS only (2026-12-17): `bare_open` is always false where `_bsd_userland()` is false, since `open-clean` exits 2 off macOS.

7. `gh run watch` / `gh pr checks --watch` (deny, 2026-11-14) and a parallel `gh` fan-out
   (warning). Every agent shares one GitHub token with a 5000/h API quota (REST and GraphQL are counted separately); four `gh run watch`
   at gh's default 3 s interval emptied it from 10:22Z to 11:22Z and stopped every agent's gh
   work (docs/dispatch-footer.md item 20 says "never wait on CI" and did not stop it). The
   command word `gh` (past VAR=x, wrappers, `timeout N`, `bg`, `rtk`, `do`/`then`, and the body
   of `bash -c '...'`) with `run watch`, or `pr checks` plus `--watch`, is denied unless
   it carries `--interval`/`-i` of 60 or more (quota-safe: about 2-3 calls a minute; the lead's
   documented CI wait). `xargs -P N` / `parallel` around `gh` calls only warns.

8. An unquoted word that starts with `=` (deny, 2026-11-14). zsh (this Mac's Bash-tool shell) expands `=cmd` to the
   path of `cmd` and fails with `zsh: == not found` when there is none, and that error aborts the rest of a `;`
   chain: `echo ===; next` printed an error and never ran `next` (memory feedback_zsh_triple_equals_separator.md
   did not stop it). Probed: `echo ===`, `echo ==`, `echo =b`, `echo ="x"`, `echo ==$e`, `[ a == a ]`, `test a == a` and a
   `case` pattern `=*)` all fail; `echo =` passes, and so do `=(cmd)` (process substitution), `a=b`, `--x=y`, `\\===`,
   `[[ a == a ]]`, `(( 1 == 1 ))` and `$((1==1))`. Quoted words, heredoc bodies and comments do not count. The reason says
   to quote the word (`'==='`) or use `---`.
9. `paseo send` / `paseo agent send` and `ade-worker-run` with a double-quoted argument that holds a backtick or `$(`
   (deny, 2026-11-14; extended to `ade-worker-run` 2026-11-28). The shell runs that text before paseo or
   `ade-worker-run` sees the message/brief: a worker's `"... the `foo` call ..."` ran `foo`, and the text arrived
   with a hole in it. Single quotes, `--prompt-file FILE` (for `paseo send`), `--brief-file FILE` (for
   `ade-worker-run`), and python argv do not. An escaped `\\`` or `\\$(` and arithmetic `$((n*2))` are literal text
   and pass. A deliberate `"$(cat FILE)"` is denied too (assign it first: `ID=$(cat f); paseo send "$ID" ...`, or
   pass `--brief-file FILE` to `ade-worker-run`).

Platform (2026-12-17): rules 1, 3 and 6 (and the BSD-xargs and BSD-`ls` special cases of the rewrite) are about this Mac's BSD
userland, so they apply only where `_bsd_userland()` is true: `sys.platform == "darwin"`. On Linux the host's `sed`, `stat`,
`ls`, ... are GNU, bare `sed` and `stat -c` are right, and no `g` twin exists. Tests (and an operator on one host pretending
to be another) override the decision with `BASH_HABITS_PLATFORM=darwin|linux`. Every other rule (zsh words, pipe status,
`paseo send`, heredocs, `gh`, recursive grep) is about zsh or our own policy and applies everywhere. Bare `open` (rule 6) is
macOS-only too: `open-clean` exists only for the Mac `open`.

Words inside quotes, heredoc bodies and comments do not count. Fails open on any parse error.
The tool table is separate from bin/gnu-tools-check's, which flags every long option on its
basics (its job is to find code to review); a hook that blocks a live command must not guess.
10. A foreground wait (deny, 2026-12-24): `foreground_wait_reason`, docs/bash-habits-gate.md "Foreground waits".
    `BASH_HABITS_WAIT_OFF=1` turns off this rule alone.

Escape hatch for the operator: BASH_HABITS_GATE_OFF=1.
"""

import json
import os
import re
import shlex
import shutil
import sys
import time
from functools import lru_cache
from typing import NamedTuple

sys.dont_write_bytecode = True

PLATFORM_ENV = "BASH_HABITS_PLATFORM"


def _bsd_userland() -> bool:
    """True when the host's command-line tools are BSD (macOS), the only place rules 1 and 3 hold. `BASH_HABITS_PLATFORM`
    (`darwin` or `linux`) overrides `sys.platform` for tests; any other value is ignored."""
    forced = os.environ.get(PLATFORM_ENV, "").strip().lower()
    if forced in ("darwin", "linux"):
        return forced == "darwin"
    return sys.platform == "darwin"


FILTERS = frozenset({"tail", "head", "cut", "sort", "uniq", "column", "cat", "less", "more",
                     "tee", "tr", "gtr", "fold", "nl", "fmt", "wc", "gsed", "sed"})
WRAPPERS = frozenset({"env", "command", "exec", "time", "nice", "nohup", "builtin", "!"})
RC = "__RC__"

# GNU-only options on bare BSD tools, each probed on this Mac (2026-10-18; macOS 27, BSD
# userland). A tool left out (sort, cat, env, ...) accepted its GNU options when probed.
# Tools whose BSD version rejects every long option:
NO_LONG = frozenset("chmod chown cp mv rm mkdir touch ln wc cut tr du df stat date readlink "
                    "realpath".split())
LONG_OK = frozenset({"help", "version", ""})        # a usage probe, not a GNU-only habit
# Tools that take only some long options: the one BSD accepts (ls) or the ones it rejects.
LONG_ONLY = {"ls": {"color"}}
LONG_BAD = {
    "head": {"quiet", "silent", "verbose", "zero-terminated"},
    "tail": {"follow", "retry", "pid", "max-unchanged-stats", "sleep-interval"},
    "xargs": {"delimiter", "replace", "max-lines", "arg-file", "show-limits", "open-tty",
              "process-slot-var", "eof", "exit"},
    "grep": {"perl-regexp", "dereference-recursive", "initial-tab", "no-ignore-case",
             "exclude-from", "group-separator", "no-group-separator"},
}
# Short options BSD rejects, matched against an option word (a cluster's leading letters are
# only those BSD itself accepts, so `-Lc` is caught and a pattern like `-eP` is not).
SHORT_BAD = {
    "cp": r"-[tTu]", "mv": r"-[tTub]", "ln": r"-[rTtbS]", "date": r"-[jnRu]*d", "tr": r"-t",
    "cut": r"-z", "df": r"-[xB]", "du": r"-[AHLPIacghkmnsx]*b",
    "stat": r"-[FLnqrstx]*c", "readlink": r"-[nf]*[emqsvz]", "realpath": r"-q*[LPesmz]",
    "xargs": r"-[0oprtx]*[daiel]", "grep": r"-[abcEFGHhIiJLlMnOopqRrSsUVvwXxZz]*P",
}
# `xargs` options that take the next word, so it is not mistaken for the command.
XARGS_ARG = frozenset({"-E", "-I", "-J", "-L", "-n", "-P", "-R", "-S", "-s", "-d", "-a"})
# Long xargs options that take a separate operand (GNU; macOS xargs is BSD but agents
# often write GNU forms). Equals-attached forms (`--max-args=1`) are one word already.
XARGS_LONG_ARG = frozenset({
    "--max-args", "--max-chars", "--max-procs", "--arg-file", "--delimiter", "--process-slot-var",
})                                       # not --replace/--eof/--max-lines: GNU takes their value only as `--opt=value`
XARGS_NAMES = ("xargs", "gxargs")        # gxargs is GNU xargs: every scan reads past it like past xargs (adversary PR 2 round 8)
XARGS_NOARG_CLUSTER = re.compile(r"-[0oprtxv]+[EIJLnPRSsda]")     # `-0n 1`: no-value flags, then a value option whose value is the next word
XARGS_ATTACHED = re.compile(r"-[0oprtxv]*[EIJLnPRSsdaiel]\S*")    # `-n1`, `-d,`, `-i`, `-I{}`: the value (if any) is part of the word
XARGS_KNOWN_LONG = frozenset({
    "null", "delimiter", "arg-file", "max-args", "max-lines", "max-chars", "max-procs", "replace", "eof", "interactive",
    "no-run-if-empty", "open-tty", "verbose", "exit", "show-limits", "process-slot-var", "help", "version",
})


def _xargs_takes_value(a: str) -> bool:
    """True when the xargs option word `a` takes the NEXT word as its value."""
    return a in XARGS_ARG or a in XARGS_LONG_ARG or bool(XARGS_NOARG_CLUSTER.fullmatch(a))


def _xargs_bsd_only(xa: list[str]) -> bool:
    """True when an option word before the command of an `xargs` (the words after `xargs`) is one only BSD xargs has (`-J`,
    `-R`, `-S`, alone or last in a cluster of no-value flags such as `-tJ`): GNU findutils has none of them."""
    i = 0
    while i < len(xa):
        a = xa[i]
        if a == "--" or not a.startswith("-") or a == "-":
            return False
        if re.match(r"-[0oprtxv]*[JRS]", a):
            return True
        i += 2 if _xargs_takes_value(a) else 1
    return False


def _xargs_resolved(xa: list[str]) -> bool:
    """True when every option word before the command of an `xargs` (the words after `xargs`) is one this gate knows, so the
    inner command word was found for certain. An unknown option may take a value, and the word after it would then be read as
    the command while the real one hides behind it: such an xargs is never rewritten to `gxargs`."""
    i = 0
    while i < len(xa):
        a = xa[i]
        if a == "--" or not a.startswith("-") or a == "-":
            return True
        if a.startswith("--"):
            name, eq, _ = a[2:].partition("=")
            if name not in XARGS_KNOWN_LONG:
                return False
            i += 2 if (not eq and a in XARGS_LONG_ARG) else 1
        elif re.fullmatch(r"-[0oprtxv]+", a) or XARGS_ATTACHED.fullmatch(a) or _xargs_takes_value(a):
            i += 2 if _xargs_takes_value(a) else 1
        else:
            return False
    return True
# Recursive grep/ggrep (2026-10-22). A leading -H/-L/-P on find is unrelated and is left alone.
TREE_GREP = frozenset({"grep", "ggrep", "egrep", "fgrep", "gegrep", "gfgrep"})
TREE_GREP_REASON = (
    "A recursive grep walks every file. Scope it, or use `rg -n -l PAT PATH` "
    "(always a path; site-djbclark skill setup-modern-cli). A filename uses "
    "`plocate -i NAME` when `/opt/homebrew/var/lib/plocate/plocate.db` is fresh enough "
    "(nightly 03:30; it does not search contents). `ggrep` is for one file that needs a "
    "GNU flag. On 2026-10-22 `grep -rl` over `~/src` and `~/ops` ran 38 min at one core. "
    "`rg` skips hidden, gitignored and binary files (add `--hidden --no-ignore` for hidden or ignored files, `--text` for "
    "binary ones)."
)


def tree_grep(tool: str, args: list[str]) -> bool:
    """True when grep/ggrep is asked to walk a tree. A pipe or one file is not one."""
    if os.path.basename(tool) not in TREE_GREP:
        return False
    for a in option_words(args):
        if a in ("--recursive", "--dereference-recursive"):
            return True
        if len(a) > 1 and a.startswith("-") and not a.startswith("--") and re.search(r"[rR]", a[1:]):
            return True
    return False


# find primaries BSD does not know (a leading -H/-L/-P is BSD's own and is left alone).
FIND_BAD = frozenset({"-printf", "-fprint", "-fprint0", "-fprintf", "-fls", "-regextype",
                      "-xtype", "-executable", "-readable", "-writable", "-files0-from",
                      "-daystart", "-warn", "-nowarn", "-context", "-used"})


def _blank_quotes(s: str) -> str:
    """Blank quoted strings in one left-to-right scan: an apostrophe inside "..." is text (two
    regexes paired it with the next real `'` and hid every command between them), a backslash
    escapes the next character (and inside `$'...'`), and a comment is dropped. An unterminated
    quote stays as one character and the scan goes on after it, so the text after it is still
    checked (it fails toward denying, as the old regexes did)."""
    out, i, n = [], 0, len(s)
    while i < n:
        ch = s[i]
        if ch == "\\":
            out.append(s[i:i + 2])
            i += 2
        elif ch == "#" and (i == 0 or s[i - 1].isspace() or s[i - 1] in ";&|("):
            j = s.find("\n", i)
            i = n if j < 0 else j
        elif ch == "'":
            j = i + 1
            if out and out[-1] == "$":               # $'...': a backslash escapes the next character
                while j < n and s[j] != "'":
                    j += 2 if s[j] == "\\" else 1
            else:
                k = s.find("'", j)
                j = n if k < 0 else k
            if j >= n:
                out.append("'")
                i += 1
            else:
                out.append("''")
                i = j + 1
        elif ch == '"':
            j = i + 1
            while j < n and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            if j >= n:
                out.append('"')
                i += 1
            else:
                out.append(f'"{RC}"' if "$?" in s[i:j] else '""')
                i = j + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _heredoc_terminates(line: str, delimiter: str, strip_tabs: bool) -> bool:
    """A delimiter is exact; only <<- removes leading tab characters."""
    return (line.lstrip("\t") if strip_tabs else line) == delimiter


def _heredoc_introducers(line: str, state, source: str, offset: int):
    """Recognize unescaped shell redirects, not quoted/comment delimiter examples."""
    quote, arithmetic = state or (None, 0)
    matches, i = [], 0
    while i < len(line):
        ch = line[i]
        if quote is not None:
            if ch == "\\" and quote != "'":
                i += 2
                continue
            if ch == quote[-1]:
                quote = None
        elif ch == "\\":
            i += 2
            continue
        elif ch == "#" and (i == 0 or line[i - 1].isspace() or line[i - 1] in ";&|("):
            break
        elif ch in "'\"":
            quote = "$'" if ch == "'" and i > 0 and line[i - 1] == "$" else ch
        elif arithmetic:
            arithmetic += (ch == "(") - (ch == ")")
        elif line.startswith("((", i):
            # `$((cmd); tail)` starts a subshell, so its redirects are real.
            # Classify against the complete source: true arithmetic may span lines.
            arithmetic = 2 if i == 0 or line[i - 1] != "$" or \
                _is_arithmetic_expansion(source, offset + i - 1) else 0
            i += 2
            continue
        elif ch == "<" and (i == 0 or line[i - 1] != "<") and not line.startswith("<<<", i):
            match = re.match(r"<<(-?)\s*(['\"]?)(\w+)\2", line[i:])
            if match:
                matches.append(match)
                i += match.end()
                continue
        i += 1
    return matches, (quote, arithmetic)


def _line_offsets(lines: list[str]) -> list[int]:
    offsets, offset = [], 0
    for line in lines:
        offsets.append(offset)
        offset += len(line) + 1
    return offsets


def strip_literals(c: str) -> str:
    """Drop heredoc bodies, quoted strings and comments; a quoted `$?` leaves a marker."""
    out, lines, i, quote = [], c.split("\n"), 0, None
    offsets = _line_offsets(lines)
    while i < len(lines):
        out.append(lines[i])
        matches, quote = _heredoc_introducers(lines[i], quote, c, offsets[i])
        for m in matches:
            i += 1
            while i < len(lines) and not _heredoc_terminates(lines[i], m.group(3), m.group(1) == "-"):
                i += 1
        i += 1
    s = "\n".join(out)
    s = _blank_quotes(s)
    s = s.replace("$?", RC)
    s = re.sub(r"(?m)(^|\s)#.*$", r"\1", s)
    # `|&` is a pipe, and redirections are not control operators
    s = s.replace("|&", "|")
    return re.sub(r"\d*>&\d*-?|&>>?|<&\d*", " ", s)


def _arithmetic_close(text: str, close: int) -> bool:
    return text[close + 1:close + 2] == ")"


def command_views(plain: str) -> list[str]:
    """The command line as separate commands: the outer one with each `$(...)`, `<(...)` and
    `>(...)` replaced by a placeholder word, then the body of every substitution (nested ones
    included, each replaced in its parent the same way).

    `gh api x $(echo $r | cut -d/ -f1):master --jq .y` must not give `cut` the text after the `)`
    (2026-11-02: that made the gate deny `cut --jq`), and `cut -d$(printf , | cut -c1) --complement`
    must still give the outer `cut` its `--complement`, so each command is checked on its own
    text. A bare `(` group, a regex group (`=~ ^(awk|sed)$`) and an extended glob (`@(awk|sed)`)
    stay inline: they are argument text, not a command. An arithmetic expansion `$((...))` runs
    no command, so its expression is dropped (`echo $((sed + 1))`, `$((1<(sed)))`), except for
    the backtick and `$(` substitutions inside it, which do run. `$((a); b)` is a substitution
    around a subshell, not arithmetic: bash reads `$((` as arithmetic only when its closing `)`
    is directly followed by another `)`. A backslash-escaped character is filename or argument
    content (`find . -name foo\\)`, `\\$(`), never a delimiter. An unclosed substitution is
    still checked, as its own view."""
    views: list[str] = []
    # open groups: (kind, text collected so far); kind is "sub" (`$(`, `<(`, `>(`), "arith"
    # (`$((`) or "group" (a bare `(`); the bottom entry is the outer command
    stack: list[tuple[str, list[str]]] = [("group", [])]
    i = 0
    while i < len(plain):
        ch = plain[i]
        if ch == "\\":
            stack[-1][1].append(plain[i:i + 2])
            i += 2
        elif plain.startswith("$((", i):
            stack.append(("arith", []))
            i += 3
        elif ch == "$" and plain[i + 1:i + 2] == "(":
            stack.append(("sub", []))
            i += 2
        elif ch in "<>" and plain[i + 1:i + 2] == "(" and not any(k == "arith" for k, _ in stack):
            stack.append(("sub", []))  # a process substitution; inside arithmetic `<(` compares
            i += 2
        elif ch == "(":
            stack.append(("group", []))
            i += 1
        elif ch == ")" and len(stack) > 1:
            kind, body = stack.pop()
            text = "".join(body)
            if kind == "sub":
                views.append(text)
                stack[-1][1].append("X")
            elif kind == "arith" and not _arithmetic_close(plain, i):
                # `$((a); b)`: a subshell inside a substitution; the `(` was a group all along
                stack.append(("sub", ["(" + text + ")"]))
            elif kind == "arith":
                views.extend(_backtick_bodies(text))
                stack[-1][1].append("X")
                i += 1  # the closing `))`
            else:
                stack[-1][1].append("(" + text + ")")
            i += 1
        else:
            stack[-1][1].append(ch)
            i += 1
    while len(stack) > 1:  # unclosed: a substitution is its own command, a bare `(` stays inline
        kind, body = stack.pop()
        text = "".join(body)
        if kind == "sub":
            views.append(text)
        elif kind == "arith":
            views.extend(_backtick_bodies(text))
        else:
            stack[-1][1].append("(" + text)
    return ["".join(stack[0][1])] + views


def _backtick_bodies(text: str) -> list[str]:
    """Backtick command bodies, including escaped nested substitutions inside arithmetic.

    A backslash protects a backtick from closing the current pair. Bash removes
    that escape when executing its body, where the nested pair becomes active.
    Use a worklist rather than recursion for arbitrarily nested input.
    """
    bodies: list[str] = []
    pending = [text]
    while pending:
        source = pending.pop()
        body: list[str] | None = None
        i = 0
        while i < len(source):
            ch = source[i]
            if ch == "\\" and i + 1 < len(source):
                nxt = source[i + 1]
                if body is not None:
                    # Backtick substitution removes escapes only for these chars.
                    body.append(nxt if nxt in "\\$`" else ch + nxt)
                i += 2
                continue
            if ch == "`":
                if body is None:
                    body = []
                else:
                    command = "".join(body)
                    bodies.append(command)
                    pending.append(command)
                    body = None
            elif body is not None:
                body.append(ch)
            i += 1
    return bodies


def words(stage: str) -> list[str]:
    """A stage's words; `$(`, backticks, `(` and `{` start a command, so they split too. Only an option word (`--replace={}`,
    `-i{}`) or an assignment (`A={}`) keeps a glued brace: splitting there left `}` as the "command" of `xargs --replace={} open
    {}` and hid the `open` (adversary PR 2 round 10). Any other word still splits, so `open{,}` (the shell runs `open open`)
    reads as `open`."""
    out: list[str] = []
    for word in re.split(r"\s+|\$\(|`|\(", stage):
        if word.startswith("-") or re.match(r"\w+=", word):
            out.append(word)
        else:
            out.extend(part for part in word.split("{") if part)
    return [w for w in out if w]


def _skip_xargs_opts(w: list[str]) -> list[str]:
    """Drop xargs option words (and their operands) so the command is not mistaken for a flag value.

    Codex P2 on #522: `xargs -n 1 open` must not leave `1` as the command word (that would
    miss a bare `open` and let the agent environment leak into the launched app).
    """
    while w:
        a = w[0]
        if a == "--":
            return w[1:]
        if not a.startswith("-") or a == "-":
            break
        if _xargs_takes_value(a):
            w = w[2:] if len(w) > 1 else []
            continue
        # Combined short opts that end in a takes-arg letter (`-n1` is one word; `-n` alone
        # is handled above). `--max-args=1` is also one word.
        w = w[1:]
    return w


def command_word(stage: str) -> tuple[str, list[str]]:
    """The command a pipeline stage runs, past VAR=x prefixes, wrappers, sudo/xargs/timeout and
    their flags; plus the words after it. (`sudo -u USER` would take USER as the command: rare,
    and it only fails open.)"""
    w = words(stage)
    while w:
        head = w[0]
        if re.fullmatch(r"\w+=\S*", head) or head in WRAPPERS:
            w = w[1:]
        elif head in ("sudo", "timeout", "gtimeout", *XARGS_NAMES):
            w = w[1:]
            if head in XARGS_NAMES:
                w = _skip_xargs_opts(w)
            else:
                while w and w[0].startswith("-"):
                    w = w[1:]
            if head.endswith("timeout") and w:
                w = w[1:]                       # the duration
        else:
            return head, w[1:]
    return "", []


def option_words(args: list[str], takes: frozenset = frozenset()) -> list[str]:
    """The leading option words of a command's arguments, up to `--` or the first operand;
    an option in `takes` also consumes the word after it (its value)."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a == "--" or not a.startswith("-") or a == "-":
            break
        else:
            out.append(a)
            skip = a in takes
    return out


def gnu_only(tool: str, args: list[str]) -> str | None:
    """The first GNU-only option `tool` is given, or None (see the table above). Always None off macOS: the tools are GNU there."""
    if not _bsd_userland():
        return None
    if tool == "find":
        for i, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok", "-okdir"):
                break
            if a in FIND_BAD:
                return a
            if a == "-perm" and i + 1 < len(args) and args[i + 1].startswith("/"):
                return f"-perm {args[i + 1]}"
        return None
    opts = option_words(args, XARGS_ARG if tool == "xargs" else frozenset())
    for i, a in enumerate(opts):
        if a.startswith("--"):
            name, _, value = a[2:].partition("=")
            if name in LONG_OK:
                continue
            if tool in NO_LONG or (tool in LONG_ONLY and name not in LONG_ONLY[tool]) \
                    or name in LONG_BAD.get(tool, ()):
                return "--" + name
            if tool in ("head", "tail") and name in ("lines", "bytes") and re.match(r"-\d", value):
                return a
        elif a in ("-n", "-c") and tool == "head" and i + 1 < len(args):
            if re.fullmatch(r"-\d+", opts[i + 1] if i + 1 < len(opts) else ""):
                return f"{a} {opts[i + 1]}"
        elif tool == "head" and re.fullmatch(r"-[nc]-\d+", a):
            return a
        elif tool in SHORT_BAD and re.match(SHORT_BAD[tool], a):
            return a
    return None


def xargs_args(stage: str, names: tuple = ("xargs",)) -> list[str]:
    """The words after an `xargs` that starts this stage (past VAR=x, wrappers, sudo), else []. Only `xargs` is the subject
    of rule 3 (`gxargs` takes GNU options), so `names` is widened only to locate the inner command."""
    w = words(stage)
    while w:
        if re.fullmatch(r"\w+=\S*", w[0]) or w[0] in WRAPPERS:
            w = w[1:]
        elif w[0] == "sudo":
            w = w[1:]
            while w and w[0].startswith("-"):
                w = w[1:]
        elif w[0] in ("timeout", "gtimeout"):            # as command_word reads past them: options, then the duration
            w = w[1:]
            while w and w[0].startswith("-"):
                w = w[1:]
            w = w[1:]
        else:
            return w[1:] if w[0] in names else []
    return []


OPEN_REASON = ("Launch apps and URLs with `~/src/djbclark-ade/bin/open-clean`, not bare `open`: "
               "macOS `open` hands your whole environment to the app it starts. On 2026-11-02 an "
               "agent's `open -a` left CLAUDE_CODE_CHILD_SESSION and CLAUDE_CODE_SESSION_ID in "
               "Quicksilver, then in Ghostty and every shell in it, so each `claude` there lost "
               "its transcript and relay took those shells for the agent. `open-clean` takes the "
               "same arguments and runs `/usr/bin/open` with HOME, USER, LOGNAME, a fixed PATH, "
               "LANG/LC_* and TMPDIR only. `env -i HOME=\"$HOME\" /usr/bin/open ...` also passes.")


def bare_open(stage: str) -> bool:
    """True when the stage's command word is `open` or `/usr/bin/open` (past VAR=x, wrappers,
    sudo/xargs/timeout) and nothing scrubs the environment first: `env -i`, `env -` or
    `env --ignore-environment` before it make it a clean launch. `xdg-open`, `opencode` and
    `open` as an argument never match: only the command word does. Always False off macOS: `open` is the Mac launcher
    whose environment leak `bin/open-clean` (macOS only) closes; on Linux `open` is `openvt` or a distro alias, and the
    rewrite would send the command to a tool that exits 2."""
    if not _bsd_userland():
        return False
    w = words(stage)
    scrubbed = False
    while w:
        head = w[0]
        if head == "env":
            w = w[1:]
            while w and w[0].startswith("-") and w[0] != "--":
                if w[0] in ("-i", "-", "--ignore-environment") or (
                        not w[0].startswith("--") and "i" in w[0][1:]):
                    scrubbed = True
                w = w[2:] if w[0] in ("-u", "-C", "-S", "-P") else w[1:]
        elif re.fullmatch(r"\w+=\S*", head) or head in WRAPPERS:
            w = w[1:]
        elif head in ("sudo", "timeout", "gtimeout", *XARGS_NAMES):
            w = w[1:]
            if head in XARGS_NAMES:
                w = _skip_xargs_opts(w)
            else:
                while w and w[0].startswith("-"):
                    w = w[1:]
            if head.endswith("timeout") and w:
                w = w[1:]
        else:
            return head in ("open", "/usr/bin/open") and not scrubbed
    return False


GH_CANDIDATES = 4        # words named gh tried as the command word (see gh_args)
GH_WATCH_MIN_INTERVAL = 60  # seconds; None would make every watcher a denial
# Words that only introduce the next command (or wrap it with options of their own).
SHELL_KW = frozenset({"do", "then", "else", "elif", "if", "while", "until"})
EXTRA_WRAP = frozenset({"rtk", "bg", "bgrun", "setsid", "caffeinate", "stdbuf", "ionice", "chronic",
                        "unbuffer"})
GH_WATCH_REASON = (
    "Never watch CI with `{what}` (docs/dispatch-footer.md item 20: never wait on CI). Every "
    "agent shares one GitHub token with a 5000/h API quota (REST and GraphQL are counted "
    "separately); on 2026-11-14 four `gh run watch` "
    "at gh's default 3 s interval emptied it from 10:22Z to 11:22Z and blocked every agent's gh "
    "work, and a watcher also keeps you busy and deaf to the lead's messages. Instead: for "
    "github.com PRs, use `gh-pr-wait` or `gh event listen` (Event Streams SSE, event-driven "
    "with slow safety-net re-checks and >= 60 s polling fallback) in the lead's background; "
    "for a pushed branch with no PR yet, open a draft PR first and use `gh-pr-wait`; "
    "workers still report \"CI running\" with the run URL and end the turn. Otherwise use "
    "one-shot `gh run view RUN --json status,conclusion`, or a background loop that sleeps "
    "60 s or more between one-shot checks. The lead's single polling watcher passes with "
    "`--interval 60` (or more)."
)
GH_POLL_LOOP_WARNING = (
    "Sub-60 s polling loop around `gh {subcmd}` (`sleep {secs}`) draws on the shared 5000/h "
    "GitHub API quota (docs/dispatch-footer.md item 20, skills/gh-event-streams/SKILL.md). "
    "For github.com PRs, run `gh-pr-wait OWNER/REPO#N --for checks --json` (Event Streams SSE) "
    "in the lead's background instead. For a pushed branch with no PR yet, open a draft PR first "
    "and use `gh-pr-wait`, or sleep 60 s or more (`sleep 60`+) between one-shot checks."
)
GH_POLL_MIN_SLEEP = 60.0
GH_POLL_SUBCMDS = frozenset({("run", "list"), ("run", "view"), ("pr", "checks"), ("pr", "view")})
SLEEP_DUR_RE = re.compile(r"^(?P<num>(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+))(?P<unit>[smhdSMHD])?$")
SLEEP_UNITS = {"": 1.0, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}
LOOP_KW_RE = re.compile(r"(?:^|[;&|(\n{])\s*(?:while|until|for)\b")
GH_FANOUT_WARNING = (
    "Parallel `gh` calls (`xargs -P` / `parallel`) draw on the one 5000/h API quota every agent "
    "shares (2026-11-14: it hit 0 for an hour). A script making more than ~200 GitHub API calls "
    "first reads `gh api rate_limit`, paces itself, stops at remaining < 500 and batches with "
    "GraphQL (docs/dispatch-footer.md item 26)."
)
GH_FANOUT_CMD = re.compile(r"\bgh\s+(?:(?:-R|--repo)\s+\S+\s+)?"
                           r"(?:api|pr|run|issue|repo|search|release|workflow)\b")
SHELL_C = re.compile(
    r"""(?:^|[;&|(\n{]|\$\()[ \t]*(?:[\w=./{}%-]+[ \t]+){0,4}(?P<sh>(?:[\w./-]*/)?(?:ba|z|da)?sh)\s+"""
    r"""(?:-{1,2}[A-Za-z0-9][\w-]*(?:\s+\w+)?\s+)*?-[A-Za-z]*c\s+('[^']*'|"(?:[^"\\]|\\.)*")""")
SHELL_HEREDOC = re.compile(
    r"""(?:^|[;&|(]|&&)[ \t]*(?:[\w=./-]+[ \t]+){0,3}(?:[\w./-]*/)?(?:ba|z|da)?sh\b[^<\n]*<<-?\s*"""
    r"""['"]?(\w+)['"]?""")
SHELL_PIPED_HEREDOC = re.compile(
    r"""<<-?\s*['"]?(\w+)['"]?[^\n]*\|\s*(?:[\w./-]*/)?(?:ba|z|da)?sh\b""")
# `""`/`''` is what strip_literals leaves of a quoted `"VAR=$X"` after env/sudo (a quoted assignment is still an assignment);
# an unquoted `VAR=x` between or before them is skipped too (`env -i A=1 "B=$X" gh ...`: lw-01, #694 review C1)
_PLACEHOLDERS = r"(?:(?:\"\"|''|\w+=\S*)\s+)*"
ENV_OPTS = re.compile(r"(?<![\w./-])env\s+(?:(?:-[A-Za-z]*[uCSP]|--(?:unset|chdir|split-string))\s+\S+\s+|-\S+\s+)*"
                      + _PLACEHOLDERS)
NICE_OPTS = re.compile(r"(?<![\w./-])nice\s+(?:-n\s+\S+\s+|--adjustment\s+\S+\s+|-\S+\s+)*")
SUDO_OPTS = re.compile(r"(?<![\w./-])sudo\s+(?:(?:-[A-Za-z]*[ugphCDRTU]|--(?:user|group|host|prompt|chdir|chroot|role|type))"
                       r"\s+\S+\s+|-\S+\s+)*" + _PLACEHOLDERS)
COMMAND_OPTS = re.compile(r"(?<![\w./-])(?:command|builtin)\s+(?:-\S+\s+)*")
EXEC_OPTS = re.compile(r"(?<![\w./-])exec\s+(?:-a\s+\S+\s+|-\S+\s+)*")
REDIRECT_WORD = re.compile(r"\d*(?:>>?|<<?<?|&>>?|>&|<&)")
QUOTED_NUMBER = re.compile(r"""(?<=[\s=])(['"])([0-9]{1,9})\1""")


def quoted_spans(text: str) -> list[tuple[int, int, str]]:
    """(start, end, opener) of each single- or double-quoted span, left to right: a backslash
    escapes the next character outside single quotes, and a `#` at a word start is a comment."""
    spans, i, n = [], 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
        elif ch == "#" and (i == 0 or text[i - 1].isspace() or text[i - 1] in ";&|("):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif ch in "'\"":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if (ch == '"' and text[j] == "\\") else 1
            spans.append((i, min(j + 1, n), ch))
            i = j + 1
        else:
            i += 1
    return spans


def _in_prose(text: str, spans: list[tuple[int, int, str]], pos: int) -> bool:
    """True when `pos` sits in quoted text that is not run: a double-quoted span holding a
    `$(` or backtick substitution before `pos` does run it."""
    for a, b, q in spans:
        if a <= pos < b:
            seg = re.sub(r"\\.", "", text[a:pos])          # escaped `\`` and `\$(` are text
            seg = re.sub(r"\$\([^()]*\)|`[^`]*`", "", seg)  # a closed substitution already ran
            return not (q == '"' and re.search(r"\$\(|`", seg))
    return False


@lru_cache(maxsize=64)
def _closing_paren_table(text: str, n: int) -> dict[tuple[int, bool], int]:
    return {}


def _closing_paren(text: str, i: int, arithmetic: bool = False, limit: int | None = None) -> int:
    """Index of the `)` that closes a `$(` whose body starts at `i`, or len(text) if unclosed. With `limit`, the text
    is read only up to there (a caller that scans a region of its own) and `limit` stands for an unclosed one."""
    n = len(text) if limit is None else min(limit, len(text))
    # Explicit call frames keep deeply nested substitutions off Python's call
    # stack. Results are pure offsets, including the arithmetic trial parse;
    # sharing one table per (text, n) makes repeated scans (e.g. `$((` x 2000
    # in `_heredoc_introducers`) linear instead of quadratic.
    results = _closing_paren_table(text, n)
    if (i, arithmetic) in results:
        return results[(i, arithmetic)]
    frames = [[i, arithmetic, i, 1, []]]
    while frames:
        frame = frames[-1]
        start, mode, j, depth, pending = frame
        key = (start, mode)
        if j >= n:
            results[key] = n
            frames.pop()
            continue
        c = text[j]
        if c == "\\":
            frame[2] = j + 2
            continue
        if c == "'":
            k = text.find("'", j + 1)
            frame[2] = n if k < 0 else k + 1
            continue
        if c == '"':
            j += 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            frame[2] = j + 1
            continue
        if c == "$" and j + 1 < n and text[j + 1] == "(":
            nested_arithmetic = False
            if text.startswith("$((", j, n):
                trial = (j + 3, True)
                if trial not in results:
                    frames.append([trial[0], trial[1], trial[0], 1, []])
                    continue
                inner = results[trial]
                nested_arithmetic = inner + 1 < n and _arithmetic_close(text, inner)
            nested = (j + 2, nested_arithmetic)
            if nested not in results:
                frames.append([nested[0], nested[1], nested[0], 1, []])
                continue
            frame[2] = results[nested] + 1
            continue
        if not mode and c == "<" and (j == 0 or text[j - 1] != "<") and not text.startswith("<<<", j):
            match = re.match(r"<<(-?)\s*(['\"]?)(\w+)\2", text[j:])
            if match:
                pending.append((match.group(3), match.group(1) == "-"))
                frame[2] = j + match.end()
                continue
        if c == "\n" and pending:
            j += 1
            for delimiter, strip_tabs in pending:
                while j < n:
                    end = text.find("\n", j)
                    end = n if end < 0 else end
                    line, j = text[j:end], end + 1
                    if _heredoc_terminates(line, delimiter, strip_tabs):
                        break
                else:
                    j = n
                    break
            pending.clear()
            frame[2] = j
            continue
        if c == "(":
            frame[3] = depth + 1
        elif c == ")":
            frame[3] = depth - 1
            if frame[3] == 0:
                results[key] = j
                frames.pop()
                continue
        frame[2] = j + 1
    return results[(i, arithmetic)]


def _is_arithmetic_expansion(text: str, opening: int, limit: int | None = None) -> bool:
    if not text.startswith("$((", opening):
        return False
    n = len(text) if limit is None else min(limit, len(text))
    inner = _closing_paren(text, opening + 3, True, limit=limit)
    return inner + 1 < n and _arithmetic_close(text, inner)


def live_bodies(text: str) -> list[str]:
    """Bodies of the `$(...)` and backtick substitutions bash runs: in double quotes and out of
    them, not in single quotes, comments or after a backslash. `strip_literals` blanks a double-quoted
    string whole, so command_views never sees a substitution there, and it does not split backticks."""
    out: list[str] = []
    # Explicit span frames avoid Python recursion limits and quadratic string
    # slicing on deeply nested `$((...))` arithmetic expressions.
    frames = [[0, len(text), 0, False]]
    while frames:
        frame = frames[-1]
        i, n, span_start, dq = frame
        if i >= n:
            frames.pop()
            continue
        ch = text[i]
        if ch == "\\":
            frame[0] = i + 2
        elif not dq and ch == "'":
            k = text.find("'", i + 1, n)
            frame[0] = n if k < 0 else k + 1
        elif not dq and ch == "#" and (i == span_start or text[i - 1].isspace() or text[i - 1] in ";&|("):
            k = text.find("\n", i, n)
            frame[0] = n if k < 0 else k
        elif ch == '"':
            frame[3] = not dq
            frame[0] = i + 1
        elif ch == "`":
            j, body = i + 1, []
            while j < n and text[j] != "`":
                if text[j] == "\\" and j + 1 < n and text[j + 1] in "\\$`":
                    j += 1
                body.append(text[j])
                j += 1
            out.append("".join(body))
            frame[0] = j + 1
        elif ch == "$" and i + 1 < n and text[i + 1] == "(":
            lim = n if (dq and n < len(text)) else None
            arithmetic = _is_arithmetic_expansion(text, i, lim)
            end = min(_closing_paren(text, i + 2, arithmetic, limit=lim), n)
            frame[0] = end + 1                         # its inside is scanned fresh, by the next frame/caller
            if arithmetic:
                # Arithmetic operators are not shell redirections. Only nested
                # command substitutions/backticks inside the expression execute.
                inner_start = i + 3
                inner_end = max(inner_start, end - 1)
                if inner_start < inner_end:
                    frames.append([inner_start, inner_end, inner_start, False])
            else:
                out.append(text[i + 2:end])
        else:
            frame[0] = i + 1
    return out


def _join_continuations(c: str) -> str:
    """Join backslash-newline pairs (an odd run of backslashes), outside heredoc bodies."""
    out, lines, i, state = [], c.split("\n"), 0, None
    offsets = _line_offsets(lines)
    pending: list[str] = []
    while i < len(lines):
        if i + 1 < len(lines) and re.search(r"(?<!\\)(?:\\\\)*\\$", lines[i]):
            pending.append(lines[i][:-1])
            i += 1
            continue
        line = "".join(pending) + lines[i]
        source, offset = (c, offsets[i])
        if pending and "$((" in line:
            source, offset = line + "\n" + "\n".join(lines[i + 1:]), 0
        pending = []
        out.append(line)
        matches, state = _heredoc_introducers(line, state, source, offset)
        for m in matches:                              # copy data and its exact delimiter untouched
            i += 1
            while i < len(lines) and not _heredoc_terminates(lines[i], m.group(3), m.group(1) == "-"):
                out.append(lines[i])
                i += 1
            if i < len(lines):
                out.append(lines[i])
        i += 1
    if pending:
        out.append("".join(pending))
    return "\n".join(out)


def _split_heredocs(c: str) -> tuple[str, list[str]]:
    """(the command without heredoc bodies, the bodies whose delimiter is unquoted). A body is data, not commands, but the
    shell expands `$...` in an unquoted-delimiter body before whatever reads it runs; `<<'EOF'` and `<<"EOF"` keep it literal."""
    out, bodies, lines, i, state = [], [], c.split("\n"), 0, None
    offsets = _line_offsets(lines)
    while i < len(lines):
        out.append(lines[i])
        matches, state = _heredoc_introducers(lines[i], state, c, offsets[i])
        for m in matches:
            i += 1
            first = i
            while i < len(lines) and not _heredoc_terminates(lines[i], m.group(3), m.group(1) == "-"):
                i += 1
            if not m.group(2):
                bodies.append("\n".join(lines[first:i]))
            if i < len(lines):
                out.append(lines[i])  # recursive substitutions still need their verified delimiter
        i += 1
    return "\n".join(out), bodies


def _drop_heredocs(c: str) -> str:
    """The command without heredoc bodies (their text is data, not commands)."""
    return _split_heredocs(c)[0]


def _drop_redirections(stage: str) -> list[str]:
    """The stage's words without redirections (`gh>log run watch 9` is `gh run watch 9`; `2>&1`, `>f`, `> f`)."""
    w = re.sub(r"(?<=[A-Za-z])(?=[<>])", " ", stage).split()
    out, i = [], 0
    while i < len(w):
        x = w[i]
        if REDIRECT_WORD.fullmatch(x):
            i += 2                                  # the operator and its target
            continue
        if not REDIRECT_WORD.match(x):
            out.append(x)
        i += 1
    return out


def gh_args(stage: str) -> list[list[str]]:
    """The words after `gh` when the stage runs it (past VAR=x, wrappers, `timeout N`, `bg`,
    `rtk`, `do`/`then`), else []. One entry per reading: a wrapper option's value may itself be
    named `gh` (`sudo -u gh gh run watch`), so each of the first GH_CANDIDATES words named `gh`
    or `gh-pr-checks` is tried as the command word and the caller denies when any reading is a watcher."""
    # `sudo -u USER gh`, `env -i VAR=x gh`, `nice -n 10 gh`: only the words before the candidate
    # (an argument such as `-R o/env` or a branch named `env` must not be read as a wrapper)
    w = _drop_redirections(stage)
    stage = " ".join(w)
    cands = [n for n, x in enumerate(w) if os.path.basename(x) in ("gh", "gh-pr-checks")]
    out: list[list[str]] = []
    for k in cands[:GH_CANDIDATES] or [0]:
        st = stage
        if k:
            pre = " ".join(w[:k]) + " "
            pre = SUDO_OPTS.sub("sudo ", pre)
            pre = EXEC_OPTS.sub("exec ", COMMAND_OPTS.sub("command ", pre))
            pre = ENV_OPTS.sub("env ", NICE_OPTS.sub("nice ", pre))
            st = pre + " ".join(w[k:])
        out += _gh_args_one(st)
    return out


def _gh_args_one(stage: str) -> list[list[str]]:
    for _ in range(8):
        head, rest = command_word(stage)
        base = os.path.basename(head)
        if base == "deadline" and "--" in rest:       # `deadline run ... -- gh ...`
            stage = " ".join(rest[rest.index("--") + 1:])      # inner words were normalised by gh_args
            continue
        if base == "gh-pr-checks":                    # bin/gh-pr-checks forwards to `gh pr checks`
            fwd, k = [], 0
            while k < len(rest):
                if rest[k] == "--":                   # everything after goes to gh as is
                    fwd += rest[k + 1:]
                    break
                if rest[k] == "--budget":
                    k += 1
                elif rest[k] != "--no-deadline" and not rest[k].startswith("--budget="):
                    fwd.append(rest[k])
                k += 1
            return [["pr", "checks"] + fwd]
        if base in SHELL_KW or base in EXTRA_WRAP:
            while base in EXTRA_WRAP and rest and rest[0].startswith("-"):
                rest = rest[1:]
            if base == "rtk" and rest and rest[0] == "proxy":   # `rtk proxy CMD` runs CMD unfiltered
                rest = rest[1:]
            stage = " ".join(rest)
            continue
        return [rest] if base == "gh" else []
    return []


def gh_watch(args: list[str]) -> str | None:
    """The command text when `gh ARGS` is `run watch` or `pr checks --watch` without a
    `--interval` of GH_WATCH_MIN_INTERVAL or more, else None."""
    pos: list[str] = []
    i = 0
    while i < len(args) and len(pos) < 2:
        a = args[i]
        if a == "--":
            return None
        if a in ("-R", "--repo"):
            i += 1
        elif not a.startswith("-"):
            pos.append(a)
        i += 1
    rest = args[i:]
    if "--" in rest:
        rest = rest[:rest.index("--")]
    if pos == ["run", "watch"]:
        what = "gh run watch"
    elif pos == ["pr", "checks"] and any(
            a == "--watch" or (a.startswith("--watch=") and a[8:].lower() not in
                               ("false", "f", "0")) for a in rest):
        what = "gh pr checks --watch"
    else:
        return None
    interval = None
    j = 0
    while j < len(rest):
        a = rest[j]
        val = None
        if a in ("-i", "--interval"):
            val = rest[j + 1] if j + 1 < len(rest) else ""
            j += 1
        elif a.startswith("--interval="):
            val = a[11:]
        elif a.startswith("-i") and not a.startswith("--"):
            val = a[2:].lstrip("=")
        if val is not None:
            interval = val
        j += 1
    if GH_WATCH_MIN_INTERVAL is not None and interval is not None and \
            re.fullmatch(r"[1-9][0-9]{0,8}", interval) and \
            int(interval) >= GH_WATCH_MIN_INTERVAL:
        return None
    return GH_WATCH_REASON.format(what=what)


QUOTED_VALUE = re.compile(r"""(?<==)(["'])(\w+)\1""")     # `--watch="false"` reads as `--watch=false`


def gh_watch_in(text: str, depth: int = 0) -> str | None:
    """A gh-watch denial for any stage of `text`, looking inside `bash -c '...'` bodies and
    heredocs fed to a shell."""
    orig = QUOTED_NUMBER.sub(r"\2", QUOTED_VALUE.sub(r"\2", text))           # `--interval "60"` is 60
    # a backslash-newline joins lines (an odd run of backslashes only), but not inside a heredoc body
    text = _join_continuations(orig)
    plain = strip_literals(text)
    for view in command_views(plain):
        for pipeline in re.split(r"&&|\|\||;|\n|&", view):
            for stage in re.split(r"\|&?", pipeline):
                for args in gh_args(stage):
                    reason = gh_watch(args)
                    if reason:
                        return reason
    raw = _drop_heredocs(text)
    if depth < 4:
        for body in live_bodies(raw):
            reason = gh_watch_in(body, depth + 1)
            if reason:
                return reason
    if depth < 3:
        spans = quoted_spans(raw)
        for m in SHELL_C.finditer(raw):
            if _in_prose(raw, spans, m.start("sh")):
                continue                              # `sh -c` written inside a quoted string
            reason = gh_watch_in(m.group(2)[1:-1], depth + 1)
            if reason:
                return reason
        lines = text.split("\n")                    # joined lines; heredoc bodies untouched
        n = 0
        while n < len(lines):
            fed = (SHELL_HEREDOC.search(lines[n]) or SHELL_PIPED_HEREDOC.search(lines[n])) \
                if "<<" in lines[n] else None
            m = fed or (re.search(r"<<-?\s*['\"]?(\w+)['\"]?", lines[n]) if "<<" in lines[n] else None)
            n += 1
            if not m:
                continue
            body = []                                 # a heredoc not fed to a shell is data
            while n < len(lines) and lines[n].strip() != m.group(1):
                body.append(lines[n])
                n += 1
            n += 1
            reason = gh_watch_in("\n".join(body), depth + 1) if fed else None
            if reason:
                return reason
    return None


def _gh_poll_subcmd(args: list[str]) -> str | None:
    """Return polling subcommand label when `gh ARGS` is `run list/view`, `pr checks/view`, or `api`."""
    pos: list[str] = []
    i = 0
    while i < len(args) and len(pos) < 2:
        a = args[i]
        if a == "--":
            return None
        if a in ("-R", "--repo"):
            i += 1
        elif not a.startswith("-"):
            pos.append(a)
        i += 1
    if pos[:1] == ["api"]:
        return "api"
    if len(pos) == 2 and (pos[0], pos[1]) in GH_POLL_SUBCMDS:
        return f"{pos[0]} {pos[1]}"
    return None


def _short_sleep_arg(stage: str) -> str | None:
    """The raw duration token when `stage` runs `sleep` for strictly less than GH_POLL_MIN_SLEEP s."""
    st = " ".join(_drop_redirections(stage))
    for _ in range(8):
        head, rest = command_word(st)
        base = os.path.basename(head)
        if base in SHELL_KW or base in EXTRA_WRAP:
            while base in EXTRA_WRAP and rest and rest[0].startswith("-"):
                rest = rest[1:]
            if base == "rtk" and rest and rest[0] == "proxy":
                rest = rest[1:]
            st = " ".join(rest)
            continue
        if base not in ("sleep", "gsleep"):
            return None
        if not rest:
            return None
        total = 0.0
        saw = False
        first_tok = None
        for tok in rest:
            if tok == "--":
                continue
            m = SLEEP_DUR_RE.match(tok)
            if not m:
                return None
            saw = True
            if first_tok is None:
                first_tok = tok
            total += float(m.group("num")) * SLEEP_UNITS[(m.group("unit") or "").lower()]
        if saw and total < GH_POLL_MIN_SLEEP:
            return first_tok
        return None
    return None


def gh_poll_loop_warning(text: str, depth: int = 0) -> str | None:
    """Warn when a shell loop polls `gh run list/view` or `gh pr checks/view` with `sleep < 60`."""
    orig = QUOTED_NUMBER.sub(r"\2", text)
    text = _join_continuations(orig)
    plain = strip_literals(text)
    for view in command_views(plain):
        if LOOP_KW_RE.search(view):
            short_sleep = None
            poll_subcmd = None
            for pipeline in re.split(r"&&|\|\||;|\n|&", view):
                for stage in re.split(r"\|&?", pipeline):
                    if short_sleep is None:
                        short_sleep = _short_sleep_arg(stage)
                    if poll_subcmd is None:
                        for args in gh_args(stage):
                            sub = _gh_poll_subcmd(args)
                            if sub is not None:
                                poll_subcmd = sub
                                break
            if short_sleep is not None and poll_subcmd is not None:
                return GH_POLL_LOOP_WARNING.format(
                    subcmd=poll_subcmd,
                    secs=short_sleep,
                )
    raw = _drop_heredocs(text)
    if depth < 3:
        spans = quoted_spans(raw)
        for m in SHELL_C.finditer(raw):
            if _in_prose(raw, spans, m.start("sh")):
                continue
            hit = gh_poll_loop_warning(m.group(2)[1:-1], depth + 1)
            if hit:
                return hit
        lines = text.split("\n")
        n = 0
        while n < len(lines):
            fed = (SHELL_HEREDOC.search(lines[n]) or SHELL_PIPED_HEREDOC.search(lines[n])) \
                if "<<" in lines[n] else None
            m = fed or (re.search(r"<<-?\s*['\"]?(\w+)['\"]?", lines[n]) if "<<" in lines[n] else None)
            n += 1
            if not m:
                continue
            body = []
            while n < len(lines) and lines[n].strip() != m.group(1):
                body.append(lines[n])
                n += 1
            n += 1
            hit = gh_poll_loop_warning("\n".join(body), depth + 1) if fed else None
            if hit:
                return hit
    return None


FOREGROUND_WAIT_REASON = (
    "This command holds the turn waiting ({what}). No agent blocks its turn on a wait (2026-12-24: a lead sat in a "
    "foreground polling loop until the operator had to interrupt it). Run it detached and end the turn or do other "
    "work: Claude Code sets `run_in_background: true` on this call; every other agent runs "
    "`~/src/djbclark-ade/bin/ade-wake-when -- CMD...` (or `-- bash -c '<loop>'`), which returns at once and sends "
    "you a Paseo message when CMD ends. A check now is a one-shot command with no loop and no long sleep. (An in-process Claude sub-agent, which no wake reaches, is exempt from this rule.)")
FOREGROUND_SLEEP_MAX = 60.0     # total literal sleep a foreground command may hold
FOREGROUND_LOOP_SLEEP = 5.0     # a loop sleeping this long or longer per pass is a polling wait
QUOTED_WORD = re.compile(r"""(?<![^\s=])(["'])([\w.=-]+)\1(?![^\s;|&)])""")    # a quoted word or `=` value: "wait", ="false"
ENV_VALUE_OPTS = ("-u", "--unset", "-C", "--chdir")                               # `env` options that take the next word
MAY_WAIT_RE = re.compile(r"sleep|watch|gh-pr-wait|wait|listen|tail")     # cheap prefilter: nothing else can wait


def _unwrapped(stage: str) -> tuple[str, list[str]]:
    """(command basename, its arguments) past shell keywords, wrappers, `rtk [proxy]`, `stdbuf` and `deadline ... --`."""
    head, rest = command_word(stage)
    for _ in range(8):
        base = os.path.basename(head)
        if base in ENV_VALUE_OPTS:
            rest = rest[1:]
        elif head.startswith("-") or base.isdigit():     # head, not base: `--chdir=/tmp` has basename `tmp`          # an option `nice -n 10` or `env -i` left behind
            pass
        elif base == "deadline" and "--" in rest:
            rest = rest[rest.index("--") + 1:]
        elif base in SHELL_KW or base in EXTRA_WRAP or base in ("rtk", "stdbuf", "setsid", "caffeinate"):
            while rest and rest[0].startswith("-"):
                rest = rest[1:]
            if base == "rtk" and rest[:1] == ["proxy"]:
                rest = rest[1:]
        else:
            break
        head, rest = command_word(" ".join(rest))
    return os.path.basename(head), rest


def _sleep_seconds(stage: str) -> float:
    """Seconds a `sleep` stage waits, 0.0 when it is not a literal sleep."""
    base, rest = _unwrapped(stage)
    if base not in ("sleep", "gsleep"):
        return 0.0
    total = 0.0
    for tok in _drop_redirections(" ".join(rest)):
        if tok in ("inf", "infinity"):
            return float("inf")
        m = SLEEP_DUR_RE.match(tok)
        if m:
            total += float(m.group("num")) * SLEEP_UNITS[(m.group("unit") or "").lower()]
    return total


def _watches(args: list[str]) -> bool:
    """`--watch` given and not switched off with `--watch=false|f|0`."""
    return any(a.split("=")[0] == "--watch" and a.partition("=")[2].lower() not in ("false", "f", "0") for a in args)


def _watch_command(stage: str) -> str | None:
    """The label of a command that by design blocks until something happens, else None."""
    base, rest = _unwrapped(stage)
    if base == "watch" and rest:
        return "watch"
    if base == "gh-pr-wait" and rest[:1] != ["cleanup"]:
        return "gh-pr-wait"
    if base == "paseo" and rest[:1] == ["wait"]:
        return "paseo wait"
    if base == "tail" and any(re.fullmatch(r"-[0-9a-zA-Z]*[fF][0-9a-zA-Z]*|--follow(=.*)?", a) for a in rest):
        return "tail -f"
    if base == "gh-pr-checks" and _watches(rest):
        return "gh pr checks --watch"
    if base == "gh":
        verbs, skip = [], False
        for a in rest:
            if skip:
                skip = False
            elif a in ("-R", "--repo"):
                skip = True
            elif not a.startswith("-"):
                verbs.append(a)
        if verbs[:2] == ["run", "watch"] or verbs[:2] == ["event", "listen"]:
            return "gh " + " ".join(verbs[:2])
        if verbs[:2] == ["pr", "checks"] and _watches(rest):
            return "gh pr checks --watch"
    return None


def foreground_wait_reason(cmd: str, depth: int = 0) -> str | None:
    """Deny reason when a foreground command would hold the turn waiting, else None.

    A command that backgrounds itself with `&` is not judged here. `ade-wake-when`'s own arguments are not
    commands of this shell, so only the rest of the line is judged."""
    if not MAY_WAIT_RE.search(cmd):
        return None
    # `sleep "45"` and `paseo "wait"` are the same waits: unquote single words before literals are blanked
    plain = strip_literals(QUOTED_WORD.sub(r"\2", cmd))
    if bg_operator(plain):
        return None
    for view in command_views(plain):
        stages = [st for pl in re.split(r"&&|\|\||;|\n|&", view) for st in re.split(r"\|&?", pl)]
        sleeps = [_sleep_seconds(st) for st in stages]
        if LOOP_KW_RE.search(view) and max(sleeps, default=0.0) >= FOREGROUND_LOOP_SLEEP:
            return FOREGROUND_WAIT_REASON.format(what="a loop that sleeps between checks")
        if sum(sleeps) > FOREGROUND_SLEEP_MAX:
            return FOREGROUND_WAIT_REASON.format(what=f"sleep totalling {sum(sleeps):g} s")
        for st in stages:
            label = _watch_command(st)
            if label:
                return FOREGROUND_WAIT_REASON.format(what=f"`{label}`")
    if depth < 3:
        raw = _drop_heredocs(cmd)
        spans = quoted_spans(raw)
        for m in SHELL_C.finditer(raw):
            if "ade-wake-when" in re.split(r"[;&|\n]", raw[:m.start("sh")])[-1]:
                continue
            if not _in_prose(raw, spans, m.start("sh")):
                hit = foreground_wait_reason(m.group(2)[1:-1], depth + 1)
                if hit:
                    return hit
    return None


def xargs_parallel(xa: list[str]) -> bool:
    """True when xargs options ask for more than one process (`-P 0` is unlimited)."""
    i = 0
    while i < len(xa):
        a = xa[i]
        if a == "--" or not a.startswith("-") or a == "-":
            break
        val = None
        if a in ("-P", "--max-procs"):
            val = xa[i + 1] if i + 1 < len(xa) else None
        elif a.startswith("--max-procs="):
            val = a[12:]
        elif a.startswith("-P") and not a.startswith("--"):
            val = a[2:]
        if val is not None and val != "1":
            return True
        i += 2 if a in XARGS_ARG or a in XARGS_LONG_ARG else 1
    return False


def gnu_reason(tool: str, flag: str, via_xargs: bool = False) -> str:
    g = "gxargs" if tool == "xargs" else f"g{tool}"
    return (f"`{tool} {flag}` is GNU-only and this Mac's `{tool}` is BSD: it fails with a usage "
            f"error, and whatever follows `;` or `&&` still runs (2026-10-18: `chmod --reference` "
            f"failed, the `mv -f` after it ran, and a live hook lost its execute bit). Use "
            f"`{('xargs ' if via_xargs else '') + g}` (brew; `{g} {flag}`), or drop the option. "
            f"A deliberate BSD call writes `/bin/{tool}` or `/usr/bin/{tool}`.")


ZSH_EQUALS_REASON = (
    "`{word}` starts with `=`: zsh (this Mac's Bash-tool shell) expands an unquoted `=name` to the path of command `name`, "
    "and when there is none `zsh: {rest} not found` aborts the rest of a `;` chain (2026-11-14: `echo ===; next` never ran `next`). "
    "Quote the word (`'==='`) or use `---` as a separator. `[[ a == b ]]`, `(( a == b ))`, `a=b` and `=(cmd)` are fine; "
    "`[ a == b ]` is not (write `[ a = b ]` or `[[ a == b ]]`).")


def drop_test_blocks(view: str) -> str:
    """`view` with each `[[ ... ]]` and `(( ... ))` (parentheses matched by depth) replaced by a blank. One pass: an opener
    with no closer ends the search for that kind (a second one cannot find a closer either), so `"[[ " * N` is linear."""
    out: list[str] = []
    i, n = 0, len(view)
    no_br = no_pr = False
    while i < n:
        two = view[i:i + 2]
        if two == "[[" and not no_br:
            k = view.find("]]", i + 2)
            if k >= 0:
                out.append(" ")
                i = k + 2
                continue
            no_br = True
        elif two == "((" and not no_pr:
            depth, j = 2, i + 2
            while j < n and depth:
                depth += (view[j] == "(") - (view[j] == ")")
                j += 1
            if depth == 0:
                out.append(" ")
                i = j
                continue
            no_pr = True
        out.append(view[i])
        i += 1
    return "".join(out)


def zsh_equals_word(view: str) -> str | None:
    """The first word of `view` (already through strip_literals) that zsh would expand as `=name`: it starts with `=`
    and is longer than `=` (a lone `=` is plain; `=(` is process substitution). `[[ ]]` and `(( ))` tests are dropped first."""
    for pipeline in re.split(r"&&|\|\||;|\n|&|\|", drop_test_blocks(view)):
        for w in pipeline.split():
            if w.startswith("=") and len(w) > 1 and w[1] != "(":
                return w
    return None


ZSH_MODIFIER_REASON = (
    "zsh (this Mac's Bash-tool shell) applies history modifiers to a bare `{word}`: `$C:r` strips an extension, so "
    "`git push origin $C:refs/heads/x` pushed `<sha>efs/heads/x` (2026-11-21), and `\"$h:c...\"` ate the `:c`; refspecs, "
    "`scp host:path` and rsync targets are hit the same way. Write `${{NAME}}:...` instead (braced forms, single quotes and "
    "`\\$` are safe). An unquoted heredoc body (`<<EOF`) is expanded too: quote its delimiter (`<<'EOF'`) or use `${{NAME}}`.")
# Modifiers zsh applies to $NAME:x (probed with /bin/zsh -f, 2026-11-21; zsh manual, Expansion: Modifiers): a A c e h l P q Q r s t u &,
# and before one of them any prefixes f, g, w, `F` or `W` with a delimited argument and a bare `F` (`:F:2:r`, `:W:/:t`, `:gs/a/b/`, `:gr`,
# `:fr`, `:Fr`). The delimiter is any character, read as the opener and closed by its next copy (`:F-2-r`, `:W.x.t`, `:Wrxrt`); `( [ { <`
# close with `) ] } >` and no other copy of themselves. A bare `F` is only a prefix when no closing delimiter follows: `:Feature` and
# `:Ftest` are plain text (`e`/`t` is the delimiter, no modifier follows its closer), while `:Fr` is `F` then `r`. Not modifiers there, so left
# alone: p S x, 0-9, `::`, `:-`, `:/`, `:g:opts:`, a lone `W`, and a prefix with no modifier after it (`:f`, `:F:r`). Between `$` and the
# name: parameter flags `= ~ ^ + #` (`$=C:t`, `$#C:t`); after the name: one subscript (`$C[1]:r`, `$@[1]:t`; `$1[1]` is a glob).
# Known gaps, accepted because the forms are rare, NOT because they are harmless (zsh rewrites each one silently, the gate passes them):
# a delimiter that is whitespace, `\`, `'`, a backtick or `$` (`"$C:F 2 r"`, `"$C:F'2'r"`, `$C:F$2$r`), and whitespace inside the argument
# of a double-quoted `"$C:F.2 .r"`. A `"` delimiter cannot occur inside double quotes. Another accepted limit: an argument or subscript
# longer than ZSH_ARG_MAX (256) characters is not followed. The patterns are bounded so the match cost per `$` is constant: an opener with
# no closer made every `$` scan to the end of its word or line, and 200 KB of `$C:F<` or `$C[` took 60 to 80 s (PR 918 review M-B).
ZSH_ARG_MAX = 256
# The same cost bound for the chain of prefix items before the modifier letter: an item's argument may hold `$C:` and its closing
# delimiter may be `f`/`g`/`w` (itself an item), so `Ff$C:f` repeated made every `$` chain to the end of the word (102 KB: 68 s, PR 918
# review r3 M-1). Real chains are 1 to 3 items; more than ZSH_PREFIX_MAX (8) items before the modifier letter are not followed (accepted limit).
ZSH_PREFIX_MAX = 8


def _zsh_delimited(group: str) -> str:
    n = f"{{0,{ZSH_ARG_MAX}}}"
    return (rf"(?:\([^)\s]{n}\)|\[[^\]\s]{n}\]|\{{[^}}\s]{n}\}}|<[^>\s]{n}>"
            rf"|(?P<{group}>[^\s\\'\"`$(\[{{<])(?:(?!(?P={group}))\S){n}(?P={group}))")


_ZSH_MODIFIER_ARG = r"[FW]" + _zsh_delimited("d")
_ZSH_BARE_F = r"F(?!" + _zsh_delimited("e") + r")"
ZSH_MODIFIER = re.compile(
    r"\$[=~^+#]*(?:(?:[A-Za-z_]\w*|[@*])(?:\[[^\]\n]{0,%d}\])?|\d+|[#?$!-])" % ZSH_ARG_MAX +
    r":(?:[fgw]|" + _ZSH_MODIFIER_ARG + "|" + _ZSH_BARE_F + r"){0,%d}[aAcehlPqQrstu&]" % ZSH_PREFIX_MAX)
ZSH_SCAN_DEPTH = 16          # nested `$(` / backtick levels followed before the rest is scanned flat (bounds the cost)


def zsh_modifier_word(text: str, bodies: list[str] | tuple[str, ...] = ()) -> str | None:
    """The first `$NAME:x` in `text` (heredoc bodies already dropped) that zsh reads as a history modifier, found outside
    single quotes, comments and backslash escapes; a double-quoted `$NAME:x` counts (zsh expands it too). `${NAME}:x` never
    matches because the pattern needs the name to follow `$` directly. `$(...)` and backtick bodies are scanned as fresh
    command text, also inside double quotes (a quote in there is a real quote). `bodies` are the unquoted-delimiter heredoc
    bodies (`_split_heredocs`): there only a backslash and `$` are special, quotes and `#` are literal."""
    hit = _zsh_modifier_scan(text, 0, len(text), "cmd", 0)
    for body in bodies:
        hit = hit or _zsh_modifier_scan(body, 0, len(body), "body", 0)
    return hit


def _zsh_modifier_scan(text: str, i: int, end: int, mode: str, depth: int) -> str | None:
    """Scan text[i:end]; mode is "cmd" (unquoted), "dq" (inside double quotes) or "body" (unquoted heredoc body)."""
    start, dq, body = i, mode == "dq", mode == "body"
    while i < end:
        ch = text[i]
        if ch == "\\":
            i += 2
        elif ch == "#" and not body and not dq and (i == start or text[i - 1].isspace() or text[i - 1] in ";&|("):
            j = text.find("\n", i, end)
            i = end if j < 0 else j
        elif ch == "'" and not body and not dq:
            j = i + 1
            if i and text[i - 1] == "$":                 # $'...': a backslash escapes the next character
                while j < end and text[j] != "'":
                    j += 2 if text[j] == "\\" else 1
            else:
                k = text.find("'", j, end)
                j = end if k < 0 else k
            i = j + 1
        elif ch == '"' and not body:
            dq = not dq
            i += 1
        elif ch == "`" and depth < ZSH_SCAN_DEPTH:
            j, inner = i + 1, []
            while j < end and text[j] != "`":
                if text[j] == "\\" and j + 1 < end and text[j + 1] in ("\\$`\"" if dq else "\\$`"):
                    j += 1
                inner.append(text[j])
                j += 1
            code = "".join(inner)
            hit = _zsh_modifier_scan(code, 0, len(code), "cmd", depth + 1)
            if hit:
                return hit
            i = j + 1
        elif ch == "$":
            if text.startswith("$(", i) and depth < ZSH_SCAN_DEPTH:      # `$((` too: its body is read as plain text anyway
                close = _closing_paren(text, i + 2, limit=end)    # reads to `end` only: a read to len(text) per `$(` is quadratic
                hit = _zsh_modifier_scan(text, i + 2, close, "cmd", depth + 1)
                if hit:
                    return hit
                i = close + 1
                continue
            m = ZSH_MODIFIER.match(text, i, end)
            if m:
                return m.group(0)
            i += 2 if text[i + 1:i + 2] == "$" else 1    # `$$` is the pid: the name after it is plain text
        else:
            i += 1
    return None


def _skip_dollar_paren(s: str, j: int) -> int:
    """Index just past the `)` that closes the `$(` whose `(` is at s[j - 1]; len(s) when it never closes."""
    depth, n = 1, len(s)
    while j < n and depth:
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c in "'\"":
            k = s.find(c, j + 1)
            while c == '"' and k > 0 and s[k - 1] == "\\":
                k = s.find(c, k + 1)
            j = n if k < 0 else k + 1
            continue
        depth += (c == "(") - (c == ")")
        j += 1
    return j


def _brace_word_end(raw: str, i: int) -> bool:
    """True when the `{` or `}` at raw[i] is a whole word (the reserved word of a group), not part of a word such as the
    `{}` placeholder of `paseo send --json {} "..."` or a brace expansion `{a,b}`."""
    return raw[i + 1:i + 2] in ("", " ", "\t", "\n", ";", "&", "|", ")")


def simple_commands(raw: str, bodies: list[str] | None = None) -> list[list[tuple[str, bool]]]:
    """`raw` split into simple commands; each is a list of (word, risky). `risky` is True for a word with an unescaped
    backtick or `$(` inside double quotes: the shell runs it before the program starts. Heredoc bodies are dropped by the
    caller. An unterminated quote makes the structure unclear: [] (fail open). The text of every `$(...)`, `<(...)`,
    `>(...)` and backtick span (quoted or not) is appended to `bodies`: it is a command line of its own."""
    cmds: list[list[tuple[str, bool]]] = []
    words_: list[tuple[str, bool]] = []
    cur: list[str] = []
    risky = False
    i, n = 0, len(raw)

    def end_word() -> None:
        nonlocal cur, risky
        if cur or risky:
            words_.append(("".join(cur), risky))
        cur, risky = [], False

    def end_cmd() -> None:
        nonlocal words_
        end_word()
        if words_:
            cmds.append(words_)
        words_ = []

    while i < n:
        c = raw[i]
        if c == "\\":
            if raw[i + 1:i + 2] != "\n":
                cur.append(raw[i + 1:i + 2])
            i += 2
        elif c == "'":
            k = raw.find("'", i + 1)
            if k < 0:
                return []
            cur.append(raw[i + 1:k])
            i = k + 1
        elif c == '"':
            j = i + 1
            while j < n and raw[j] != '"':
                if raw[j] == "\\":
                    j += 2
                elif raw[j] == "`":
                    risky = True
                    k = raw.find("`", j + 1)
                    if bodies is not None:
                        bodies.append(raw[j + 1:n if k < 0 else k])
                    j = n if k < 0 else k + 1
                elif raw.startswith("$((", j):          # arithmetic runs no command, unless it holds a substitution
                    k = _skip_dollar_paren(raw, j + 2)
                    risky = risky or "$(" in raw[j + 3:k] or "`" in raw[j + 3:k]
                    j = k
                elif raw.startswith("$(", j):
                    risky = True
                    k = _skip_dollar_paren(raw, j + 2)
                    if bodies is not None:
                        bodies.append(raw[j + 2:k - 1 if raw[k - 1:k] == ")" else k])
                    j = k
                else:
                    j += 1
            if j >= n:
                return []
            cur.append(raw[i + 1:j])
            i = j + 1
        elif c == "#" and not cur and not risky:
            k = raw.find("\n", i)
            i = n if k < 0 else k
        elif c in " \t":
            end_word()
            i += 1
        elif (c == "$" or c in "<>") and raw[i + 1:i + 2] == "(" and not raw.startswith("$((", i):
            k = _skip_dollar_paren(raw, i + 2)            # `$(...)`, `<(...)`, `>(...)`: a command line of its own
            if bodies is not None:
                bodies.append(raw[i + 2:k - 1 if raw[k - 1:k] == ")" else k])
            cur.append(raw[i:k])
            i = k
        elif c == "$" and raw[i + 1:i + 2] in ("(", "{"):
            # an unquoted `$(...)` / `${...}` is part of the word (`paseo send $(cat id) "msg"`): its parentheses and braces
            # must not end the command
            k = _skip_dollar_paren(raw, i + 2) if raw[i + 1] == "(" else raw.find("}", i + 2)
            k = len(raw) if k < 0 else (k if raw[i + 1] == "(" else k + 1)
            cur.append(raw[i:k])
            i = k
        elif c == "`":
            k = raw.find("`", i + 1)
            if bodies is not None:
                bodies.append(raw[i + 1:len(raw) if k < 0 else k])
            k = len(raw) if k < 0 else k + 1
            cur.append(raw[i:k])
            i = k
        elif c in ";&|\n" or (c in "()" and not cur) or (c in "{}" and not cur and _brace_word_end(raw, i)):
            end_cmd()
            i += 1
        else:
            cur.append(c)
            i += 1
    end_cmd()
    return cmds


NOT_A_SENDER = frozenset({"echo", "printf", "print", "rg", "grep", "git", "cat", "gh", "jq"})
# commands that run another command given after their own options (the `paseo` may follow option values: `env -u X paseo`)
SEND_WRAPPERS = frozenset({
    "env", "sudo", "timeout", "gtimeout", "bg", "bgrun", "nice", "rtk", "command", "builtin", "exec", "time", "nohup", "deadline",
    "stdbuf", "ionice", "taskpolicy", "caffeinate", "xargs", "parallel", "run", "--", "noglob", "nocorrect", "coproc",
    "flock", "watch", "script", "direnv", "secretspec", "sudo-secretspec", "op", "ssh", "doas", "genv", "gnohup", "gstdbuf",
    "gnice", "unbuffer", "chronic", "mosh", "uv",     # `ssh host paseo send "`x`"`: the LOCAL shell runs it
    "if", "then", "do", "else", "elif", "while", "until", "!", "case",
})


def risky_send_reason(cmd: str, *, missing_paseo_parser: bool = False) -> str | None:
    """A denial reason when a `paseo [agent] send` or `ade-worker-run` command carries a double-quoted argument with a
    backtick or `$(` (the shell would run it before the tool starts, not pass it as text).
    If the Paseo behavior parser is missing, use the same scan to report the installation error on a recognized send."""
    if "send" not in cmd and "ade-worker-run" not in cmd:
        return None
    todo, seen = [_drop_heredocs(cmd)], 0
    while todo and seen < 200:                       # a worklist: a substitution body is a command line too
        seen += 1
        bodies: list[str] = []
        parsed = simple_commands(todo.pop(), bodies)
        todo.extend(b for b in bodies if "send" in b or "ade-worker-run" in b)
        reason = _send_in(parsed, missing_paseo_parser=missing_paseo_parser)
        if reason:
            return reason
    return None


_WRAPPER_VAL_OPTS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "-C", "-S", "--unset", "--chdir"}),
    "genv": frozenset({"-u", "-C", "-S", "--unset", "--chdir"}),
    "sudo": frozenset({
        "-C", "-D", "-g", "-h", "-p", "-R", "-r", "-T", "-t", "-U", "-u",
        "--close-from", "--chdir", "--group", "--host", "--prompt", "--chroot",
        "--role", "--command-timeout", "--type", "--other-user", "--user",
    }),
    "doas": frozenset({"-u"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "gnice": frozenset({"-n", "--adjustment"}),
    "timeout": frozenset({"-k", "-s", "--kill-after", "--signal"}),
    "gtimeout": frozenset({"-k", "-s", "--kill-after", "--signal"}),
    "watch": frozenset({"-n", "--interval"}),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
    "gstdbuf": frozenset({"-i", "-o", "-e"}),
    "deadline": frozenset({"--max"}),
    "ssh": frozenset({
        "-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J",
        "-L", "-l", "-m", "-O", "-o", "-P", "-p", "-Q", "-R", "-S", "-W", "-w",
    }),
    "flock": frozenset({"-w", "--timeout"}),
    "xargs": frozenset({"-I", "-n", "-P", "-L", "-d", "-E"}),
    "script": frozenset({"-t"}),
}


def _send_in(parsed: list[list[tuple[str, bool]]], *, missing_paseo_parser: bool = False) -> str | None:
    for words_ in parsed:
        names = [os.path.basename(w) for w, _ in words_]
        lead = 0                                        # leading `VAR=x` assignments are not the command word
        while lead < len(names) - 1 and re.match(r"[A-Za-z_][A-Za-z0-9_]*=", words_[lead][0]):
            lead += 1
        if names[lead].startswith("{") and len(names[lead]) > 1:
            names[lead] = names[lead][1:]               # `{paseo send ...;}` (no space): zsh reads `{paseo` as the command word
        if names[lead] in NOT_A_SENDER:                 # `echo paseo send "$(date)"` only prints text
            continue
        # `paseo` or `ade-worker-run` is the command word, or comes after a wrapper (`env -u X`, `timeout 600`, `bg`):
        # a token that is data for another command (`ls paseo send "$(date)"`) is not a send or worker launch
        wrapped = names[lead] in SEND_WRAPPERS or names[lead].endswith(")")      # `x) paseo send ...`: a case-arm pattern
        start = None
        kind = None
        cur_wrapper = names[lead] if wrapped else ""
        expect_opt_val = False
        for k, name in enumerate(names):
            if k > lead and not wrapped:
                break
            if k > lead:
                raw_tok = words_[k][0]
                if expect_opt_val:
                    expect_opt_val = False
                    continue  # operand to a wrapper flag (e.g. `env -u git ...`, `env -C /tmp/paseo ...`)
                if raw_tok in _WRAPPER_VAL_OPTS.get(cur_wrapper, frozenset()):
                    expect_opt_val = True
                    continue
                if raw_tok.startswith("-") or re.match(r"[A-Za-z_][A-Za-z0-9_]*=", raw_tok):
                    continue
                if name in SEND_WRAPPERS:
                    cur_wrapper = name
                    continue
                if name in NOT_A_SENDER:
                    break  # wrapped inert command (`env printf ... ade-worker-run "$(date)"`): remaining tokens are data
            if name == "paseo":
                rest = names[k + 1:]
                while rest and rest[0].startswith("-"):        # a global option before the verb
                    rest = rest[1:]
                if rest[:1] == ["agent"]:
                    rest = rest[1:]
                if rest[:1] == ["send"]:
                    start = k
                    kind = "send"
                    break
                if k > lead:
                    break  # wrapped non-send paseo subcommand (`env paseo run ... ade-worker-run "$(date)"`)
            elif name == "ade-worker-run":
                start = k
                kind = "worker-run"
                break
        if start is None:
            continue
        if kind == "send" and missing_paseo_parser:
            return ("The Paseo send policy could not load archived_send_gate.py. "
                    "Install both hooks from the same ADE checkout before using Paseo sends in Claude Bash.")
        for _w, bad in words_[start + 1:]:
            if bad:
                if kind == "worker-run":
                    return ("A double-quoted argument of this `ade-worker-run` holds a backtick or `$(`: the shell "
                            "runs it BEFORE ade-worker-run starts, so the brief arrives corrupted and unintended "
                            "commands may execute (2026-11-28: backticks inside a double-quoted brief ran in zsh). "
                            "Write the brief with `cat > FILE <<'EOF'` and pass `--brief-file FILE` before `--`, "
                            "or invoke `ade-worker-run` via python argv (`subprocess.run([...])`), or use single "
                            "quotes (`'...'`).")
                return ("A double-quoted argument of this `paseo send` holds a backtick or `$(`: the shell "
                        "runs it BEFORE paseo starts, so the message arrives with a hole in it and the command may "
                        "run (2026-11-14: a worker's quoted `identifier` ran as a command). Pass the text through "
                        "python argv (`subprocess.run([\"paseo\", \"send\", ..., text])`), or write it with "
                        "`cat > FILE <<'EOF'` and send `paseo send ID --prompt-file FILE`, or use single quotes; drop the "
                        "backticks from prose. A target id taken from a command: `ID=$(cat f); paseo send \"$ID\" ...`.")
    return None


def deny(reason: str) -> None:
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                             "permissionDecision": "deny",
                                             "permissionDecisionReason": reason}}))
    sys.exit(0)


def unterminated_heredoc_reason(cmd: str, depth: int = 0) -> str | None:
    """An unterminated heredoc: bash writes the PARTIAL body and still exits 0.

    Probed on this Mac 2026-10-24: `cat > f <<'EOF'` with no `EOF` line creates `f` holding
    everything up to the end of input, prints only a *warning* on stderr
    (`here-document at line N delimited by end-of-file`), and exits **0**. So a message, brief or
    file written this way is silently truncated and the caller sees success — which is exactly what
    happened to a sibling handoff message on 2026-10-24 (a long peer_mail body arrived cut off
    mid-sentence, 632 bytes of a 3178-byte message, and nothing reported an error).

    Deliberately NOT a `strip_literals` check: that function skips the body to avoid false
    positives from words inside it, so it cannot see the missing terminator. This scans the RAW
    command for each heredoc introducer and requires a matching delimiter line after it.

    Quoted and unquoted introducers both count (`<<'EOF'`, `<<"EOF"`, `<<EOF`, `<<-EOF`); an
    escaped `<<` is a literal and does not introduce one. Fails open: any oddity that makes the
    scan uncertain returns None rather than denying a legitimate command.
    """
    if depth > 16:
        return None
    lines = cmd.split("\n")
    offsets = _line_offsets(lines)
    headers = []
    i, quote = 0, None
    while i < len(lines):
        headers.append(lines[i])
        # An introducer INSIDE a quoted string is not a heredoc (`rg -n '<<EOF' file` must pass).
        # Do not blank quoted runs: the delimiter of `<<'EOF'` is itself quoted, so blanking would
        # hide the very introducer being sought. Instead compute the quoted spans and skip a match
        # whose start falls inside one.
        matches, quote = _heredoc_introducers(lines[i], quote, cmd, offsets[i])
        introduced_at = i + 1
        for m in matches:
            delim = m.group(3)
            strip_tabs = m.group(1) == "-"
            j = i + 1
            found = False
            while j < len(lines):
                if _heredoc_terminates(lines[j], delim, strip_tabs):
                    found = True
                    break
                j += 1
            if not found:
                return (f"Unterminated heredoc: `<<{m.group(1)}{m.group(2)}{delim}{m.group(2)}` "
                        f"on line {introduced_at} has no `{delim}` line after it. bash does NOT fail on "
                        f"this — it writes the PARTIAL body, warns on stderr and exits 0, so the "
                        f"file is silently truncated (2026-10-24: a peer message arrived cut off "
                        f"mid-sentence). Close the heredoc, or write the text to a file and pass "
                        f"the path (`--file`/`-f`) instead of inlining a long body.")
            headers.append(lines[j])  # preserve the verified terminator for substitution scans
            i = j  # continue after the delimiter
        i += 1
    # Double quotes still execute substitutions. Inspect their shell bodies afresh,
    # after removing actual outer heredoc data, which may contain literal examples.
    for body in live_bodies("\n".join(headers)):
        reason = unterminated_heredoc_reason(body, depth + 1)
        if reason:
            return reason
    return None


BG_REASON = (
    "A job-control `&` (`cmd &`, also `nohup cmd &`, `setsid cmd &`, `( cmd & )`) leaves an orphaned, "
    "untracked process (ppid 1) that notifies nobody when it exits (2026-11-15: a `python3 wait_check.py "
    "> out 2>&1 &` was orphaned). Do not background inside the command: set the Bash tool's "
    "`run_in_background: true` parameter instead; it tracks the job and notifies on exit. Set the call's "
    "`timeout` to the run's need, at most 7200000 (2 h): the default 30 min stops the job. Longer jobs: "
    "CI (~/CLAUDE.md item 37), a `bin/ade-sched` one-shot or a Paseo terminal. Parallel work that ends "
    "with `wait` in the same command (`a & b & wait`) is allowed. A sub-agent that is not woken by the "
    "exit notice waits with `bin/wait-file` on its log. Nothing ran.")


def bg_operator(plain: str) -> bool:
    """True when `strip_literals` output holds a lone `&` control operator (a background job).

    Quotes, heredoc bodies, comments and the redirections `2>&1`, `>&2`, `&>`, `&>>`, `<&3`, `|&`
    are already gone from `plain`. Also dropped here: backslash-escaped characters, `${...}`
    (`${x//&/y}`), arithmetic `((...))` (bitwise `&`) and `&&`."""
    s = re.sub(r"\\.", "", plain, flags=re.S)
    s = re.sub(r"\$?\(\([^)]*\)\)", " ", s)
    s = re.sub(r"\$\{[^}]*\}", " ", s)
    s = s.replace(";;&", ";;").replace(";&", ";").replace("&&", "  ")   # case-arm terminators, AND
    if "&" not in s:
        return False
    # bounded fan-out: every `&` is followed later in the same command by a `wait` builtin
    tail = s[s.rindex("&") + 1:]
    return not re.search(r"(?:^|[;&|(){\n]|\b(?:do|then)\b)\s*wait(?=$|[\s;&|)}])", tail)


SED_REASON = ("Use `gsed`, not bare `sed`: this Mac's `sed` is BSD sed and GNU flags "
              "differ (2026-10-15: a BSD `sed -i` broke an edit). To read lines use "
              "the Read tool or `gsed -n A,Bp`; a deliberate BSD call writes "
              "`/usr/bin/sed`.")
# BSD `sed -i '' SCRIPT f` takes the empty string as the backup suffix; GNU `gsed -i '' ...` reads it as the script.
SED_I_WORD = re.compile(r"-[A-Za-z]*i")
SED_EMPTY_WORD = re.compile(r"(?:\$?(?:''|\"\"))+")       # the empty-string forms BSD takes as -i's suffix
# the word after `-i` is safe to leave alone only when it is plain text that cannot expand to nothing: an unquoted word
# without `$`, backtick, quote or backslash, or one quoted string with text that is not just an expansion
SED_LITERAL_WORD = re.compile(r"[^\s$`'\"\\]+|'[^']+'|\"[^\"$`\\]+\"")
SED_REWRITE_MAX = 100_000                                  # a longer command is denied, not rewritten (keeps the scan bounded)
SED_STAGE_SPLIT = re.compile(r"\$\(|<\(|>\(|&&|\|\||\|&|[;&|\n`(]|(?<![^\s(`;&|)])\{")      # a `{` glued to a word (`--replace={}`) is no stage start


def _mask_literals(cmd: str) -> str | None:
    """Same-length copy of `cmd` with every character of a quoted string, comment, backslash pair and heredoc
    body (delimiter line included) replaced by `_`, so a position found in it is a position in `cmd`. `strip_literals`
    cannot serve the rewrite: it drops text and shifts every offset. None when a quote or heredoc is unterminated."""
    lines = cmd.split("\n")
    offsets = _line_offsets(lines)
    masked = list(lines)
    quote, i = None, 0
    while i < len(lines):
        matches, quote = _heredoc_introducers(lines[i], quote, cmd, offsets[i])
        for m in matches:
            i += 1
            while i < len(lines) and not _heredoc_terminates(lines[i], m.group(3), m.group(1) == "-"):
                masked[i] = "_" * len(lines[i])
                i += 1
            if i >= len(lines):
                return None
            masked[i] = "_" * len(lines[i])
        i += 1
    text = "\n".join(masked)
    out, n, i = list(text), len(text), 0
    while i < n:
        ch = text[i]
        if ch == "\\":
            end = min(i + 2, n)
            out[i:end] = "_" * (end - i)
            i = end
        elif ch == "#" and (i == 0 or text[i - 1].isspace() or text[i - 1] in ";&|("):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out[i:j] = "_" * (j - i)
            i = j
        elif ch in "'\"":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" and (ch == '"' or text[i - 1:i] == "$") else 1
            if j >= n:
                return None
            out[i:j + 1] = "_" * (j + 1 - i)
            i = j + 1
        else:
            i += 1
    return "".join(out)


def _gate_sed_count(cmd: str) -> int:
    """How many command-position `sed` words the habits gate's own scan finds (what rule 1 acts on)."""
    _closing_paren_table.cache_clear()
    found = 0
    for view in command_views(strip_literals(cmd)):
        for pipeline in re.split(r"&&|\|\||;|\n|&", view):
            for stage in re.split(r"\|&?", pipeline):
                found += command_word(stage)[0] == "sed"
    return found


def _array_spans(mask: str) -> list[tuple[int, int]]:
    """(open, close) index spans of every `name=( ... )` / `name+=( ... )` in the masked command, one linear pass: words inside are data."""
    spans, stack = [], []
    for i, ch in enumerate(mask):
        if ch == "(":
            stack.append(i if mask[i - 1:i] == "=" else -1)
        elif ch == ")" and stack:
            start = stack.pop()
            if start >= 0:
                spans.append((start, i))
    spans.extend((start, len(mask)) for start in stack if start >= 0)      # unclosed: data to the end
    return spans


def plan_sed_fix(cmd: str) -> tuple[str | None, bool]:
    """(corrected command, safe to apply without asking) for a command that tripped rule 1.

    Only a command-position `sed` word that is not inside a quote, comment, escape or heredoc body is changed to
    `gsed`; the positions come from `_mask_literals` and are cross-checked against the gate's own scan: the two must
    count the same words, and the corrected command must hold none (otherwise: None, the command is too ambiguous
    to rewrite with certainty). Not safe to apply silently ("False"): a `sudo` stage (root's PATH has no Homebrew, so
    the absolute gsed path is written there), or BSD `sed -i '' ...` (its `''` is a backup suffix for BSD and the
    script for GNU, so the `''` is dropped from the corrected line and the agent re-runs it)."""
    if len(cmd) > SED_REWRITE_MAX:
        return None, False
    mask = _mask_literals(cmd)
    if mask is None:
        return None, False
    gsed = shlex.quote(_which("gsed") or "gsed")                # one shell word, even for a path with a space
    arrays = _array_spans(mask)
    edits: list[tuple[int, int, str]] = []
    safe, base = True, 0
    for m in list(SED_STAGE_SPLIT.finditer(mask)) + [None]:
        end = m.start() if m else len(mask)
        stage = mask[base:end]
        found = None
        for w in re.finditer(r"\S+", stage):
            if w.group() == "sed":
                # a later `sed` of a stage cannot be the command word when this one is not, and when it is the later one is an argument
                if command_word(stage[:w.start()] + " sed")[0] == "sed":
                    found = w
                break
        if found is not None:
            lo, hi = base + found.start(), base + found.end()
            if any(a < lo < b for a, b in arrays):
                return None, False                       # array data
            after = hi
            while after < len(mask) and mask[after].isspace():          # also newlines: `x=(\nsed a\n)`, `sed\n() {`
                after += 1
            before = lo
            while before > 0 and mask[before - 1].isspace():
                before -= 1
            if mask[after:after + 1] == "(" or mask[max(before - 2, 0):before] == "=(":
                return None, False                       # `sed() { ...; }` and `x=(sed a)`: a name or data, not a command
            if re.search(r"(?:^|\s)sudo(?=\s)", " " + stage[:found.start()]) or _path_changed(cmd, mask, lo):
                edits.append((lo, hi, gsed))             # root's PATH, or a PATH changed earlier: the absolute path, for the agent to re-run
                safe = False
            else:
                edits.append((lo, hi, "gsed"))
            words_after = list(re.finditer(r"\S+", stage[found.end():]))
            for k, w in enumerate(words_after):
                spelled = cmd[hi + w.start():hi + w.end()]
                if spelled != w.group() and SED_I_WORD.match(re.sub(r"['\"\\$]", "", spelled)):
                    return None, False                   # `"-i"`, `-i"$s"`: an in-place option the mask cannot see
                if SED_I_WORD.match(w.group()) and re.search(r"[$`]", w.group()):
                    return None, False                   # `-i$x`: an expansion glued to the option may be its suffix or nothing
                if not SED_I_WORD.fullmatch(w.group()):
                    continue
                if k + 1 >= len(words_after):
                    return None, False                   # `-i` ends the stage (a backtick or `$(` follows): its operand is unknown
                n = words_after[k + 1]
                text = cmd[hi + n.start():hi + n.end()]
                if SED_EMPTY_WORD.fullmatch(text):
                    edits.append((hi + w.end(), hi + n.end(), ""))      # BSD's `-i ''`: GNU wants `-i`
                    safe = False
                elif not text.startswith("-") and sum(1 for x in words_after[k + 1:] if not x.group().startswith("-")) >= 3:
                    return None, False                   # BSD `-i SUFFIX SCRIPT FILE` vs GNU `-i SCRIPT FILE...`: ambiguous
                elif not SED_LITERAL_WORD.fullmatch(text):
                    return None, False                   # anything that may be empty at run time (`$x$y`, `"${x:-}"`, `"$a"''`)
        base = m.end() if m else end
    sed_edits = [e for e in edits if e[2]]
    if not sed_edits or len(sed_edits) != _gate_sed_count(cmd):
        return None, False
    fixed = cmd
    for lo, hi, text in sorted(edits, reverse=True):
        fixed = fixed[:lo] + text + fixed[hi:]
    if _gate_sed_count(fixed):
        return None, False
    return fixed, safe


# a quoted assignment operand: `export 'PATH=/x'` (the mask hides it from PATH_CHANGE, which reads the masked text)
PATH_EXPORT_WORD = re.compile(r"\b(?:export|typeset|declare|readonly|env)\b")
PATH_QUOTED_OPERAND = re.compile(r"""\s+(?:-\S+\s+)*["']\s*(?:PATH|path)\s*\+?=""")
G_BREW = {"xargs": "findutils", "find": "findutils", "grep": "grep"}      # every other g-tool in the table is coreutils
G_DIR_ENV = "BASH_HABITS_GATE_G_TOOLS_DIR"      # test hook: the one directory the g-tools are looked up in (explicit paths: PATH stays whole)
OPEN_CLEAN_ENV = "BASH_HABITS_GATE_OPEN_CLEAN"  # test hook: replaces the open-clean path derived from this file's realpath
OPEN_CLEAN_HOME = "~/src/djbclark-ade/bin/open-clean"
OPEN_WORDS = ("open", "/usr/bin/open")
SUDO_PREFIX = re.compile(r"(?:^|\s)sudo(?=\s)")
# an assignment to, export of or unset of PATH (zsh's `path` array too) anywhere earlier in the command: `shutil.which` proves
# nothing about the PATH a later word runs under, so the absolute path of the g-tool is written
PATH_CHANGE = re.compile(r"(?<![\w$])(?:PATH|path)\s*\+?=|\b(?:export|typeset|declare|readonly|unset)\s+(?:-\S+\s+)*(?:PATH|path)\b")


class Fix(NamedTuple):
    """What `plan_fixes` found for a command that tripped rule 1, 3 or 6.

    command: the corrected command, or None when the command is too ambiguous to correct with certainty.
    safe:    False when the correction is for the agent to re-run, never applied silently (sudo, PATH=, BSD `sed -i ''`).
    missing: parenthesised notes for the deny message, one per tool that is not installed; a rewrite needs none.
    notes:   what a rewrite changed, for the `additionalContext` note; names: what to write next time.
    also:    how to phrase each fix when another rule's denial wins ("Also <also>.")."""
    command: str | None
    safe: bool
    missing: tuple
    notes: tuple
    names: tuple
    also: tuple


def _test_hook(name: str) -> str | None:
    """The value of the test hook `name`, only while pytest runs (it sets PYTEST_CURRENT_TEST in the environment that tests copy
    into the hook's): a stray variable in a real session changes nothing, so the hook cannot point the gate at another g-tool
    directory or `open-clean` outside a test."""
    return os.environ.get(name) if "PYTEST_CURRENT_TEST" in os.environ else None


def _path_changed(cmd: str, mask: str, lo: int) -> bool:
    """True when PATH may be changed anywhere before offset `lo`: in the masked text, or as a quoted operand of `export` & co."""
    if PATH_CHANGE.search(mask[:lo]):
        return True
    # the keyword is found in the masked text (so `echo "export 'PATH=x'"` is prose), its quoted operand in the raw text
    return any(PATH_QUOTED_OPERAND.match(cmd, m.end()) for m in PATH_EXPORT_WORD.finditer(mask[:lo]))


def _which(name: str) -> str | None:
    """Path of the executable `name`: found on PATH, or (tests) in the one directory BASH_HABITS_GATE_G_TOOLS_DIR names."""
    directory = _test_hook(G_DIR_ENV)
    if directory is None:
        return shutil.which(name)
    path = os.path.join(directory, name)
    return path if os.path.isfile(path) and os.access(path, os.X_OK) else None


def _gate_modern_counts(cmd: str) -> tuple[int, int]:
    """(rule 3 trips, rule 6 trips) the habits gate's own scan finds in `cmd`; a stage that trips by its own tool and by its
    `xargs` options counts twice, as the planner edits two words."""
    _closing_paren_table.cache_clear()
    gnu = opened = 0
    for view in command_views(strip_literals(cmd)):
        for pipeline in re.split(r"&&|\|\||;|\n|&", view):
            for stage in re.split(r"\|&?", pipeline):
                tool, args = command_word(stage)
                gnu += bool(gnu_only(tool, args))
                opened += bare_open(stage)
                xa = xargs_args(stage)
                gnu += bool(xa and gnu_only("xargs", xa))
    return gnu, opened


def _mask_stages(mask: str):
    """(start, end) of every stage of the masked command, split as `plan_sed_fix` splits it."""
    base = 0
    for m in list(SED_STAGE_SPLIT.finditer(mask)) + [None]:
        end = m.start() if m else len(mask)
        yield base, end
        base = m.end() if m else end


def _stage_word(stage: str, targets: tuple, accept):
    """The first word of the masked `stage` spelled like one of `targets`, when `accept(text before it, word)` says it is
    the command word being looked for (a later one cannot be it when this one is not); else None."""
    for w in re.finditer(r"\S+", stage):
        if w.group() in targets:
            return w if accept(stage[:w.start()], w.group()) else None
    return None


def _open_clean_word() -> tuple[str, bool, str]:
    """(word to run instead of `open`, whether it is written into the command, note for the denial when it is not): bin/open-clean
    found from this file's realpath (the hook is symlinked into ~/.claude/hooks); a path that needs quoting is shown quoted and
    left for the agent to run; the home-checkout path only when no executable was found."""
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
    path = _test_hook(OPEN_CLEAN_ENV) or os.path.join(root, "bin", "open-clean")
    if os.path.isfile(path) and os.access(path, os.X_OK):
        if re.fullmatch(r"[\w./@+-]+", path):
            return path, True, ""
        return shlex.quote(path), False, f" (`bin/open-clean` is at a path that needs quoting, so the gate does not write it into the command: run {shlex.quote(path)}.)"
    return OPEN_CLEAN_HOME, False, f" (`bin/open-clean` is not an executable file next to this hook: run `{OPEN_CLEAN_HOME}`.)"


LS_LITERAL = re.compile(r"[\w./,:=+@%^~-]+")


def _ls_may_have_bsd_g(raw: str, masked: str) -> bool:
    """True when the words after an `ls` (raw text; `masked` is the same span with literals blanked) may carry the BSD `-G`
    (colour; GNU's `-G` means "no group"): an option-looking word with a `G`, or any word that is not plainly literal (a quote,
    `$`, backslash, glob or backtick could spell one). Only the words up to the next `;`, `&&`, `||` or pipe count; after `--`
    and in redirections nothing does."""
    stop = re.search(r"&&|\|\||\|&|[;|\n]|(?<![<>])&(?!>)", masked)         # `2>&1`, `>&2` and `&>f` are redirections, not stage ends
    for word in (raw[:stop.start()] if stop else raw).split():
        if word == "--":
            return False
        word = word.rstrip(")")
        if not word or re.fullmatch(r"\d*[<>]\S*", word):
            continue
        if not LS_LITERAL.fullmatch(word) or (word.startswith("-") and not word.startswith("--") and "G" in word):
            return True
    return False


def _plan_words(cmd: str, kind: str):
    """(corrected command, safe, missing, notes, names) for every command-position word that rule 3 (kind "gnu": the
    GNU-only tool or the `xargs` itself becomes its `g` twin) or rule 6 (kind "open": `open` becomes bin/open-clean) denies,
    or None. The positions come from `_mask_literals` (so a word in a quote, comment, escape or heredoc is never touched) and
    are cross-checked against the gate's own scan: both must count the same words and the corrected command must hold none.
    Array data, a function named like the tool, a command over SED_REWRITE_MAX characters: None. Not safe to apply silently:
    a `sudo` stage or (gnu) a `PATH=` prefix (the absolute path is written), or a tool that is not installed."""
    if len(cmd) > SED_REWRITE_MAX:
        return None
    mask = _mask_literals(cmd)
    if mask is None:
        return None
    arrays = _array_spans(mask)
    edits: dict[int, tuple[int, str]] = {}
    safe, missing, notes, names = True, [], {}, {}
    for base, end in _mask_stages(mask):
        stage = mask[base:end]
        found: list[tuple[object, str]] = []
        if kind == "open":
            if bare_open(stage):
                found.append((_stage_word(stage, OPEN_WORDS, lambda pre, word: bare_open(pre + " " + word)), "open"))
        else:
            tool, args = command_word(stage)
            if tool and gnu_only(tool, args):
                found.append((_stage_word(stage, (tool,), lambda pre, word: command_word(pre + " " + word)[0] == word), tool))
            xa = xargs_args(stage)
            if xa and gnu_only("xargs", xa):
                if _xargs_bsd_only(xa):
                    return None                              # `-J`, `-R`, `-S` exist only in BSD xargs: gxargs would fail on them
                # no accept test: an `xargs` option that trips means the stage's first `xargs` word is the one `xargs_args` read
                found.append((_stage_word(stage, ("xargs",), lambda pre, word: True), "xargs"))
        for w, tool in found:
            if w is None:
                return None
            lo, hi = base + w.start(), base + w.end()
            if any(a < lo < b for a, b in arrays):
                return None                              # array data: not a command
            after = hi
            while after < len(mask) and mask[after].isspace():
                after += 1
            before = lo
            while before > 0 and mask[before - 1].isspace():
                before -= 1
            if mask[after:after + 1] == "(" or mask[max(before - 2, 0):before] == "=(":
                return None                              # `chmod() { ...; }` and `x=(chmod a)`: a name or data, not a command
            prefix = stage[:w.start()]
            root = bool(SUDO_PREFIX.search(" " + prefix))
            if kind == "open":
                text, real, why = _open_clean_word()
                if not real:
                    missing.append(why)
                names["`open-clean`"] = notes[f"bare `open` to `{text}` (`open` hands your environment to the app it starts)"] = 1
            else:
                g = "g" + tool
                found_g = _which(g)
                absolute = root or _path_changed(cmd, mask, lo)   # root's PATH has no Homebrew; an earlier PATH change may not either
                text = shlex.quote(found_g or g) if absolute else g
                if not found_g:
                    missing.append(f" (`{g}` is not on PATH: `brew install {G_BREW.get(tool, 'coreutils')}`.)")
                if absolute:
                    safe = False
                if tool == "ls" and _ls_may_have_bsd_g(cmd[hi:], mask[hi:]):
                    # `ls -G` is colour on BSD and "no group" on GNU: a `missing` note makes this a deny the agent re-runs knowingly
                    missing.append(" (BSD `ls -G` means colour, GNU `gls -G` means no group: check which one you meant.)")
                names[f"`{g}`"] = notes[f"`{tool}` to `{g}` (that option is GNU-only; this Mac's `{tool}` is BSD)"] = 1
            if root:
                safe = False
            edits[lo] = (hi, text)
    trips = _gate_modern_counts(cmd)[0 if kind == "gnu" else 1]
    if not edits or len(edits) != trips:
        return None
    fixed = cmd
    for lo, (hi, text) in sorted(edits.items(), reverse=True):
        fixed = fixed[:lo] + text + fixed[hi:]
    if _gate_modern_counts(fixed)[0 if kind == "gnu" else 1]:
        return None
    return fixed, safe, tuple(dict.fromkeys(missing)), tuple(notes), tuple(names)


def plan_fixes(cmd: str) -> Fix:
    """One corrected command for every rule the gate can fix by changing a word: rule 1 (`sed` -> `gsed`, `plan_sed_fix`),
    rule 3 (GNU-only option on a bare BSD tool -> that tool's `g` twin) and rule 6 (bare `open` -> bin/open-clean). Each
    planner works on the output of the one before and cross-checks its own positions against the gate's scan. Rule 4
    (recursive grep) is never rewritten: `rg` skips hidden, ignored and binary files and reads another regex dialect."""
    if len(cmd) > SED_REWRITE_MAX:
        return Fix(None, False, (), (), (), ())          # bounded work: an oversized command is denied, never scanned for a rewrite
    fixed, safe, missing, notes, names, also = cmd, True, [], [], [], []
    mask = _mask_literals(cmd)
    for a, b in (_mask_stages(mask) if mask is not None else ()):
        xa = xargs_args(mask[a:b], XARGS_NAMES)
        if xa and not _xargs_resolved(xa):
            return Fix(None, False, (), (), (), ())      # an xargs option this gate does not know: the inner command is not located
    if _bsd_userland() and _gate_sed_count(fixed):
        out, sed_safe = plan_sed_fix(fixed)
        if out is None:
            return Fix(None, False, (), (), (), ())
        fixed, safe = out, safe and sed_safe
        if not _which("gsed"):
            missing.append(" (`gsed` is not on PATH: `brew install gnu-sed`.)")
        notes.append("bare `sed` to `gsed` (this Mac's `sed` is BSD sed)")
        names.append("`gsed`")
        also.append("write `gsed`, not bare `sed`")
    for kind in ("gnu", "open"):
        if kind == "gnu" and not _bsd_userland():
            continue
        if _gate_modern_counts(fixed)[0 if kind == "gnu" else 1]:
            out = _plan_words(fixed, kind)
            if out is None:
                return Fix(None, False, (), (), (), ())
            fixed, kind_safe, kind_missing, kind_notes, kind_names = out
            safe = safe and kind_safe
            missing += kind_missing
            notes += kind_notes
            names += kind_names
            also.append("use the GNU tool " + " or ".join(kind_names) + ", not the BSD one" if kind == "gnu"
                        else f"launch with `{OPEN_CLEAN_HOME}`, not bare `open`")
    if fixed == cmd:
        return Fix(None, False, (), (), (), ())
    return Fix(fixed, safe, tuple(dict.fromkeys(missing)), tuple(notes), tuple(names), tuple(also))


GNU_REASON_MARK = " is GNU-only and this Mac's `"


def _rewritable(reason: str | None) -> bool:
    """True for the reasons of rules 1, 3 and 6: the ones `plan_fixes` can correct."""
    return bool(reason) and (reason in (SED_REASON, OPEN_REASON)
                             or (reason.startswith("`") and GNU_REASON_MARK in reason[:200]))


RG_KEEP = frozenset("nilcwvHoF")                      # grep short options that mean the same to rg
RG_NOTE = ("This replaces only the grep stage: keep the rest of the command (pipes, `;`, redirections) as it was. Also check: "
           "rg's regex dialect is Rust's, not grep's (`\\|` and `\\(` match the characters literally, `|` and `(` are the "
           "operators, no backreferences); `-c` omits files with no match; `--include=GLOB` matched the basename in grep but "
           "`-g GLOB` matches the path (write `-g '**/GLOB'` for a basename anywhere).)")
RG_FOLLOW = " Here -R becomes --follow (grep -R follows symlinks, grep -r does not; rg follows none unless told)."
RG_REDIRECT = re.compile(r"(\d*>>?|\d*<|&>>?)(.*)")


def _rg_glob(raw: str, negate: bool) -> str | None:
    """`'GLOB'` (or `'!GLOB'`) for rg's `-g` from a grep `--include=`/`--exclude=` value: one plain word or one quoted
    string without expansions."""
    m = re.fullmatch(r"'([^'$`\\]+)'|\"([^\"'$`\\]+)\"|([\w.*?\[\]/+@-]+)", raw)
    if not m:
        return None
    inner = next(g for g in m.groups() if g is not None)
    if inner.startswith("!"):
        return None                                      # grep reads a leading `!` literally; rg's -g reads it as an exclusion
    return "'" + ("!" if negate else "") + inner + "'"


def _rg_equivalent(cmd: str) -> str | None:
    """The `rg` command for the first recursive-grep stage of `cmd`, built from the raw words, or None unless every flag has a
    proven rg meaning: -r/-R/--recursive/-E dropped; -n -i -l -c -w -v -H -o -F kept; -L is `--files-without-match` (rg's
    -L follows symlinks) and -h is `--no-filename` (rg's -h is help); --include/--exclude/--exclude-dir become `-g` globs. A
    pattern, at least one path, no wrapper before `grep` (the stage is replaced whole) and plain redirections only."""
    if len(cmd) > SED_REWRITE_MAX:
        return None
    mask = _mask_literals(cmd)
    if mask is None:
        return None
    for base, end in _mask_stages(mask):
        stage = mask[base:end]
        tool, args = command_word(stage)
        if not tree_grep(tool, args):
            continue
        spans = [(m.start(), m.end()) for m in re.finditer(r"\S+", stage)]
        if not spans or stage[spans[0][0]:spans[0][1]] != tool:
            return None
        flags: list[str] = []
        if os.path.basename(tool).endswith("fgrep"):
            flags.append("-F")
        ops: list[str] = []
        tail: list[str] = []
        dashdash = pending = False
        for lo, hi in spans[1:]:
            m, r = stage[lo:hi], cmd[base + lo:base + hi]
            if ")" in m:
                return None
            if pending:
                tail.append(r)
                pending = False
                continue
            redirect = RG_REDIRECT.fullmatch(m)
            if redirect:
                tail.append(r)
                pending = not redirect.group(2)
                continue
            if "<" in m or ">" in m:
                return None
            if dashdash or not m.startswith("-") or m == "-":
                if not dashdash and re.match(r"""["']-""", r):
                    return None                              # a quoted operand that starts with `-` is an option to both tools
                ops.append(r)
            elif m == "--":
                dashdash = True
            elif m.startswith("--"):
                name, eq, _value = r[2:].partition("=")
                prefix = "--" + name + eq
                if not eq and name in ("recursive", "extended-regexp"):
                    continue
                if eq and name in ("include", "exclude-dir"):      # not --exclude: rg's `!G` also prunes a directory named G, grep's skips files only
                    glob = _rg_glob(r[len(prefix):], name != "include")
                    if glob is None or (name == "exclude-dir" and "/" in glob[1:-1]):
                        return None                          # grep matches a slash pattern against the name only; rg reads it as a path
                    if name == "exclude-dir":
                        glob = glob[:-1] + "/'"              # `!D/` skips directories only: grep still searches a FILE named D
                    flags += ["-g", glob]
                    continue
                return None
            else:
                kept = "".join(c for c in r[1:] if c in RG_KEEP)
                for c in r[1:]:
                    if c == "R":
                        if "--follow" not in flags:
                            flags.append("--follow")     # grep -R follows symlinks, -r does not; rg follows none by default
                        continue
                    if c in "rE" or c in RG_KEEP:
                        continue
                    if c == "L":
                        flags.append("--files-without-match")
                    elif c == "h":
                        flags.append("--no-filename")
                    else:
                        return None
                if kept:
                    flags.append("-" + kept)
        if pending:                                      # `2>&1`: the stage split at its `&`
            ampersand = re.match(r"&(\d+|-)", mask[end:])
            if not ampersand:
                return None
            tail[-1] += mask[end:end + ampersand.end()]
            pending = False
            rest = end + ampersand.end()
            more = SED_STAGE_SPLIT.search(mask, rest)
            if mask[rest:more.start() if more else len(mask)].strip():
                return None                              # redirections after `2>&1` are not carried over: no exact suggestion
        elif mask[end:end + 2] == "&>":                    # `&>FILE` belongs to this grep, and the stage split before it
            return None
        if len(ops) < 2:
            return None
        return " ".join(["rg", *flags, *(["--"] if dashdash else []), *ops, *tail])
    return None


def tree_grep_reason(cmd: str) -> str:
    """TREE_GREP_REASON, plus the exact `rg` command when `_rg_equivalent` can prove one. Never changes the verdict."""
    try:
        fixed = _rg_equivalent(cmd)
    except Exception:  # noqa: BLE001 - only a hint: a failure here must leave the deny exactly as it was
        fixed = None
    if not fixed:
        return TREE_GREP_REASON
    return TREE_GREP_REASON + " Corrected grep stage: " + fixed + " " + RG_NOTE + (RG_FOLLOW if "--follow" in fixed.split() else "")


def check(cmd: str) -> tuple[str | None, str | None]:
    """(deny reason, warning) for a Bash command line."""
    _closing_paren_table.cache_clear()
    # Raw-command check first: strip_literals skips heredoc bodies, so this cannot live in the
    # per-stage loop below (it must see the body to notice a missing terminator).
    hd = unterminated_heredoc_reason(cmd)
    if hd:
        return hd, None
    gh = gh_watch_in(cmd)
    if gh:
        return gh, None
    send = risky_send_reason(cmd)
    if send:
        return send, None
    stripped, heredoc_bodies = _split_heredocs(cmd)
    zmod = zsh_modifier_word(stripped, heredoc_bodies)
    if zmod:
        return ZSH_MODIFIER_REASON.format(word=zmod), None
    plain = strip_literals(cmd)
    warn = None
    fanout = False
    for view in command_views(plain):
        eq = zsh_equals_word(view)
        if eq:
            return ZSH_EQUALS_REASON.format(word=eq, rest=eq[1:]), None
        # control operators split pipelines; the pipe splits stages
        for pipeline in re.split(r"&&|\|\||;|\n|&", view):
            for stage in re.split(r"\|&?", pipeline):
                if command_word(stage)[0] == "sed" and _bsd_userland():
                    return SED_REASON, None
                tool, args = command_word(stage)
                if tree_grep(tool, args):
                    return tree_grep_reason(cmd), None
                if bare_open(stage):
                    return OPEN_REASON, None
                flag = gnu_only(tool, args)
                if flag:
                    return gnu_reason(tool, flag, bool(re.search(r"\bxargs\b", stage))
                                      and tool != "xargs"), None
                xa = xargs_args(stage)
                if xargs_parallel(xa) or command_word(stage)[0] in ("parallel", "gparallel"):
                    fanout = True
                flag = gnu_only("xargs", xa) if xa else None
                if flag:
                    return gnu_reason("xargs", flag), None
                w = words(stage)
                if w and w[0] == "sudo":
                    flags = "".join(x.lstrip("-") for x in w[1:] if x.startswith("-") and not x.startswith("--"))
                    if "n" in flags and "k" not in flags:
                        warn = ("`sudo -n` succeeds for any command while a sudo ticket is cached "
                                "(this Mac's timestamp is global), so it proves nothing about a "
                                "NOPASSWD rule. To test or rely on a rule, use `sudo -k -n CMD`: "
                                "it ignores the cache without clearing it.")
    if bg_operator(plain):          # after the per-stage checks: their specific reasons win
        return BG_REASON, None
    if fanout and GH_FANOUT_CMD.search(_drop_heredocs(cmd)):
        warn = (warn + " " if warn else "") + GH_FANOUT_WARNING
    poll_warn = gh_poll_loop_warning(cmd)
    if poll_warn:
        warn = (warn + " " if warn else "") + poll_warn
    # the pipe-status check reads the whole command, substitutions and all, as it always did
    # (2026-11-02, Codex review of PR 254: no exemption and no trimming here)
    # control operators split pipelines; keep each operator to know what reads the status
    parts = re.split(r"(&&|\|\||;|\n|&)", plain)
    pipelines = [(parts[i], parts[i + 1] if i + 1 < len(parts) else "")
                 for i in range(0, len(parts), 2)]
    if re.search(r"pipefail|PIPESTATUS", plain):
        return None, warn
    for n, (pipeline, op) in enumerate(pipelines):
        stages = re.split(r"\|&?", pipeline)
        if len(stages) < 2:
            continue
        last, _ = command_word(stages[-1])
        if last not in FILTERS:
            continue
        nxt = pipelines[n + 1][0] if n + 1 < len(pipelines) else ""
        if op in ("&&", "||") or (op in (";", "\n") and RC in nxt):
            reads = op if op in ("&&", "||") else "$?"
            return (f"`... | {last}` then `{reads}` tests {last}'s exit status, not the "
                    f"command's ({last} exits 0 almost always; 2026-10-18 a refused `git merge "
                    f"--ff-only ... | tail -2 && git push` still pushed). Write `cmd > out.log "
                    f"2>&1; echo \"rc=$?\" > out.rc; tail -5 out.log`, use `;` where the "
                    f"status does not matter, or start with `set -o pipefail`."), warn
    return None, warn


BUDGET_ENV = "BASH_HABITS_GATE_BUDGET"
BUDGET_SECONDS = 20.0        # whole-gate time budget: a stuck scan is cut off well before any hook timeout (60 s in older Claude Code docs, 600 s in the current ones)
BUDGET_MAX = 45.0            # the largest budget honoured: below the 60 s hook timeout of older Claude Code, with margin for Python start and the stdin read
CHILD_GRACE = 2              # seconds past the budget after which the forked child ends itself (SIGALRM, default action)
BUDGET_REASON = ("the habits gate exceeded its time budget ({budget:g} s) on this command, so it is denied rather than "
                 "left unchecked; split or simplify the command (very long runs of `$(`, `$((`, quotes or `$NAME:` text "
                 "are the usual cause) and re-run it.")
CHILD_FAILED_REASON = ("the habits gate could not finish checking this command (its scan process ended without a result, wait "
                       "status {status}), so it is denied rather than left unchecked; re-run it, and if it repeats, split or "
                       "simplify the command.")


def _budget() -> float:
    """The budget in seconds: `BASH_HABITS_GATE_BUDGET` when it is a positive number, at most BUDGET_MAX (a larger value, `inf`
    or `1e400` must neither crash `select` on every call nor move the deadline past the hook timeout, which would bring back
    the old fail-open), else BUDGET_SECONDS. `0`, a negative number, `nan` and text are not usable and give the default."""
    try:
        value = float(os.environ.get(BUDGET_ENV, ""))
    except ValueError:
        return BUDGET_SECONDS
    return min(value, BUDGET_MAX) if value > 0 else BUDGET_SECONDS


def _check_shell(cmd: str, explicit_sends: bool, waits: bool = False) -> tuple[str | None, str | None]:
    reason, warning = check(cmd)
    if waits and (reason is None or _rewritable(reason)):
        reason = foreground_wait_reason(cmd) or reason
    if explicit_sends and (reason is None or _rewritable(reason)):
        try:
            from archived_send_gate import explicit_behavior_reason  # noqa: PLC0415
        except ImportError:
            reason = risky_send_reason(cmd, missing_paseo_parser=True) or reason
        else:
            reason = explicit_behavior_reason(cmd) or reason
    return reason, warning


def _check_guarded(cmd: str, explicit_sends: bool = False, waits: bool = False) -> tuple[str | None, str | None]:
    """`check(cmd)` as `main()` ran it before the budget: an error inside the scan passes the command on (None, None)."""
    try:
        return _check_shell(cmd, explicit_sends, waits)
    except (re.error, TypeError, AttributeError, IndexError):
        return None, None


def check_within_budget(cmd: str, deadline: float | None = None, *,
                        explicit_sends: bool = False, waits: bool = False) -> tuple[str | None, str | None]:
    """`check(cmd)`, failing CLOSED when it runs past the budget: a gate killed by the hook timeout lets the command run
    unchecked (rounds 1 to 3 of PR 918 each found a quadratic scan, and `$((` x 2000 is slow on master too). `check` runs in
    a forked child that reports through a pipe; the parent waits with a timeout and kills the child. A signal timer is not
    enough in the parent: it works on this Python's `re`, but only because the regex engine polls for signals, which not every
    version does, and a thread cannot run while one C call holds the GIL. The child, though, arms SIGALRM at its default
    action (the kernel ends it, no Python handler runs) as a backstop, so a hook parent killed from outside never leaves it
    burning a core (adversary PR 918 r4 L-2). Without `os.fork`, or when forking fails, `check` runs in-process (no budget).
    `deadline` (a `time.monotonic()` value) ends the whole hook run: a rewrite scans the corrected command again with only the
    time left, and none left denies like any expired budget (one hook run never costs two budgets)."""
    import math
    import select
    import signal
    budget = _budget()
    left = budget
    if deadline is not None:
        left = deadline - time.monotonic()
        if left <= 0:
            return BUDGET_REASON.format(budget=budget), None
    if not hasattr(os, "fork"):
        return _check_guarded(cmd, explicit_sends, waits)
    rfd = wfd = -1
    try:
        rfd, wfd = os.pipe()
        pid = os.fork()
    except OSError:
        for fd in (rfd, wfd):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        return _check_guarded(cmd, explicit_sends, waits)
    if pid == 0:
        status = 1
        try:
            os.close(rfd)
            signal.signal(signal.SIGALRM, signal.SIG_DFL)
            signal.alarm(int(math.ceil(left)) + CHILD_GRACE)
            try:
                payload = json.dumps(["ok", *_check_shell(cmd, explicit_sends, waits)])
            except (re.error, TypeError, AttributeError, IndexError):
                payload = json.dumps(["skip", None, None])      # main() passes the command on these, as before
            data = payload.encode()
            while data:
                data = data[os.write(wfd, data):]
            status = 0
        except BaseException:  # noqa: BLE001 - forked checker child: report any failure, even SystemExit, then os._exit so the parent never hangs (it denies on a dead child)
            import traceback
            traceback.print_exc()
        finally:
            os._exit(status)
    os.close(wfd)
    stop = time.monotonic() + left
    chunks: list[bytes] = []
    timed_out = False
    try:
        while True:
            remaining = stop - time.monotonic()
            if remaining <= 0 or not select.select([rfd], [], [], remaining)[0]:
                timed_out = True
                break
            chunk = os.read(rfd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(rfd)
        if timed_out:
            try:
                os.kill(pid, 9)
            except OSError:
                pass
        _, wait_status = os.waitpid(pid, 0)
    if timed_out:
        return BUDGET_REASON.format(budget=budget), None
    try:
        kind, reason, warn = json.loads(b"".join(chunks))
    except ValueError:
        # No usable result and not our own timeout: the child's own SIGALRM fired first (the parent was delayed past the grace:
        # heavy load, a stopped hook process, a clock jump), or it crashed or was killed. A raise here exits the hook 1, which
        # Claude Code reads as a non-blocking error, so the command would run unchecked: deny instead (adversary PR 926 LOW-1).
        if os.WIFSIGNALED(wait_status) and os.WTERMSIG(wait_status) == signal.SIGALRM:
            return BUDGET_REASON.format(budget=budget), None
        return CHILD_FAILED_REASON.format(status=wait_status), None
    return (None, None) if kind == "skip" else (reason, warn)


def _resolve_fixes(cmd: str, reason: str, warn: str | None, rewrite: bool, deadline: float | None = None,
                   plan: Fix | None = None) -> tuple[str | None, str | None, str | None]:
    """(deny reason, warning, rewritten command) once rule 1, 3 or 6 fired first. A rewrite needs a client that accepts one
    (`rewrite`), every tool the corrected command names installed, a safe corrected command (`plan_fixes`) and no OTHER rule
    tripping on that command: the corrected command is checked afresh, so a denial the fixed stage had hidden still wins.
    Every other case denies, with the corrected command line in the message when one could be built."""
    plan = plan or plan_fixes(cmd)
    if plan.command is None:
        hint = ("replace each command-position `sed` yourself" if reason == SED_REASON and len(cmd) <= SED_REWRITE_MAX
                and not any(_gate_modern_counts(cmd))
                else "apply the fix to each command yourself, as the message above says")
        return reason + f" (This command is too complex to rewrite with certainty: {hint}.)", warn, None
    other, other_warn = check_within_budget(plan.command, deadline)
    if other:
        return other + " (Also " + "; ".join(plan.also) + ".)", warn, None
    if rewrite and plan.safe and not plan.missing:
        return None, other_warn or warn, plan.command
    return reason + " Re-run this corrected command: " + plan.command + "".join(plan.missing), warn, None


def rewrite_command(cmd: str) -> str | None:
    """The command Claude Code would run in place of `cmd` after this gate's rewrite (rules 1, 3, 6), or None when the gate
    would pass `cmd` or deny it. `rtk_hook.py` calls this: both hooks return `updatedInput` for one call and Claude Code
    keeps only one of them, so rtk's must carry exactly this correction, and nothing the gate would deny."""
    deadline = time.monotonic() + _budget()
    reason, warn = check_within_budget(cmd, deadline)
    if not _rewritable(reason):
        return None
    return _resolve_fixes(cmd, reason, warn, rewrite=True, deadline=deadline)[2]


def main() -> None:
    """Claude Code PreToolUse by default; `--codex` (Codex PreToolUse: deny = exit 2, reason on
    stderr, its documented form) and `--cursor` (Cursor beforeShellExecution: stdin `command`,
    stdout `permission`/`agent_message`) wire the same checks into those TUIs."""
    mode = sys.argv[1] if len(sys.argv) > 1 else "--claude"
    try:
        data = json.load(sys.stdin)
    except (ValueError, OSError):
        sys.exit(0)
    if os.environ.get("BASH_HABITS_GATE_OFF"):
        sys.exit(0)
    if mode == "--cursor":
        cmd = data.get("command")
    elif data.get("tool_name") in ("Bash", "shell", "shell_command", "exec_command"):
        cmd = (data.get("tool_input") or {}).get("command")
    else:
        sys.exit(0)
    if isinstance(cmd, list):                    # an argv such as ["bash", "-lc", "<script>"]
        cmd = cmd[-1] if cmd else ""
    cmd = str(cmd or "")
    tool_input = data.get("tool_input") or {}
    # `agent_id` marks a call made inside a Claude Code sub-agent: no wake reaches it, so it waits in the foreground
    # (docs/dispatch-footer.md rule 5)
    waits = not (tool_input.get("run_in_background") or data.get("run_in_background") or data.get("is_background")
                 or (mode == "--claude" and data.get("agent_id")) or os.environ.get("BASH_HABITS_WAIT_OFF"))
    if mode == "--pi":              # Pi runs the wait rule only (pi-extensions/wait-guard)
        try:
            waiting = foreground_wait_reason(cmd) if waits else None
        except (re.error, TypeError, AttributeError, IndexError):
            waiting = None
        if waiting:
            print(waiting, file=sys.stderr)
            sys.exit(2)
        sys.exit(0)
    deadline = time.monotonic() + _budget()
    if mode == "--claude" and data.get("tool_name") == "Bash" and "paseo" in cmd:
        reason, warn = check_within_budget(cmd, deadline, explicit_sends=True, waits=waits)
    else:
        reason, warn = check_within_budget(cmd, deadline, waits=waits)
    rewritten = None
    if _rewritable(reason):
        # a worktree-isolated sub-agent's guard refuses a command a hook changed (claude/hooks/rtk_hook.py), so it is denied there
        isolated = "/.claude/worktrees/" in str(data.get("cwd") or "") + "/"
        plan = plan_fixes(cmd)
        reason, warn, rewritten = _resolve_fixes(cmd, reason, warn, rewrite=(mode == "--claude" and data.get("tool_name") == "Bash"
                                                                                and not isolated), deadline=deadline, plan=plan)
    if rewritten is not None:
        tool_input = dict(data.get("tool_input") or {})
        tool_input["command"] = rewritten
        note = (warn + " " if warn else "") + (
            "The habits gate rewrote " + ", ".join(plan.notes) + "; the command now running is: "
            + (rewritten if len(rewritten) <= 600 else rewritten[:600] + " ...")
            + " Write " + " and ".join(plan.names) + " yourself next time; this rewrite is only a safety net.")
        # no permissionDecision: the changed command goes through the normal permission rules and prompts
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": tool_input,
                                                 "additionalContext": note}}))
        sys.exit(0)
    if reason:
        reason = ("NOTHING in this command ran; no earlier part executed. "
                  "Fix the command and re-run the whole command. " + reason)
    if mode == "--cursor":
        msg = reason or warn
        out = {"permission": "deny" if reason else "allow"}
        if msg:
            out.update(user_message=msg, agent_message=msg)
        print(json.dumps(out))
        sys.exit(0)
    if mode == "--codex":
        if reason:
            print(reason, file=sys.stderr)
            sys.exit(2)
        sys.exit(0)
    if reason:
        deny(reason)
    if warn:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                 "additionalContext": warn}}))
    sys.exit(0)


if __name__ == "__main__":
    main()
