#!/usr/bin/env python3
"""archived_send_gate: PreToolUse hook, a message to an archived or replaced agent is denied, never delivered (ls-02).

Paseo un-archives and runs an archived agent that is sent a message (2026-11-14: the ex-lead 994234ba came back running and
could act as a stale lead). This hook checks the target of a Bash `paseo send` / `paseo agent send` and of the MCP tool
`send_agent_prompt` with `bin/ade_send_guard.py` (which reads `ade-self-session`'s completed-handoff records, #669):

  replaced by a completed handoff (or an acknowledged one still finishing, rq-38)   deny, naming the successor (a hook cannot safely rewrite the target; re-send to it)
  archived, nothing replaced it     allow when the sender launched it (its own worker: `ade.lead=<sender's lineage>` label or the sender
                                    as Paseo parent; operator ruling 2026-11-21, logged); else deny; `ADE_ALLOW_ARCHIVED_SEND=<its
                                    full id> paseo send ...` (the operator's) resumes it on purpose
  replaced but still live           `ADE_ALLOW_REPLACED_SEND=<its full id> paseo send ...` sends to it anyway (logged)
  live, unknown to Paseo, anything this hook cannot parse or reach   allow silently (fails open)

Only the target is judged, never the message. A target built by the shell (`$VAR`, a substitution, a glob) is not parsed.
Block form: stdout JSON permissionDecision "deny" and exit 0 (same as upstream_review_gate). Other TUIs without hooks rely on
`bin/ade_send_guard.py` (called by the in-repo senders) and AGENTS.md. Design and limits: docs/archived-send-guard.md.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from typing import NamedTuple

sys.dont_write_bytecode = True

BIN = Path(__file__).resolve().parent.parent.parent / "bin"
VALUE_FLAGS = {"--prompt", "--prompt-file", "--image", "--behavior", "-o", "--format"}  # the value options of `paseo send`; Paseo's
# program options (-o/--format, --json, -q, --no-headers, --no-color, --host, --home) are accepted before AND after the verb, and `agent`
# takes them before its own `send` too (adversary r1 on #696)
OTHER_DAEMON = {"--home"}  # an isolated local daemon home: not judged
HOST_FLAG = "--host"  # remote daemon selector: judged against the target remote daemon (CRITICAL-3, ls-02)
SEPARATORS = {";", "&&", "||", "|", "&", "(", ")", "\n"}
MCP_ID_KEYS = ("agentId", "agent_id", "id", "target")
ALLOW_VAR = "ADE_ALLOW_ARCHIVED_SEND"
REPLACED_VAR = "ADE_ALLOW_REPLACED_SEND"
SHELL_BUILT = "$`*?[{~"  # a target containing one of these is built by the shell: judge() skips it


def deny(reason: str) -> None:
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                              "permissionDecisionReason": reason}}))


HEREDOC = re.compile(r"(?<!<)<<(?!<)-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
NO_RUN = {"echo", "printf", "grep", "rg"}  # words after these are text, not a command; their `-e`/`-c` flags take text too: `echo -e "old: paseo send A"`. Read by `_one` and by `_mask`


def strip_heredocs(command: str) -> str:
    """The command without heredoc bodies (a brief that merely quotes a send is not a send)."""
    lines, out, end = command.split("\n"), [], None
    for line in lines:
        if end is not None:
            if line.strip() == end:
                end = None
            continue
        out.append(line)
        m = HEREDOC.search(line)
        if m:
            end = m.group(2)
    if end is not None:  # no terminator line: `<<` was not a heredoc (quoted, arithmetic): judge the whole command
        return command
    return "\n".join(out)


def strip_comments(text: str, protect: dict[int, str] | None = None) -> str:
    """The command as one logical line per simple command, without shell comments, and with command substitutions turned into
    separators. A `#` that starts a word outside quotes runs to the end of its line; a `#` inside a word (a URL fragment, or
    glued to the end of a `$(...)`/backtick) or a quote is text. `\\`+newline is a line continuation (removed outside quotes and
    inside double quotes, as the shell does). A newline outside quotes becomes ` ; ` (a command separator); inside quotes it
    stays. `$(` and a backtick start a command outside quotes and inside double quotes, where the quote is closed around the
    body and reopened after it (`"a $(b) c"` -> `"a " ; b ; " c"`); inside single quotes they are text (a markdown `code span`
    in a message is not a command). (shlex's own comment handling cuts at any `#`, so it is switched off.)"""
    protect = protect or {}
    out, quote, i, n = [], None, 0, len(text)
    word_start = True  # the last thing emitted ended a word (blank, separator, newline), so a `#` here starts a comment
    # open substitutions and groups: "p" a bare `(`; "s" a `$(` outside quotes; "a" each `(` of `$((`; "u" a backtick outside quotes; "d" a `$(` and "b" a
    # backtick opened inside double quotes (the quote is reopened when they close)
    stack: list[str] = []
    while i < n:
        c = text[i]
        if quote == "'":
            out.append(c.translate(protect))
            if c == "'":
                quote, word_start = None, False
        elif quote == '"':
            if c == "\\" and i + 1 < n:
                i += 1
                if text[i] != "\n":  # a continuation vanishes; any other escaped pair stays
                    out.append(c + text[i].translate(protect))
            elif (c == "$" and text.startswith("$(", i) and not text.startswith("$((", i)) or c == "`":
                out.append('" ; ')  # close the quote around the substitution body
                stack.append("b" if c == "`" else "d")
                quote, word_start = None, True
                i += c == "$"  # skip the `(`
            else:
                out.append(c.translate(protect))
                if c == '"':
                    quote, word_start = None, False
        elif c == "\\" and i + 1 < n:
            i += 1
            if text[i] != "\n":  # a continuation leaves word_start as it was
                out.append(c + text[i].translate(protect))
                word_start = False  # an escaped blank or separator is text: `echo a\ #x` has no comment
        elif c in "'\"":
            quote = c
            out.append(c)
        elif c == "#" and word_start:
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif c == "\n":
            out.append(" ; ")
            word_start = True
        elif c == "`":
            if stack and stack[-1] == "b":  # the end of a backtick body that began inside double quotes: reopen the quote
                stack.pop()
                out.append(' ; "')
                quote, word_start = '"', False
            elif stack and stack[-1] == "u":  # the end of a backtick body outside quotes: the next `#` is glued to its word
                stack.pop()
                out.append(" ; ")
                word_start = False
            else:
                stack.append("u")
                out.append(" ; ")
                word_start = True
        elif c == "$" and text.startswith("$(", i) and not text.startswith("$((", i):
            out.append(" ; ")
            stack.append("s")
            word_start = True
            i += 1
        elif c == "$" and text.startswith("$((", i):  # arithmetic: `$((1+2))#x` is one word
            out.append("$((")
            stack += ["a", "a"]
            word_start = False
            i += 2
        elif c == "(":
            stack.append("p")
            out.append(c)
            word_start = True
        elif c == ")":
            top = stack.pop() if stack else "p"
            if top == "d":  # the `)` that ends a `$(` begun inside double quotes: reopen the quote
                out.append(' ; "')
                quote, word_start = '"', False
            else:
                out.append(c)
                word_start = top not in ("s", "a")  # after `$(...)` or `$((...))` a `#` is part of the same word; after `( )` it starts a comment
        else:
            out.append(c)
            word_start = c in " \t;&|()"
        i += 1
    return "".join(out)


RUNNERS = {"eval", "watch", "su", "fish", "script", "parallel", "ssh", "at", "tmux", "osascript", "awk", "gawk", "mawk"}  # words that run a string argument (awk: `system("...")`)
RUN_FLAG = re.compile(r"-[A-Za-z]*[ce][A-Za-z]*|--command(=.*)?|--run(=.*)?")  # `-c`, `-lc`, `-e`, `--run=`: the next word is a command string
# A shell in the (already masked) text may read a script from stdin: `| sh`, `bash <<<`, `| $SHELL`, `source <(...)`. No `\S*/` prefix:
# the lookbehind already matches after a `/`, and the prefix made the scan quadratic on a long blob without blanks.
SHELL_WORD = re.compile(r"(?<![\w.-])(?:" + "|".join(sorted(SHELLS)) + r")(?![\w.-])|\$\{?SHELL\b\}?|(?<![\w.-])(?:source|\.)\s+<\(")
SHELL_BODY = re.compile(r"(?:\S*/)?(?:" + "|".join(sorted(SHELLS)) + r")")  # a quoted shell name: `| "sh"`, `| '/bin/bash'`
IDS_ONLY = re.compile(r"\s*(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\s*)+")


ANSI_ESCAPE = re.compile(r"\\(?:(?P<bs>\\)|(?P<name>[ntrvf])|x(?P<x>[0-9A-Fa-f]{1,2})|u(?P<u>[0-9A-Fa-f]{1,4})|U(?P<U>[0-9A-Fa-f]{1,8})"
                         r"|(?P<o>[0-7]{1,3})|c(?P<c>[\x00-\x7f]))", re.S)  # `\c` + a non-ASCII character is no escape bash turns into a blank
BLANKS = " \t\n\r\v\f"  # what splits a word list in a shell (not every character `str.isspace` knows)


def ansi_blanks(body: str) -> str:
    """`body` of a `$'...'` with each escape that bash turns into a blank (`\\n`, `\\t`, `\\x0a`, `\\u000a`, `\\012`, `\\cJ`, ...) replaced by
    a space; `\\\\` stays a backslash, so `\\\\n` is no blank."""
    def blank(m: re.Match) -> str:
        g = m.groupdict()
        if g["bs"]:
            return m.group(0)
        if g["name"]:
            return " "
        if g["c"]:  # `\\cJ`: a control character
            code = ord(g["c"]) & 0x1F  # no .upper(): `ß`.upper() is two characters; `j` and `J` give the same low five bits
        elif g["o"]:
            code = int(g["o"], 8) % 256  # bash keeps the low 8 bits of an octal escape
        else:
            code = int(g["x"] or g["u"] or g["U"], 16)
        return " " if code < 0x110000 and chr(code) in BLANKS else m.group(0)
    return ANSI_ESCAPE.sub(blank, body)


def _mask(text: str) -> str:
    out, word = [], []
    first, runner = "", False  # the first word of this simple command; has a runner word or flag come before the string?
    quoted_word = False  # the word being read holds a quote or an escape: never a runner name (and `'a''b''c'...` stays linear)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "'\"" or (c == "$" and text.startswith("$'", i)):
            start, ansi = i, c == "$"
            i += ansi
            q, j = text[i], i + 1
            while j < n and text[j] != q:
                j += 2 if text[j] == "\\" and (q == '"' or ansi) else 1
            if j >= n:
                return text
            body = text[i + 1:j]
            ids_body = ansi_blanks(body) if ansi else body  # a backslash-n, `\\x0a` or `\\012` in `$'...'` is a blank
            cur = "" if quoted_word else "".join(word)
            runs = ((runner or Path(cur).name in RUNNERS or RUN_FLAG.fullmatch(cur) is not None)
                    and Path(first or cur).name not in NO_RUN)
            keep = (runs or SHELL_BODY.fullmatch(body) is not None  # `| "sh"` is still a shell reading stdin
                    or IDS_ONLY.fullmatch(ids_body) is not None  # a quoted id or list of ids (also `$'A<backslash>nB'`)
                    or (q == '"' and (("$(" in body or "`" in body)  # a real substitution
                                      or ("$" in body and not re.search(r"\s", body)))))  # `"${LEAD:-<id>}"`, `"$SHELL"`
            out.append(("$'" + ids_body + "'" if ansi and ids_body != body and IDS_ONLY.fullmatch(ids_body) else text[start:j + 1]) if keep else "''")
            word.append("Q")
            quoted_word = True
            i = j + 1
        elif c == "\\" and i + 1 < n:
            out.append(text[i:i + 2])
            word.append("Q")
            quoted_word = True
            i += 2
        else:
            if c.isspace() or c in ";&|()":
                if word:
                    w = "".join(word)
                    first = first or w
                    runner = runner or Path(w).name in RUNNERS or RUN_FLAG.fullmatch(w) is not None
                    word.clear()
                quoted_word = False
                if c in ";&|()":
                    first, runner = "", False
            else:
                word.append(c)
            out.append(c)
            i += 1
    return "".join(out)


def mask_literals(text: str) -> str:
    """`text` (already through strip_comments) with each quoted string that is message text blanked to `''`. A string stays when
    it is a quoted id or list of ids, a `"${VAR:-id}"` expansion, a `$(` or backtick body, or the argument of a word that runs a
    string (`eval`, `watch`, `-c`, `--run=`: `eval 'paseo send A hi'` is a send). When a shell word is left outside quotes
    (`echo '...' | sh`, `bash <<< '...'`) every string may be a script, so nothing is masked; a shell word inside message text
    does not count. An unbalanced quote means the structure is unclear: nothing is masked. `$'...'` is read with its escapes."""
    masked = _mask(text)
    return text if SHELL_WORD.search(masked) else masked


class Hit(tuple):
    """`(target, allow)`, the pair every caller unpacks, with `ADE_ALLOW_REPLACED_SEND` as `.replaced`
    and an optional `--host` selector as `.host` (an attribute, so a Hit still compares equal to its 2-tuple)."""
    replaced: str | None
    host: str | None

    def __new__(cls, target: str, allow: str | None, replaced: str | None = None,
                host: str | None = None, *, behavior: str | None = None, opaque: bool = False,
                alternate_home: bool = False, verb: str = "send", server_id: str | None = None):
        self = super().__new__(cls, (target, allow))
        self.replaced = replaced
        self.host = host
        self.behavior = behavior
        self.opaque = opaque
        self.alternate_home = alternate_home
        self.verb = verb
        self.server_id = server_id
        return self


ROUTING_KEYS = {"PASEO_HOST", "PASEO_HOME", "PASEO_SOCKET", "PASEO_AGENT_ID"}
SHELL_PASEO_PREFIXES = {"!", "{", "if", "then", "elif", "else", "while", "until", "do", "command", "exec", "env",
                        "sudo", "doas", "nohup", "timeout", "gtimeout", "time", "xargs", "ssh", "mosh", "flock", "rtk",
                        "nice", "gnice", "stdbuf", "gstdbuf", "unbuffer", "watch", "script", "bg", "deadline"}
SHELL_PUNCTUATION = ";&|()<>"
WRAPPER_POSITIONAL = {"timeout", "gtimeout", "ssh", "mosh", "flock", "script"}
WRAPPER_OPTION_VALUES = {
    "env": {"-C", "-u", "-S", "--chdir", "--unset", "--split-string"},
    "sudo": {"-u", "-g", "-h", "-D", "-C", "--user", "--group", "--host", "--chdir"},
    "doas": {"-u", "-C"},
    "timeout": {"-k", "-s", "--kill-after", "--signal"},
    "gtimeout": {"-k", "-s", "--kill-after", "--signal"},
    "ssh": {"-B", "-b", "-c", "-D", "-e", "-F", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-p", "-R", "-S", "-W", "-w"},
    "mosh": {"-p", "--port", "--ssh", "--server", "--client"},
    "flock": {"-w", "--timeout"},
    "xargs": {"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "--arg-file", "--delimiter", "--max-args", "--max-procs"},
    "nice": {"-n", "--adjustment"},
    "gnice": {"-n", "--adjustment"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "gstdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "watch": {"-n", "--interval"},
    "script": {"-t"},
    "deadline": {"--budget", "--heartbeat", "--grace", "--on-expire", "--name", "--owner"},
}


def _routing_override(words: list[str]) -> bool:
    return any(
        word.split("=", 1)[0] in ROUTING_KEYS
        or word.removeprefix("--unset=") in ROUTING_KEYS
        or word in {"-i", "--ignore-environment"}
        or Path(word).name in {"ssh", "mosh", "sudo", "doas"}
        for word in words
    )


def targets_in_command(command: str, depth: int = 0, *, controls: bool = False,
                       inherited_route: bool = False) -> list[tuple[str, str | None]]:
    """[(target, allow)] for every `paseo [agent] send` found in a shell command line. `allow` is the value of an
    ADE_ALLOW_ARCHIVED_SEND=... assignment seen before it (the agent id the operator allowed), else None; the value of an
    ADE_ALLOW_REPLACED_SEND=... assignment is the hit's `.replaced`."""
    stripped = strip_heredocs(command)
    taken = set(stripped)
    spare = (chr(i) for i in range(0xE000, 0xF900) if chr(i) not in taken)
    protect = {}
    for char in SHELL_PUNCTUATION:
        encoded = next(spare, None)
        if encoded is None:
            raise ValueError("cannot preserve quoted shell punctuation")
        protect[char] = encoded
    restore = str.maketrans({encoded: char for char, encoded in protect.items()})
    text = strip_comments(stripped, str.maketrans(protect))
    lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""  # comments were removed above, with the shell's rule
    try:
        tokens = list(lexer)
    except ValueError:
        return []
    out: list[tuple[str, str | None]] = []
    simple: list[str] = []
    route_opaque = inherited_route
    for tok in tokens + [";"]:
        if tok in SEPARATORS or (tok and set(tok) <= set(";&|()")):
            out.extend(_one(simple, depth, controls=controls, inherited_route=route_opaque, restore=restore))
            if controls and simple and (simple[0] in {"source", "."}
                                       or (simple[0] in {"export", "unset"} and _routing_override(simple[1:]))
                                       or (all(re.match(r"[A-Za-z_][A-Za-z0-9_]*=", w) for w in simple)
                                           and _routing_override(simple))):
                route_opaque = True
            simple = []
        else:
            simple.append(tok)
    return out


def _wrapper_options(words: list[str], start: int, name: str) -> tuple[int, list[str]]:
    """Consume wrapper options and their operands up to the first command word."""
    opts: list[str] = []
    i = start
    value_options = WRAPPER_OPTION_VALUES.get(name, ())
    while i < len(words):
        opt = words[i]
        if opt == "--":
            return i + 1, opts
        if not opt.startswith("-") or opt == "-":
            break
        opts.append(opt)
        i += 2 if opt in value_options else 1
    return i, opts


def _has_shell_prefix(prefix: list[str]) -> bool:
    i = 0
    while i < len(prefix):
        after_redirect = _after_redirect(prefix, i)
        if after_redirect is not None:
            if after_redirect > len(prefix):
                return False  # The next word is the redirect destination.
            i = after_redirect
            continue
        word = prefix[i]
        name = Path(word).name
        if re.match(r"[A-Za-z_][A-Za-z0-9_]*=", word):
            i += 1
            continue
        if name not in SHELL_PASEO_PREFIXES and not word.endswith(")"):
            return False
        i += 1
        if name == "deadline":
            if prefix[i:i + 1] != ["run"]:
                return False
            i += 1
        i, _ = _wrapper_options(prefix, i, name)
        if i > len(prefix):
            return False
        if name in WRAPPER_POSITIONAL:
            if i == len(prefix):
                return False  # The next word is still the wrapper operand.
            i += 1
            if name == "mosh" and prefix[i:i + 1] == ["--"]:
                i += 1
    return True


def _one(words: list[str], depth: int, *, controls: bool = False, inherited_route: bool = False,
         restore: dict[int, str] | None = None) -> list[tuple[str, str | None]]:
    """Find Paseo invocations in a simple command.

    Control checks require a known command prefix. The archival check can
    search more broadly. A literal `sh -c` script is parsed recursively.
    """
    if not words or Path(words[0]).name in NO_RUN:
        return []
    found: list[tuple[str, str | None]] = []
    restore = restore or {}
    if controls and depth < 3:
        for i, word in enumerate(words):
            if Path(word).name != "watch" or not _has_shell_prefix(words[:i]):
                continue
            start, opts = _wrapper_options(words, i + 1, "watch")
            uses_exec = any(opt == "--exec" or re.fullmatch(r"-[A-Za-z]*x[A-Za-z]*", opt) for opt in opts)
            if not uses_exec and start < len(words):
                # Without --exec, watch joins argv with spaces and runs it through sh -c.
                script = " ".join(words[start:]).translate(restore)
                return targets_in_command(script, depth + 1, controls=True,
                                          inherited_route=inherited_route or _routing_override(words[:i]))
            break
    shell = next((i for i, w in enumerate(words) if Path(w).name in SHELLS), None)  # behind a wrapper too: timeout 30 bash -c
    if depth < 3 and shell is not None and (not controls or _has_shell_prefix(words[:shell])):
        cflag = next((i for i in range(shell + 1, len(words)) if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", words[i])), None)
        if cflag is not None and cflag + 1 < len(words):  # -c, -lc, -ec ...
            found.extend(targets_in_command(words[cflag + 1].translate(restore), depth + 1, controls=controls,
                                            inherited_route=inherited_route or _routing_override(words[:shell])))
    for i, w in enumerate(words):
        if Path(w).name != "paseo":
            continue
        prefix = words[:i]
        if controls and not _has_shell_prefix(prefix):
            continue
        invocation = parse_paseo_command(words[i + 1:])
        kind, j, host, behavior, alternate_home, server_id, _verb_index = invocation
        if kind != "send" and not (kind == "stop" and controls):
            break
        if alternate_home and not controls:
            break
        target = words[i + 1 + j].translate(restore) if j is not None else None
        if target or (controls and kind == "send" and behavior in {"steer", "interrupt"}):
            allow = next((x.split("=", 1)[1] for x in prefix if x.startswith(ALLOW_VAR + "=")), None)
            replaced = next((x.split("=", 1)[1] for x in prefix if x.startswith(REPLACED_VAR + "=")), None)
            opaque = alternate_home or inherited_route or _routing_override(prefix)
            found.append(Hit(target or "", allow, replaced, None if host is None else host.translate(restore),
                             behavior=behavior, opaque=opaque,
                             alternate_home=alternate_home, verb=kind,
                             server_id=None if server_id is None else server_id.translate(restore)))
        break
    return found


def _takes_value(word: str) -> bool:
    """`-o` or a short-option cluster that ends in it (`-qo`): the next word is its value. `-ojson` carries its value."""
    return re.fullmatch(r"-[A-Za-z]*o", word) is not None


def _daemon_option(word: str) -> bool:
    return word in OTHER_DAEMON or word.startswith("--home=")


def _host_option(args: list[str], idx: int) -> tuple[str | None, int]:
    """If args[idx] is `--host VAL` or `--host=VAL`, return (VAL, next_idx); else (None, idx)."""
    w = args[idx]
    if w == HOST_FLAG:
        if idx + 1 < len(args):
            return args[idx + 1], idx + 2
        return "", idx + 1
    if w.startswith(HOST_FLAG + "="):
        return w.split("=", 1)[1], idx + 1
    return None, idx


def _server_option(args: list[str], idx: int) -> tuple[str | None, int]:
    """If args[idx] is `--server VAL` or `--server=VAL`, return (VAL, next_idx); else (None, idx)."""
    w = args[idx]
    if w == "--server":
        if idx + 1 < len(args):
            return args[idx + 1], idx + 2
        return "", idx + 1
    if w.startswith("--server="):
        return w.split("=", 1)[1], idx + 1
    return None, idx


REDIRECT = re.compile(r"&?[<>]+[&|]?")  # `>`, `>>`, `<<<`, `>&`, `&>`, `>|`: the lexer splits them from their operand


def _after_redirect(args: list[str], j: int, shell: bool = True) -> int | None:
    """Index after the redirect that starts at `args[j]` (an optional one or two digit fd number, the operator and its operand: the
    operand is a file or text, never an option or the agent); None when none starts there. `shell=False`: `args` is a real argv (the
    shell has removed its redirects), so `>` and `2` are plain words."""
    if not shell:
        return None
    k = j + 1 if re.fullmatch(r"\d{1,2}", args[j]) and j + 1 < len(args) and REDIRECT.fullmatch(args[j + 1]) else j  # `2>x`: the lexer leaves the fd number behind
    return k + 2 if REDIRECT.fullmatch(args[k]) else None


SEND_BEHAVIORS = {"queue", "steer", "interrupt"}
CONTROL_ACTIONS = {"steer", "interrupt", "stop"}


class PaseoCommand(NamedTuple):
    kind: str
    target_index: int | None = None
    host: str | None = None
    behavior: str | None = None
    alternate_home: bool = False
    server_id: str | None = None
    verb_index: int | None = None


def _scan(args: list[str], shell: bool = True) -> tuple[int | None, bool, str | None, str | None, str | None]:
    """Read the target, daemon and explicit behavior without treating option operands as flags."""
    target, j, host, behavior, other, server_id = None, 0, None, None, False, None
    while j < len(args):
        a = args[j]
        after = _after_redirect(args, j, shell)
        if after is not None:
            j = after
            continue
        if _daemon_option(a):
            other = True
            j += 2 if a == "--home" else 1
            continue
        hval, nxt = _host_option(args, j)
        if hval is not None:
            host = hval
            j = nxt
            continue
        sval, snxt = _server_option(args, j)
        if sval is not None:
            server_id = sval
            j = snxt
            continue
        if a == "--":
            k = j + 1
            while target is None and k < len(args):
                after = _after_redirect(args, k, shell)
                if after is None:
                    target = k
                k = k + 1 if after is None else after
            break
        if a == "--behavior":
            behavior = args[j + 1] if j + 1 < len(args) else ""
            j += 2
            continue
        if a.startswith("--behavior="):
            behavior = a.split("=", 1)[1]
        if a in VALUE_FLAGS or _takes_value(a):
            j += 2
        else:
            if (not a.startswith("-") or a == "-") and target is None:
                target = j
            j += 1
    return target, other, host, behavior, server_id


def _target_index(args: list[str]) -> int | None:
    target, other, _host, _behavior, _server_id = _scan(args)
    return None if other else target


def parse_paseo_command(args: list[str], shell: bool = True) -> PaseoCommand:
    """Parse options around `paseo [agent] send` or `paseo agent stop`."""
    i, agent, host, server_id, alternate = 0, False, None, None, False
    while i < len(args):
        word = args[i]
        if _daemon_option(word):
            alternate = True
            i += 2 if word == "--home" else 1
            continue
        hval, nxt = _host_option(args, i)
        if hval is not None:
            host = hval
            i = nxt
            continue
        sval, snxt = _server_option(args, i)
        if sval is not None:
            server_id = sval
            i = snxt
            continue
        if word in {"send", "stop"}:
            target, other, post_host, behavior, post_server = _scan(args[i + 1:], shell)
            return PaseoCommand(word, None if target is None else i + 1 + target,
                                post_host if post_host is not None else host, behavior, alternate or other,
                                post_server if post_server is not None else server_id, verb_index=i)
        if word == "agent" and not agent:
            agent = True
            i += 1
        elif word.startswith("-"):
            i += 2 if (_takes_value(word) or word == "--format") else 1
        else:
            break
    return PaseoCommand("none", alternate_home=alternate)


def locate_send_host(args: list[str], shell: bool = True) -> tuple[str, int | None, str | None]:
    invocation = parse_paseo_command(args, shell)
    if invocation.alternate_home:
        return "other", None, None
    if invocation.kind == "send":
        return invocation.kind, invocation.target_index, invocation.host
    return "none", None, None


def explicit_behavior_reason(command: str) -> str | None:
    for hit in targets_in_command(command, controls=True):
        if hit.verb == "send" and hit.behavior not in SEND_BEHAVIORS:
            return "When calling `paseo send`, select an explicit `--behavior queue`, `steer`, or `interrupt`. Use queue for routine messages."
    return None


def locate_send(args: list[str], shell: bool = True) -> tuple[str, int | None]:
    """Classify the arguments that follow the word `paseo`: ("send", index of the agent word or None), ("other", None) for
    `--home`, ("none", None) for anything else."""
    kind, idx, _host = locate_send_host(args, shell)
    return kind, idx


def _target(args: list[str]) -> str | None:
    """The agent word of `paseo send` arguments (see `_target_index`), or None."""
    j = _target_index(args)
    return args[j] if j is not None else None


SEND_WORD = re.compile(r"\bpaseo\b(?:\s+[^\s;&|]+){0,4}?\s+send\b")
UUID = re.compile(r"(?<!/)\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")


def backstop_targets(command: str, found: list[tuple[str, str | None]]) -> list[tuple[str, str | None]]:
    """The parser cannot follow every shell form (a lone trailing backslash, an ANSI-C quote, a target the shell builds, a string
    run by `eval` or `watch`). When the command text (heredoc bodies and quoted message text aside) names more `paseo ... send`
    than the parser found judgeable targets for, every full agent id written in the command (not one right after a `/`, a path component such as `agent-reports/<id>/`) is judged too (at most 5): a false
    denial needs an archived agent's id in a command that mentions `paseo send` outside quotes, a missed send needs a form
    nobody listed (or a target derived from a path, `"${p##*/}"`: the `/` skip, accepted)."""
    if "paseo" not in command:
        return []
    text = strip_heredocs(command)
    judged = [t for t, _ in found if t and not any(c in t for c in SHELL_BUILT)]  # `$LEAD`, `{}`, `$id` are never judged
    bare = mask_literals(strip_comments(text))  # a `paseo send` or an id inside a quoted message (a `code span`) is text
    if len(SEND_WORD.findall(bare)) <= len(judged):
        return []
    seen = {t for t, _ in found}
    out: list[tuple[str, str | None]] = []
    for u in dict.fromkeys(UUID.findall(bare)):
        if u not in seen and len(out) < 5:
            out.append(Hit(u, u if f"{ALLOW_VAR}={u}" in text else None))  # never ADE_ALLOW_REPLACED_SEND: this is text of a form the parser could not follow (adversary L3)
    return out


def judge(target: str, allow: str | None, backstop: bool = False, replaced: str | None = None,
          remote_host: str | None = None, *, behavior: str | None = None, opaque: bool = False,
          server_id: str | None = None) -> str | None:
    """A denial reason, or None to allow. `backstop`: the id was only found written in a command the parser could not follow,
    so the reason says that (the command may already send to the successor, and `Re-send to X` would loop)."""
    if behavior in CONTROL_ACTIONS:
        if behavior != "stop" and (opaque or remote_host is not None or server_id is not None or os.environ.get("PASEO_HOST")
                                   or os.environ.get("ADE_PASEO_URL")):
            return "Paseo control requires a verified local daemon. Use queue for ordinary messages."
        if not UUID.fullmatch(target):
            return "Paseo control requires the verified recipient's full agent UUID."
        if behavior == "stop":
            return None
    if not target or any(c in target for c in SHELL_BUILT):
        return None
    sys.path.insert(0, str(BIN))
    import ade_send_guard as guard  # noqa: PLC0415 - lazy: any import problem must fail open
    # the overrides count only as assignments written before the command; the sender is this hook's own agent (PASEO_AGENT_ID),
    # and daemon transport settings come from the hook's own environment (never from overrides).
    env = {k: v for k, v in (
        (guard.ALLOW_ENV, allow),
        (guard.ALLOW_REPLACED_ENV, replaced),
        (guard.SENDER_ENV, os.environ.get(guard.SENDER_ENV)),
        ("ADE_PASEO_URL", os.environ.get("ADE_PASEO_URL")),
        ("ADE_PASEO_TRANSPORT", os.environ.get("ADE_PASEO_TRANSPORT")),
        ("PASEO_HOME", os.environ.get("PASEO_HOME")),
        ("PASEO_PASSWORD", os.environ.get("PASEO_PASSWORD")),
    ) if v}
    addressed_server = {"remote_server": server_id} if server_id is not None else {}
    d = guard.guard(target, env=env, source="hook-precheck", remote_host=remote_host, **addressed_server)
    if d.action == guard.REDIRECT and behavior in CONTROL_ACTIONS:
        return f"{d.reason}. Recheck the successor before any control request. See bin/ade-revive."
    if d.action not in (guard.REDIRECT, guard.REFUSE):
        if behavior in {"steer", "interrupt"}:
            return check_control_target(guard, env, target, behavior)
        return None
    me = (os.environ.get("PASEO_AGENT_ID") or "").strip()
    if backstop and d.action == guard.REDIRECT and d.target == me:
        return (f"Blocked by archived_send_gate: this command writes the id {target}, which {d.reason}; that is you, so nothing "
                f"is to be sent (a message to oneself queues a spurious turn). Only the operator messages the replaced agent "
                f"({guard.ALLOW_REPLACED_ENV}=<its full id> while it is live).")
    if backstop:
        return (f"Blocked by archived_send_gate: this command mentions `paseo send` in a form the hook could not parse and "
                f"writes the id {target}, which is not a live agent ({d.reason}). If no send to {target} is meant, leave its "
                f"id out of the command or split the command; if one is, send to " +
                (f"{d.target}." if d.action == guard.REDIRECT else "a live agent (it would un-archive and run it)."))
    if d.action == guard.REDIRECT and d.target == me:
        return (f"Blocked by archived_send_gate: {d.reason}. {d.target} is you: nothing was sent (a message to oneself queues a "
                f"spurious turn). Only the operator messages the replaced agent ({guard.ALLOW_REPLACED_ENV}=<its full id> while it is live).")
    if d.action == guard.REDIRECT:
        return (f"Blocked by archived_send_gate: {d.reason}. Re-send to {d.target} (a send to the replaced agent would "
                f"un-archive and run it as a stale lead).")
    return f"Blocked by archived_send_gate: {d.reason}."


def check_control_target(guard, env: dict, target: str, behavior: str) -> str | None:
    try:
        inspect = guard.paseo_inspect(env=env)
        recipient = inspect(target)
        if recipient.get("Id") != target or recipient.get("Archived") is not False:
            return "Paseo control requires an unarchived local recipient."
        if recipient.get("PendingPermissions") != []:
            return "The Paseo recipient has a pending card or unavailable permission state."
        if behavior != "steer":
            return None
        sender_id = env.get(guard.SENDER_ENV, "")
        sender = inspect(sender_id) if UUID.fullmatch(sender_id) else {}
        if sender.get("Id") != sender_id or sender.get("Archived") is not False:
            return "A Paseo steer requires a verified local agent sender."
        sender_labels = sender.get("Labels")
        recipient_labels = recipient.get("Labels")
        if not isinstance(sender_labels, dict) or not isinstance(recipient_labels, dict):
            return "Paseo steer requires verified sender and recipient labels. Use queue."
        if sender_labels.get("ade.kind") == "external-review":
            return "An external reviewer cannot steer a Paseo recipient."
        if recipient.get("Status") != "running":
            return "Paseo steer requires a running turn. Use queue for routine messages."
        lease = recipient_labels.get("ade.nosteer_until")
        if lease is not None:
            expires = datetime.fromisoformat(lease.replace("Z", "+00:00"))
            if expires.tzinfo is None or expires > datetime.now(timezone.utc):
                return "The recipient's no-steer lease is active or unverified. Use queue."
    except (OSError, LookupError, AttributeError, TypeError, ValueError, subprocess.SubprocessError):
        return "Paseo control eligibility could not be verified. Use queue for ordinary messages."
    return None


_PERMIT_SHELL_KEYWORDS = frozenset({
    "if", "then", "elif", "else", "fi", "do", "done", "while", "until", "for", "in", "!", "{", "}", "time",
})
_PERMIT_PLAIN_WRAPPERS = frozenset({"command", "exec", "nohup", "rtk", "builtin"})
_PERMIT_TIMEOUT_VAL_OPTS = frozenset({"-k", "--kill-after", "-s", "--signal"})
_PERMIT_INTERPRETERS = frozenset({"python", "python3", "perl", "ruby", "node", "bun", "osascript"})
_PERMIT_XARGS_VAL_OPTS = frozenset({
    "-I", "-J", "-L", "-n", "-P", "-R", "-S", "-s", "-d", "-E",
    "--max-args", "--max-procs", "--replace", "--delimiter",
})
_PERMIT_WATCH_VAL_OPTS = frozenset({"-n", "--interval", "-d", "--differences"})
_PERMIT_PARALLEL_VAL_OPTS = frozenset({"-j", "--jobs", "-n", "--max-args", "-I", "-C", "--colsep", "-S", "--sshlogin"})
_PERMIT_INLINE_INVOCATION_RE = re.compile(r"\bpaseo\b.*\bpermit\b.*\b(allow|deny)\b|\brespond_to_permission\b", re.IGNORECASE | re.DOTALL)


def _split_simple_commands(command: str) -> tuple[list[list[str]], str]:
    """Split a shell command (after stripping heredocs/comments) into simple-command token lists.

    Returns `(commands, error)`. A non-empty `error` indicates a tokenization failure (e.g. unclosed
    quote) so security-sensitive callers like the permit guard can fail closed.
    """
    text = strip_comments(strip_heredocs(command))
    lex = shlex.shlex(text, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = ""
    cmds: list[list[str]] = []
    cur: list[str] = []
    try:
        for tok in lex:
            if tok in SEPARATORS:
                if cur:
                    cmds.append(cur)
                    cur = []
            else:
                cur.append(tok)
    except ValueError as exc:
        if cur:
            cmds.append(cur)
        return cmds, f"shell tokenization error ({exc})"
    if cur:
        cmds.append(cur)
    return cmds, ""


def _strip_shell_redirections(words: list[str]) -> list[str]:
    """Remove shell redirection tokens (e.g. `2>&1`, `>/tmp/out`, `2>/dev/null`) using `_after_redirect`."""
    cleaned: list[str] = []
    i = 0
    while i < len(words):
        nxt = _after_redirect(words, i, shell=True)
        if nxt is not None:
            i = nxt
            continue
        cleaned.append(words[i])
        i += 1
    return cleaned


def _permit_reason_for_bash(command: str, env: dict[str, str] | None = None, *, _depth: int = 0) -> str | None:
    """Return a denial reason if a Bash command invokes `paseo permit allow|deny` or `respond_to_permission` improperly."""
    low = command.lower()
    if "permit" not in low and "respond_to_permission" not in low:
        return None
    if _depth > 4:
        return "Blocked by archived_send_gate: nested shell depth exceeded while checking `paseo permit`; failing closed."
    sys.path.insert(0, str(BIN))
    import ade_permit_guard as pguard  # noqa: PLC0415

    proc_env = os.environ if env is None else env
    cmds, tok_err = _split_simple_commands(command)
    if tok_err:
        return f"Blocked by archived_send_gate: could not parse Bash command mentioning `permit` ({tok_err}); failing closed."

    for raw_words in cmds:
        words = _strip_shell_redirections(raw_words)
        if not words:
            continue
        i = 0
        inline_override: str | None = None
        inline_host: str | None = None
        inline_home: str | None = None
        unset_sender = False

        # Peel shell keywords, env assignments, and transparent wrappers (`command`, `exec`, `nohup`, `timeout`, `env`, `genv`, `rtk`).
        progressed = True
        while progressed and i < len(words):
            progressed = False
            while i < len(words) and words[i] in _PERMIT_SHELL_KEYWORDS:
                i += 1
                progressed = True
            while i < len(words) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[i]):
                k, _, v = words[i].partition("=")
                if k == pguard.ALLOW_PEER_PERMIT_ENV:
                    inline_override = v
                elif k == "PASEO_HOST":
                    inline_host = v or inline_host
                elif k == "PASEO_HOME":
                    inline_home = v or inline_home
                i += 1
                progressed = True
            if i >= len(words):
                break
            base = Path(words[i]).name
            if base in ("env", "genv"):
                i += 1
                progressed = True
                while i < len(words) and (words[i].startswith("-") or "=" in words[i]):
                    if words[i] == "--":
                        i += 1
                        break
                    if words[i] == "-u" and i + 1 < len(words):
                        if words[i + 1] == "PASEO_AGENT_ID":
                            unset_sender = True
                        i += 2
                        continue
                    if words[i] == "-C" and i + 1 < len(words):
                        i += 2
                        continue
                    if words[i] == "-S" and i + 1 < len(words):
                        sub_env = dict(proc_env)
                        if unset_sender:
                            sub_env.pop("PASEO_AGENT_ID", None)
                        if inline_host:
                            sub_env["PASEO_HOST"] = inline_host
                        if inline_home:
                            sub_env["PASEO_HOME"] = inline_home
                        sub_reason = _permit_reason_for_bash(words[i + 1], env=sub_env, _depth=_depth + 1)
                        if sub_reason:
                            return sub_reason
                        i += 2
                        continue
                    if "=" in words[i] and not words[i].startswith("-"):
                        k, _, v = words[i].partition("=")
                        if k == pguard.ALLOW_PEER_PERMIT_ENV:
                            inline_override = v
                        elif k == "PASEO_HOST":
                            inline_host = v or inline_host
                        elif k == "PASEO_HOME":
                            inline_home = v or inline_home
                    i += 1
            elif base in _PERMIT_PLAIN_WRAPPERS:
                i += 1
                progressed = True
                while i < len(words) and words[i].startswith("-"):
                    if words[i] == "--":
                        i += 1
                        break
                    i += 1
            elif base in ("timeout", "gtimeout"):
                i += 1
                progressed = True
                while i < len(words) and words[i].startswith("-"):
                    if words[i] == "--":
                        i += 1
                        break
                    if words[i] in _PERMIT_TIMEOUT_VAL_OPTS and i + 1 < len(words):
                        i += 2
                        continue
                    i += 1
                if i < len(words):
                    i += 1  # duration argument
            elif base == "xargs":
                i += 1
                progressed = True
                while i < len(words) and words[i].startswith("-"):
                    if words[i] == "--":
                        i += 1
                        break
                    if words[i] in _PERMIT_XARGS_VAL_OPTS and i + 1 < len(words):
                        i += 2
                        continue
                    i += 1

        if i >= len(words):
            continue
        cmd_name = Path(words[i]).name
        if cmd_name in NO_RUN:
            continue
        if cmd_name in ("watch", "parallel"):
            val_opts = _PERMIT_WATCH_VAL_OPTS if cmd_name == "watch" else _PERMIT_PARALLEL_VAL_OPTS
            j = i + 1
            while j < len(words) and words[j].startswith("-"):
                if words[j] == "--":
                    j += 1
                    break
                opt_name = words[j].partition("=")[0]
                if "=" not in words[j] and opt_name in val_opts and j + 1 < len(words):
                    j += 2
                    continue
                j += 1
            rest = words[j:]
            if cmd_name == "parallel" and ":::" in rest:
                rest = rest[: rest.index(":::")]
            if rest:
                sub_env = dict(proc_env)
                if unset_sender:
                    sub_env.pop("PASEO_AGENT_ID", None)
                if inline_host:
                    sub_env["PASEO_HOST"] = inline_host
                if inline_home:
                    sub_env["PASEO_HOME"] = inline_home
                sub_reason = _permit_reason_for_bash(" ".join(rest), env=sub_env, _depth=_depth + 1)
                if sub_reason:
                    return sub_reason
            continue
        if cmd_name == "eval":
            eval_str = " ".join(words[i + 1 :])
            if eval_str.strip():
                sub_env = dict(proc_env)
                if unset_sender:
                    sub_env.pop("PASEO_AGENT_ID", None)
                if inline_host:
                    sub_env["PASEO_HOST"] = inline_host
                if inline_home:
                    sub_env["PASEO_HOME"] = inline_home
                sub_reason = _permit_reason_for_bash(eval_str, env=sub_env, _depth=_depth + 1)
                if sub_reason:
                    return sub_reason
            continue
        if cmd_name in _PERMIT_INTERPRETERS or re.fullmatch(r"python3(?:\.\d+)?", cmd_name):
            rest_text = " ".join(words[i + 1 :])
            if _PERMIT_INLINE_INVOCATION_RE.search(rest_text):
                return (
                    f"Blocked by archived_send_gate: refused indirect `{cmd_name}` invocation of "
                    f"`paseo permit allow|deny` or `respond_to_permission`; failing closed."
                )
            continue
        if cmd_name in SHELLS:
            # Inspect nested `bash -c "..."`, `bash -euo pipefail -c "..."`, `bash -c -- "..."` commands recursively.
            j = i + 1
            while j < len(words):
                tok = words[j]
                if tok == "--":
                    break
                if re.fullmatch(r"-[A-Za-z]*o", tok) and j + 1 < len(words):
                    # Option like `-o pipefail` or `-euo pipefail` consumes the next word as shell option name.
                    if "c" in tok[1:]:
                        # Combined `-oc pipefail <cmd>` (unlikely but safe): inspect cmd after option value.
                        if j + 2 < len(words):
                            k = j + 3 if words[j + 2] == "--" else j + 2
                            if k < len(words):
                                sub_env = dict(proc_env)
                                if unset_sender:
                                    sub_env.pop("PASEO_AGENT_ID", None)
                                if inline_host:
                                    sub_env["PASEO_HOST"] = inline_host
                                if inline_home:
                                    sub_env["PASEO_HOME"] = inline_home
                                sub_reason = _permit_reason_for_bash(words[k], env=sub_env, _depth=_depth + 1)
                                if sub_reason:
                                    return sub_reason
                        break
                    j += 2
                    continue
                if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", tok):
                    k = j + 1
                    if k < len(words) and words[k] == "--":
                        k += 1
                    if k < len(words):
                        sub_env = dict(proc_env)
                        if unset_sender:
                            sub_env.pop("PASEO_AGENT_ID", None)
                        if inline_host:
                            sub_env["PASEO_HOST"] = inline_host
                        if inline_home:
                            sub_env["PASEO_HOME"] = inline_home
                        sub_reason = _permit_reason_for_bash(words[k], env=sub_env, _depth=_depth + 1)
                        if sub_reason:
                            return sub_reason
                    break
                j += 1
            continue
        if cmd_name != "paseo":
            continue
        pcmd = pguard.parse_permit_argv(words[i + 1 :])
        if pcmd.verb is None:
            continue
        inspect_fn, ls_label_fn = pguard.default_inspect_and_ls(env=dict(proc_env))
        eff_remote = pcmd.remote_host or inline_host or (proc_env.get("PASEO_HOST") or "").strip() or None
        eff_home = pcmd.paseo_home or inline_home
        eff_sender = "" if unset_sender else proc_env.get("PASEO_AGENT_ID")
        dec = pguard.check_permit_call(
            pcmd.target,
            pcmd.request_id,
            allow_all=pcmd.allow_all,
            input_json=pcmd.input_json,
            sender=eff_sender,
            require_agent_caller=True,
            inspect=inspect_fn,
            ls_label=ls_label_fn,
            remote_host=eff_remote,
            paseo_home=eff_home,
            parse_error=pcmd.parse_error,
            allow_peer_override=inline_override or proc_env.get(pguard.ALLOW_PEER_PERMIT_ENV),
        )
        if not dec.allowed:
            return f"Blocked by archived_send_gate: {dec.reason}."
    return None


def _permit_reason_for_mcp(tool: str, tin: dict, env: dict[str, str] | None = None) -> str | None:
    """Return a denial reason for an MCP `respond_to_permission` call."""
    sys.path.insert(0, str(BIN))
    import ade_permit_guard as pguard  # noqa: PLC0415

    proc_env = os.environ if env is None else env
    target = next((tin[k] for k in MCP_ID_KEYS if isinstance(tin.get(k), str)), "")
    req_id = next((tin[k] for k in ("requestId", "request_id") if isinstance(tin.get(k), str)), "")
    remote_host = next((tin[k] for k in ("serverId", "server_id") if isinstance(tin.get(k), str) and tin[k]), None)
    if not remote_host and not tool.startswith("mcp__paseo__"):
        remote_host = f"non-local-mcp:{tool}"
    inspect_fn, ls_label_fn = pguard.default_inspect_and_ls(env=dict(proc_env))
    dec = pguard.check_permit_call(
        target,
        req_id,
        response=tin.get("response"),
        sender=proc_env.get("PASEO_AGENT_ID"),
        require_agent_caller=True,
        inspect=inspect_fn,
        ls_label=ls_label_fn,
        remote_host=remote_host,
    )
    if not dec.allowed:
        return f"Blocked by archived_send_gate: {dec.reason}."
    return None


def ask_control() -> None:
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                             "permissionDecisionReason": "Paseo local control: explicit operator approval is required for stop or interrupt."}}))

def main() -> int:
    try:
        event = json.load(sys.stdin)
        tool, tin = event.get("tool_name", ""), event.get("tool_input") or {}
        if tool.startswith("mcp__") and tool.endswith("respond_to_permission"):
            try:
                reason = _permit_reason_for_mcp(tool, tin)
            except Exception as exc:  # noqa: BLE001 - fail closed on permission-response guard error
                reason = f"Blocked by archived_send_gate: permit guard error ({type(exc).__name__}); failing closed."
            if reason:
                deny(reason)
            return 0
        found: list[tuple[str, str | None]] = []
        extra: list[tuple[str, str | None]] = []  # ids the backstop picked out of text the parser could not follow
        if tool == "Bash" and isinstance(tin.get("command"), str):
            try:
                permit_reason = _permit_reason_for_bash(tin["command"])
            except Exception as exc:  # noqa: BLE001 - fail closed when `permit` check errors
                permit_reason = f"Blocked by archived_send_gate: permit guard error ({type(exc).__name__}); failing closed."
            if permit_reason:
                deny(permit_reason)
                return 0
            found = targets_in_command(tin["command"], controls=True)
            try:
                extra = backstop_targets(tin["command"], found)
            except Exception as exc:  # noqa: BLE001 - a backstop bug must not un-judge a send the parser found
                print(f"archived_send_gate: backstop {type(exc).__name__}: {exc}", file=sys.stderr)
        elif tool.startswith("mcp__") and (tool.endswith("send_agent_prompt") or tool == "mcp__paseo__cancel_agent"):
            ident = next((tin[k] for k in MCP_ID_KEYS if isinstance(tin.get(k), str)), "")
            behavior = tin.get("activeTurnBehavior")
            action = "stop" if tool == "mcp__paseo__cancel_agent" else "send"
            found = [Hit(ident, None, behavior=behavior if isinstance(behavior, str) else None,
                         opaque=(not tool.startswith("mcp__paseo__")
                                 or any(tin.get(key) is not None for key in ("serverId", "server_id"))),
                         verb=action)] if ident else []
        needs_approval = False
        for hit, back in [(h, False) for h in found] + [(h, True) for h in extra]:
            behavior = getattr(hit, "behavior", None)
            if getattr(hit, "verb", "send") == "stop":
                behavior = "stop"
            args = (hit[0], hit[1], back, getattr(hit, "replaced", None), getattr(hit, "host", None))
            server_id = getattr(hit, "server_id", None)
            route = {"server_id": server_id} if server_id is not None else {}
            if behavior in CONTROL_ACTIONS:
                try:
                    reason = judge(*args, behavior=behavior, opaque=getattr(hit, "opaque", False), **route)
                except Exception as exc:  # noqa: BLE001 - an unverified control must never pass after a probe failure
                    print(f"archived_send_gate: control check {type(exc).__name__}", file=sys.stderr)
                    reason = "Paseo control eligibility could not be verified. Use queue for ordinary messages."
            elif getattr(hit, "alternate_home", False):
                continue
            else:
                reason = judge(*args, **route)
            if reason:
                deny(reason)
                return 0
            needs_approval |= behavior in {"interrupt", "stop"}
        if needs_approval:
            ask_control()
    except Exception as exc:  # noqa: BLE001 - a guard must never block on its own bug
        print(f"archived_send_gate: {type(exc).__name__}: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
