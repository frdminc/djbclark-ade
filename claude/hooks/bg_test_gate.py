#!/usr/bin/env python3
"""PreToolUse (Bash): deny a pytest / tox / nox / run_tests*.py / swift build|test|run /
xcodebuild command that is not run through an accepted full-path `bgrun` (or `bg`).

Accepted Stage 0 dual-read wrapper paths (`bin/ade_ops_paths.is_bgrun_path`):
  - `~/.local/bin/bgrun` (and `~/.local/bin/bg`)
  - `<TENDCF_OPS_ROOT>/tendcf-{public,private}-<slug>/bin/bgrun` (default `~/tendcf-ops`, strict slug)
  - legacy `~/ops/site-*/bin/bgrun` (and `~/ops/site-*/bin/bg`)

2026-10-13: a bare `swift test --filter X` ran one swift-frontend per core (8 on 8 cores, up to
3.5 GB each) and took the load to 180 with swap full; bg now slots and caps swift/xcodebuild.

Why (2026-10-08): one session ran a project's full pytest suite directly, with a runner
sized by os.cpu_count() (8 workers, each spawning children). The load average went from
17 to 220 and every other session starved. bgrun caps parallelism (PYTHON_CPU_COUNT and
friends), runs at utility QoS and takes one of two machine-wide test slots.

Allowed without bg: --version/--help/--collect-only, anything already wrapped by an accepted
full-path bgrun/bg, and text that merely mentions pytest inside quotes or a heredoc. Fails open
on any parse error. Escape hatch for the operator: BG_GATE_OFF=1 in the environment.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

BG = "~/.local/bin/bgrun"

SAFE_FLAGS = frozenset({"--version", "-V", "--help", "-h", "--collect-only", "--co"})
FILTER_VALUE_FLAGS = frozenset({"-k", "-m"})
PYTHON_RE = re.compile(r"^python[\d.]*\Z")
PYTHON_VALUE_FLAGS = frozenset({"-W", "-X"})
SINGLE_TEST_WORD_RE = re.compile(
    r"^(?:pytest|py\.test|tox|nox|run_tests\w*\.py|xcodebuild|swift-(?:test|build))\Z"
)
UV_VALUE_FLAGS = frozenset({
    "-p", "--python", "--with", "--with-editable", "--with-requirements",
    "--group", "--extra", "--package", "--project", "--directory",
    "--env-file", "--index", "--default-index", "--index-url",
    "--extra-index-url", "--find-links", "--no-binary", "--only-binary",
    "--refresh-package", "--reinstall-package", "--upgrade-package",
    "--resolution", "--prerelease", "--fork-strategy", "--exclude-newer",
    "--cache-dir", "--config-file", "--color", "--link-mode",
    "--python-platform", "--script",
})
MAX_ENV_S_EXPANSIONS = 8
_ENV_S_WHITESPACE = frozenset(" \t\n\r\f\v")
_ENV_S_ESCAPES = {
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    '"': '"',
    "#": "#",
    "$": "$",
    "'": "'",
    "\\": "\\",
}
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
SHELL_KW = frozenset({"if", "elif", "while", "until", "then", "do", "else", "!", "{"})
PRE_WRAPPERS = frozenset({"env", "time", "nice", "nohup", "command", "exec", "timeout", "gtimeout", "caffeinate", "rtk"})
WRAPPER_VALUE_FLAGS = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-P"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "time": frozenset({"-o", "-f"}),
    "exec": frozenset({"-a"}),
    "timeout": frozenset({"-k", "--kill-after", "-s", "--signal"}),
    "gtimeout": frozenset({"-k", "--kill-after", "-s", "--signal"}),
    "caffeinate": frozenset({"-w", "-t"}),
}
RTK_RUNNERS = frozenset({"test", "err", "run", "proxy", "bypass", "summary"})
BG_LOOKALIKE_RE = re.compile(r"^(?:bg|bgb|bgrun\w*)\Z")


def _load_ops_paths():
    for cand in (Path(__file__).resolve().parents[2] / "bin", Path.home() / "src" / "djbclark-ade" / "bin"):
        if (cand / "ade_ops_paths.py").is_file():
            if str(cand) not in sys.path:
                sys.path.insert(0, str(cand))
            import ade_ops_paths  # noqa: PLC0415
            return ade_ops_paths
    return None


_OPS_PATHS = _load_ops_paths()


def _is_valid_bgrun(token: str) -> bool:
    if _OPS_PATHS is not None:
        return _OPS_PATHS.is_bgrun_path(token, allow_bg=True)
    # Minimal standalone fallback anchored strictly to $HOME if bin/ade_ops_paths.py is unavailable.
    if not token or ".." in token.split("/") or "//" in token:
        return False
    home_esc = re.escape(str(Path.home()).rstrip("/"))
    return bool(
        re.match(rf"^(?:~|\$HOME|\$\{{HOME\}}|{home_esc})/\.local/bin/bg(?:run)?\Z", token)
        or re.match(rf"^(?:~|\$HOME|\$\{{HOME\}}|{home_esc})/ops/site-[A-Za-z0-9][A-Za-z0-9._-]*/bin/bg(?:run)?\Z", token)
    ) and not any(part.endswith("-wt") for part in token.split("/"))


def _strip_heredocs(cmd: str) -> str:
    """Drop heredoc bodies so words inside heredoc data do not count."""
    out, lines, i = [], cmd.split("\n"), 0
    while i < len(lines):
        out.append(lines[i])
        m = re.search(r"<<-?\s*['\"]?(\w+)['\"]?", lines[i])
        if m:
            i += 1
            while i < len(lines) and lines[i].strip() != m.group(1):
                i += 1
        i += 1
    return "\n".join(out)


def _split_segments(text: str) -> list[list[str]]:
    """Split shell text into token lists per command segment, respecting quotes and comments."""
    segments: list[list[str]] = []
    args: list[str] = []
    word: list[str] = []
    quote = ""
    started = False
    i = 0
    n = len(text)

    def finish_word() -> None:
        nonlocal started
        if started:
            args.append("".join(word))
            word.clear()
            started = False

    def finish_segment() -> None:
        finish_word()
        if args:
            segments.append(list(args))
            args.clear()

    while i < n:
        c = text[i]
        if c == "\\" and quote != "'":
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
                continue
            started = True
            if i + 1 < n:
                nxt = text[i + 1]
                # POSIX double quotes only escape $, `, ", \, and newline.
                if quote == '"' and nxt not in ("$", "`", '"', "\\"):
                    word.append("\\")
                word.append(nxt)
                i += 2
            else:
                i += 1
            continue
        if quote:
            if c == quote:
                quote = ""
            else:
                word.append(c)
            i += 1
            continue
        if c in ("'", '"'):
            quote = c
            started = True
            i += 1
            continue
        if c == "#" and not started:
            while i < n and text[i] != "\n":
                i += 1
            finish_segment()
            i += 1
            continue
        if c in ";|&()\n":
            finish_segment()
            i += 1
            continue
        if c.isspace():
            finish_word()
            i += 1
            continue
        word.append(c)
        started = True
        i += 1

    finish_segment()
    return segments


def _split_env_s(payload: str) -> list[str]:
    """Split an `env -S` payload using GNU coreutils `parse_split_string` rules.

    Key differences from POSIX sh / `shlex.split`:
    - Unquoted `#` at the start of a token comments out the rest of the string.
    - Unquoted `\\c` stops parsing immediately (emitting any active token).
    - Unquoted `\\_` separates words; double-quoted `\\_` emits a literal space.
    - Single quotes honor `\\'` and `\\\\` only (all other `\\x` stay literal).
    - Raises `ValueError` on unclosed quotes, trailing `\\`, invalid escapes, or
      double-quoted `\\c`.
    """
    tokens: list[str] = []
    word: list[str] = []
    quote = ""
    started = False
    i = 0
    n = len(payload)

    def finish_word() -> None:
        nonlocal started
        if started:
            tokens.append("".join(word))
            word.clear()
            started = False

    while i < n:
        c = payload[i]
        if quote == "'":
            if c == "'":
                quote = ""
                i += 1
                continue
            if c == "\\" and i + 1 < n and payload[i + 1] in ("'", "\\"):
                word.append(payload[i + 1])
                i += 2
                continue
            word.append(c)
            i += 1
            continue
        if c == "\\":
            if i + 1 >= n:
                raise ValueError("invalid backslash at end of string in -S")
            nxt = payload[i + 1]
            if nxt == "c":
                if quote == '"':
                    raise ValueError("'\\c' must not appear in double-quoted -S string")
                finish_word()
                return tokens
            if nxt == "_":
                if quote == '"':
                    word.append(" ")
                else:
                    finish_word()
                i += 2
                continue
            if nxt in _ENV_S_ESCAPES:
                started = True
                word.append(_ENV_S_ESCAPES[nxt])
                i += 2
                continue
            raise ValueError(f"invalid sequence '\\{nxt}' in -S")
        if quote == '"':
            if c == '"':
                quote = ""
            else:
                word.append(c)
            i += 1
            continue
        if c in ("'", '"'):
            quote = c
            started = True
            i += 1
            continue
        if c == "#" and not started:
            return tokens
        if c in _ENV_S_WHITESPACE:
            finish_word()
            i += 1
            continue
        word.append(c)
        started = True
        i += 1

    if quote:
        raise ValueError("no terminating quote in -S string")
    finish_word()
    return tokens


def _strip_wrappers(tokens: list[str]) -> tuple[bool, list[str], bool]:
    """Strip shell keywords, assignments, and transparent wrappers.

    Returns `(wrapped_by_valid_bgrun, remaining_tokens, fail_closed)`.
    """
    args = list(tokens)
    env_s_expansions = 0
    while args:
        head = args[0]
        if head in SHELL_KW or ASSIGN_RE.match(head):
            args.pop(0)
            continue
        if _is_valid_bgrun(head):
            return True, [], False
        base = os.path.basename(head)
        if base in PRE_WRAPPERS:
            args.pop(0)
            if base == "command" and args and args[0] in ("-v", "-V"):
                return True, [], False
            if base == "rtk":
                saw_end = False
                while args and args[0].startswith("-"):
                    opt = args.pop(0)
                    if opt == "--":
                        saw_end = True
                        break
                if not saw_end and args and args[0] in RTK_RUNNERS:
                    args.pop(0)
                    while args and args[0].startswith("-"):
                        opt = args.pop(0)
                        if opt == "--":
                            break
                        if opt in ("-c", "--command", "--shell") and args:
                            args.pop(0)
                continue
            val_flags = WRAPPER_VALUE_FLAGS.get(base, frozenset())
            while args and args[0].startswith("-"):
                opt = args.pop(0)
                if opt == "--":
                    break
                if base == "env":
                    attached: str | None = None
                    saw_split = False
                    if opt == "--split-string":
                        saw_split = True
                    elif opt.startswith("--split-string="):
                        saw_split = True
                        attached = opt.split("=", 1)[1]
                    elif not opt.startswith("--"):
                        for idx, ch in enumerate(opt[1:], start=1):
                            if ch in ("i", "0", "v"):
                                continue
                            if ch in ("u", "C", "P"):
                                if idx + 1 == len(opt) and args:
                                    args.pop(0)
                                break
                            if ch == "S":
                                saw_split = True
                                if idx + 1 < len(opt):
                                    attached = opt[idx + 1 :]
                                break
                            break
                        if not saw_split:
                            continue
                    if saw_split:
                        if env_s_expansions >= MAX_ENV_S_EXPANSIONS:
                            # Fail closed if an unexpanded payload or trailing non-`-S` token
                            # remains; degenerate `-S`-only chains have no command to run.
                            if attached or any(t != "-S" for t in args):
                                return False, [], True
                            args.clear()
                            break
                        payload = attached if attached is not None else (args.pop(0) if args else "")
                        env_s_expansions += 1
                        try:
                            expanded = _split_env_s(payload)
                        except ValueError:
                            expanded = payload.split()
                        args[:0] = expanded
                        continue
                if opt in val_flags and args:
                    args.pop(0)
            if base in ("timeout", "gtimeout") and args:
                args.pop(0)
            continue
        # An invalid/lookalike bg/bgrun wrapper (e.g. bare `bg`, `/tmp/bgrun`, `bgrunner`,
        # `tendcf-public-foo-wt/bin/bgrun`): strip it so any wrapped test command is still caught.
        if BG_LOOKALIKE_RE.match(base):
            args.pop(0)
            continue
        break
    return False, args, False


def _inspect_command(rest: list[str]) -> tuple[bool, bool]:
    """Return `(is_test_cmd, has_safe_flag)` using one shared token walk."""
    i = 0
    n = len(rest)
    in_cmd = False
    while i < n:
        tok = rest[i]
        if tok == "--":
            return in_cmd, False
        if not in_cmd:
            if ASSIGN_RE.match(tok):
                i += 1
                continue
            base = os.path.basename(tok)
            if base in ("uv", "uvx"):
                i += 1
                if i < n and rest[i] == "run":
                    i += 1
                while i < n and rest[i].startswith("-"):
                    opt = rest[i]
                    if opt == "--":
                        # Ends uv's own options; the command and its flags follow.
                        i += 1
                        break
                    if opt in UV_VALUE_FLAGS:
                        i += 2
                        continue
                    if opt in SAFE_FLAGS:
                        return False, True
                    i += 1
                continue
            if PYTHON_RE.match(base):
                i += 1
                while i < n and rest[i].startswith("-"):
                    opt = rest[i]
                    if opt == "--":
                        return False, False
                    if opt in ("--version", "-V", "--help", "-h"):
                        return False, True
                    if opt == "-c":
                        return False, False
                    if opt in PYTHON_VALUE_FLAGS:
                        i += 2
                        continue
                    if opt == "-m":
                        i += 1
                        if i < n and SINGLE_TEST_WORD_RE.match(os.path.basename(rest[i])):
                            in_cmd = True
                            i += 1
                            break
                        return False, False
                    i += 1
                continue
            if base == "swift":
                i += 1
                while i < n and rest[i].startswith("-"):
                    opt = rest[i]
                    if opt == "--":
                        return False, False
                    if opt in ("--version", "-V", "--help", "-h"):
                        return False, True
                    i += 1
                if i < n and rest[i] in ("test", "build", "run"):
                    in_cmd = True
                    i += 1
                    continue
                return False, False
            if SINGLE_TEST_WORD_RE.match(base):
                in_cmd = True
                i += 1
                continue
            return False, False
        if tok in FILTER_VALUE_FLAGS:
            i += 2
            continue
        if tok in SAFE_FLAGS:
            return True, True
        i += 1
    return in_cmd, False


def _has_safe_flag(rest: list[str]) -> bool:
    """Return True iff `rest` has a safe standalone flag outside filter values and before `--`."""
    return _inspect_command(rest)[1]


def should_deny(cmd: str) -> bool:
    """Return True iff `cmd` runs a test/swift/xcodebuild command outside an accepted bgrun path."""
    plain = _strip_heredocs(cmd)
    for tokens in _split_segments(plain):
        wrapped, rest, fail_closed = _strip_wrappers(tokens)
        if fail_closed:
            return True
        if wrapped or not rest:
            continue
        is_test_cmd, has_safe_flag = _inspect_command(rest)
        if is_test_cmd and not has_safe_flag:
            return True
    return False


def main() -> int:
    try:
        data = json.load(sys.stdin)
    except (ValueError, OSError):
        return 0
    if data.get("tool_name") != "Bash" or os.environ.get("BG_GATE_OFF"):
        return 0
    cmd = str((data.get("tool_input") or {}).get("command") or "")
    try:
        if should_deny(cmd):
            reason = (
                f"Tests run through bgrun, not bare: {BG} <your command> (bare `bg` is "
                "the shell job-control builtin, so use the full path). bgrun caps "
                "parallelism, runs at utility QoS and takes one of two machine-wide test slots; a bare "
                "run of a full suite sent the load average to 220 on 2026-10-08. Run the changed files "
                "first (--lf -x); run the full suite only when asked."
            )
            print(
                json.dumps(
                    {
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "deny",
                            "permissionDecisionReason": reason,
                        }
                    }
                )
            )
    except (re.error, TypeError, AttributeError):
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
