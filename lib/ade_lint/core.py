"""Shared parts of `bin/ade-lint`: result codes, the target repo and its tracked files, and safe tool execution.

The target repo is data. Nothing here runs a program that lives inside it: tools are resolved from absolute PATH
entries outside the repo, and git runs with `core.fsmonitor` off (`git ls-files` otherwise runs the command named in
the repo's own git config).
"""
from __future__ import annotations

import contextlib
import os
import signal
import stat
import subprocess
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import NamedTuple

# Result of one language check, and the dispatcher's exit status (the highest one wins).
CLEAN = 0
FINDINGS = 1
FAILED = 2  # a check could not run: bad target, git or tool failure, unreadable input
NO_TOOL = 3  # a tool the repo's files need is not available

GIT_TIMEOUT = 120
TOOL_TIMEOUT = 900
BATCH_CHARS = 100_000  # file names per tool invocation, well under ARG_MAX
# Repository-location variables that would make git answer about another repo than the target (git hooks set them).
GIT_LOCATION_VARS = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR",
                     "GIT_NAMESPACE")


class Checked(NamedTuple):
    """A `check` result that also says how many of the selected files the linter really read (None: not known)."""

    code: int
    files: int | None


class LintError(Exception):
    """A check that could not run. Never to be read as "nothing found"."""

    def __init__(self, message: str, code: int = FAILED):
        super().__init__(message)
        self.code = code


def inside(path: str, root: Path) -> bool:
    """True when `path`, as written or with symlinks resolved, is `root` or below it. Compares inodes, so letter case
    cannot hide it."""
    for here in (Path(os.path.abspath(path)), Path(os.path.realpath(path))):
        for candidate in (here, *here.parents):
            try:
                if os.path.samefile(candidate, root):
                    return True
            except OSError:
                continue
    return False


def search_path() -> str:
    """The PATH tools are looked up on. Tests replace this instead of changing the process's PATH."""
    return os.environ.get("PATH", os.defpath)


def safe_path_entries(avoid: Path) -> list[str]:
    """PATH entries a tool may come from: absolute, and not inside `avoid` (a relative entry means "the cwd")."""
    entries = search_path().split(os.pathsep)
    return [e for e in entries if os.path.isabs(e) and not inside(e, avoid)]


def find_tool(name: str, avoid: Path) -> str | None:
    """Absolute path of executable `name`, never one that lives (or resolves to a file) inside `avoid`."""
    for entry in safe_path_entries(avoid):
        candidate = os.path.join(entry, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK) and not inside(candidate, avoid):
            return candidate
    return None


def _git(directory: Path, *args: str, avoid: Path | None = None) -> bytes:
    git = find_tool("git", avoid or directory)
    if git is None:
        raise LintError("git is not on PATH", NO_TOOL)
    env = {k: v for k, v in os.environ.items() if k not in GIT_LOCATION_VARS}
    argv = [git, "-C", str(directory), "-c", "core.fsmonitor=false", *args]
    try:
        p = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=GIT_TIMEOUT,
                           check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise LintError(f"git {args[0]} in {directory} did not run: {e}") from e
    if p.returncode != 0:
        detail = p.stderr.decode("utf-8", "replace").strip()
        raise LintError(f"git {args[0]} in {directory} failed (exit {p.returncode}): {detail}")
    return p.stdout


def repo_root(directory: Path) -> Path:
    """The top of the git work tree holding `directory`."""
    # Before git can say where the top is, the git we run must already come from outside it.
    here = directory.resolve()
    top = next((d for d in (here, *here.parents) if (d / ".git").exists()), here)
    out = os.fsdecode(_git(directory, "rev-parse", "--show-toplevel", avoid=top)).removesuffix("\n")
    if not out:
        raise LintError(f"{directory} is not in a git work tree")
    return Path(out)


def _safe_path_text(path: Path | str) -> str:
    """Path for error messages: plain text when valid UTF-8, else repr of raw filesystem bytes."""
    text = str(path)
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return repr(os.fsencode(path))


def tracked_files(root: Path) -> list[str]:
    """Repo-relative paths of tracked regular files on disk. Symlinks, submodules and deleted files are left out.

    A file reached through a symlinked directory (it may be any file on the machine) or listed under a path git
    never checks out (`..`, `.git`, absolute) refuses the whole run. Non-UTF-8 paths are kept as surrogate-escaped
    strings here and refused by `check_utf8_path` whenever a requested language selects them."""
    files: set[str] = set()
    plain: set[str] = set()  # directories under the root already seen not to be symlinks
    for raw in _git(root, "ls-files", "-z").split(b"\0"):
        if not raw:
            continue
        rel = os.fsdecode(raw)
        parts = rel.split("/")
        if os.path.isabs(rel) or any(part == ".." or part.casefold() == ".git" for part in parts):
            raise LintError(f"the index of {root} lists {rel!r}, a path git never checks out; refusing")
        try:
            mode = os.lstat(root / rel).st_mode
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as e:
            raise LintError(f"cannot stat tracked file {rel!r}: {e}") from e
        if not stat.S_ISREG(mode):
            continue
        for depth in range(1, len(parts)):
            parent = "/".join(parts[:depth])
            if parent not in plain:
                if os.path.islink(root / parent):
                    raise LintError(f"tracked file {rel!r} is reached through the symlinked directory {parent!r}; "
                                    "refusing to read it")
                plain.add(parent)
        files.add(rel)
    return sorted(files)


def shebang_line(path: Path) -> bytes:
    """The `#!` line of a script, else empty. An unreadable file is an error: it might be a script to check."""
    try:
        with path.open("rb") as fh:
            first = fh.readline(256)
    except OSError as e:
        raise LintError(f"cannot read {_safe_path_text(path)}: {e}") from e
    return first if first.startswith(b"#!") else b""


def diagnostic_line(text: str) -> str:
    """Render one tool diagnostic without untrusted control characters or line breaks."""
    return "".join(char if char.isprintable() else "?" for char in text)


def check_utf8_path(rel: str) -> None:
    """Refuse a path that is not valid UTF-8 (e.g. surrogate-escaped bytes from `git ls-files`)."""
    try:
        rel.encode("utf-8")
    except UnicodeEncodeError:
        raw = rel.encode("utf-8", "surrogateescape")
        raise LintError(f"refused file name {raw!r}: path is not valid UTF-8") from None


def check_list_path(rel: str, *, null: bool) -> None:
    """Refuse non-UTF-8 surrogates always, and control or line-break characters under `--list` without `--null`."""
    check_utf8_path(rel)
    if not null and any(ord(c) < 32 or 0x7F <= ord(c) <= 0x9F or c in "\u2028\u2029" for c in rel):
        raise LintError(
            f"refused file name {rel!r} with --list without --null (contains a control character); pass --null"
        )


def file_argument(name: str) -> str:
    """A repo file name as a linter argument. ruff up to 0.16 reads `@name` as a file of more arguments, even after
    `--` and when `@name` exists, so a repo could have any file of the machine linted, and quoted; every version
    reads a file named `-` as standard input."""
    return f"./{name}" if name.startswith(("@", "-")) else name


def batches(files: Sequence[str], limit: int = BATCH_CHARS) -> Iterator[list[str]]:
    """`files` in order as linter arguments (`file_argument`), cut so that one command line never grows past `limit`
    characters of them."""
    batch: list[str] = []
    size = 0
    for name in map(file_argument, files):
        if batch and size + len(name) + 1 > limit:
            yield batch
            batch, size = [], 0
        batch.append(name)
        size += len(name) + 1
    if batch:
        yield batch


def _tool(argv: Sequence[str], root: Path, capture: bool, *, omit_env: Sequence[str] = (),
          stdin: int | None = subprocess.DEVNULL, cwd: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    """Run a linter at the repo root, or in `cwd` (a copy of some of the repo's files). The child's PATH is the safe one
    for `root` either way, so a tool that starts a helper (by name) cannot pick one up from the repo.

    Child tools receive `/dev/null` on stdin by default so they never read or block on the caller's stdin. The tool
    runs in a session of its own and on a timeout, an error or an interrupt the whole process group is killed:
    `subprocess.run` kills only the direct child, and a helper it started (`uvx` -> actionlint -> shellcheck) would stay
    behind, running."""
    env = {k: v for k, v in os.environ.items() if k not in omit_env}
    env["PATH"] = os.pathsep.join(safe_path_entries(root))
    pipe = subprocess.PIPE if capture else None
    effective_stdin = subprocess.DEVNULL if stdin is None else stdin
    try:
        with subprocess.Popen(list(argv), cwd=cwd or root, env=env, stdin=effective_stdin, stdout=pipe, stderr=pipe,
                              start_new_session=True) as proc:
            try:
                out, err = proc.communicate(timeout=TOOL_TIMEOUT)
            except BaseException:  # a timeout, a signal (see `terminate_on_signals`) or an error
                with contextlib.suppress(OSError):
                    os.killpg(proc.pid, signal.SIGKILL)
                raise
            return subprocess.CompletedProcess(list(argv), proc.returncode, out, err)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise LintError(f"{argv[0]} did not run: {e}") from e


def run_tool(argv: Sequence[str], root: Path, *, omit_env: Sequence[str] = (),
             stdin: int | None = subprocess.DEVNULL, cwd: Path | None = None) -> int:
    """Run a linter, its output going straight to ours. Returns its exit status."""
    return _tool(argv, root, capture=False, omit_env=omit_env, stdin=stdin, cwd=cwd).returncode


def read_tool(argv: Sequence[str], root: Path, *, omit_env: Sequence[str] = (),
              stdin: int | None = subprocess.DEVNULL, cwd: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    """Run a linter and keep its output, which is not shown unless the caller shows it."""
    return _tool(argv, root, capture=True, omit_env=omit_env, stdin=stdin, cwd=cwd)


class Terminated(BaseException):
    """ade-lint was told to stop by a signal. A BaseException so that no `except Exception` swallows it, and so that
    `_tool` kills the tool's process group on the way out."""

    def __init__(self, signum: int):
        super().__init__(signum)
        self.signum = signum


def terminate_on_signals() -> None:
    """Turn SIGTERM and SIGHUP (GNU `timeout`, `bin/deadline`, a closing terminal) into `Terminated`, so a tool running in
    its own session is killed with its helpers. Without it Python dies at once and the tool is left running. Leave
    SIGHUP alone when it is already ignored (`signal.SIG_IGN`), so `nohup bin/ade-lint` and callers that intentionally
    ignore SIGHUP keep ignoring it. SIGINT already raises KeyboardInterrupt."""
    def raise_terminated(signum: int, _frame: object) -> None:
        raise Terminated(signum)

    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, raise_terminated)
    if hasattr(signal, "SIGHUP") and signal.getsignal(signal.SIGHUP) != signal.SIG_IGN:
        signal.signal(signal.SIGHUP, raise_terminated)
