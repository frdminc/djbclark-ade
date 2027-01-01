"""GitHub Actions workflows: `actionlint`. Module of `bin/ade-lint`.

Selected: the tracked `.github/workflows/*.yml` and `*.yaml` (the only place GitHub reads workflows from). `.forgejo` and
`.gitea` workflows are left out on purpose: actionlint knows GitHub's contexts and runner labels only, so it calls a
valid Forgejo workflow wrong (`forgejo.sha` is an "undefined variable", `runs-on: ubuntu` an unknown label).

The target repo is data, so actionlint never runs in it. It runs in a temporary copy that holds only the selected
workflows and the repo's own `.github/actionlint.yaml` (or `.yml`), both regular tracked files, with no `.git`: without
a project root actionlint does not resolve local actions (`uses: ./...`) or local reusable workflows, which are the
only way a workflow could make it read a file by a path the workflow chooses (`uses: ./../../x`) and put what it
found into a message. A symlinked config is refused.

actionlint's own `shellcheck` and `pyflakes` integrations run only when those programs are found on PATH (outside the
target repo), and are named on the command line by absolute path. shellcheck runs through a small wrapper that adds
`--norc` (no `.shellcheckrc` of the host; shellcheck 0.11 reads none for the stdin actionlint feeds it, so
this is a guard against a change there) and `--severity=warning` (correctness, not style). The wrapper also drops
`-x`, so shellcheck follows no `source` (see `_shellcheck_wrapper`).
"""
from __future__ import annotations

import json
import os
import re
import shlex
import stat
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from ade_lint import core

ACTIONLINT_CHOICES = (("actionlint",), ("uvx", "--from", "actionlint-py", "actionlint"))
WORKFLOW = re.compile(r"^\.github/workflows/[^/]+\.ya?ml$")
CONFIG_NAMES = (".github/actionlint.yaml", ".github/actionlint.yml")  # actionlint prefers the first
PROJECT = "root"  # the copy of the repo, in a temporary directory
OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
WORKFLOW_CMD_PREFIX = re.compile(r"^(\s*)::")


def _clean_line(text: str) -> str:
    """Neutralize control characters, legacy `##[`, and leading `::` GitHub workflow commands on one line."""
    return WORKFLOW_CMD_PREFIX.sub(r"\1:?:", core.diagnostic_line(text).replace("##[", "#?["))


def _clean_multiline(text: str) -> str:
    """Clean multi-line tool output line by line, keeping only `\\n` breaks."""
    return "\n".join(_clean_line(line) for line in text.splitlines())


def _emit_cleaned(data: bytes, stream: TextIO) -> None:
    """Print tool output cleaned line by line without adding a prefix."""
    for line in data.decode("utf-8", "replace").splitlines():
        print(_clean_line(line), file=stream, flush=True)


def select(root: Path, tracked: Sequence[str]) -> list[str]:
    """The tracked workflow files: `.github/workflows/<name>.yml` or `.yaml`, directly in that directory."""
    return [rel for rel in tracked if WORKFLOW.match(rel)]


def _copy(root: Path, work: Path, rel: str) -> None:
    """One tracked regular file of the repo to the same relative path under `work`. A symlink is never followed."""
    try:
        fd = os.open(root / rel, OPEN_FLAGS)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise core.LintError(f"{rel} is not a regular file; ade-lint did not check it")
            with os.fdopen(fd, "rb", closefd=False) as fh:
                data = fh.read()
        finally:
            os.close(fd)
        target = work / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    except OSError as e:
        raise core.LintError(f"cannot copy {rel} to check it: {e.strerror}") from e


def repo_config(root: Path) -> str | None:
    """The repo's own actionlint config: the first of CONFIG_NAMES that is a tracked regular file, else None. A config
    that is a symlink (it could name any file of the machine, which actionlint would quote when it cannot parse it)
    stops the check. An untracked config is not the repo's: it is not applied, as in CI."""
    tracked = set(core.tracked_files(root))
    for name in CONFIG_NAMES:
        if os.path.islink(root / name):
            raise core.LintError(f"refused the actionlint config {name}: it is a symlink; actionlint was not run "
                                 "(docs/lint-gate.md)")
    return next((name for name in CONFIG_NAMES if name in tracked), None)


def _no_repo_above(work: Path) -> None:
    """actionlint looks for a project root (a `.git`) above the files it checks; a temporary directory inside a repo
    would give it that repo's local actions to read."""
    for parent in (work, *work.parents):
        if os.path.lexists(parent / ".git"):
            raise core.LintError(f"the temporary directory {work} is inside a git repository ({parent}); set TMPDIR to "
                                 "a directory outside any repo")


def _shellcheck_wrapper(shellcheck: str, directory: Path) -> str:
    """A shellcheck for actionlint that never follows `source`. actionlint always passes `-x`, and with it a `run:` step
    holding `source /dev/zero` makes shellcheck grow without end (over 2 GB in 3 s), `source /dev/tty` reads the
    operator's terminal, and any readable file can be probed. Without `-x`, shellcheck says "SC1091 Not following",
    which actionlint ignores. SHELLCHECK_OPTS (the host's) could put the option back, so it is cleared."""
    wrapper = directory / "shellcheck"
    wrapper.write_text("#!/bin/sh\nunset SHELLCHECK_OPTS\n"
                       "for a do shift; case $a in -x|--external-sources) ;; *) set -- \"$@\" \"$a\";; esac; done\n"
                       f"exec {shlex.quote(shellcheck)} --norc --severity=warning \"$@\"\n")
    wrapper.chmod(0o755)
    return str(wrapper)


def _refuse_control_characters(files: Sequence[str]) -> None:
    """A tracked name with a newline, ESC or another control character would reach the terminal and a CI log in
    actionlint's output (`::error ...` at the start of a line is a GitHub workflow command)."""
    for rel in files:
        if any(ord(c) < 32 or 0x7F <= ord(c) <= 0x9F for c in rel):
            raise core.LintError(f"refused the workflow file name {rel!r}: it holds a control character; actionlint "
                                 "was not run")


AUDIT_LEVELS = {"Informational": 0, "Low": 1, "Medium": 2, "High": 3}
AUDIT_THRESHOLD = AUDIT_LEVELS["Medium"]


def _audit_batch(tool: str, root: Path, work: Path, batch: Sequence[str]) -> list[tuple[str, bool]]:
    proc = core.read_tool([tool, "--offline", "--no-config", "--no-ignores", "--strict-collection",
                           "--format=json-v1", "--no-exit-codes", "--", *batch], root, cwd=work,
                          omit_env=("GH_TOKEN", "GITHUB_TOKEN", "ZIZMOR_GITHUB_TOKEN", "ZIZMOR_CONFIG",
                                     "ZIZMOR_OFFLINE", "ZIZMOR_NO_ONLINE_AUDITS"))
    if proc.returncode:
        detail = _clean_line(proc.stderr.decode("utf-8", "replace").strip()[-1000:])
        raise core.LintError(f"zizmor could not audit (exit {proc.returncode}): {detail}")
    diagnostics = []
    try:
        report = json.loads(proc.stdout)
        if not isinstance(report, list):
            raise ValueError
        for finding in report:
            ident = finding["ident"]
            levels = finding["determinations"]
            confidence, severity = levels["confidence"], levels["severity"]
            meets_threshold = min(AUDIT_LEVELS[confidence], AUDIT_LEVELS[severity]) >= AUDIT_THRESHOLD
            if ident != "unpinned-uses" and not meets_threshold:
                continue
            location = next(loc for loc in finding["locations"] if loc["symbolic"]["kind"] == "Primary")
            file = location["symbolic"]["key"]["Local"]["verbatim_path"]
            if file not in batch:
                raise ValueError
            row = location["concrete"]["location"]["start_point"]["row"] + 1
            desc = _clean_line(str(finding["desc"]))
            line = _clean_line(f"{file}:{row}: {ident} "
                               f"({severity.lower()} severity, {confidence.lower()} confidence): "
                               f"{desc}")
            diagnostics.append((line, ident != "unpinned-uses"))
    except (KeyError, StopIteration, TypeError, ValueError):
        raise core.LintError("zizmor returned an invalid JSON v1 report") from None
    return diagnostics


def _audit(tool: str, root: Path, work: Path, files: Sequence[str], strict: bool) -> int:
    candidates = advisory = 0
    for batch in core.batches(files):
        for line, meets_threshold in _audit_batch(tool, root, work, batch):
            gates = strict and meets_threshold
            print(f"ade-lint: zizmor: {'finding' if gates else 'advisory'}: {line}", flush=True)
            candidates += meets_threshold
            advisory += not meets_threshold
    mode = "gating" if strict else "advisory"
    print(f"ade-lint: zizmor: {candidates} medium-or-higher finding(s) ({mode}), "
          f"{advisory} unpinned-uses advisory finding(s)", file=sys.stderr, flush=True)
    return core.FINDINGS if strict and candidates else core.CLEAN


def check(root: Path, files: Sequence[str], *, strict_workflows: bool = False) -> int:
    runner = None
    for program, *rest in ACTIONLINT_CHOICES:
        found = core.find_tool(program, root)
        if found:
            runner = [found, *rest]
            break
    if runner is None:
        print("ade-lint: actionlint: neither `actionlint` nor `uvx` is on PATH (outside the target repo); install "
              "actionlint (`brew install actionlint`) or run through `uv run --no-project --with actionlint-py python`",
              file=sys.stderr)
        return core.NO_TOOL
    _refuse_control_characters(files)
    config = repo_config(root)  # first: it refuses an unsafe config before anything runs
    shellcheck = core.find_tool("shellcheck", root)
    pyflakes = core.find_tool("pyflakes", root)
    zizmor = core.find_tool("zizmor", root)
    if strict_workflows and zizmor is None:
        raise core.LintError("zizmor is not on PATH outside the target repo; install zizmor", core.NO_TOOL)
    with tempfile.TemporaryDirectory(prefix="ade-lint-actionlint-") as tmp:
        base = Path(os.path.realpath(tmp))
        work = base / PROJECT
        work.mkdir()
        _no_repo_above(base)
        probe = core.read_tool([*runner, "-version"], root, cwd=work)
        if probe.returncode != 0:  # `uvx` exits 1 when it cannot fetch the package, which a run would read as findings
            detail = _clean_multiline(probe.stderr.decode("utf-8", "replace").strip()[-2000:])
            print(f"ade-lint: actionlint: `{' '.join(runner)} -version` failed (exit {probe.returncode}), so "
                  f"actionlint is not available\n{detail}", file=sys.stderr, flush=True)
            return core.NO_TOOL
        for rel in (*files, *([config] if config else [])):
            _copy(root, work, rel)
        flags = ["-no-color", f"-shellcheck={_shellcheck_wrapper(shellcheck, base) if shellcheck else ''}",
                 f"-pyflakes={pyflakes or ''}"]
        if config:
            flags.append(f"-config-file={config}")
        print(f"ade-lint: actionlint: {len(files)} file(s), config: {config or 'none (actionlint defaults)'}, "
              f"shellcheck: {shellcheck or 'not on PATH, `run:` scripts are not checked'}, "
              f"pyflakes: {pyflakes or 'not on PATH'}", file=sys.stderr, flush=True)
        result = core.CLEAN
        for batch in core.batches(files):
            proc = core.read_tool([*runner, *flags, "--", *batch], root, cwd=work)
            _emit_cleaned(proc.stdout, sys.stdout)
            _emit_cleaned(proc.stderr, sys.stderr)
            rc = proc.returncode
            if rc == 1:
                result = max(result, core.FINDINGS)
            elif rc != 0:  # 2: bad command line; 3: a fatal error, such as a config actionlint cannot read
                print(f"ade-lint: actionlint: actionlint could not check (exit {rc})", file=sys.stderr, flush=True)
                result = max(result, core.FAILED)
        if zizmor is not None:
            try:
                result = max(result, _audit(zizmor, root, work, files, strict_workflows))
            except core.LintError as error:
                if strict_workflows or result != core.FINDINGS:
                    raise
                print(f"ade-lint: zizmor: advisory audit incomplete: {error}", file=sys.stderr, flush=True)
        else:
            print("ade-lint: zizmor: advisory audit skipped (zizmor is not on PATH outside the target repo)",
                  file=sys.stderr, flush=True)
        return result
