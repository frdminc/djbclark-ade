"""Shared collision check, fast-forward checkout, detached-HEAD rollback, and unhold guard.

Implements fleet-auto-update F4 (docs/fleet-auto-update.md sections C.4, C.6, F)
so ``bin/ade-update`` and ``bin/ade-update-auto`` share a single implementation
for:
- Working-tree porcelain parsing and path/ancestor/descendant collision detection
  (honoring ``core.ignorecase``).
- Checkout safety inspection (top-of-work-tree, no merge/rebase/cherry-pick/
  bisect/revert in progress, remote default branch via ``refs/remotes/<remote>/HEAD``,
  active ``ade_claims`` guard).
- Fast-forward target validation (strict 40-hex commit SHA, descendant of HEAD,
  ancestor of fetched remote default branch) and ``git merge --ff-only <target>``
  with optional ``ops_release_lock`` flock serialization.
- ``djbclark-ade``-only automatic rollback via ``git switch --detach <pre>``
  under an ``ade_claims`` hold claim (never ``git reset``; ``~/ops`` checkouts
  are never auto-rolled back).
- ``djbclark-ade``-only unhold guard: refuses unless HEAD still equals ``<pre>``,
  a target strictly newer than the rolled-back commit exists on the default
  branch, and no path changed by the return switch or fast-forward collides with
  local work; then switches back, fast-forwards, and releases the hold claim.
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import math
import os
import re
import shlex
import stat
import subprocess
import sys
import time
import unicodedata
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

sys.dont_write_bytecode = True

EXIT_OK = 0
EXIT_DIRTY = 2
EXIT_NON_FF = 3
EXIT_ERROR = 4

LOCAL_TIMEOUT = 60
NET_TIMEOUT = 300
MERGE_TIMEOUT = 300
MAX_TIMEOUT = 86400.0

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

SHA_RE = re.compile(r"^[0-9a-f]{40}\Z")
ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
URL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s'\"`<>()\[\]]+)")
_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SPACE_REPLACE_CHARS = frozenset({"\r", "\n", "\t", "\v", "\f", "\u2028", "\u2029"})

GIT_LOCATION_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
)
NON_FF_MARKERS = (
    "not possible to fast-forward",
    "diverging branches",
    "cannot fast-forward",
    "can't be fast-forwarded",
)  # git 2.56 wording, LC_ALL=C

IN_PROGRESS_MARKERS: tuple[tuple[str, str], ...] = (
    ("MERGE_HEAD", "merge"),
    ("rebase-merge", "rebase"),
    ("rebase-apply", "rebase"),
    ("CHERRY_PICK_HEAD", "cherry-pick"),
    ("BISECT_LOG", "bisect"),
    ("REVERT_HEAD", "revert"),
)


def _has_forbidden_chars(text: str) -> bool:
    """True when ``text`` contains NUL, Cc, Cf, Cs, Zl, or Zp characters."""
    for ch in text:
        if ch == "\x00" or unicodedata.category(ch) in _FORBIDDEN_CATEGORIES:
            return True
    return False


def _strip_url_secrets(match: re.Match[str]) -> str:
    scheme = match.group(1)
    rest = re.split(r"[?#]", match.group(2), maxsplit=1)[0]
    sep = re.search(r"[/\\]", rest)
    if sep is None:
        authority, path = rest, ""
    else:
        authority, path = rest[:sep.start()], rest[sep.start():]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    return f"{scheme}{authority}{path}"


def _sanitize_error(value: Any) -> str:
    """Strip ANSI escape sequences, Cc/Cf/Cs/Zl/Zp chars, and URL userinfo/query/fragment."""
    try:
        text = value if isinstance(value, str) else str(value)
    except (OSError, ValueError, TypeError, UnicodeError, AttributeError, OverflowError, RuntimeError):
        return "<unprintable error>"
    text = ANSI_OSC_RE.sub("", text)
    text = ANSI_CSI_RE.sub("", text)
    cleaned: list[str] = []
    for ch in text:
        if ch in _SPACE_REPLACE_CHARS:
            cleaned.append(" ")
        elif ch == "\x00" or unicodedata.category(ch) in _FORBIDDEN_CATEGORIES:
            continue
        else:
            cleaned.append(ch)
    out = URL_RE.sub(_strip_url_secrets, "".join(cleaned))
    return " ".join(out.split())


def _validate_timeout(timeout: Any, *, allow_zero: bool = False) -> Optional[float]:
    """Return validated finite float timeout in [0|eps, MAX_TIMEOUT], rejecting bool and overflow."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        return None
    try:
        val = float(timeout)
    except (OverflowError, ValueError, TypeError):
        return None
    if not math.isfinite(val):
        return None
    if allow_zero:
        if val < 0.0:
            return None
        if val == 0.0:
            return 0.0
    elif val <= 0.0:
        return None
    if val > MAX_TIMEOUT:
        return None
    return val


def _validate_path_arg(value: Any, label: str) -> tuple[bool, str, str]:
    """Validate a path-like string (repo, git_bin, lock_path) against empty/whitespace/forbidden chars."""
    if isinstance(value, (bytes, bytearray)):
        return False, "", f"invalid {label}: must be str or PathLike[str]"
    try:
        raw = os.fspath(value)
    except (TypeError, ValueError, AttributeError):
        return False, "", f"invalid {label}: must be str or PathLike[str]"
    if not isinstance(raw, str):
        return False, "", f"invalid {label}: path must decode to str"
    if not raw:
        return False, "", f"invalid {label}: must not be empty"
    if raw != raw.strip():
        return False, "", f"invalid {label}: must not have leading or trailing whitespace"
    if _has_forbidden_chars(raw):
        return False, "", f"invalid {label}: contains forbidden control, bidi, NUL, or surrogate character"
    return True, raw, ""


def _validate_raw_arg(value: Any, label: str) -> tuple[bool, str, str]:
    """Validate a subprocess argument is str/PathLike[str] with no embedded NUL."""
    if isinstance(value, (bytes, bytearray)):
        return False, "", f"invalid {label}: must be str or PathLike[str]"
    try:
        raw = os.fspath(value)
    except (TypeError, ValueError, AttributeError):
        return False, "", f"invalid {label}: must be str or PathLike[str]"
    if not isinstance(raw, str):
        return False, "", f"invalid {label}: argument must decode to str"
    if "\x00" in raw:
        return False, "", f"invalid {label}: contains embedded NUL byte"
    return True, raw, ""


def _validate_remote(value: Any, label: str = "remote") -> tuple[bool, str, str]:
    if not isinstance(value, str):
        return False, "", f"invalid {label}: must be str"
    if not value or value != value.strip() or any(ch.isspace() for ch in value):
        return False, "", f"invalid {label}: must be non-empty without whitespace"
    if value.startswith("-"):
        return False, "", f"invalid {label}: must not start with '-'"
    if _has_forbidden_chars(value):
        return False, "", f"invalid {label}: contains forbidden control, bidi, NUL, or surrogate character"
    if "/" in value or "\\" in value or ".." in value:
        return False, "", f"invalid {label}: contains forbidden path character"
    return True, value, ""


def _validate_branch(value: Any, label: str = "branch", *, allow_head: bool = False) -> tuple[bool, str, str]:
    if not isinstance(value, str):
        return False, "", f"invalid {label}: must be str"
    if not value or value != value.strip() or any(ch.isspace() for ch in value):
        return False, "", f"invalid {label}: must be non-empty without whitespace"
    if value.startswith("-"):
        return False, "", f"invalid {label}: must not start with '-'"
    if _has_forbidden_chars(value):
        return False, "", f"invalid {label}: contains forbidden control, bidi, NUL, or surrogate character"
    if ".." in value or "\\" in value or value.startswith("/") or value.endswith("/") or "//" in value:
        return False, "", f"invalid {label}: invalid branch syntax"
    if not allow_head and value == "HEAD":
        return False, "", f"invalid {label}: must not be HEAD"
    return True, value, ""


def _validate_rev(value: Any, label: str = "revision") -> tuple[bool, str, str]:
    if not isinstance(value, str):
        return False, "", f"invalid {label}: must be str"
    if not value or value != value.strip() or any(ch.isspace() for ch in value):
        return False, "", f"invalid {label}: must be non-empty without whitespace"
    if value.startswith("-"):
        return False, "", f"invalid {label}: must not start with '-'"
    if _has_forbidden_chars(value):
        return False, "", f"invalid {label}: contains forbidden control, bidi, NUL, or surrogate character"
    return True, value, ""


def _validate_owner(value: Any, label: str = "expected_owner", *, is_claim_id: bool = False) -> tuple[bool, str, str]:
    if not isinstance(value, str):
        return False, "", f"invalid {label}: must be str"
    if not value or value != value.strip() or any(ch.isspace() for ch in value):
        return False, "", f"invalid {label}: must be non-empty without whitespace"
    if value.startswith("-"):
        return False, "", f"invalid {label}: must not start with '-'"
    if _has_forbidden_chars(value):
        return False, "", f"invalid {label}: contains forbidden control, bidi, NUL, or surrogate character"
    if is_claim_id and ("/" in value or "\\" in value or ".." in value):
        return False, "", f"invalid {label}: contains forbidden path character"
    return True, value, ""


def _validate_reason(value: Any, label: str = "purpose") -> tuple[bool, str, str]:
    if not isinstance(value, str):
        return False, "", f"invalid {label}: must be str"
    if not value or value != value.strip():
        return False, "", f"invalid {label}: must be non-empty without outer whitespace"
    if value.startswith("-"):
        return False, "", f"invalid {label}: must not start with '-'"
    if _has_forbidden_chars(value):
        return False, "", f"invalid {label}: contains forbidden control, bidi, NUL, or surrogate character"
    return True, value, ""


def _validate_git_invocation(
    repo: Any,
    args: tuple[Any, ...],
    git_bin: Any,
    timeout: Any,
) -> tuple[bool, str, str, list[str], float, str]:
    ok_g, git_bin_s, err_g = _validate_path_arg(git_bin, "git_bin")
    if not ok_g:
        return False, "", "", [], 0.0, err_g
    ok_r, repo_s, err_r = _validate_path_arg(repo, "repo")
    if not ok_r:
        return False, "", "", [], 0.0, err_r
    args_s: list[str] = []
    for idx, arg in enumerate(args):
        ok_a, arg_s, err_a = _validate_raw_arg(arg, f"arg[{idx}]")
        if not ok_a:
            return False, "", "", [], 0.0, err_a
        args_s.append(arg_s)
    timeout_f = _validate_timeout(timeout, allow_zero=False)
    if timeout_f is None:
        return False, "", "", [], 0.0, f"invalid timeout: {timeout!r}"
    return True, repo_s, git_bin_s, args_s, timeout_f, ""


def is_full_sha(value: Any) -> bool:
    """True iff ``value`` is a strict 40-character hexadecimal SHA."""
    return isinstance(value, str) and bool(SHA_RE.fullmatch(value.strip().lower()))


def normalize_sha(value: Any) -> Optional[str]:
    """Return lowercase 40-char hex SHA if valid, else None."""
    if not isinstance(value, str):
        return None
    cand = value.strip().lower()
    return cand if SHA_RE.fullmatch(cand) else None


def git_env() -> dict[str, str]:
    """Sanitized environment for every git call: local replacement refs never authorize bytes."""
    env = {
        k: v
        for k, v in os.environ.items()
        if isinstance(k, str)
        and isinstance(v, str)
        and "\x00" not in k
        and "\x00" not in v
        and k not in GIT_LOCATION_VARS
    }
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    return env


def git_run(
    repo: str | os.PathLike[str],
    *args: str,
    git_bin: str = "git",
    timeout: int | float = LOCAL_TIMEOUT,
) -> tuple[int, str, str]:
    """Execute git with an argv list (never a shell). Returns (rc, stdout, stderr)."""
    ok_inv, repo_s, git_bin_s, args_s, timeout_f, inv_err = _validate_git_invocation(
        repo, args, git_bin, timeout,
    )
    if not ok_inv:
        return 127, "", _sanitize_error(inv_err)
    argv = [git_bin_s, "-C", repo_s, *args_s]
    try:
        proc = subprocess.run(  # noqa: S603 — argv list only
            argv,
            env=git_env(),
            capture_output=True,
            timeout=timeout_f,
            stdin=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except subprocess.TimeoutExpired:
        return 124, "", _sanitize_error(f"timed out after {timeout_f:g}s: {shlex.join(argv)}")
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as exc:
        return 127, "", _sanitize_error(f"{argv[0]}: {exc}")
    rc = proc.returncode
    if type(rc) is not int:
        return 127, "", _sanitize_error(f"{argv[0]}: invalid returncode type {type(rc).__name__}")
    out = proc.stdout if isinstance(proc.stdout, str) else ""
    err = proc.stderr if isinstance(proc.stderr, str) else ""
    return rc, out, err


def git_out(
    repo: str | os.PathLike[str],
    *args: str,
    git_bin: str = "git",
    timeout: int | float = LOCAL_TIMEOUT,
) -> tuple[bool, str, str]:
    """Run git and return (ok, stripped_stdout, error_text)."""
    ok_inv, repo_s, git_bin_s, args_s, timeout_f, inv_err = _validate_git_invocation(
        repo, args, git_bin, timeout,
    )
    if not ok_inv:
        return False, "", _sanitize_error(inv_err)
    rc, out, err = git_run(repo_s, *args_s, git_bin=git_bin_s, timeout=timeout_f)
    if type(rc) is not int or rc != 0:
        err_s = err if isinstance(err, str) else ""
        out_s = out if isinstance(out, str) else ""
        return False, "", _sanitize_error(err_s or out_s or f"git exited with status {rc}")
    if not isinstance(out, str):
        return False, "", "git returned non-text stdout"
    return True, out.strip(), ""


def git_z(
    repo: str | os.PathLike[str],
    *args: str,
    git_bin: str = "git",
    timeout: int | float = LOCAL_TIMEOUT,
) -> tuple[bool, list[str], str]:
    """Return NUL-separated fields of a ``-z`` git command without stripping path whitespace."""
    ok_inv, repo_s, git_bin_s, args_s, timeout_f, inv_err = _validate_git_invocation(
        repo, args, git_bin, timeout,
    )
    if not ok_inv:
        return False, [], _sanitize_error(inv_err)
    rc, out, err = git_run(repo_s, *args_s, git_bin=git_bin_s, timeout=timeout_f)
    if type(rc) is not int or rc != 0:
        err_s = err if isinstance(err, str) else ""
        out_s = out if isinstance(out, str) else ""
        return False, [], _sanitize_error(err_s or out_s or f"git exited with status {rc}")
    if not isinstance(out, str):
        return False, [], "git returned non-text stdout"
    fields = out.split("\0")
    if fields and fields[-1] == "":
        fields = fields[:-1]
    return True, fields, ""


def pull_failure_code(text: str) -> int:
    """Classify a ``git merge --ff-only`` failure into EXIT_DIRTY (2), EXIT_NON_FF (3), or EXIT_ERROR (4)."""
    low = "\n".join(ln for ln in text.lower().splitlines() if not ln.startswith("remote:"))
    if "would be overwritten" in low:
        return EXIT_DIRTY
    return EXIT_NON_FF if any(m in low for m in NON_FF_MARKERS) else EXIT_ERROR


def parse_porcelain_z(fields: Iterable[str]) -> set[str]:
    """Parse ``git status --porcelain -z`` fields into the set of dirty/untracked/ignored paths."""
    parts = list(fields)
    dirty: set[str] = set()
    i = 0
    while i < len(parts):
        entry = parts[i]
        if len(entry) >= 4:
            code, path = entry[:2], entry[3:]
            dirty.add(path)
            if ("R" in code or "C" in code) and i + 1 < len(parts):
                # Rename/copy carries the source path as the next NUL-delimited field.
                dirty.add(parts[i + 1])
                i += 2
                continue
        i += 1
    return dirty


def collides(
    changed: Iterable[str],
    dirty: Iterable[str],
    ignorecase: bool = False,
) -> dict[str, str]:
    """Return ``{changed_path: colliding_local_path}`` for paths a fast-forward cannot safely touch.

    Detects:
    - exact path matches,
    - a local file or ignored directory above a changed path (e.g. local ``foo`` vs ``foo/bar``),
    - a local path below a changed path (e.g. local ``foo/x`` vs incoming file ``foo``).
    Honors ``core.ignorecase`` when ``ignorecase=True``.
    """
    def key(p: str) -> str:
        p = p.rstrip("/")
        return p.casefold() if ignorecase else p

    local: dict[str, str] = {}
    for p in dirty:
        local.setdefault(key(p), p.rstrip("/"))
    above: dict[str, str] = {}
    for orig in sorted(local.values()):
        parts = orig.split("/")
        for n in range(1, len(parts)):
            above.setdefault(key("/".join(parts[:n])), orig)
    hits: dict[str, str] = {}
    for c in changed:
        parts = c.split("/")
        mine = next(
            (
                local[key("/".join(parts[:n]))]
                for n in range(1, len(parts) + 1)
                if key("/".join(parts[:n])) in local
            ),
            None,
        )
        hit = mine or above.get(key(c))
        if hit:
            hits[c] = hit
    return dict(sorted(hits.items()))


def git_ignorecase(repo: str | os.PathLike[str], *, git_bin: str = "git") -> bool:
    """True when this checkout's ``core.ignorecase`` is true."""
    rc, out, _ = git_run(repo, "config", "--bool", "--get", "core.ignorecase", git_bin=git_bin)
    return rc == 0 and out.strip() == "true"


def resolve_git_dir(repo: str | os.PathLike[str], *, git_bin: str = "git") -> Optional[Path]:
    """Return resolved absolute git-dir for ``repo`` if it is the top of a work tree, else None."""
    ok_r, repo_s, _ = _validate_path_arg(repo, "repo")
    ok_g, git_bin_s, _ = _validate_path_arg(git_bin, "git_bin")
    if not ok_r or not ok_g:
        return None
    repo_path = Path(repo_s)
    dot_git = repo_path / ".git"
    try:
        st_dot = os.lstat(dot_git)
    except OSError:
        return None
    if stat.S_ISLNK(st_dot.st_mode) or not (stat.S_ISDIR(st_dot.st_mode) or stat.S_ISREG(st_dot.st_mode)):
        return None
    ok_top, top, _ = git_out(repo_s, "rev-parse", "--show-toplevel", git_bin=git_bin_s)
    if not ok_top or not top or top != top.strip() or _has_forbidden_chars(top):
        return None
    try:
        if Path(top).resolve() != repo_path.resolve():
            return None
    except OSError:
        return None
    ok_gd, gd, _ = git_out(repo_s, "rev-parse", "--absolute-git-dir", git_bin=git_bin_s)
    if not ok_gd or not gd or gd != gd.strip() or _has_forbidden_chars(gd):
        return None
    gd_path = Path(gd)
    try:
        st_gd = os.lstat(gd_path)
    except OSError:
        return None
    if stat.S_ISLNK(st_gd.st_mode) or not stat.S_ISDIR(st_gd.st_mode):
        return None
    return gd_path


def check_in_progress(repo: str | os.PathLike[str], *, git_bin: str = "git") -> Optional[str]:
    """Return the in-progress git operation kind (merge/rebase/cherry-pick/bisect/revert), or None."""
    gdir = resolve_git_dir(repo, git_bin=git_bin)
    if gdir is None:
        return None
    try:
        gdir_fd = os.open(str(gdir), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    except OSError:
        return "git-dir"
    try:
        for marker, kind in IN_PROGRESS_MARKERS:
            try:
                os.stat(marker, dir_fd=gdir_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError:
                return kind
            return kind
    finally:
        with contextlib.suppress(OSError):
            os.close(gdir_fd)
    return None


def remote_default_branch(
    repo: str | os.PathLike[str],
    remote: str = "origin",
    *,
    git_bin: str = "git",
) -> tuple[Optional[str], Optional[str]]:
    """Resolve ``refs/remotes/<remote>/HEAD`` to ``(branch_name, remote_ref)`` without hardcoding a name.

    Returns ``(None, None)`` if the remote HEAD symbolic ref is absent or invalid.
    """
    ok_r, repo_s, _ = _validate_path_arg(repo, "repo")
    ok_g, git_bin_s, _ = _validate_path_arg(git_bin, "git_bin")
    ok_rem, remote_s, _ = _validate_remote(remote)
    if not ok_r or not ok_g or not ok_rem:
        return None, None
    ref = f"refs/remotes/{remote_s}/HEAD"
    ok, target, _ = git_out(repo_s, "symbolic-ref", "--quiet", ref, git_bin=git_bin_s)
    prefix = f"refs/remotes/{remote_s}/"
    if not ok or not target.startswith(prefix):
        return None, None
    raw_branch = target[len(prefix):]
    ok_br, branch, _ = _validate_branch(raw_branch)
    if not ok_br:
        return None, None
    return branch, f"{remote_s}/{branch}"


def _load_claims_module() -> Any:
    """Load sibling ``bin/ade_claims.py`` without writing bytecode."""
    here = Path(__file__).resolve().parent
    cand = here / "ade_claims.py"
    if not cand.is_file():
        return None
    here_str = str(here)
    if here_str not in sys.path:
        sys.path.insert(0, here_str)
    try:
        import ade_claims  # noqa: PLC0415

        return ade_claims
    except Exception:  # noqa: BLE001
        return None


def _claim_matches_owner(claim: dict[str, Any], expected_owner: str) -> bool:
    if not isinstance(expected_owner, str) or not expected_owner:
        return False
    if str(claim.get("id") or "") == expected_owner:
        return True
    owner = claim.get("owner") if isinstance(claim.get("owner"), dict) else {}
    for key in ("agent", "record", "session"):
        if str(owner.get(key) or "") == expected_owner:
            return True
    allow = claim.get("allow") if isinstance(claim.get("allow"), list) else []
    return expected_owner in allow


def check_active_claim(
    repo: str | os.PathLike[str],
    *,
    expected_owner: Optional[str] = None,
    claims_mod: Any = None,
) -> dict[str, Any]:
    """Check whether ``repo`` has an active ``ade_claims`` claim by another owner (fail-closed on unreadable claims).

    Returns ``{"blocked": bool, "claim": dict|None, "owner": str|None, "error": str|None}``.
    """
    ok_r, repo_s, err_r = _validate_path_arg(repo, "repo")
    if not ok_r:
        return {"blocked": True, "claim": None, "owner": None, "error": _sanitize_error(err_r)}
    owner_s: Optional[str] = None
    if expected_owner is not None:
        ok_o, owner_s, err_o = _validate_owner(expected_owner, "expected_owner")
        if not ok_o:
            return {"blocked": True, "claim": None, "owner": None, "error": _sanitize_error(err_o)}
    mod = claims_mod if claims_mod is not None else _load_claims_module()
    if mod is None:
        cand = Path(__file__).resolve().parent / "ade_claims.py"
        why = (
            f"ade_claims module failed to import ({cand})"
            if cand.is_file()
            else f"ade_claims module unavailable ({cand})"
        )
        return {"blocked": True, "claim": None, "owner": None, "error": _sanitize_error(why)}
    try:
        # Strict scan catches unreadable/corrupt claim files (fail closed).
        if hasattr(mod, "list_claims"):
            mod.list_claims("active", strict=True)
        claim = mod.claim_at(str(Path(repo_s).resolve()))
    except Exception as exc:  # noqa: BLE001 — fail closed when claim registry cannot be read
        return {
            "blocked": True,
            "claim": None,
            "owner": None,
            "error": f"claims unreadable: {_sanitize_error(exc)}",
        }
    if claim is None:
        return {"blocked": False, "claim": None, "owner": None, "error": None}
    if owner_s and _claim_matches_owner(claim, owner_s):
        return {
            "blocked": False,
            "claim": claim,
            "owner": owner_s,
            "error": None,
        }
    label = mod.owner_label(claim) if hasattr(mod, "owner_label") else str(claim.get("id") or "unknown")
    return {
        "blocked": True,
        "claim": claim,
        "owner": _sanitize_error(label),
        "error": None,
    }


def _hold_claim_id(repo: str | os.PathLike[str]) -> str:
    digest = hashlib.sha256(str(Path(repo).resolve()).encode("utf-8")).hexdigest()[:10]
    return f"update-auto-hold-{digest}"


def acquire_hold_claim(
    repo: str | os.PathLike[str],
    *,
    branch: str,
    base_sha: str,
    claim_owner: str = "update-auto",
    claim_id: Optional[str] = None,
    purpose: str = "update-auto rollback hold",
    claims_mod: Any = None,
    git_bin: str = "git",
) -> tuple[bool, Optional[str], Optional[str]]:
    """Acquire (or reuse own) active ``ade_claims`` hold claim on ``repo``.

    Returns ``(ok, claim_id, error)``.
    """
    ok_r, repo_s, err_r = _validate_path_arg(repo, "repo")
    if not ok_r:
        return False, None, _sanitize_error(err_r)
    ok_g, git_bin_s, err_g = _validate_path_arg(git_bin, "git_bin")
    if not ok_g:
        return False, None, _sanitize_error(err_g)
    ok_o, owner_s, err_o = _validate_owner(claim_owner, "claim_owner")
    if not ok_o:
        return False, None, _sanitize_error(err_o)
    cid_s: Optional[str] = None
    if claim_id is not None:
        ok_cid, cid_s, err_cid = _validate_owner(claim_id, "claim_id", is_claim_id=True)
        if not ok_cid:
            return False, None, _sanitize_error(err_cid)
    ok_p, purpose_s, err_p = _validate_reason(purpose, "purpose")
    if not ok_p:
        return False, None, _sanitize_error(err_p)
    if branch == "":
        branch_s = "HEAD"
    else:
        ok_br, branch_s, err_br = _validate_branch(branch, "branch", allow_head=True)
        if not ok_br:
            return False, None, _sanitize_error(err_br)
    norm_base = normalize_sha(base_sha)
    if norm_base is None:
        return False, None, _sanitize_error(f"invalid base_sha: {base_sha!r}")

    mod = claims_mod if claims_mod is not None else _load_claims_module()
    if mod is None:
        return False, None, "ade_claims module unavailable"
    resolved = str(Path(repo_s).resolve())
    check = check_active_claim(resolved, expected_owner=owner_s, claims_mod=mod)
    if check["blocked"]:
        return False, None, _sanitize_error(check["error"] or f"claimed by {check['owner']}")
    if check["claim"] is not None:
        return True, str(check["claim"].get("id")), None

    cid = cid_s or _hold_claim_id(resolved)
    ok_orig, origin_url, _ = git_out(resolved, "config", "--get", "remote.origin.url", git_bin=git_bin_s)
    repo_origin = origin_url if ok_orig else ""
    try:
        # If an older released/expired claim with the same deterministic id exists, create a fresh suffixed id.
        if mod.read_claim(cid) is not None:
            cid = f"{cid}-{int(time.time())}"
        rec = mod.make_claim(
            id=cid,
            path=resolved,
            branch=branch_s,
            base_sha=norm_base,
            repo_origin=repo_origin,
            owner_record=owner_s,
            owner_agent=owner_s,
            role="builder",
            purpose=purpose_s,
            created_by=owner_s,
            ttl_hours=0,  # held until explicit unhold (C.4 rule 3)
        )
        mod.create_claim(rec, pointer_for=resolved)
        return True, cid, None
    except Exception as exc:  # noqa: BLE001
        return False, None, f"cannot acquire hold claim: {_sanitize_error(exc)}"


def release_hold_claim(
    claim_id: Optional[str],
    *,
    repo: Optional[str | os.PathLike[str]] = None,
    claim_owner: str = "update-auto",
    claims_mod: Any = None,
) -> tuple[bool, Optional[str]]:
    """Release an active hold claim owned by ``claim_owner``."""
    ok_o, owner_s, err_o = _validate_owner(claim_owner, "claim_owner")
    if not ok_o:
        return False, _sanitize_error(err_o)
    cid: Optional[str] = None
    if claim_id is not None and claim_id != "":
        ok_cid, cid, err_cid = _validate_owner(claim_id, "claim_id", is_claim_id=True)
        if not ok_cid:
            return False, _sanitize_error(err_cid)
    repo_s: Optional[str] = None
    if repo is not None:
        ok_r, repo_s, err_r = _validate_path_arg(repo, "repo")
        if not ok_r:
            return False, _sanitize_error(err_r)
    mod = claims_mod if claims_mod is not None else _load_claims_module()
    if mod is None:
        return False, "ade_claims module unavailable"
    if not cid and repo_s is not None:
        existing = check_active_claim(repo_s, expected_owner=owner_s, claims_mod=mod)
        if existing["blocked"]:
            return False, _sanitize_error(existing["error"] or f"claimed by {existing['owner']}")
        if existing["claim"] is not None:
            cid = str(existing["claim"].get("id") or "")
    if not cid:
        return True, None
    try:
        rec = mod.read_claim(cid)
        if rec is None:
            return True, None
        if not _claim_matches_owner(rec, owner_s):
            return False, _sanitize_error(f"claim {cid!r} is not owned by {owner_s!r}")
        mod.set_state(cid, "released")
        return True, None
    except Exception as exc:  # noqa: BLE001
        return False, _sanitize_error(f"cannot release hold claim {cid!r}: {exc}")


def _open_parent_dir_no_symlink(lp: Path, raw_label: str) -> int:
    """Walk and create missing parent directories of ``lp`` without following symlinks."""
    if ".." in lp.parts:
        raise ValueError(f"lock path must not contain '..' segments: {_sanitize_error(raw_label)}")
    if lp.is_absolute():
        start = lp.anchor or os.sep
        segments = lp.parent.parts[1:]
    else:
        start = "."
        segments = lp.parent.parts
    cur_fd = os.open(start, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    try:
        for seg in segments:
            if not seg or seg == ".":
                continue
            if seg == "..":
                raise ValueError(f"lock path must not contain '..' segments: {_sanitize_error(raw_label)}")
            try:
                st = os.stat(seg, dir_fd=cur_fd, follow_symlinks=False)
            except FileNotFoundError:
                try:
                    os.mkdir(seg, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
            else:
                if stat.S_ISLNK(st.st_mode):
                    raise OSError(errno.ELOOP, f"refusing symlinked ancestor in lock path: {_sanitize_error(raw_label)}")
                if not stat.S_ISDIR(st.st_mode):
                    raise OSError(errno.ENOTDIR, f"lock path ancestor is not a directory: {_sanitize_error(raw_label)}")
            try:
                next_fd = os.open(seg, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise OSError(
                        errno.ELOOP,
                        f"refusing symlinked ancestor in lock path: {_sanitize_error(raw_label)}",
                    ) from exc
                raise
            old_fd = cur_fd
            cur_fd = next_fd
            with contextlib.suppress(OSError):
                os.close(old_fd)
        return cur_fd
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(cur_fd)
        raise


@contextlib.contextmanager
def _ops_flock(lock_path: Optional[Path | str], *, timeout: float = 15.0) -> Iterator[None]:
    """Acquire exclusive flock on ``ops_release_lock`` when configured (C.4 rule 5)."""
    if lock_path is None:
        yield
        return
    timeout_f = _validate_timeout(timeout, allow_zero=True)
    if timeout_f is None:
        raise ValueError(f"invalid ops lock timeout: {_sanitize_error(repr(timeout))}")
    ok_lp, raw_lp, err_lp = _validate_path_arg(lock_path, "lock_path")
    if not ok_lp:
        raise ValueError(_sanitize_error(err_lp))
    trailing_seps = ("/", os.sep) + ((os.altsep,) if os.altsep else ())
    if raw_lp.endswith(trailing_seps):
        raise ValueError(f"invalid lock_path: must name a file: {_sanitize_error(raw_lp)}")
    lp = Path(raw_lp)
    if lp.name in ("", ".", "..") or ".." in lp.parts:
        raise ValueError(f"invalid lock_path: {_sanitize_error(raw_lp)}")

    dir_fd = -1
    fd = -1
    locked = False
    try:
        dir_fd = _open_parent_dir_no_symlink(lp, raw_lp)
        fd = os.open(
            lp.name,
            os.O_RDWR | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"lock path is not a regular file: {_sanitize_error(raw_lp)}")
        os.fchmod(fd, 0o600)
        deadline = time.monotonic() + timeout_f
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EACCES):
                    raise
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"ops release lock held: {_sanitize_error(raw_lp)}") from exc
                time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
        yield
    finally:
        if locked:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(dir_fd)


def check_ff_collisions(
    repo: str | os.PathLike[str],
    from_rev: str,
    to_rev: str,
    *,
    git_bin: str = "git",
) -> tuple[bool, dict[str, str], bool, str]:
    """Compute collisions between ``from_rev..to_rev`` diff paths and working-tree dirt.

    Returns ``(ok, hits_dict, ignorecase, error_text)``.
    """
    ok_r, repo_s, err_r = _validate_path_arg(repo, "repo")
    if not ok_r:
        return False, {}, False, _sanitize_error(err_r)
    ok_g, git_bin_s, err_g = _validate_path_arg(git_bin, "git_bin")
    if not ok_g:
        return False, {}, False, _sanitize_error(err_g)
    ok_f, from_s, err_f = _validate_rev(from_rev, "from_rev")
    if not ok_f:
        return False, {}, False, _sanitize_error(err_f)
    ok_t, to_s, err_t = _validate_rev(to_rev, "to_rev")
    if not ok_t:
        return False, {}, False, _sanitize_error(err_t)
    ok_d, diff_fields, err_d = git_z(
        repo_s, "diff", "--name-only", "-z", "--no-renames", from_s, to_s, "--", git_bin=git_bin_s,
    )
    if not ok_d:
        return False, {}, False, f"git diff failed: {_sanitize_error(err_d)}"
    ok_s, status_fields, err_s = git_z(
        repo_s,
        "--no-optional-locks",
        "status",
        "--porcelain",
        "-z",
        "--untracked-files=all",
        "--ignored=matching",
        git_bin=git_bin_s,
    )
    if not ok_s:
        return False, {}, False, f"git status failed: {_sanitize_error(err_s)}"
    dirty = parse_porcelain_z(status_fields)
    ignorecase = git_ignorecase(repo_s, git_bin=git_bin_s)
    hits = collides(set(diff_fields), dirty, ignorecase=ignorecase)
    return True, hits, ignorecase, ""


def validate_ff_target(
    repo: str | os.PathLike[str],
    target_sha: str,
    *,
    head: Optional[str] = None,
    upstream_tip: Optional[str] = None,
    remote_head_ref: Optional[str] = None,
    git_bin: str = "git",
) -> dict[str, Any]:
    """Validate that ``target_sha`` is a strict 40-hex commit eligible for fast-forward.

    Checks:
    1. Strict 40-char hex format.
    2. Commit object exists (``cat-file -e <sha>^{commit}``).
    3. ``head`` is an ancestor of ``target_sha`` (fast-forward only; never diverges or rewinds).
    4. ``target_sha`` is an ancestor of ``upstream_tip`` (and ``remote_head_ref`` if provided).
    """
    ok_r, repo_s, err_r = _validate_path_arg(repo, "repo")
    if not ok_r:
        return {"ok": False, "code": EXIT_ERROR, "reason": "invalid_input", "detail": _sanitize_error(err_r)}
    ok_g, git_bin_s, err_g = _validate_path_arg(git_bin, "git_bin")
    if not ok_g:
        return {"ok": False, "code": EXIT_ERROR, "reason": "invalid_input", "detail": _sanitize_error(err_g)}

    norm = normalize_sha(target_sha)
    if norm is None:
        return {
            "ok": False,
            "code": EXIT_DIRTY,
            "reason": "invalid_sha",
            "detail": _sanitize_error(f"invalid 40-hex commit SHA: {target_sha!r}"),
        }

    rc_obj, _, err_obj = git_run(repo_s, "cat-file", "-e", f"{norm}^{{commit}}", git_bin=git_bin_s)
    if rc_obj != 0:
        clean_err = _sanitize_error(err_obj)
        return {
            "ok": False,
            "code": EXIT_NON_FF,
            "reason": "unknown_commit",
            "detail": f"commit {norm} not found in repository" + (f": {clean_err}" if clean_err else ""),
        }

    cur_head: Optional[str] = None
    if head is not None and head != "":
        cur_head = normalize_sha(head)
        if cur_head is None:
            ok_hd, _, hd_err = _validate_rev(head, "head")
            if not ok_hd:
                return {"ok": False, "code": EXIT_ERROR, "reason": "invalid_input", "detail": _sanitize_error(hd_err)}
            return {
                "ok": False,
                "code": EXIT_ERROR,
                "reason": "head_error",
                "detail": _sanitize_error(f"invalid head SHA: {head!r}"),
            }
    if cur_head is None:
        ok_h, h_out, h_err = git_out(repo_s, "rev-parse", "HEAD", git_bin=git_bin_s)
        if not ok_h:
            return {"ok": False, "code": EXIT_ERROR, "reason": "head_error", "detail": _sanitize_error(h_err)}
        cur_head = normalize_sha(h_out)
        if cur_head is None:
            return {
                "ok": False,
                "code": EXIT_ERROR,
                "reason": "head_error",
                "detail": _sanitize_error(f"unexpected HEAD: {h_out!r}"),
            }

    if cur_head != norm:
        rc_anc, _, err_anc = git_run(repo_s, "merge-base", "--is-ancestor", cur_head, norm, git_bin=git_bin_s)
        if rc_anc == 1:
            return {
                "ok": False,
                "code": EXIT_NON_FF,
                "reason": "not_descendant_of_head",
                "detail": f"target {norm[:12]} is not a fast-forward descendant of HEAD {cur_head[:12]}",
            }
        if rc_anc != 0:
            return {
                "ok": False,
                "code": EXIT_ERROR,
                "reason": "merge_base_error",
                "detail": f"git merge-base failed: {_sanitize_error(err_anc)}",
            }

    if upstream_tip is not None:
        up_sha = normalize_sha(upstream_tip)
        if up_sha is None:
            ok_ut, up_rev, ut_err = _validate_rev(upstream_tip, "upstream_tip")
            if not ok_ut:
                return {"ok": False, "code": EXIT_ERROR, "reason": "upstream_error", "detail": _sanitize_error(ut_err)}
            ok_u, u_out, u_err = git_out(repo_s, "rev-parse", up_rev, git_bin=git_bin_s)
            if not ok_u:
                return {"ok": False, "code": EXIT_ERROR, "reason": "upstream_error", "detail": _sanitize_error(u_err)}
            up_sha = normalize_sha(u_out)
        if up_sha is None:
            return {
                "ok": False,
                "code": EXIT_ERROR,
                "reason": "upstream_error",
                "detail": _sanitize_error(f"invalid upstream tip: {upstream_tip!r}"),
            }
        rc_up, _, err_up = git_run(repo_s, "merge-base", "--is-ancestor", norm, up_sha, git_bin=git_bin_s)
        if rc_up == 1:
            return {
                "ok": False,
                "code": EXIT_NON_FF,
                "reason": "not_on_upstream",
                "detail": f"target {norm[:12]} is not an ancestor of fetched upstream {up_sha[:12]}",
            }
        if rc_up != 0:
            return {"ok": False, "code": EXIT_ERROR, "reason": "merge_base_error", "detail": _sanitize_error(err_up)}

    if remote_head_ref is not None:
        ok_rh_v, rh_ref, rh_v_err = _validate_rev(remote_head_ref, "remote_head_ref")
        if not ok_rh_v:
            return {"ok": False, "code": EXIT_ERROR, "reason": "invalid_input", "detail": _sanitize_error(rh_v_err)}
        rc_rh, _, err_rh = git_run(repo_s, "merge-base", "--is-ancestor", norm, rh_ref, git_bin=git_bin_s)
        if rc_rh == 1:
            return {
                "ok": False,
                "code": EXIT_NON_FF,
                "reason": "not_on_remote_default_branch",
                "detail": _sanitize_error(f"target {norm[:12]} is not an ancestor of remote default branch {rh_ref}"),
            }
        if rc_rh != 0:
            return {"ok": False, "code": EXIT_ERROR, "reason": "merge_base_error", "detail": _sanitize_error(err_rh)}

    return {
        "ok": True,
        "code": EXIT_OK,
        "reason": "current" if cur_head == norm else "ff_eligible",
        "head": cur_head,
        "target": norm,
        "already_at_target": cur_head == norm,
    }


def inspect_checkout(
    repo: str | os.PathLike[str],
    *,
    target_sha: Optional[str] = None,
    fetch: bool = False,
    expected_owner: Optional[str] = None,
    allow_detached_target: bool = False,
    require_default_branch: bool = True,
    git_bin: str = "git",
    claims_mod: Any = None,
) -> dict[str, Any]:
    """Inspect a primary checkout under docs/fleet-auto-update.md section C.4 rules.

    Refuses on:
    - missing/non-git/non-toplevel directory,
    - unresolved merge, rebase, cherry-pick, bisect, or revert,
    - active ``ade_claims`` claim by another owner (or unreadable claims dir),
    - detached HEAD (unless ``allow_detached_target=True`` and ``HEAD == target_sha``),
    - missing upstream or non-default branch (when ``require_default_branch=True``),
    - local commits ahead of upstream (diverged),
    - invalid/non-ff ``target_sha``,
    - working-tree / untracked / ignored collisions on paths changed by the fast-forward.
    """
    ok_r, repo_s, err_r = _validate_path_arg(repo, "repo")
    res: dict[str, Any] = {
        "ok": False,
        "outcome": "refused",
        "code": EXIT_ERROR,
        "reason": None,
        "detail": "",
        "repo": repo_s if ok_r else _sanitize_error(repr(repo)),
        "head": None,
        "branch": None,
        "upstream": None,
        "upstream_head": None,
        "default_branch": None,
        "remote_head_ref": None,
        "ahead": 0,
        "behind": 0,
        "target": normalize_sha(target_sha) if target_sha is not None else None,
        "blocked_by": [],
        "collisions": {},
        "ignorecase": False,
        "detached": False,
        "claim": None,
    }
    if not ok_r:
        res.update(outcome="failed", code=EXIT_ERROR, reason="invalid_input", detail=_sanitize_error(err_r))
        return res
    ok_g, git_bin_s, err_g = _validate_path_arg(git_bin, "git_bin")
    if not ok_g:
        res.update(outcome="failed", code=EXIT_ERROR, reason="invalid_input", detail=_sanitize_error(err_g))
        return res
    owner_s: Optional[str] = None
    if expected_owner is not None:
        ok_o, owner_s, err_o = _validate_owner(expected_owner, "expected_owner")
        if not ok_o:
            res.update(outcome="refused", code=EXIT_ERROR, reason="invalid_owner", detail=_sanitize_error(err_o))
            return res

    repo_path = Path(repo_s)
    if not repo_path.is_dir():
        res.update(outcome="failed", code=EXIT_ERROR, reason="missing", detail=_sanitize_error(f"not a directory: {repo_path}"))
        return res

    gdir = resolve_git_dir(repo_path, git_bin=git_bin_s)
    if gdir is None:
        res.update(
            outcome="failed",
            code=EXIT_ERROR,
            reason="not_worktree_root",
            detail=_sanitize_error(f"{repo_path} is not the top of a git work tree"),
        )
        return res

    in_prog = check_in_progress(repo_path, git_bin=git_bin_s)
    if in_prog is not None:
        res.update(
            outcome="refused",
            code=EXIT_DIRTY,
            reason=f"in_progress:{in_prog}",
            detail=_sanitize_error(f"{in_prog} in progress in {repo_path}"),
        )
        return res

    claim_state = check_active_claim(repo_path, expected_owner=owner_s, claims_mod=claims_mod)
    if claim_state["blocked"]:
        detail = _sanitize_error(claim_state["error"] or f"checkout claimed by {claim_state['owner']}")
        res.update(
            outcome="refused",
            code=EXIT_DIRTY,
            reason="claimed",
            detail=detail,
            claim=claim_state["claim"],
        )
        return res
    res["claim"] = claim_state["claim"]

    ok_h, head_out, head_err = git_out(repo_path, "rev-parse", "HEAD", git_bin=git_bin_s)
    if not ok_h or not is_full_sha(head_out):
        res.update(
            outcome="failed",
            code=EXIT_ERROR,
            reason="head_error",
            detail=_sanitize_error(head_err or "cannot resolve HEAD"),
        )
        return res
    head = head_out.lower()
    res["head"] = head

    ok_b, branch, br_err = git_out(repo_path, "rev-parse", "--abbrev-ref", "HEAD", git_bin=git_bin_s)
    if not ok_b:
        res.update(outcome="failed", code=EXIT_ERROR, reason="branch_error", detail=_sanitize_error(br_err))
        return res
    res["branch"] = branch
    res["detached"] = branch == "HEAD"

    if branch == "HEAD":
        norm_target = normalize_sha(target_sha) if target_sha is not None else None
        if allow_detached_target and norm_target is not None and head == norm_target:
            res.update(ok=True, outcome="current", code=EXIT_OK, reason="detached_target_match", target=norm_target)
            return res
        res.update(
            outcome="refused",
            code=EXIT_NON_FF,
            reason="detached_head",
            detail=_sanitize_error(f"{repo_path} has a detached HEAD ({head[:12]})"),
        )
        return res

    ok_br_v, branch_s, br_v_err = _validate_branch(branch, "branch")
    if not ok_br_v:
        res.update(outcome="failed", code=EXIT_ERROR, reason="branch_error", detail=_sanitize_error(br_v_err))
        return res

    ok_u, upstream, _ = git_out(repo_path, "rev-parse", "--abbrev-ref", "@{u}", git_bin=git_bin_s)
    if not ok_u or not upstream:
        res.update(
            outcome="refused",
            code=EXIT_ERROR,
            reason="no_upstream",
            detail=_sanitize_error(f"branch {branch_s} in {repo_path} has no upstream"),
        )
        return res
    res["upstream"] = upstream

    ok_rem, remote_name, _ = git_out(repo_path, "config", "--get", f"branch.{branch_s}.remote", git_bin=git_bin_s)
    remote = remote_name if ok_rem and remote_name else (upstream.split("/", 1)[0] if "/" in upstream else "")
    remote_cand = remote or "origin"
    ok_rem_v, _, rem_v_err = _validate_remote(remote_cand)
    if not ok_rem_v:
        res.update(outcome="failed", code=EXIT_ERROR, reason="invalid_remote", detail=_sanitize_error(rem_v_err))
        return res
    def_branch, rem_head_ref = remote_default_branch(repo_path, remote=remote_cand, git_bin=git_bin_s)
    res["default_branch"] = def_branch
    res["remote_head_ref"] = rem_head_ref

    if require_default_branch:
        if def_branch is None or rem_head_ref is None:
            res.update(
                outcome="refused",
                code=EXIT_NON_FF,
                reason="no_remote_head",
                detail=_sanitize_error(f"refs/remotes/{remote_cand}/HEAD is not set; refusing without remote default branch"),
            )
            return res
        if branch_s != def_branch or upstream != rem_head_ref:
            res.update(
                outcome="refused",
                code=EXIT_NON_FF,
                reason="not_default_branch",
                detail=_sanitize_error(f"branch {branch_s} (upstream {upstream}) is not remote default branch {def_branch} ({rem_head_ref})"),
            )
            return res

    if fetch:
        ok_f_rem, fetch_remote, f_rem_err = _validate_remote(remote)
        if not ok_f_rem:
            res.update(outcome="failed", code=EXIT_ERROR, reason="invalid_remote", detail=_sanitize_error(f_rem_err))
            return res
        rc_f, f_out, f_err = git_run(repo_path, "fetch", "--quiet", "--", fetch_remote, git_bin=git_bin_s, timeout=NET_TIMEOUT)
        if rc_f != 0:
            res.update(
                outcome="failed",
                code=EXIT_ERROR,
                reason="fetch_failed",
                detail=_sanitize_error(f"git fetch {fetch_remote} failed: {_sanitize_error(f_err or f_out)[:200]}"),
            )
            return res

    ok_up, up_sha, up_err = git_out(repo_path, "rev-parse", "@{u}", git_bin=git_bin_s)
    if not ok_up or not is_full_sha(up_sha):
        res.update(
            outcome="failed",
            code=EXIT_ERROR,
            reason="upstream_error",
            detail=_sanitize_error(up_err or "cannot resolve @{u}"),
        )
        return res
    up_sha = up_sha.lower()
    res["upstream_head"] = up_sha

    ok_cnt, cnt_out, cnt_err = git_out(repo_path, "rev-list", "--left-right", "--count", f"HEAD...{up_sha}", git_bin=git_bin_s)
    if not ok_cnt:
        res.update(outcome="failed", code=EXIT_ERROR, reason="rev_list_error", detail=_sanitize_error(cnt_err))
        return res
    parts = cnt_out.split()
    if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
        res.update(
            outcome="failed",
            code=EXIT_ERROR,
            reason="rev_list_error",
            detail=_sanitize_error(f"unexpected rev-list output: {cnt_out!r}"),
        )
        return res
    ahead, behind = int(parts[0]), int(parts[1])
    res["ahead"] = ahead
    res["behind"] = behind

    if ahead > 0:
        res.update(
            outcome="refused",
            code=EXIT_NON_FF,
            reason="diverged" if behind > 0 else "local_commits",
            detail=_sanitize_error(f"{branch_s} has {ahead} local commit(s) not on {upstream} (behind {behind})"),
        )
        return res

    effective_target = up_sha if target_sha is None else target_sha
    val = validate_ff_target(
        repo_path,
        effective_target,
        head=head,
        upstream_tip=up_sha,
        remote_head_ref=rem_head_ref if require_default_branch else None,
        git_bin=git_bin_s,
    )
    if not val["ok"]:
        res.update(outcome="refused", code=val["code"], reason=val["reason"], detail=_sanitize_error(val["detail"]))
        return res
    norm_target = val["target"]
    res["target"] = norm_target

    if norm_target == head:
        res.update(ok=True, outcome="current", code=EXIT_OK, reason="current")
        return res

    ok_col, hits, ignorecase, col_err = check_ff_collisions(repo_path, head, norm_target, git_bin=git_bin_s)
    if not ok_col:
        res.update(outcome="failed", code=EXIT_ERROR, reason="collision_check_failed", detail=_sanitize_error(col_err))
        return res
    res["ignorecase"] = ignorecase
    res["collisions"] = hits
    res["blocked_by"] = sorted(hits)
    if hits:
        res.update(
            outcome="refused",
            code=EXIT_DIRTY,
            reason="collision",
            detail=_sanitize_error("working-tree collision on: " + ", ".join(sorted(hits)[:10])),
        )
        return res

    res.update(ok=True, outcome="ready", code=EXIT_OK, reason="ff_eligible")
    return res


def ff_checkout(
    repo: str | os.PathLike[str],
    target_sha: Optional[str] = None,
    *,
    fetch: bool = False,
    expected_owner: Optional[str] = None,
    require_default_branch: bool = True,
    ops_lock_path: Optional[Path | str] = None,
    ops_lock_timeout: float = 15.0,
    git_bin: str = "git",
    claims_mod: Any = None,
) -> dict[str, Any]:
    """Safely fast-forward ``repo`` to ``target_sha`` (or upstream tip if None) via ``git merge --ff-only``.

    Never runs stash, reset, rebase, merge-commit, or commit.
    """
    ok_r, repo_s, err_r = _validate_path_arg(repo, "repo")
    if not ok_r:
        return {
            "ok": False,
            "outcome": "failed",
            "code": EXIT_ERROR,
            "reason": "invalid_input",
            "detail": _sanitize_error(err_r),
            "repo": _sanitize_error(repr(repo)),
            "pulled": False,
        }
    ok_g, git_bin_s, err_g = _validate_path_arg(git_bin, "git_bin")
    if not ok_g:
        return {
            "ok": False,
            "outcome": "failed",
            "code": EXIT_ERROR,
            "reason": "invalid_input",
            "detail": _sanitize_error(err_g),
            "repo": repo_s,
            "pulled": False,
        }
    owner_s: Optional[str] = None
    if expected_owner is not None:
        ok_o, owner_s, err_o = _validate_owner(expected_owner, "expected_owner")
        if not ok_o:
            return {
                "ok": False,
                "outcome": "refused",
                "code": EXIT_ERROR,
                "reason": "invalid_owner",
                "detail": _sanitize_error(err_o),
                "repo": repo_s,
                "pulled": False,
            }

    lock_ctx = _ops_flock(ops_lock_path, timeout=ops_lock_timeout)
    try:
        lock_ctx.__enter__()
    except TimeoutError as exc:
        return {
            "ok": False,
            "outcome": "deferred",
            "code": EXIT_ERROR,
            "reason": "ops_lock_held",
            "detail": _sanitize_error(exc),
            "repo": repo_s,
            "pulled": False,
        }
    except (OSError, ValueError, OverflowError) as exc:
        return {
            "ok": False,
            "outcome": "failed",
            "code": EXIT_ERROR,
            "reason": "ops_lock_error",
            "detail": _sanitize_error(exc),
            "repo": repo_s,
            "pulled": False,
        }

    exc_info: tuple[Any, Any, Any] = (None, None, None)
    try:
        insp = inspect_checkout(
            repo_s,
            target_sha=target_sha,
            fetch=fetch,
            expected_owner=owner_s,
            allow_detached_target=False,
            require_default_branch=require_default_branch,
            git_bin=git_bin_s,
            claims_mod=claims_mod,
        )
        insp["head_before"] = insp.get("head")
        insp["head_after"] = insp.get("head")
        insp["pulled"] = False
        if not insp["ok"]:
            return insp
        if insp["outcome"] == "current":
            insp["outcome"] = "current"
            return insp

        target = str(insp["target"])
        rc, out, err = git_run(
            repo_s, "merge", "--ff-only", "--no-autostash", target, git_bin=git_bin_s, timeout=MERGE_TIMEOUT,
        )
        ok_after, after_sha, _ = git_out(repo_s, "rev-parse", "HEAD", git_bin=git_bin_s)
        head_after = after_sha.lower() if ok_after and is_full_sha(after_sha) else insp["head_before"]
        insp["head_after"] = head_after
        if rc != 0 and head_after == target:
            insp.update(
                ok=True,
                outcome="ok",
                pulled=True,
                merge_warning=_sanitize_error(err or out)[:300],
            )
            return insp
        if rc != 0:
            code = pull_failure_code(err or out)
            insp.update(
                ok=False,
                outcome="refused" if code in (EXIT_DIRTY, EXIT_NON_FF) else "failed",
                code=code,
                reason="merge_refused" if code in (EXIT_DIRTY, EXIT_NON_FF) else "merge_failed",
                detail=_sanitize_error(err or out)[:300],
            )
            return insp
        insp.update(ok=True, outcome="ok", pulled=True, reason="fast_forwarded")
        return insp
    except BaseException:
        exc_info = sys.exc_info()
        raise
    finally:
        with contextlib.suppress(OSError, ValueError):
            lock_ctx.__exit__(*exc_info)


def capture_porcelain(repo: str | os.PathLike[str], *, git_bin: str = "git") -> Optional[str]:
    """Capture ``git status --porcelain`` snapshot before a checkout move (C.6)."""
    rc, out, _ = git_run(repo, "--no-optional-locks", "status", "--porcelain", git_bin=git_bin)
    return out if rc == 0 else None


def rollback_detach(
    repo: str | os.PathLike[str],
    prev_sha: str,
    *,
    expected_head: str,
    expected_porcelain: Optional[str] = None,
    allow_missing_porcelain: bool = False,
    claim_owner: str = "update-auto",
    claim_id: Optional[str] = None,
    take_claim: bool = True,
    git_bin: str = "git",
    claims_mod: Any = None,
) -> dict[str, Any]:
    """Automatic rollback for ``djbclark-ade`` ONLY: take hold claim, then ``git switch --detach <prev_sha>``.

    Never runs ``git reset``; the branch ref stays untouched. Refuses if:
    - ``prev_sha`` or ``expected_head`` is not a valid 40-hex commit SHA,
    - current HEAD != ``expected_head``,
    - another owner holds an active ``ade_claims`` claim on ``repo``,
    - ``expected_porcelain`` is None (unless ``allow_missing_porcelain=True``) or current
      ``git status --porcelain`` differs from ``expected_porcelain``,
    - working-tree paths collide with ``HEAD -> prev_sha``,
    - ``git switch --detach`` refuses (e.g., local edit would be overwritten).
    """
    ok_r, repo_s, err_r = _validate_path_arg(repo, "repo")
    res: dict[str, Any] = {
        "ok": False,
        "rolled_back": False,
        "repo": repo_s if ok_r else _sanitize_error(repr(repo)),
        "prev_sha": normalize_sha(prev_sha),
        "expected_head": normalize_sha(expected_head),
        "head_before": None,
        "head_after": None,
        "claim_id": None,
        "reason": None,
        "detail": "",
    }
    if not ok_r:
        res.update(reason="invalid_input", detail=_sanitize_error(err_r))
        return res
    ok_g, git_bin_s, err_g = _validate_path_arg(git_bin, "git_bin")
    if not ok_g:
        res.update(reason="invalid_input", detail=_sanitize_error(err_g))
        return res
    ok_o, owner_s, err_o = _validate_owner(claim_owner, "claim_owner")
    if not ok_o:
        res.update(reason="invalid_owner", detail=_sanitize_error(err_o))
        return res
    cid_s: Optional[str] = None
    if claim_id is not None and claim_id != "":
        ok_cid, cid_s, err_cid = _validate_owner(claim_id, "claim_id", is_claim_id=True)
        if not ok_cid:
            res.update(reason="invalid_input", detail=_sanitize_error(err_cid))
            return res

    norm_prev = res["prev_sha"]
    norm_exp = res["expected_head"]
    if norm_prev is None or norm_exp is None:
        res.update(reason="invalid_sha", detail="prev_sha and expected_head must be 40-hex commit SHAs")
        return res

    repo_path = Path(repo_s)
    if resolve_git_dir(repo_path, git_bin=git_bin_s) is None:
        res.update(reason="not_worktree_root", detail=_sanitize_error(f"{repo_path} is not the top of a git work tree"))
        return res

    in_prog = check_in_progress(repo_path, git_bin=git_bin_s)
    if in_prog is not None:
        res.update(reason=f"in_progress:{in_prog}", detail=_sanitize_error(f"{in_prog} in progress; refusing rollback"))
        return res

    ok_h, cur_head_raw, h_err = git_out(repo_path, "rev-parse", "HEAD", git_bin=git_bin_s)
    if not ok_h or not is_full_sha(cur_head_raw):
        res.update(reason="head_error", detail=_sanitize_error(h_err or "cannot resolve HEAD"))
        return res
    cur_head = cur_head_raw.lower()
    res["head_before"] = cur_head
    res["head_after"] = cur_head

    if cur_head != norm_exp:
        res.update(
            reason="head_changed",
            detail=f"HEAD {cur_head[:12]} no longer equals expected moved commit {norm_exp[:12]}",
        )
        return res

    rc_obj, _, _ = git_run(repo_path, "cat-file", "-e", f"{norm_prev}^{{commit}}", git_bin=git_bin_s)
    if rc_obj != 0:
        res.update(reason="unknown_prev_commit", detail=f"rollback commit {norm_prev} not found")
        return res

    claim_state = check_active_claim(repo_path, expected_owner=owner_s, claims_mod=claims_mod)
    if claim_state["blocked"]:
        res.update(
            reason="claimed_by_other",
            detail=_sanitize_error(claim_state["error"] or f"checkout claimed by {claim_state['owner']}"),
        )
        return res

    if expected_porcelain is None:
        if not allow_missing_porcelain:
            res.update(
                reason="missing_porcelain_snapshot",
                detail="pre-move git status --porcelain snapshot unavailable; refusing rollback",
            )
            return res
    else:
        cur_porcelain = capture_porcelain(repo_path, git_bin=git_bin_s)
        if cur_porcelain is None or cur_porcelain != expected_porcelain:
            res.update(
                reason="working_tree_changed",
                detail="git status --porcelain differs from pre-move snapshot; refusing rollback",
            )
            return res

    ok_col, hits, _, col_err = check_ff_collisions(repo_path, cur_head, norm_prev, git_bin=git_bin_s)
    if not ok_col:
        res.update(reason="collision_check_failed", detail=_sanitize_error(col_err))
        return res
    if hits:
        res.update(
            reason="collision",
            detail=_sanitize_error("working-tree collision blocks rollback: " + ", ".join(sorted(hits)[:10])),
            blocked_by=sorted(hits),
        )
        return res

    ok_br, branch, _ = git_out(repo_path, "rev-parse", "--abbrev-ref", "HEAD", git_bin=git_bin_s)
    ok_br_v, br_s, _ = _validate_branch(branch, "branch", allow_head=True) if ok_br else (False, "HEAD", "")
    branch_for_claim = br_s if ok_br_v else "HEAD"
    created_new_claim = False
    acquired_id: Optional[str] = None
    if take_claim:
        had_own = claim_state["claim"] is not None
        ok_c, cid, c_err = acquire_hold_claim(
            repo_path,
            branch=branch_for_claim,
            base_sha=norm_prev,
            claim_owner=owner_s,
            claim_id=cid_s,
            claims_mod=claims_mod,
            git_bin=git_bin_s,
        )
        if not ok_c:
            res.update(reason="claim_failed", detail=_sanitize_error(c_err or "cannot acquire hold claim"))
            return res
        acquired_id = cid
        created_new_claim = not had_own
        res["claim_id"] = acquired_id

    rc_sw, sw_out, sw_err = git_run(repo_path, "switch", "--detach", norm_prev, git_bin=git_bin_s)
    ok_after, after_raw, _ = git_out(repo_path, "rev-parse", "HEAD", git_bin=git_bin_s)
    head_after = after_raw.lower() if ok_after and is_full_sha(after_raw) else cur_head
    res["head_after"] = head_after

    if rc_sw != 0 or head_after != norm_prev:
        if created_new_claim and acquired_id:
            release_hold_claim(acquired_id, repo=repo_path, claim_owner=owner_s, claims_mod=claims_mod)
            res["claim_id"] = None
        res.update(
            reason="switch_refused",
            detail=_sanitize_error(f"git switch --detach {norm_prev[:12]} failed: {_sanitize_error(sw_err or sw_out)[:240]}"),
        )
        return res

    res.update(ok=True, rolled_back=True, reason="rolled_back")
    return res


def unhold_checkout(
    repo: str | os.PathLike[str],
    target_sha: str,
    *,
    rollback_sha: str,
    bad_sha: str,
    default_branch: Optional[str] = None,
    remote: str = "origin",
    claim_id: Optional[str] = None,
    claim_owner: str = "update-auto",
    git_bin: str = "git",
    claims_mod: Any = None,
) -> dict[str, Any]:
    """Unhold guard for ``djbclark-ade`` detached-HEAD rollback (docs/fleet-auto-update.md C.4 rule 3).

    Refuses unless:
    1. HEAD is still detached AND equals ``rollback_sha`` (``<pre>``).
    2. ``target_sha`` is a valid 40-hex commit on ``refs/remotes/<remote>/HEAD`` that is
       strictly newer than ``bad_sha`` (``target_sha != bad_sha`` and ``bad_sha`` is an
       ancestor of ``target_sha``) and a fast-forward descendant of the local default branch.
    3. No foreign ``ade_claims`` claim holds the checkout.
    4. No path changed by ``HEAD -> default_branch`` OR ``default_branch -> target_sha``
       collides with local working-tree modifications, staged changes, untracked or ignored files.
    Then executes ``git switch <default_branch>`` and ``git merge --ff-only <target_sha>``
    and releases the hold claim.
    """
    ok_r, repo_s, err_r = _validate_path_arg(repo, "repo")
    res: dict[str, Any] = {
        "ok": False,
        "unheld": False,
        "repo": repo_s if ok_r else _sanitize_error(repr(repo)),
        "head_before": None,
        "head_after": None,
        "branch": None,
        "target": normalize_sha(target_sha),
        "rollback_sha": normalize_sha(rollback_sha),
        "bad_sha": normalize_sha(bad_sha),
        "claim_released": False,
        "blocked_by": [],
        "reason": None,
        "detail": "",
    }
    if not ok_r:
        res.update(reason="invalid_input", detail=_sanitize_error(err_r))
        return res
    ok_g, git_bin_s, err_g = _validate_path_arg(git_bin, "git_bin")
    if not ok_g:
        res.update(reason="invalid_input", detail=_sanitize_error(err_g))
        return res
    ok_rem, remote_s, err_rem = _validate_remote(remote)
    if not ok_rem:
        res.update(reason="invalid_remote", detail=_sanitize_error(err_rem))
        return res
    default_branch_s: Optional[str] = None
    if default_branch is not None:
        ok_db, default_branch_s, err_db = _validate_branch(default_branch, "default_branch")
        if not ok_db:
            res.update(reason="invalid_branch", detail=_sanitize_error(err_db))
            return res
    ok_o, owner_s, err_o = _validate_owner(claim_owner, "claim_owner")
    if not ok_o:
        res.update(reason="invalid_owner", detail=_sanitize_error(err_o))
        return res
    cid_s: Optional[str] = None
    if claim_id is not None and claim_id != "":
        ok_cid, cid_s, err_cid = _validate_owner(claim_id, "claim_id", is_claim_id=True)
        if not ok_cid:
            res.update(reason="invalid_input", detail=_sanitize_error(err_cid))
            return res

    norm_target = res["target"]
    norm_rollback = res["rollback_sha"]
    norm_bad = res["bad_sha"]
    if norm_target is None or norm_rollback is None or norm_bad is None:
        res.update(reason="invalid_sha", detail="target_sha, rollback_sha, and bad_sha must be 40-hex SHAs")
        return res

    repo_path = Path(repo_s)
    if resolve_git_dir(repo_path, git_bin=git_bin_s) is None:
        res.update(reason="not_worktree_root", detail=_sanitize_error(f"{repo_path} is not the top of a git work tree"))
        return res

    in_prog = check_in_progress(repo_path, git_bin=git_bin_s)
    if in_prog is not None:
        res.update(reason=f"in_progress:{in_prog}", detail=_sanitize_error(f"{in_prog} in progress; refusing unhold"))
        return res

    claim_state = check_active_claim(repo_path, expected_owner=owner_s, claims_mod=claims_mod)
    if claim_state["blocked"]:
        res.update(
            reason="claimed_by_other",
            detail=_sanitize_error(claim_state["error"] or f"checkout claimed by {claim_state['owner']}"),
        )
        return res

    ok_h, head_raw, h_err = git_out(repo_path, "rev-parse", "HEAD", git_bin=git_bin_s)
    if not ok_h or not is_full_sha(head_raw):
        res.update(reason="head_error", detail=_sanitize_error(h_err or "cannot resolve HEAD"))
        return res
    head = head_raw.lower()
    res["head_before"] = head
    res["head_after"] = head

    ok_br, cur_br, _ = git_out(repo_path, "rev-parse", "--abbrev-ref", "HEAD", git_bin=git_bin_s)
    if not ok_br or cur_br != "HEAD":
        res.update(
            reason="not_detached",
            detail=_sanitize_error(f"HEAD is on branch {cur_br!r}, not detached at rollback commit {norm_rollback[:12]}"),
        )
        return res
    if head != norm_rollback:
        res.update(
            reason="head_moved_from_rollback",
            detail=f"HEAD {head[:12]} does not equal recorded rollback commit {norm_rollback[:12]}",
        )
        return res

    def_br, rem_head_ref = remote_default_branch(repo_path, remote=remote_s, git_bin=git_bin_s)
    branch = def_br or default_branch_s
    if not branch or not rem_head_ref:
        res.update(
            reason="no_remote_head",
            detail=_sanitize_error(f"cannot resolve refs/remotes/{remote_s}/HEAD for default branch"),
        )
        return res
    ok_br_v, branch_s, br_v_err = _validate_branch(branch, "branch")
    if not ok_br_v:
        res.update(reason="invalid_branch", detail=_sanitize_error(br_v_err))
        return res
    res["branch"] = branch_s

    ok_br_sha, branch_sha_raw, br_sha_err = git_out(repo_path, "rev-parse", f"refs/heads/{branch_s}", git_bin=git_bin_s)
    if not ok_br_sha or not is_full_sha(branch_sha_raw):
        res.update(
            reason="missing_default_branch",
            detail=_sanitize_error(br_sha_err or f"local branch {branch_s} missing"),
        )
        return res
    branch_sha = branch_sha_raw.lower()

    # Target must be strictly newer than the rolled-back bad commit and on the remote default branch.
    if norm_target == norm_bad:
        res.update(
            reason="target_not_newer_than_bad",
            detail=f"target {norm_target[:12]} equals rolled-back commit {norm_bad[:12]}",
        )
        return res
    rc_bad_anc, _, _ = git_run(repo_path, "merge-base", "--is-ancestor", norm_bad, norm_target, git_bin=git_bin_s)
    if rc_bad_anc != 0:
        res.update(
            reason="target_not_newer_than_bad",
            detail=f"target {norm_target[:12]} is not strictly newer than rolled-back commit {norm_bad[:12]}",
        )
        return res

    val = validate_ff_target(
        repo_path,
        norm_target,
        head=branch_sha,
        upstream_tip=rem_head_ref,
        remote_head_ref=rem_head_ref,
        git_bin=git_bin_s,
    )
    if not val["ok"]:
        res.update(reason=val["reason"], detail=_sanitize_error(val["detail"]))
        return res

    # Scoped collision check: paths changed by return switch (HEAD -> branch) UNION ff (branch -> target).
    ok_d1, diff1, err_d1 = git_z(
        repo_path, "diff", "--name-only", "-z", "--no-renames", head, branch_sha, "--", git_bin=git_bin_s,
    )
    if not ok_d1:
        res.update(reason="collision_check_failed", detail=_sanitize_error(f"git diff (switch) failed: {err_d1}"))
        return res
    ok_d2, diff2, err_d2 = git_z(
        repo_path, "diff", "--name-only", "-z", "--no-renames", branch_sha, norm_target, "--", git_bin=git_bin_s,
    )
    if not ok_d2:
        res.update(reason="collision_check_failed", detail=_sanitize_error(f"git diff (ff) failed: {err_d2}"))
        return res
    ok_st, st_fields, err_st = git_z(
        repo_path,
        "--no-optional-locks",
        "status",
        "--porcelain",
        "-z",
        "--untracked-files=all",
        "--ignored=matching",
        git_bin=git_bin_s,
    )
    if not ok_st:
        res.update(reason="collision_check_failed", detail=_sanitize_error(f"git status failed: {err_st}"))
        return res
    dirty = parse_porcelain_z(st_fields)
    ignorecase = git_ignorecase(repo_path, git_bin=git_bin_s)
    hits = collides(set(diff1) | set(diff2), dirty, ignorecase=ignorecase)
    if hits:
        res.update(
            reason="collision",
            blocked_by=sorted(hits),
            detail=_sanitize_error("working-tree collision blocks unhold: " + ", ".join(sorted(hits)[:10])),
        )
        return res

    rc_sw, sw_out, sw_err = git_run(repo_path, "switch", branch_s, git_bin=git_bin_s)
    if rc_sw != 0:
        res.update(
            reason="switch_failed",
            detail=_sanitize_error(f"git switch {branch_s} failed: {_sanitize_error(sw_err or sw_out)[:240]}"),
        )
        return res

    if branch_sha != norm_target:
        rc_ff, ff_out, ff_err = git_run(
            repo_path, "merge", "--ff-only", "--no-autostash", norm_target, git_bin=git_bin_s, timeout=MERGE_TIMEOUT,
        )
        if rc_ff != 0:
            # Return to rollback detached commit if fast-forward failed unexpectedly.
            git_run(repo_path, "switch", "--detach", norm_rollback, git_bin=git_bin_s)
            res.update(
                reason="merge_failed",
                detail=_sanitize_error(
                    f"git merge --ff-only --no-autostash {norm_target[:12]} failed: {_sanitize_error(ff_err or ff_out)[:240]}"
                ),
            )
            return res

    ok_final, final_raw, _ = git_out(repo_path, "rev-parse", "HEAD", git_bin=git_bin_s)
    final_sha = final_raw.lower() if ok_final and is_full_sha(final_raw) else head
    res["head_after"] = final_sha
    if final_sha != norm_target:
        res.update(reason="head_mismatch_after_unhold", detail=f"HEAD {final_sha[:12]} != target {norm_target[:12]}")
        return res

    ok_rel, rel_err = release_hold_claim(cid_s, repo=repo_path, claim_owner=owner_s, claims_mod=claims_mod)
    res["claim_released"] = ok_rel
    if not ok_rel and rel_err:
        res["claim_release_warning"] = _sanitize_error(rel_err)

    res.update(ok=True, unheld=True, reason="unheld")
    return res
