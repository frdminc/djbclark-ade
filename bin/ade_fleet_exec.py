"""Target-side fleet build executor & dirty-worktree security filter (Phase 1B).

Implements docs/fleet-load-distribution.md §VI.B-C & §IX:
- Full-tree pre-read secret & symlink-escape filter across staged, unstaged, git index (120000), and untracked files.
- Index-faithful two-patch (staged + unstaged) + safe regular-file tar shadow sync under ~/.cache/ade-fleet-builds/.
- Per-shadow mutable envs (.venv, node_modules, target, .gradle) backed by host-global immutable package caches.
- Dedicated NDJSON lease-heartbeat stdin protocol (15 s ping / 45 s timeout or EOF -> PGID SIGTERM -> 5 s -> SIGKILL).
- Deterministic target exec_path + hard BG_FLEET_OFFLOAD=0 anti-recursion guard + macOS caffeinate wrapper.
"""
from __future__ import annotations

import base64
import fcntl
import fnmatch
import io
import json
import math
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unicodedata
from pathlib import Path
from typing import Any

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]


EX_TEMPFAIL = 75
EX_SECURITY = 77
DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_SYNC_PAYLOAD_BYTES = 64 * 1024 * 1024
MAX_REQUEST_JSON_BYTES = 2 * MAX_SYNC_PAYLOAD_BYTES
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_OVERLAY_BYTES = 1 * 1024 * 1024
MAX_TIMEOUT_S = 86400.0
DEFAULT_LEASE_TIMEOUT_S = 45.0
KILL_GRACE_S = 5.0
PRESERVED_ENV_DIRS = (".venv", "node_modules", "target", ".gradle")

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

# Extended build-sync secret deny patterns (HIGH-1: closes gaps in config/secret-deny.toml).
BUILD_SYNC_SECRET_PATTERNS = (
    ".env",
    ".env.*",
    "*.key",
    "*-key.pem",
    "*.key.pem",
    "privkey*.pem",
    "*credentials*",
    "*secret*",
    "auth.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    "*.keystore",
    "*.jks",
    "*.kdbx",
    "*.age",
    "*.tfstate",
    "*.tfstate.*",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "*.p12",
    "*.pfx",
)

# Explicit safe non-secret allowlist for caller-provided env overrides (HIGH-1 / §VI.C.4).
ALLOWED_CALLER_ENV = frozenset({
    "CI",
    "NO_COLOR",
    "FORCE_COLOR",
    "CLICOLOR",
    "TERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "PYTEST_ADDOPTS",
    "RUST_BACKTRACE",
    "RUSTFLAGS",
    "CARGO_TERM_COLOR",
    "GOFLAGS",
    "NODE_OPTIONS",
    "GRADLE_OPTS",
})

SECRET_ENV_KEY_RE = re.compile(r"(SECRET|TOKEN|KEY|PASS|PWD|AUTH|COOKIE|CREDENTIAL|PRIVATE)", re.I)
SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def classify_command_memory(
    argv: list[str], repo_cfg: dict[str, Any], shared_patterns: tuple[str, ...]
) -> str:
    """Classify a build on the caller before selecting an offload host."""
    if repo_cfg.get("memory_class") == "heavy":
        return "heavy"
    command = " ".join(argv)
    patterns = (*shared_patterns, *repo_cfg.get("heavy_commands", ()))
    return "heavy" if any(fnmatch.fnmatchcase(command, pattern) for pattern in patterns) else "normal"


class FleetExecError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = 1) -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code


_UNSAFE_TEXT_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_URL_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^\s\"'<>]+)")


def _scrub_url_match(match: re.Match[str]) -> str:
    scheme = match.group(1)
    rest = match.group(2)
    for sep in ("#", "?"):
        if sep in rest:
            rest = rest.split(sep, 1)[0]
    slash_idx = rest.find("/")
    if slash_idx == -1:
        authority, path = rest, ""
    else:
        authority, path = rest[:slash_idx], rest[slash_idx:]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    elif "@" in path and ":" in authority:
        host_part, port_part = authority.rsplit(":", 1)
        if not port_part.isdigit() or ("." not in host_part and host_part.lower() != "localhost" and not host_part.startswith("[")):
            joined = rest.rsplit("@", 1)[1]
            s2 = joined.find("/")
            if s2 == -1:
                authority, path = joined, ""
            else:
                authority, path = joined[:s2], joined[s2:]
    return f"{scheme}{authority}{path}"


def _has_unsafe_path_chars(value: str) -> bool:
    return any(
        ch == "\x00"
        or 0xD800 <= ord(ch) <= 0xDFFF
        or unicodedata.category(ch) in _UNSAFE_TEXT_CATEGORIES
        for ch in value
    )


def _sanitize_error_text(value: Any, *, max_len: int = 200) -> str:
    raw = str(value)
    raw = _ANSI_OSC_RE.sub("", raw)
    raw = _ANSI_CSI_RE.sub("", raw)
    cleaned = "".join(
        " " if (0xD800 <= ord(ch) <= 0xDFFF or unicodedata.category(ch) in _UNSAFE_TEXT_CATEGORIES) else ch
        for ch in raw
    )
    scrubbed = _URL_RE.sub(_scrub_url_match, cleaned)
    return " ".join(scrubbed.split())[:max_len]


def _safe_home() -> Path:
    raw = os.environ.get("HOME")
    if not isinstance(raw, str) or not raw or not raw.strip() or raw != raw.strip():
        raise FleetExecError("INVALID_HOME", "HOME must be set to a valid absolute path", EX_SECURITY)
    if _has_unsafe_path_chars(raw) or not os.path.isabs(raw):
        raise FleetExecError("INVALID_HOME", "HOME contains unsafe characters or is relative", EX_SECURITY)
    return Path(raw)


def _expand_user_path(raw: str, *, label: str = "path") -> Path:
    if not isinstance(raw, str) or not raw or not raw.strip() or raw != raw.strip():
        raise FleetExecError("INVALID_PATH", f"{label} must be a non-empty path without outer whitespace", EX_SECURITY)
    if _has_unsafe_path_chars(raw):
        raise FleetExecError("INVALID_PATH", f"{label} contains unsafe characters", EX_SECURITY)
    if raw == "~":
        return _safe_home()
    if raw.startswith("~/"):
        rest = raw[2:]
        if not rest or os.path.isabs(rest) or rest.startswith("\\"):
            raise FleetExecError("INVALID_PATH", f"{label} contains invalid home-relative path", EX_SECURITY)
        return _safe_home() / rest
    if raw.startswith("~"):
        raise FleetExecError("INVALID_PATH", f"{label} must not use ~user expansion", EX_SECURITY)
    if not os.path.isabs(raw):
        raise FleetExecError("INVALID_PATH", f"{label} must be absolute or start with ~/", EX_SECURITY)
    return Path(raw)


def _validate_timeout(value: Any, *, name: str = "timeout", error_code: str = "INVALID_TIMEOUT") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FleetExecError(error_code, f"{name} must be a finite positive number", 2)
    try:
        val = float(value)
    except (OverflowError, ValueError) as exc:
        raise FleetExecError(error_code, f"{name} overflows float range", 2) from exc
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_S:
        raise FleetExecError(error_code, f"{name} must be in (0, {MAX_TIMEOUT_S:g}]", 2)
    return val


def _no_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _reject_nonfinite_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token}")


def _parse_finite_json_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float: {token}")
    return val


def _reject_lone_surrogates(value: Any) -> None:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if not item.isascii() and any(0xD800 <= ord(ch) <= 0xDFFF for ch in item):
                raise ValueError("JSON payload contains lone surrogate")
        elif isinstance(item, dict):
            for k, v in item.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(item, list):
            stack.extend(item)


def _loads_strict_json(raw: str | bytes, *, max_bytes: int = MAX_REQUEST_JSON_BYTES) -> Any:
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative int")
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise ValueError(f"JSON payload exceeds {max_bytes} bytes")
        text = raw.decode("utf-8", errors="strict")
    elif isinstance(raw, str):
        if len(raw) > max_bytes:
            raise ValueError(f"JSON payload exceeds {max_bytes} bytes")
        if not raw.isascii() and len(raw.encode("utf-8", errors="strict")) > max_bytes:
            raise ValueError(f"JSON payload exceeds {max_bytes} bytes")
        text = raw
    else:
        raise ValueError("JSON payload must be str or bytes")
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_duplicate_json_keys,
            parse_constant=_reject_nonfinite_json_constant,
            parse_float=_parse_finite_json_float,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting too deep") from exc
    _reject_lone_surrogates(parsed)
    return parsed


def _read_regular_file_with_stat(
    path: Path,
    *,
    max_bytes: int,
    error_code: str = "UNSAFE_FILE",
    too_large_code: str = "FILE_TOO_LARGE",
) -> tuple[bytes, os.stat_result]:
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative int")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise FleetExecError(error_code, f"cannot open regular file {path.name!r}: {_sanitize_error_text(exc)}", EX_SECURITY) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FleetExecError(error_code, f"refusing non-regular file {path.name!r}", EX_SECURITY)
        if st.st_size > max_bytes:
            raise FleetExecError(too_large_code, f"file {path.name!r} exceeds {max_bytes} bytes", EX_SECURITY)
        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(65536, (max_bytes + 1) - total)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise FleetExecError(too_large_code, f"file {path.name!r} exceeds {max_bytes} bytes", EX_SECURITY)
            chunks.append(chunk)
        return b"".join(chunks), st
    except OSError as exc:
        raise FleetExecError(error_code, f"failed reading regular file {path.name!r}: {_sanitize_error_text(exc)}", EX_SECURITY) from exc
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _read_regular_file_bytes(
    path: Path,
    *,
    max_bytes: int,
    error_code: str = "UNSAFE_FILE",
    too_large_code: str = "FILE_TOO_LARGE",
) -> bytes:
    data, _st = _read_regular_file_with_stat(
        path,
        max_bytes=max_bytes,
        error_code=error_code,
        too_large_code=too_large_code,
    )
    return data


def _atomic_write_bytes_dirfd(
    target: Path,
    data: bytes,
    *,
    mode: int = 0o600,
    error_code: str = "WRITE_FAILED",
) -> None:
    parent = target.parent
    try:
        dir_fd = os.open(parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    except OSError as exc:
        raise FleetExecError(error_code, f"cannot open target directory for {target.name!r}: {_sanitize_error_text(exc)}", EX_SECURITY) from exc
    tmp_name: str | None = None
    try:
        tmp_fd, tmp_full = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=parent)
        tmp_name = os.path.basename(tmp_full)
        try:
            os.fchmod(tmp_fd, mode)
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(tmp_fd, view[written:])
            os.fsync(tmp_fd)
        finally:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        os.replace(tmp_name, target.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
    except BaseException as exc:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        if isinstance(exc, OSError):
            raise FleetExecError(error_code, f"atomic write failed for {target.name!r}: {_sanitize_error_text(exc)}", EX_SECURITY) from exc
        raise
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


# Explicit allowlist for non-secret template/public files (honored ONLY for verified regular non-symlink files).
SAFE_REGULAR_TEMPLATE_PATTERNS = (
    ".env.example",
    ".env.sample",
    ".env.template",
    "*.pub",
)


def _is_safe_template(rel_or_abs: str) -> bool:
    base = Path(rel_or_abs.replace("\\", "/")).name.lower()
    return any(fnmatch.fnmatchcase(base, pat.lower()) for pat in SAFE_REGULAR_TEMPLATE_PATTERNS)


def _matches_secret_pattern(
    rel_or_abs: str,
    extra_patterns: tuple[str, ...] = (),
    *,
    allow_safe_template: bool = False,
) -> str | None:
    """Return matching deny pattern if ANY path component or full normalized path matches a secret rule."""
    norm = rel_or_abs.replace("\\", "/")
    if allow_safe_template and _is_safe_template(norm):
        return None
    parts = [p for p in norm.split("/") if p and p != "."]
    patterns = BUILD_SYNC_SECRET_PATTERNS + tuple(extra_patterns)
    for pat in patterns:
        p_low = pat.lower()
        if fnmatch.fnmatchcase(norm.lower(), p_low):
            return pat
        for part in parts:
            if fnmatch.fnmatchcase(part.lower(), p_low):
                return pat
    return None


def _is_within_root(root: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def _validate_symlink_target(repo_root: Path, rel_path: str, raw_target: str) -> str | None:
    """Return error reason if symlink target is absolute, escapes repo root, or points to a secret path."""
    if not raw_target:
        return "empty_symlink_target"
    if os.path.isabs(raw_target):
        return f"absolute_symlink:{rel_path}"
    link_parent = (repo_root / rel_path).parent
    resolved_lex = Path(os.path.normpath(str(link_parent / raw_target)))
    if not _is_within_root(repo_root, resolved_lex):
        return f"escaping_symlink:{rel_path}"
    try:
        lex_rel = resolved_lex.relative_to(repo_root)
        if any(part.lower() == ".git" for part in lex_rel.parts):
            return f"symlink_to_git_dir:{rel_path}"
    except ValueError:
        return f"escaping_symlink:{rel_path}"
    try:
        real_root = repo_root.resolve()
        real_target = (link_parent / raw_target).resolve()
        if not _is_within_root(real_root, real_target):
            return f"realpath_escaping_symlink:{rel_path}"
        rel_target_path = real_target.relative_to(real_root)
        if any(part.lower() == ".git" for part in rel_target_path.parts):
            return f"symlink_to_git_dir:{rel_path}"
        rel_resolved = str(rel_target_path)
    except OSError:
        return f"unresolvable_symlink:{rel_path}"
    pat = _matches_secret_pattern(rel_resolved)
    if pat:
        return f"symlink_to_secret:{rel_path}->{pat}"
    return None


def _git(repo: Path, args: list[str], *, check: bool = True, text: bool = True, input_data: Any = None, timeout: float = 60.0) -> subprocess.CompletedProcess:
    repo_str = str(repo)
    if not repo_str or "\x00" in repo_str:
        raise FleetExecError("INVALID_REPO", "repo path must be non-empty without NUL bytes", 2)
    if not isinstance(args, list) or not all(isinstance(a, str) and "\x00" not in a for a in args):
        raise FleetExecError("INVALID_GIT_ARGS", "git arguments must be strings without NUL bytes", 2)
    timeout_s = _validate_timeout(timeout, name="timeout")
    env = dict(os.environ)
    env["GIT_CONFIG_COUNT"] = "1"
    env["GIT_CONFIG_KEY_0"] = "core.hooksPath"
    env["GIT_CONFIG_VALUE_0"] = "/dev/null"
    run_kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": text,
        "env": env,
        "timeout": timeout_s,
    }
    if input_data is None:
        run_kwargs["stdin"] = subprocess.DEVNULL
    else:
        run_kwargs["input"] = input_data
    if text:
        run_kwargs["encoding"] = "utf-8"
        run_kwargs["errors"] = "replace"
    try:
        result = subprocess.run(
            ["git", "-C", repo_str, *args],
            check=check,
            **run_kwargs,
        )
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as exc:
        raise FleetExecError("GIT_FAILED", f"git command failed: {_sanitize_error_text(exc)}", 1) from exc
    if type(result.returncode) is not int:
        raise FleetExecError("GIT_FAILED", "git command returned non-integer exit status", 1)
    return result


def screen_worktree_for_sync(
    repo_dir: Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    extra_secret_patterns: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Full-tree pre-read security & portability screen across staged, unstaged, git index (120000/160000), and untracked files.

    Returns {ok, reason, staged, unstaged, untracked, total_bytes}. Never reads secret contents.
    """
    root = repo_dir.resolve()

    # 1. Check git index for tracked/staged symlinks (120000) and dirty submodule gitlinks (160000)
    stage_r = _git(root, ["ls-files", "--stage", "-z"], check=False)
    if stage_r.returncode != 0:
        return {"ok": False, "reason": "git_ls_files_failed"}
    staged_diff_r = _git(root, ["diff", "--cached", "--name-only", "-z", "HEAD"], check=False)
    if staged_diff_r.returncode != 0:
        # Unborn HEAD fallback
        staged_diff_r = _git(root, ["diff", "--cached", "--name-only", "-z"], check=False)
    unstaged_diff_r = _git(root, ["diff", "--name-only", "-z"], check=False)
    untracked_r = _git(root, ["ls-files", "--others", "--exclude-standard", "-z"], check=False)
    if unstaged_diff_r.returncode != 0 or untracked_r.returncode != 0:
        return {"ok": False, "reason": "git_diff_failed"}

    staged_files = [p for p in staged_diff_r.stdout.split("\0") if p]
    unstaged_files = [p for p in unstaged_diff_r.stdout.split("\0") if p]
    untracked_files = [p for p in untracked_r.stdout.split("\0") if p]
    changed_set = set(staged_files) | set(unstaged_files)

    gitlinks: set[str] = set()
    index_symlinks: list[tuple[str, str]] = []
    staged_blobs: dict[str, str] = {}
    for entry in stage_r.stdout.split("\0"):
        if not entry or "\t" not in entry:
            continue
        meta, rel = entry.split("\t", 1)
        parts = meta.split()
        if len(parts) < 3:
            continue
        mode, blob_sha = parts[0], parts[1]
        if mode == "160000":
            gitlinks.add(rel)
        elif mode == "120000":
            index_symlinks.append((rel, blob_sha))
        else:
            staged_blobs[rel] = blob_sha

    # Reject any submodule gitlinks in Phase 1 (shadow clones do not hydrate submodules; fall back to local bgrun).
    if gitlinks:
        first_gl = sorted(gitlinks)[0]
        return {"ok": False, "reason": f"submodule_unsupported:{first_gl}"}

    # Screen ALL tracked/staged symlinks in the index (HIGH-1: catches mode 120000 symlink to ~/.ssh).
    for rel, blob_sha in index_symlinks:
        raw_t = _git(root, ["cat-file", "-p", blob_sha], check=False)
        if raw_t.returncode != 0:
            return {"ok": False, "reason": f"unreadable_index_symlink:{rel}"}
        err = _validate_symlink_target(root, rel, raw_t.stdout.strip())
        if err:
            return {"ok": False, "reason": err}

    # Check staged index blob sizes independently of working-tree sizes (prevents stage-large-then-delete bypass).
    total_bytes = 0
    staged_blob_shas = [(rel, staged_blobs[rel]) for rel in staged_files if rel in staged_blobs]
    if staged_blob_shas:
        shas_in = "\n".join(sha for _, sha in staged_blob_shas) + "\n"
        sz_r = _git(root, ["cat-file", "--batch-check=%(objecttype) %(objectsize)"], input_data=shas_in, check=False)
        if sz_r.returncode != 0:
            return {"ok": False, "reason": "staged_blob_size_check_failed"}
        lines = sz_r.stdout.splitlines()
        if len(lines) != len(staged_blob_shas):
            return {"ok": False, "reason": "staged_blob_size_count_mismatch"}
        for (rel, _sha), ln in zip(staged_blob_shas, lines, strict=True):
            parts = ln.split()
            if len(parts) >= 2 and parts[0] == "blob":
                bsz = int(parts[1])
                if bsz > max_file_bytes:
                    return {"ok": False, "reason": f"staged_file_too_large:{rel} ({bsz} > {max_file_bytes})"}
                total_bytes += bsz
                if total_bytes > max_total_bytes:
                    return {"ok": False, "reason": f"payload_too_large:({total_bytes} > {max_total_bytes})"}

    # Screen union of staged, unstaged, and untracked paths (lexical, symlink, realpath, size caps).
    union_paths = sorted(changed_set | set(untracked_files))
    safe_untracked: list[str] = []
    for rel in union_paths:
        if rel.startswith("/") or ".." in Path(rel).parts or ".git" in Path(rel).parts:
            return {"ok": False, "reason": f"unsafe_path:{rel}"}
        full = root / rel
        try:
            lst = os.lstat(full)
        except FileNotFoundError:
            # Tracked deletion in working tree/index is safe unless path is denied.
            pat = _matches_secret_pattern(rel, extra_secret_patterns, allow_safe_template=True)
            if pat:
                return {"ok": False, "reason": f"secret_path:{rel} ({pat})"}
            continue
        except OSError:
            return {"ok": False, "reason": f"unreadable_path:{rel}"}

        if stat.S_ISLNK(lst.st_mode):
            pat = _matches_secret_pattern(rel, extra_secret_patterns, allow_safe_template=False)
            if pat:
                return {"ok": False, "reason": f"secret_path:{rel} ({pat})"}
            try:
                target = os.readlink(full)
            except OSError:
                return {"ok": False, "reason": f"unreadable_symlink:{rel}"}
            err = _validate_symlink_target(root, rel, target)
            if err:
                return {"ok": False, "reason": err}
            if rel in untracked_files:
                return {"ok": False, "reason": f"untracked_symlink_refused:{rel}"}
            continue

        if not stat.S_ISREG(lst.st_mode):
            if rel in untracked_files:
                return {"ok": False, "reason": f"non_regular_untracked:{rel}"}
            continue

        pat = _matches_secret_pattern(rel, extra_secret_patterns, allow_safe_template=True)
        if pat:
            return {"ok": False, "reason": f"secret_path:{rel} ({pat})"}

        try:
            real_p = full.resolve()
        except OSError:
            return {"ok": False, "reason": f"unresolvable_path:{rel}"}
        if not _is_within_root(root, real_p):
            return {"ok": False, "reason": f"realpath_escape:{rel}"}
        real_rel = str(real_p.relative_to(root))
        rpat = _matches_secret_pattern(real_rel, extra_secret_patterns, allow_safe_template=True)
        if rpat:
            return {"ok": False, "reason": f"secret_realpath:{rel} ({rpat})"}

        if lst.st_size > max_file_bytes:
            return {"ok": False, "reason": f"file_too_large:{rel} ({lst.st_size} > {max_file_bytes})"}
        total_bytes += lst.st_size
        if total_bytes > max_total_bytes:
            return {"ok": False, "reason": f"payload_too_large:({total_bytes} > {max_total_bytes})"}
        if rel in untracked_files:
            safe_untracked.append(rel)

    return {
        "ok": True,
        "reason": "ok",
        "staged": staged_files,
        "unstaged": unstaged_files,
        "untracked": safe_untracked,
        "total_bytes": total_bytes,
    }


def screen_unpushed_commits(
    repo_dir: Path,
    base_ref: str,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    extra_secret_patterns: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Screen every path and blob introduced in unpushed commits (`base_ref..HEAD`) before creating a git bundle.

    Catches secrets added in an earlier unpushed commit and later deleted (so absent from working tree/index).
    """
    root = repo_dir.resolve()
    rev_range = f"{base_ref}..HEAD"
    log_r = _git(root, ["log", "-m", "--name-only", "--pretty=format:", rev_range], check=False)
    if log_r.returncode != 0:
        return {"ok": False, "reason": f"git_log_unpushed_failed:{base_ref}"}
    for line in log_r.stdout.splitlines():
        rel = line.strip()
        if not rel:
            continue
        pat = _matches_secret_pattern(rel, extra_secret_patterns, allow_safe_template=True)
        if pat:
            return {"ok": False, "reason": f"unpushed_secret_path:{rel} ({pat})"}

    # Check paths AND sizes of all new blob objects in base_ref..HEAD (catches merge-only & renamed blobs too).
    objs_r = _git(root, ["rev-list", "--objects", "--filter=object:type=blob", rev_range], check=False)
    if objs_r.returncode != 0:
        return {"ok": False, "reason": f"git_rev_list_failed:{base_ref}"}
    blob_lines = [ln.strip() for ln in objs_r.stdout.splitlines() if ln.strip()]
    if not blob_lines:
        return {"ok": True, "reason": "ok", "unpushed_blob_bytes": 0}
    for ln in blob_lines:
        parts = ln.split(" ", 1)
        if len(parts) == 2 and parts[1].strip():
            obj_path = parts[1].strip()
            pat = _matches_secret_pattern(obj_path, extra_secret_patterns, allow_safe_template=True)
            if pat:
                return {"ok": False, "reason": f"unpushed_secret_object:{obj_path} ({pat})"}
    shas = "\n".join(ln.split(" ", 1)[0] for ln in blob_lines) + "\n"
    size_r = _git(root, ["cat-file", "--batch-check=%(objecttype) %(objectsize) %(objectname)"], input_data=shas, check=False)
    if size_r.returncode != 0:
        return {"ok": False, "reason": "git_cat_file_batch_failed"}
    total = 0
    for ln in size_r.stdout.splitlines():
        parts = ln.split()
        if len(parts) >= 3 and parts[0] == "blob":
            sz = int(parts[1])
            if sz > max_file_bytes:
                return {"ok": False, "reason": f"unpushed_blob_too_large:{parts[2]} ({sz} > {max_file_bytes})"}
            total += sz
            if total > max_total_bytes:
                return {"ok": False, "reason": f"unpushed_bundle_too_large:({total} > {max_total_bytes})"}
    return {"ok": True, "reason": "ok", "unpushed_blob_bytes": total}


def build_untracked_tar_bytes(
    repo_dir: Path,
    rel_paths: list[str],
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> bytes:
    """Pack filtered regular untracked files into a deterministic tar with mode 0700/0600 only."""
    root = repo_dir.resolve()
    buf = io.BytesIO()
    total_bytes = 0
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel in sorted(rel_paths):
            if not isinstance(rel, str) or not rel or "\x00" in rel:
                raise FleetExecError("UNSAFE_FILE", f"invalid untracked path {rel!r}", EX_SECURITY)
            rel_parts = Path(rel).parts
            if os.path.isabs(rel) or ".." in rel_parts or any(p.lower() == ".git" for p in rel_parts):
                raise FleetExecError("UNSAFE_FILE", f"unsafe untracked path {rel!r}", EX_SECURITY)
            cur = root
            for comp in rel_parts[:-1]:
                cur = cur / comp
                try:
                    cst = os.lstat(cur)
                except OSError as exc:
                    raise FleetExecError("UNSAFE_FILE", f"cannot stat parent for {rel!r}: {_sanitize_error_text(exc)}", EX_SECURITY) from exc
                if stat.S_ISLNK(cst.st_mode) or not stat.S_ISDIR(cst.st_mode):
                    raise FleetExecError("UNSAFE_FILE", f"unsafe parent directory for {rel!r}", EX_SECURITY)
            full = root / rel
            remaining = max_total_bytes - total_bytes
            if remaining < 0:
                raise FleetExecError("FILE_TOO_LARGE", f"untracked payload exceeds {max_total_bytes} bytes", EX_SECURITY)
            cap = min(max_file_bytes, remaining)
            data, st = _read_regular_file_with_stat(
                full,
                max_bytes=cap,
                error_code="UNSAFE_FILE",
                too_large_code="FILE_TOO_LARGE",
            )
            total_bytes += len(data)
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(data)
            ti.mode = 0o700 if (st.st_mode & 0o111) else 0o600
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def extract_safe_untracked_tar(
    shadow_dir: Path,
    tar_bytes: bytes,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> list[str]:
    """Extract only safe regular files (0700/0600) strictly inside shadow_dir, never overwriting .git/."""
    root = shadow_dir.resolve()
    extracted: list[str] = []
    total_bytes = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
            for member in tf:
                name = member.name
                while name.startswith("./"):
                    name = name[2:]
                rel_parts = Path(name).parts
                if (
                    not name
                    or "\x00" in name
                    or name.startswith("/")
                    or ".." in rel_parts
                    or any(p.lower() == ".git" for p in rel_parts)
                ):
                    raise FleetExecError("UNSAFE_TAR", f"unsafe tar entry {member.name!r}", EX_SECURITY)
                if not member.isreg():
                    raise FleetExecError("UNSAFE_TAR", f"refusing non-regular tar entry {member.name!r}", EX_SECURITY)
                if member.size < 0 or member.size > max_file_bytes:
                    raise FleetExecError(
                        "TAR_TOO_LARGE",
                        f"tar entry {name!r} exceeds {max_file_bytes} bytes",
                        EX_SECURITY,
                    )
                if total_bytes + member.size > max_total_bytes:
                    raise FleetExecError(
                        "TAR_TOO_LARGE",
                        f"tar payload exceeds {max_total_bytes} bytes",
                        EX_SECURITY,
                    )
                pat = _matches_secret_pattern(name, allow_safe_template=True)
                if pat:
                    raise FleetExecError("SECRET_TAR", f"secret pattern {pat} matched tar entry {name!r}", EX_SECURITY)
                # Refuse any intermediate symlink or non-directory parent component.
                cur = root
                for comp in rel_parts[:-1]:
                    cur = cur / comp
                    try:
                        cst = os.lstat(cur)
                    except FileNotFoundError:
                        break
                    except OSError as exc:
                        raise FleetExecError(
                            "UNSAFE_TAR",
                            f"cannot stat tar parent {name!r}: {_sanitize_error_text(exc)}",
                            EX_SECURITY,
                        ) from exc
                    if stat.S_ISLNK(cst.st_mode):
                        raise FleetExecError("UNSAFE_TAR", f"tar parent is symlink: {name!r}", EX_SECURITY)
                    if not stat.S_ISDIR(cst.st_mode):
                        raise FleetExecError("UNSAFE_TAR", f"tar parent is not a directory: {name!r}", EX_SECURITY)
                raw_dest = root / name
                try:
                    rst = os.lstat(raw_dest)
                except FileNotFoundError:
                    rst = None
                except OSError as exc:
                    raise FleetExecError(
                        "UNSAFE_TAR",
                        f"cannot stat tar destination {name!r}: {_sanitize_error_text(exc)}",
                        EX_SECURITY,
                    ) from exc
                if rst is not None:
                    if stat.S_ISLNK(rst.st_mode):
                        raise FleetExecError("UNSAFE_TAR", f"tar destination is symlink: {name!r}", EX_SECURITY)
                    if not stat.S_ISREG(rst.st_mode):
                        raise FleetExecError("UNSAFE_TAR", f"tar destination is not a regular file: {name!r}", EX_SECURITY)
                dest = raw_dest.resolve()
                if not _is_within_root(root, dest) or any(p.lower() == ".git" for p in dest.relative_to(root).parts):
                    raise FleetExecError("UNSAFE_TAR", f"tar escape {name!r}", EX_SECURITY)
                fobj = tf.extractfile(member)
                if fobj is None:
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                try:
                    parent_fd = os.open(dest.parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
                except OSError as exc:
                    raise FleetExecError(
                        "UNSAFE_TAR",
                        f"cannot open tar target directory {name!r}: {_sanitize_error_text(exc)}",
                        EX_SECURITY,
                    ) from exc
                tmp_name: str | None = None
                mode = 0o700 if (member.mode & 0o111) else 0o600
                member_bytes = 0
                try:
                    tmp_fd, tmp_full = tempfile.mkstemp(prefix=".ade-untracked-", suffix=".tmp", dir=dest.parent)
                    tmp_name = os.path.basename(tmp_full)
                    try:
                        os.fchmod(tmp_fd, mode)
                        while True:
                            budget = min(max_file_bytes - member_bytes, max_total_bytes - total_bytes)
                            chunk = fobj.read(min(65536, budget + 1))
                            if not chunk:
                                break
                            member_bytes += len(chunk)
                            total_bytes += len(chunk)
                            if member_bytes > max_file_bytes:
                                raise FleetExecError(
                                    "TAR_TOO_LARGE",
                                    f"tar entry {name!r} exceeds {max_file_bytes} bytes",
                                    EX_SECURITY,
                                )
                            if total_bytes > max_total_bytes:
                                raise FleetExecError(
                                    "TAR_TOO_LARGE",
                                    f"tar payload exceeds {max_total_bytes} bytes",
                                    EX_SECURITY,
                                )
                            view = memoryview(chunk)
                            written = 0
                            while written < len(view):
                                written += os.write(tmp_fd, view[written:])
                        os.fsync(tmp_fd)
                    finally:
                        try:
                            os.close(tmp_fd)
                        except OSError:
                            pass
                    os.replace(tmp_name, dest.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                    tmp_name = None
                    try:
                        os.fsync(parent_fd)
                    except OSError:
                        pass
                except BaseException as exc:
                    if tmp_name is not None:
                        try:
                            os.unlink(tmp_name, dir_fd=parent_fd)
                        except OSError:
                            pass
                    if isinstance(exc, OSError):
                        raise FleetExecError(
                            "UNSAFE_TAR",
                            f"failed extracting tar entry {name!r}: {_sanitize_error_text(exc)}",
                            EX_SECURITY,
                        ) from exc
                    raise
                finally:
                    try:
                        os.close(parent_fd)
                    except OSError:
                        pass
                extracted.append(name)
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise FleetExecError("UNSAFE_TAR", f"invalid tar archive: {_sanitize_error_text(exc)}", EX_SECURITY) from exc
    return extracted


def shadow_base_dir() -> Path:
    env_dir = os.environ.get("ADE_FLEET_BUILD_CACHE")
    if env_dir:
        return _expand_user_path(env_dir, label="ADE_FLEET_BUILD_CACHE").resolve()
    return (_safe_home() / ".cache" / "ade-fleet-builds").resolve()


def resolve_shadow_dir(origin_host: str, repo_slug: str, wt_hash: str) -> Path:
    if not (SAFE_SLUG_RE.match(origin_host) and SAFE_SLUG_RE.match(repo_slug) and re.fullmatch(r"[0-9a-f]{8,32}", wt_hash)):
        raise FleetExecError("INVALID_SHADOW", "invalid origin_host, repo_slug, or wt_hash", 2)
    base = shadow_base_dir()
    base.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(base, 0o700)
    except OSError:
        pass
    target = (base / origin_host / f"{repo_slug}-{wt_hash}").resolve()
    if not _is_within_root(base, target):
        raise FleetExecError("INVALID_SHADOW", "shadow path escapes cache root", EX_SECURITY)
    return target


TRUSTED_REMOTE_OWNERS = ("djbclark", "frdminc")


def is_safe_remote_url(url: str) -> bool:
    """Reject option-shaped, file://, ext::, or local-path URLs."""
    u = (url or "").strip()
    if not u or u.startswith("-"):
        return False
    return u.startswith(("https://", "git@", "ssh://"))


def is_trusted_remote_url(url: str) -> bool:
    """True when URL belongs to djbclark, frdminc, or forgejo.mit.edu/djbclark (HTTPS or SSH)."""
    u = (url or "").strip()
    if not u or u.startswith("-"):
        return False
    m_gh = re.match(
        r"^(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$",
        u,
    )
    if m_gh:
        return m_gh.group(1).lower() in TRUSTED_REMOTE_OWNERS
    m_fg = re.match(
        r"^(?:https://forgejo\.mit\.edu/|git@forgejo\.mit\.edu:|ssh://git@forgejo\.mit\.edu/)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$",
        u,
    )
    if m_fg:
        return m_fg.group(1).lower() == "djbclark"
    return False


def _validate_origin_url(origin_url: str, *, allow_any_origin: bool = False) -> None:
    u = (origin_url or "").strip()
    if not u or u.startswith("-"):
        raise FleetExecError("UNSAFE_ORIGIN", f"option-shaped or empty origin_url refused: {origin_url!r}", EX_SECURITY)
    if allow_any_origin:
        return
    if not is_safe_remote_url(u):
        raise FleetExecError("UNSAFE_ORIGIN", f"unsafe origin_url refused: {origin_url!r}", EX_SECURITY)
    if not is_trusted_remote_url(u):
        raise FleetExecError(
            "UNTRUSTED_ORIGIN",
            f"untrusted origin_url refused: {origin_url!r} (must belong to djbclark, frdminc, or forgejo.mit.edu/djbclark)",
            EX_SECURITY,
        )


def _validate_shadow_symlink_target(root: Path, rel: str, raw_target: str, *, resolve_disk: bool = True) -> None:
    """Validate a single symlink's target stays strictly inside shadow root and avoids .git/secret paths."""
    if "\x00" in raw_target:
        raise FleetExecError("UNSAFE_SYMLINK", f"NUL byte in symlink target {rel!r}", EX_SECURITY)
    if os.path.isabs(raw_target):
        raise FleetExecError("UNSAFE_SYMLINK", f"absolute symlink refused in shadow: {rel!r} -> {raw_target!r}", EX_SECURITY)
    p = root / rel
    lex = Path(os.path.normpath(str(p.parent / raw_target)))
    if not _is_within_root(root, lex):
        raise FleetExecError("UNSAFE_SYMLINK", f"escaping symlink refused in shadow: {rel!r} -> {raw_target!r}", EX_SECURITY)
    lex_parts = lex.relative_to(root).parts
    if any(part.lower() == ".git" for part in lex_parts):
        raise FleetExecError("UNSAFE_SYMLINK", f"symlink into .git refused in shadow: {rel!r} -> {raw_target!r}", EX_SECURITY)
    pat_lex = _matches_secret_pattern(str(Path(*lex_parts)), allow_safe_template=True) if lex_parts else None
    if pat_lex:
        raise FleetExecError("UNSAFE_SYMLINK", f"symlink to secret pattern {pat_lex} refused: {rel!r}", EX_SECURITY)
    target_to_resolve = p if resolve_disk else lex
    try:
        resolved = target_to_resolve.resolve(strict=False)
    except OSError as exc:
        raise FleetExecError("UNSAFE_SYMLINK", f"unresolvable symlink {rel!r}: {exc}", EX_SECURITY) from exc
    if not _is_within_root(root, resolved):
        raise FleetExecError("UNSAFE_SYMLINK", f"realpath-escaping symlink refused in shadow: {rel!r} -> {raw_target!r}", EX_SECURITY)
    rel_target_parts = resolved.relative_to(root).parts
    if any(part.lower() == ".git" for part in rel_target_parts):
        raise FleetExecError("UNSAFE_SYMLINK", f"symlink into .git refused in shadow: {rel!r} -> {raw_target!r}", EX_SECURITY)
    pat = _matches_secret_pattern(str(Path(*rel_target_parts)), allow_safe_template=True) if rel_target_parts else None
    if pat:
        raise FleetExecError("UNSAFE_SYMLINK", f"symlink to secret pattern {pat} refused: {rel!r}", EX_SECURITY)


def _screen_patch_paths(shadow_dir: Path, patch_bytes: bytes, *, label: str) -> None:
    """Refuse patches that touch .git, preserved env dirs (.venv/node_modules/target/.gradle), or traversal paths before git apply."""
    r = _git(shadow_dir, ["apply", "--numstat", "-z"], check=False, text=False, input_data=patch_bytes)
    if r.returncode != 0:
        raise FleetExecError(
            f"APPLY_{label.upper()}_FAILED",
            f"{label} patch inspection failed: {r.stderr.decode(errors='replace')[:200]}",
            1,
        )
    tokens = r.stdout.split(b"\x00")
    touched: list[str] = []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        idx += 1
        if not tok:
            continue
        parts_tab = tok.split(b"\t", 2)
        if len(parts_tab) < 3:
            continue
        path_bytes = parts_tab[2]
        if path_bytes == b"":
            # Rename/copy in `-z` numstat: two following NUL-terminated paths (old, new).
            for _ in range(2):
                if idx < len(tokens):
                    if tokens[idx]:
                        touched.append(tokens[idx].decode("utf-8", errors="surrogateescape"))
                    idx += 1
        else:
            touched.append(path_bytes.decode("utf-8", errors="surrogateescape"))

    blocked_dirs = set(PRESERVED_ENV_DIRS)
    for rel in touched:
        if rel.startswith("/") or rel.startswith("\\"):
            raise FleetExecError("UNSAFE_PATCH_PATH", f"{label} patch touches absolute path {rel!r}", EX_SECURITY)
        p_parts = Path(rel).parts
        if ".." in p_parts:
            raise FleetExecError("UNSAFE_PATCH_PATH", f"{label} patch touches traversal path {rel!r}", EX_SECURITY)
        for part in p_parts:
            if part.lower() == ".git" or part in blocked_dirs:
                raise FleetExecError(
                    "UNSAFE_PATCH_PATH",
                    f"{label} patch touches protected directory {part!r} via {rel!r}",
                    EX_SECURITY,
                )


def _screen_shadow_symlinks(shadow_dir: Path) -> None:
    """Screen all mode-120000 index blob targets (independently of working tree) and all working-tree symlinks."""
    root = shadow_dir.resolve()

    # 1. Mode 120000 symlinks in the git index (NUL-delimited; validate each index blob target independently
    # so an unstaged edit cannot shadow an unsafe staged symlink target).
    st_r = _git(shadow_dir, ["ls-files", "--stage", "-z"], check=False, text=False)
    if st_r.returncode != 0:
        raise FleetExecError("UNSAFE_SYMLINK", "failed to inspect git index symlinks", EX_SECURITY)
    for rec in st_r.stdout.split(b"\x00"):
        if not rec.startswith(b"120000 "):
            continue
        tab = rec.find(b"\t")
        if tab <= 0:
            continue
        meta = rec[:tab].decode("ascii", errors="replace").split()
        rel = rec[tab + 1 :].decode("utf-8", errors="surrogateescape")
        if len(meta) < 2 or not rel:
            continue
        blob_sha = meta[1]
        blob_r = _git(shadow_dir, ["cat-file", "blob", blob_sha], check=False, text=False)
        if blob_r.returncode != 0:
            raise FleetExecError("UNSAFE_SYMLINK", f"unreadable index symlink blob for {rel!r}", EX_SECURITY)
        raw_idx_target = blob_r.stdout.decode("utf-8", errors="surrogateescape")
        _validate_shadow_symlink_target(root, rel, raw_idx_target, resolve_disk=False)

    # 2. Working-tree symlinks (catches unstaged patch symlinks), checking symlinks BEFORE pruning .git / preserved env dirs.
    candidates: set[str] = set()
    skip_dirs = {".git", *PRESERVED_ENV_DIRS}
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root)
        kept: list[str] = []
        for d in dirnames:
            p = Path(dirpath) / d
            if p.is_symlink():
                candidates.add(str(rel_dir / d) if str(rel_dir) != "." else d)
                continue
            if d in skip_dirs:
                continue
            kept.append(d)
        dirnames[:] = kept
        for f in filenames:
            p = Path(dirpath) / f
            if p.is_symlink():
                candidates.add(str(rel_dir / f) if str(rel_dir) != "." else f)

    for rel in sorted(candidates):
        p = root / rel
        if not p.is_symlink():
            continue
        try:
            raw_target = os.readlink(p)
        except OSError as exc:
            raise FleetExecError("UNSAFE_SYMLINK", f"unreadable symlink {rel!r}: {exc}", EX_SECURITY) from exc
        _validate_shadow_symlink_target(root, rel, raw_target, resolve_disk=True)


def _unlink_shadow_manifest_entry(shadow_fd: int, rel: Any) -> None:
    """Safely unlink a single regular file listed in ade-synced-untracked.json via dir_fd traversal."""
    if not isinstance(rel, str) or not rel or _has_unsafe_path_chars(rel):
        return
    if rel.startswith(("/", "\\")) or rel.endswith(("/", "\\")) or os.path.isabs(rel):
        return
    raw_parts = Path(rel).parts
    if not raw_parts or any(p in ("", ".", "..") or p.lower() == ".git" for p in raw_parts):
        return
    if any(p == ".." or p.lower() == ".git" for p in rel.replace("\\", "/").split("/")):
        return
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    cur_fd = shadow_fd
    owns_cur_fd = False
    try:
        for comp in raw_parts[:-1]:
            try:
                cst = os.lstat(comp, dir_fd=cur_fd)
            except OSError:
                return
            if not stat.S_ISDIR(cst.st_mode):
                return
            try:
                nxt_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            except OSError:
                return
            try:
                nst = os.fstat(nxt_fd)
            except OSError:
                try:
                    os.close(nxt_fd)
                except OSError:
                    pass
                return
            if not stat.S_ISDIR(nst.st_mode) or (nst.st_dev, nst.st_ino) != (cst.st_dev, cst.st_ino):
                try:
                    os.close(nxt_fd)
                except OSError:
                    pass
                return
            if owns_cur_fd:
                try:
                    os.close(cur_fd)
                except OSError:
                    pass
            cur_fd = nxt_fd
            owns_cur_fd = True
        leaf = raw_parts[-1]
        try:
            lst = os.lstat(leaf, dir_fd=cur_fd)
        except OSError:
            return
        if not stat.S_ISREG(lst.st_mode):
            return
        try:
            os.unlink(leaf, dir_fd=cur_fd)
        except OSError:
            return
    finally:
        if owns_cur_fd:
            try:
                os.close(cur_fd)
            except OSError:
                pass


def sync_shadow_worktree(
    shadow_dir: Path,
    *,
    head_sha: str,
    origin_url: str | None = None,
    bundle_bytes: bytes | None = None,
    staged_patch: bytes | None = None,
    unstaged_patch: bytes | None = None,
    untracked_tar: bytes | None = None,
    allow_any_origin: bool = False,
) -> None:
    """Prepare shadow_dir at exact head_sha + staged index + unstaged diff + filtered untracked files."""
    if not SHA_RE.match(head_sha):
        raise FleetExecError("INVALID_SHA", f"invalid head_sha {head_sha!r}", 2)
    if origin_url:
        _validate_origin_url(origin_url, allow_any_origin=allow_any_origin)
    shadow_dir.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(shadow_dir.parent, 0o700)
    except OSError:
        pass

    if not (shadow_dir / ".git").exists():
        if origin_url:
            shadow_str = str(shadow_dir)
            if "\x00" in origin_url or "\x00" in shadow_str:
                raise FleetExecError("UNSAFE_ORIGIN", "origin_url or shadow path contains NUL byte", EX_SECURITY)
            clone_timeout = _validate_timeout(180.0, name="timeout")
            try:
                clone_r = subprocess.run(
                    ["git", "clone", "--no-checkout", "--", origin_url, shadow_str],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=clone_timeout,
                    check=False,
                )
            except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as exc:
                raise FleetExecError("CLONE_FAILED", f"git clone failed: {_sanitize_error_text(exc)}", 1) from exc
            if type(clone_r.returncode) is not int:
                raise FleetExecError("CLONE_FAILED", "git clone returned non-integer exit status", 1)
            if clone_r.returncode != 0:
                raise FleetExecError("CLONE_FAILED", f"git clone failed: {_sanitize_error_text(clone_r.stderr)}", 1)
        else:
            shadow_dir.mkdir(parents=True, exist_ok=True)
            _git(shadow_dir, ["init", "-q"])

    # Ensure target HEAD exists (fetch from origin if needed, then unbundle any unpushed commits).
    have_head = _git(shadow_dir, ["cat-file", "-e", f"{head_sha}^{{commit}}"], check=False).returncode == 0
    if not have_head and origin_url:
        _git(shadow_dir, ["fetch", "--quiet", "origin"], check=False, timeout=90)
        have_head = _git(shadow_dir, ["cat-file", "-e", f"{head_sha}^{{commit}}"], check=False).returncode == 0
    if not have_head and bundle_bytes:
        bundle_file = shadow_dir / ".git" / "ade-incoming.bundle"
        try:
            git_dir_fd = os.open(bundle_file.parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        except OSError as exc:
            raise FleetExecError(
                "UNSAFE_BUNDLE",
                f"cannot open .git directory for bundle: {_sanitize_error_text(exc)}",
                EX_SECURITY,
            ) from exc
        wrote_bundle = False
        try:
            try:
                bst = os.lstat(bundle_file.name, dir_fd=git_dir_fd)
            except FileNotFoundError:
                bst = None
            except OSError as exc:
                raise FleetExecError(
                    "UNSAFE_BUNDLE",
                    f"cannot stat incoming bundle path: {_sanitize_error_text(exc)}",
                    EX_SECURITY,
                ) from exc
            if bst is not None and not stat.S_ISREG(bst.st_mode):
                raise FleetExecError(
                    "UNSAFE_BUNDLE",
                    "refusing non-regular incoming bundle target",
                    EX_SECURITY,
                )
            _atomic_write_bytes_dirfd(bundle_file, bundle_bytes, mode=0o600, error_code="UNSAFE_BUNDLE")
            wrote_bundle = True
            unb = _git(shadow_dir, ["fetch", "--quiet", str(bundle_file), "HEAD"], check=False, timeout=60)
            if unb.returncode != 0:
                raise FleetExecError(
                    "BUNDLE_FAILED",
                    f"git bundle fetch failed: {_sanitize_error_text(unb.stderr)}",
                    1,
                )
        finally:
            if wrote_bundle:
                try:
                    bst_rm = os.lstat(bundle_file.name, dir_fd=git_dir_fd)
                    if stat.S_ISREG(bst_rm.st_mode):
                        os.unlink(bundle_file.name, dir_fd=git_dir_fd)
                except OSError:
                    pass
            try:
                os.close(git_dir_fd)
            except OSError:
                pass
        have_head = _git(shadow_dir, ["cat-file", "-e", f"{head_sha}^{{commit}}"], check=False).returncode == 0
    if not have_head:
        raise FleetExecError("MISSING_COMMIT", f"commit {head_sha} unavailable in shadow repo", 1)

    # Remove previously synced untracked files before checkout/clean while preserving per-shadow envs!
    manifest_file = shadow_dir / ".git" / "ade-synced-untracked.json"
    try:
        mst = os.lstat(manifest_file)
    except FileNotFoundError:
        mst = None
    except OSError as exc:
        raise FleetExecError("UNSAFE_MANIFEST", f"cannot stat sync manifest: {_sanitize_error_text(exc)}", EX_SECURITY) from exc
    if mst is not None:
        raw_manifest = _read_regular_file_bytes(
            manifest_file,
            max_bytes=MAX_MANIFEST_BYTES,
            error_code="UNSAFE_MANIFEST",
            too_large_code="MANIFEST_TOO_LARGE",
        )
        try:
            prev_files = _loads_strict_json(raw_manifest, max_bytes=MAX_MANIFEST_BYTES)
        except ValueError:
            prev_files = None
        if isinstance(prev_files, list):
            shadow_root = shadow_dir.resolve()
            try:
                shadow_fd = os.open(shadow_root, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
            except OSError as exc:
                raise FleetExecError(
                    "UNSAFE_MANIFEST",
                    f"cannot open shadow root for manifest cleanup: {_sanitize_error_text(exc)}",
                    EX_SECURITY,
                ) from exc
            try:
                for rel in prev_files:
                    _unlink_shadow_manifest_entry(shadow_fd, rel)
            finally:
                try:
                    os.close(shadow_fd)
                except OSError:
                    pass

    _git(shadow_dir, ["reset", "--hard", "--quiet", head_sha])
    clean_args = ["clean", "-fd", "-q"]
    for keep in PRESERVED_ENV_DIRS:
        clean_args.extend(["-e", keep])
    _git(shadow_dir, clean_args)

    # Apply staged patch to index + working tree, then unstaged patch to working tree (preserves .git/index!).
    if staged_patch:
        _screen_patch_paths(shadow_dir, staged_patch, label="staged")
        ap1 = _git(shadow_dir, ["apply", "--index", "--binary", "--whitespace=nowarn"], check=False, text=False, input_data=staged_patch)
        if ap1.returncode != 0:
            raise FleetExecError(
                "APPLY_STAGED_FAILED",
                f"staged git apply failed: {_sanitize_error_text(ap1.stderr.decode('utf-8', errors='replace'))}",
                1,
            )
    if unstaged_patch:
        _screen_patch_paths(shadow_dir, unstaged_patch, label="unstaged")
        ap2 = _git(shadow_dir, ["apply", "--binary", "--whitespace=nowarn"], check=False, text=False, input_data=unstaged_patch)
        if ap2.returncode != 0:
            raise FleetExecError(
                "APPLY_UNSTAGED_FAILED",
                f"unstaged git apply failed: {_sanitize_error_text(ap2.stderr.decode('utf-8', errors='replace'))}",
                1,
            )

    # Post-apply target-side symlink-escape screening (closes HIGH-1: crafted bundle/patch cannot plant escaping symlinks).
    try:
        _screen_shadow_symlinks(shadow_dir)
    except FleetExecError:
        _git(shadow_dir, ["reset", "--hard", "--quiet", head_sha], check=False)
        _git(shadow_dir, clean_args, check=False)
        for keep in PRESERVED_ENV_DIRS:
            kp = shadow_dir / keep
            if kp.is_symlink():
                kp.unlink(missing_ok=True)
        raise

    extracted: list[str] = []
    if untracked_tar:
        extracted = extract_safe_untracked_tar(shadow_dir, untracked_tar)
    manifest_bytes = json.dumps(extracted, allow_nan=False).encode("utf-8")
    _atomic_write_bytes_dirfd(manifest_file, manifest_bytes, mode=0o600, error_code="UNSAFE_MANIFEST")


def build_exec_env(
    shadow_dir: Path,
    caller_env: dict[str, str] | None,
    *,
    exec_path: str | None = None,
) -> dict[str, str]:
    """Construct clean target execution environment with deterministic PATH, global caches, and BG_FLEET_OFFLOAD=0."""
    home_path = _safe_home()
    home = str(home_path)
    env: dict[str, str] = {
        "HOME": home,
        "USER": os.environ.get("USER") or "",
        "LANG": "en_US.UTF-8",
        "LC_CTYPE": "en_US.UTF-8",
        "TERM": "dumb",
        "BG_FLEET_OFFLOAD": "0",
        "ADE_FLEET_NO_RECURSION": "1",
        "UV_CACHE_DIR": os.environ.get("UV_CACHE_DIR") or str(home_path / ".cache" / "uv"),
        "CARGO_HOME": os.environ.get("CARGO_HOME") or str(home_path / ".cargo"),
    }
    if exec_path:
        path_val = exec_path
    elif platform.system().lower() == "darwin":
        path_val = f"/opt/homebrew/bin:{home}/.local/bin:{home}/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
    else:
        path_val = f"{home}/.local/bin:/etc/profiles/per-user/{os.environ.get('USER', 'djbclark')}/bin:{home}/.nix-profile/bin:/run/current-system/sw/bin:/usr/bin:/bin"
    venv_dir = shadow_dir / ".venv"
    venv_bin = venv_dir / "bin"
    if (
        not venv_dir.is_symlink()
        and not venv_bin.is_symlink()
        and venv_bin.is_dir()
        and _is_within_root(shadow_dir.resolve(), venv_bin.resolve())
    ):
        path_val = f"{venv_bin}:{path_val}"
    env["PATH"] = path_val

    for k, v in (caller_env or {}).items():
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        if k in ALLOWED_CALLER_ENV and not SECRET_ENV_KEY_RE.search(k):
            env[k] = v
    return env


def _resolve_host_exec_path() -> str | None:
    env_p = os.environ.get("ADE_FLEET_EXEC_PATH", "").strip()
    if env_p:
        return env_p
    overlay_raw = os.environ.get("ADE_FLEET_OVERLAY")
    if overlay_raw:
        overlay = _expand_user_path(overlay_raw, label="ADE_FLEET_OVERLAY")
    else:
        overlay = _safe_home() / ".config" / "djbclark-ade" / "fleet.toml"
    if tomllib is None:
        return None
    try:
        os.lstat(overlay)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise FleetExecError("UNSAFE_OVERLAY", f"cannot stat overlay file: {_sanitize_error_text(exc)}", EX_SECURITY) from exc
    raw_overlay = _read_regular_file_bytes(
        overlay,
        max_bytes=MAX_OVERLAY_BYTES,
        error_code="UNSAFE_OVERLAY",
        too_large_code="OVERLAY_TOO_LARGE",
    )
    try:
        data = tomllib.loads(raw_overlay.decode("utf-8", errors="strict"))
        host_name = os.environ.get("LW_HOST_NAME", "").strip() or platform.node().split(".")[0]
        for row in (data.get("fleet") or {}).get("host") or []:
            if isinstance(row, dict) and row.get("name") == host_name and isinstance(row.get("exec_path"), str):
                return row["exec_path"]
    except (OSError, ValueError, RecursionError):
        return None
    return None


def _kill_pgid(pgid: int, grace_s: float = KILL_GRACE_S) -> None:
    try:
        os.killpg(pgid, signal.SIGTERM)
    except OSError:
        return
    deadline = time.monotonic() + grace_s
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except OSError:
            return
        time.sleep(0.1)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        pass


def run_leased_command(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    heartbeat_stream: io.TextIOBase,
    lease_timeout_s: float = DEFAULT_LEASE_TIMEOUT_S,
    use_bgrun: bool = True,
    bgrun_bin: str | None = None,
    use_caffeinate: bool = False,
) -> int:
    """Run argv in its own process group; kill PGID on heartbeat EOF or lease_timeout_s expiry."""
    if not argv or not all(isinstance(x, str) and x and "\x00" not in x for x in argv):
        raise FleetExecError("INVALID_ARGV", "argv must be a non-empty list of strings without NUL bytes", 2)
    cwd_str = str(cwd)
    if not cwd_str or "\x00" in cwd_str:
        raise FleetExecError("BAD_CWD", "cwd must be non-empty without NUL bytes", 2)
    lease_s = _validate_timeout(lease_timeout_s, name="lease_timeout_s", error_code="INVALID_LEASE_TIMEOUT")
    if bgrun_bin is not None and (not isinstance(bgrun_bin, str) or "\x00" in bgrun_bin):
        raise FleetExecError("INVALID_ARGV", "bgrun_bin must be a string without NUL bytes", 2)

    cmd = list(argv)
    if use_bgrun:
        bg = bgrun_bin or str(_safe_home() / ".local" / "bin" / "bgrun")
        if os.path.isfile(bg) and os.access(bg, os.X_OK):
            cmd = [bg, *cmd]
    if use_caffeinate and platform.system().lower() == "darwin" and shutil.which("caffeinate"):
        cmd = ["caffeinate", "-i", "--", *cmd]

    try:
        proc = subprocess.Popen(
            cmd,
            cwd=cwd_str,
            env=env,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as exc:
        raise FleetExecError("EXEC_FAILED", f"failed to launch command: {_sanitize_error_text(exc)}", 1) from exc
    pgid = proc.pid
    stop_evt = threading.Event()
    last_ping = [time.monotonic()]
    eof_seen = [False]
    killed_reason: list[str] = []

    def _reader() -> None:
        while not stop_evt.is_set():
            try:
                line = heartbeat_stream.readline()
            except OSError:
                eof_seen[0] = True
                return
            if not line:
                eof_seen[0] = True
                return
            last_ping[0] = time.monotonic()

    t_read = threading.Thread(target=_reader, daemon=True)
    t_read.start()

    try:
        while True:
            rc = proc.poll()
            if rc is not None:
                if type(rc) is not int:
                    raise FleetExecError("EXEC_FAILED", "command returned non-integer exit status", 1)
                return rc
            if eof_seen[0]:
                killed_reason.append("stdin_eof")
                _kill_pgid(pgid)
                try:
                    proc.wait(timeout=KILL_GRACE_S + 2)
                except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
                    pass
                return 143
            if (time.monotonic() - last_ping[0]) > lease_s:
                killed_reason.append("lease_timeout")
                _kill_pgid(pgid)
                try:
                    proc.wait(timeout=KILL_GRACE_S + 2)
                except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
                    pass
                return 124
            time.sleep(0.1)
    finally:
        stop_evt.set()
        if killed_reason:
            print(f"ade-fleet-exec: terminated remote build PGID {pgid} ({killed_reason[0]})", file=sys.stderr, flush=True)


def handle_exec_stream(stdin: io.TextIOBase, *, shadow_lock_fd: int | None = None) -> int:
    """NDJSON entrypoint: Line 1 = JSON launch request, subsequent lines = 15 s lease heartbeats.

    When `shadow_lock_fd` is passed by the NATS RPC dispatcher (`--shadow-lock-fd <N>`), the caller already
    holds the non-blocking exclusive shadow `flock` across object download + sync + execution so this helper
    verifies and reuses that FD instead of re-acquiring the lock and self-conflicting (`shadow_busy`).
    """
    try:
        first_line = stdin.readline(MAX_REQUEST_JSON_BYTES + 1)
    except (OSError, ValueError) as exc:
        print(f"ade-fleet-exec: failed to read request: {_sanitize_error_text(exc)}", file=sys.stderr)
        return 2
    if not first_line:
        print("ade-fleet-exec: empty request on stdin", file=sys.stderr)
        return 2
    if len(first_line) > MAX_REQUEST_JSON_BYTES:
        print("ade-fleet-exec: malformed JSON request: request exceeds size limit", file=sys.stderr)
        return 2
    try:
        req = _loads_strict_json(first_line, max_bytes=MAX_REQUEST_JSON_BYTES)
    except ValueError as exc:
        print(f"ade-fleet-exec: malformed JSON request: {_sanitize_error_text(exc)}", file=sys.stderr)
        return 2
    if not isinstance(req, dict):
        print("ade-fleet-exec: request must be a JSON object", file=sys.stderr)
        return 2

    try:
        origin_host = str(req["caller_host"])
        repo_slug = str(req["repo_slug"])
        wt_hash = str(req["wt_hash"])
        head_sha = str(req["head_sha"])
        argv = req["argv"]
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and "\x00" not in a for a in argv):
            raise FleetExecError("INVALID_ARGV", "argv must be a non-empty string list without NUL bytes", 2)
    except KeyError as exc:
        print(f"ade-fleet-exec: missing required field {exc}", file=sys.stderr)
        return 2
    except FleetExecError as exc:
        print(f"ade-fleet-exec: {exc}", file=sys.stderr)
        return exc.exit_code

    rel_subdir = str(req.get("rel_subdir") or ".")
    if "\x00" in rel_subdir or os.path.isabs(rel_subdir) or ".." in Path(rel_subdir).parts:
        print(f"ade-fleet-exec: unsafe rel_subdir {rel_subdir!r}", file=sys.stderr)
        return EX_SECURITY

    raw_lease = req["lease_timeout_s"] if "lease_timeout_s" in req else DEFAULT_LEASE_TIMEOUT_S
    try:
        lease_s = _validate_timeout(raw_lease, name="lease_timeout_s", error_code="INVALID_LEASE_TIMEOUT")
    except FleetExecError as exc:
        print(f"ade-fleet-exec: {exc}", file=sys.stderr)
        return exc.exit_code
    lease_s = max(2.0, min(300.0, lease_s))

    try:
        shadow_dir = resolve_shadow_dir(origin_host, repo_slug, wt_hash)
    except FleetExecError as exc:
        print(f"ade-fleet-exec: {exc}", file=sys.stderr)
        return exc.exit_code

    lock_path = shadow_dir.parent / f"{shadow_dir.name}.lock"
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"ade-fleet-exec: UNSAFE_LOCK: cannot create lock directory: {_sanitize_error_text(exc)}", file=sys.stderr)
        return EX_SECURITY

    lfd: int | None = None
    locked = False
    if shadow_lock_fd is not None:
        if isinstance(shadow_lock_fd, bool) or not isinstance(shadow_lock_fd, int) or shadow_lock_fd < 3:
            print(f"ade-fleet-exec: unsafe --shadow-lock-fd {shadow_lock_fd}", file=sys.stderr)
            return 2
        try:
            st_fd = os.fstat(shadow_lock_fd)
            st_path = os.lstat(lock_path)
            if not stat.S_ISREG(st_fd.st_mode) or not stat.S_ISREG(st_path.st_mode):
                print("ade-fleet-exec: shadow lock must be a regular file", file=sys.stderr)
                return EX_SECURITY
            if (st_fd.st_dev, st_fd.st_ino) != (st_path.st_dev, st_path.st_ino):
                print("ade-fleet-exec: --shadow-lock-fd does not match shadow lock file", file=sys.stderr)
                return EX_SECURITY
        except OSError as exc:
            print(f"ade-fleet-exec: invalid --shadow-lock-fd {shadow_lock_fd}: {_sanitize_error_text(exc)}", file=sys.stderr)
            return EX_SECURITY
    else:
        try:
            dir_fd = os.open(lock_path.parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        except OSError as exc:
            print(f"ade-fleet-exec: UNSAFE_LOCK: cannot open lock directory: {_sanitize_error_text(exc)}", file=sys.stderr)
            return EX_SECURITY
        try:
            lfd = os.open(
                lock_path.name,
                os.O_RDWR | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                0o600,
                dir_fd=dir_fd,
            )
            st_lock = os.fstat(lfd)
            if not stat.S_ISREG(st_lock.st_mode):
                raise FleetExecError("UNSAFE_LOCK", "shadow lock must be a regular file", EX_SECURITY)
            os.fchmod(lfd, 0o600)
        except (OSError, FleetExecError) as exc:
            if lfd is not None:
                try:
                    os.close(lfd)
                except OSError:
                    pass
                lfd = None
            msg = str(exc) if isinstance(exc, FleetExecError) else f"cannot open lock file: {_sanitize_error_text(exc)}"
            print(f"ade-fleet-exec: UNSAFE_LOCK: {msg}", file=sys.stderr)
            return EX_SECURITY
        finally:
            try:
                os.close(dir_fd)
            except OSError:
                pass
    try:
        if lfd is not None:
            try:
                fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except BlockingIOError:
                print(f"ade-fleet-exec: shadow_busy ({shadow_dir.name})", file=sys.stderr)
                return EX_TEMPFAIL
            except OSError as exc:
                raise FleetExecError("UNSAFE_LOCK", f"cannot lock shadow file: {_sanitize_error_text(exc)}", EX_SECURITY) from exc

        def _read_payload_file(path_str: str, key: str) -> bytes:
            if "\x00" in path_str:
                raise FleetExecError("UNSAFE_ARTIFACT_FILE", f"{key} contains NUL byte", EX_SECURITY)
            p = Path(path_str)
            if not p.is_absolute():
                raise FleetExecError("UNSAFE_ARTIFACT_FILE", f"{key} must be an absolute path", EX_SECURITY)
            allowed_parent = shadow_dir.parent.resolve()
            resolved_parent = p.parent.resolve()
            if not _is_within_root(allowed_parent, resolved_parent):
                raise FleetExecError("UNSAFE_ARTIFACT_FILE", f"{key} outside shadow cache root refused", EX_SECURITY)
            return _read_regular_file_bytes(
                p,
                max_bytes=MAX_SYNC_PAYLOAD_BYTES,
                error_code="UNSAFE_ARTIFACT_FILE",
                too_large_code="ARTIFACT_TOO_LARGE",
            )

        def _dec(b64_key: str, file_key: str) -> bytes | None:
            raw_file = req.get(file_key)
            if raw_file:
                if not isinstance(raw_file, str):
                    raise FleetExecError("INVALID_ARTIFACT_FILE", f"{file_key} must be a path string", 2)
                return _read_payload_file(raw_file, file_key)
            raw = req.get(b64_key)
            if not raw:
                return None
            if not isinstance(raw, str):
                raise FleetExecError("INVALID_B64", f"{b64_key} must be base64 string", 2)
            return base64.b64decode(raw.encode("ascii"))

        sync_shadow_worktree(
            shadow_dir,
            head_sha=head_sha,
            origin_url=req.get("origin_url"),
            bundle_bytes=_dec("bundle_b64", "bundle_file"),
            staged_patch=_dec("staged_patch_b64", "staged_patch_file"),
            unstaged_patch=_dec("unstaged_patch_b64", "unstaged_patch_file"),
            untracked_tar=_dec("untracked_tar_b64", "untracked_tar_file"),
        )
        run_cwd = (shadow_dir / rel_subdir).resolve()
        if not _is_within_root(shadow_dir.resolve(), run_cwd) or not run_cwd.is_dir():
            raise FleetExecError("BAD_CWD", f"invalid execution subdir {rel_subdir!r}", 2)

        env = build_exec_env(shadow_dir, req.get("env"), exec_path=_resolve_host_exec_path())
        return run_leased_command(
            argv,
            cwd=run_cwd,
            env=env,
            heartbeat_stream=stdin,
            lease_timeout_s=lease_s,
            use_bgrun=bool(req.get("use_bgrun", True)),
            bgrun_bin=req.get("bgrun_bin"),
            use_caffeinate=bool(req.get("use_caffeinate", platform.system().lower() == "darwin")),
        )
    except FleetExecError as exc:
        print(f"ade-fleet-exec: {exc.code}: {exc}", file=sys.stderr)
        return exc.exit_code
    finally:
        if locked and lfd is not None:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
            except OSError:
                pass
        if lfd is not None:
            try:
                os.close(lfd)
            except OSError:
                pass
