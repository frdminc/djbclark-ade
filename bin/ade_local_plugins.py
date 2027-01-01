"""Observe local Paseo directory plugins and their checkout deploy inputs."""

from __future__ import annotations

import errno
import hashlib
import json
import math
import os
import posixpath
import re
import stat
import subprocess
import sys
import unicodedata
from pathlib import Path

SCHEME = "ade-plugin-deploy-v1"
DIGEST = re.compile(r"[0-9a-f]{64}")
FULL_OID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
RELEASE_NAME = re.compile(r"[0-9a-f]{12}-[0-9a-f]{12}")
# The claim and coordination plugins expose the same checkout shims on PATH.
# Include the entrypoints and the in-repo helpers and hooks they dispatch to.
AGENT_BIN_INPUTS = (
    "libexec/agent-bin", "libexec/git-hooks",
    "bin/ade-git-guard", "bin/ade-paseo-guard", "bin/ade-gh-guard",
    "bin/ade_claims.py", "bin/ade_send_guard.py", "bin/ade_lead_succession.py",
    "bin/ade_gh_cache.py", "bin/ade_lead_of.py", "bin/ade_paseo_client.py", "bin/ade_ws_names.py",
    "bin/ade_permit_guard.py", "bin/ade_temp_steer.py", "bin/ade_venice_guard.py",
    "bin/adversary_marker.py", "bin/claude_identity.py", "bin/paseo_identity.py",
    "lib/ade_diag_redact.py",
    "claude/hooks/archived_send_gate.py", "claude/hooks/adversary_marker_gate.py",
)
COORD_INPUTS = (
    "bin/ade_coord.py", "bin/ade_coord_consumer.py", "bin/ade_coord_resources.py",
    "bin/ade_coord_wake.py", "lib/ade-coord", "lib/ade-sign",
)
INPUTS = {
    "ade-window-name": ("bin/ade_ws_autoname.py", "bin/ade_ws_names.py"),
    "ade-claim": (*AGENT_BIN_INPUTS, *COORD_INPUTS),
    "ade-codex-plan": (),
    "ade-coord": (*AGENT_BIN_INPUTS, *COORD_INPUTS, "bin/ade-coord", "bin/ade_coord_handoff.py",
                  "bin/ade_coord_controller.py", "bin/ade_coord_flock_exec.py",
                  "bin/ade_coord_wake_once.py", "docs/nats-coordination.md"),
    "ade-retired-guard": (),
    "ade-yolo": (),
}
EXCLUDED_DIRS = {".cache", "__pycache__", "test", "tests", "docs"}
KNOWN_LINKS = {"libexec/agent-bin/git": "../../bin/ade-git-guard"}

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_DIGEST_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_GIT_STDOUT_BYTES = 16 * 1024 * 1024
MAX_PASEO_STDOUT_BYTES = 4 * 1024 * 1024
MAX_STDERR_BYTES = 256 * 1024
MAX_ARCHIVE_SHA_BYTES = 65
MAX_WALK_DEPTH = 32
MAX_WALK_ENTRIES = 10_000
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 10_000
DEFAULT_GIT_TIMEOUT = 15.0
DEFAULT_PASEO_TIMEOUT = 8.0
_ERROR_SNIPPET_LIMIT = 240
_READ_CHUNK_BYTES = 65536

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_DARWIN_ROOT_ALIASES = (
    ("/var", "private/var", "/private/var"),
    ("/tmp", "private/tmp", "/private/tmp"),
    ("/etc", "private/etc", "/private/etc"),
)
_ANSI_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)"
    r"|\x9d[^\x07\x9c\x1b]*(?:\x07|\x9c|\x1b\\|$)"
    r"|\x1b[PX^_][\s\S]*?(?:\x1b\\|\x07|$)"
    r"|[\x90\x98\x9e\x9f][\s\S]*?(?:\x9c|\x1b\\|\x07|$)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\[[0-?]*[ -/]*$"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
    r"|\x1b"
)
_URL_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^\s\"'<>\\]+)")


class Unverified(Exception):
    """Evidence needed for an observation is missing."""


def is_digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def excluded(relative):
    # All other plugin directory files are candidates, including bundles and ignored files.
    path = Path(relative)
    return (any(part in EXCLUDED_DIRS for part in path.parts)
            or path.name in {".DS_Store", ".gitignore", "README.md", "DELIVERY.md"}
            or path.name.endswith((".test.mjs", ".test.js", ".test.ts")))


def _has_unsafe_chars(value):
    return any(ch == "\x00" or unicodedata.category(ch) in _UNSAFE_CATEGORIES for ch in value)


def _has_lone_surrogate(value):
    return any(unicodedata.category(ch) == "Cs" for ch in value)


def _utf8_byte_len(text):
    return len(text.encode("utf-8", errors="surrogatepass"))


def _validate_timeout(timeout):
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise Unverified("invalid subprocess timeout")
    if not math.isfinite(timeout) or timeout <= 0:
        raise Unverified("invalid subprocess timeout")
    return float(timeout)


def _validate_cli_arg(value, *, label, reject_dash):
    if not isinstance(value, str) or not value or _has_unsafe_chars(value):
        raise Unverified(f"invalid {label}")
    if reject_dash and value.startswith("-"):
        raise Unverified(f"invalid {label}")
    return value


def _validate_env_path(raw, *, allow_tilde, home, label):
    if not isinstance(raw, str) or not raw or not raw.strip():
        raise Unverified(f"invalid {label}")
    if raw != raw.strip() or _has_unsafe_chars(raw):
        raise Unverified(f"invalid {label}")
    if allow_tilde and raw.startswith("~"):
        if raw == "~":
            expanded = home
        elif raw.startswith("~/"):
            suffix = raw[2:]
            if suffix.startswith("/") or suffix.startswith("\\"):
                raise Unverified(f"invalid {label}")
            expanded = home / suffix
        else:
            raise Unverified(f"invalid {label}")
    elif not raw.startswith("/"):
        raise Unverified(f"invalid {label}")
    else:
        expanded = Path(raw)
    if ".." in expanded.parts:
        raise Unverified(f"invalid {label}")
    return expanded


def _redact_url_creds(text):
    def replace(match):
        scheme, rest = match.group(1), match.group(2)
        qf_positions = [i for i in (rest.find("?"), rest.find("#")) if i != -1]
        qf_idx = min(qf_positions, default=len(rest))
        before_qf = rest[:qf_idx]
        slash_idx = before_qf.find("/")
        authority = before_qf if slash_idx == -1 else before_qf[:slash_idx]
        auth_at = authority.rfind("@")
        if auth_at != -1:
            return f"{scheme}[REDACTED]@{rest[auth_at + 1:]}"
        if slash_idx == -1 or "@" not in before_qf:
            return match.group(0)
        # Non-RFC slash passwords contain ':' in the authority before the first '/'.
        # Preserve host[:port]/@user and /pkg/@scope paths where no credential is present.
        host_scan_start = 0
        if authority.startswith("["):
            bracket_end = authority.find("]")
            if bracket_end == -1:
                return match.group(0)
            host_scan_start = bracket_end + 1
        colon_idx = authority.find(":", host_scan_start)
        if colon_idx == -1:
            return match.group(0)
        first_at = before_qf.find("@")
        port_part = authority[colon_idx + 1:]
        is_host_port_path = (
            port_part.isdigit()
            and 1 <= int(port_part) <= 65535
            and first_at > 0
            and before_qf[first_at - 1] == "/"
        )
        if is_host_port_path:
            return match.group(0)
        return f"{scheme}[REDACTED]@{rest[first_at + 1:]}"

    return _URL_RE.sub(replace, text)


def _sanitize_error_text(text, limit=_ERROR_SNIPPET_LIMIT):
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    elif not isinstance(text, str):
        text = str(text)
    cleaned = _ANSI_RE.sub("", text)
    cleaned = _redact_url_creds(cleaned)
    chars = []
    for ch in cleaned:
        cat = unicodedata.category(ch)
        if cat == "Cf":
            continue
        if cat == "Cs":
            chars.append("\ufffd")
        elif cat in {"Cc", "Zl", "Zp"}:
            chars.append(" ")
        else:
            chars.append(ch)
    result = " ".join("".join(chars).split())
    if len(result) > limit:
        return result[: max(0, limit - 3)] + "..."
    return result


def _reject_json_constant(token):
    raise ValueError(f"non-standard JSON constant: {token}")


def _no_dup_object_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON object key")
        obj[key] = value
    return obj


def _strict_json_loads(raw, *, max_bytes, max_depth=MAX_JSON_DEPTH, max_nodes=MAX_JSON_NODES, error_msg="invalid JSON"):
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise Unverified(error_msg)
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise Unverified(error_msg) from None
    elif isinstance(raw, str):
        if _utf8_byte_len(raw) > max_bytes:
            raise Unverified(error_msg)
        text = raw
    else:
        raise Unverified(error_msg)
    if _has_lone_surrogate(text):
        raise Unverified(error_msg)
    try:
        data = json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_no_dup_object_pairs,
        )
    except (ValueError, RecursionError):
        raise Unverified(error_msg) from None
    stack = [(data, 1)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes or depth > max_depth:
            raise Unverified(error_msg)
        if isinstance(current, str):
            if _has_lone_surrogate(current):
                raise Unverified(error_msg)
        elif isinstance(current, float):
            if not math.isfinite(current):
                raise Unverified(error_msg)
        elif isinstance(current, dict):
            for key, value in current.items():
                if not isinstance(key, str) or _has_lone_surrogate(key):
                    raise Unverified(error_msg)
                nodes += 1
                if nodes > max_nodes:
                    raise Unverified(error_msg)
                stack.append((value, depth + 1))
        elif isinstance(current, list):
            for item in current:
                stack.append((item, depth + 1))
    return data


def _canonicalize_darwin_root(norm_path, *, platform=None):
    if (platform or sys.platform) != "darwin":
        return norm_path
    for alias, expected_link, canonical in _DARWIN_ROOT_ALIASES:
        if norm_path == alias or norm_path.startswith(alias + "/"):
            try:
                st = os.lstat(alias)
                link_target = os.readlink(alias)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) and st.st_uid == 0 and link_target in (expected_link, canonical):
                return canonical + norm_path[len(alias):]
    return norm_path


def _open_child_dir_fd(parent_fd, name):
    if not name or name in (".", "..") or "/" in name or "\\" in name or _has_unsafe_chars(name):
        raise Unverified("unsafe directory component")
    return os.open(name, os.O_RDONLY | _O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC, dir_fd=parent_fd)


def _open_dir_fd(abs_path, *, platform=None):
    raw = os.fspath(abs_path)
    if not isinstance(raw, str) or not raw or _has_unsafe_chars(raw) or not raw.startswith("/"):
        raise Unverified("invalid directory path")
    if any(part == ".." for part in raw.split("/")):
        raise Unverified("unsafe directory path")
    norm = _canonicalize_darwin_root(posixpath.normpath(raw), platform=platform)
    if not norm.startswith("/"):
        raise Unverified("invalid directory path")
    parts = [part for part in norm.split("/") if part]
    cur_fd = os.open("/", os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    try:
        for part in parts:
            next_fd = _open_child_dir_fd(cur_fd, part)
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _validate_scope_path(scope):
    if not isinstance(scope, str) or not scope or _has_unsafe_chars(scope):
        raise Unverified("invalid deploy scope")
    if scope.startswith("-") or scope.startswith("/") or "\\" in scope:
        raise Unverified("invalid deploy scope")
    parts = scope.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise Unverified("invalid deploy scope")
    return parts


def git_bytes(repo, env, *args, timeout=DEFAULT_GIT_TIMEOUT):
    timeout = _validate_timeout(timeout)
    try:
        repo_raw = os.fspath(repo)
    except TypeError:
        raise Unverified("invalid repository path") from None
    repo_str = _validate_cli_arg(repo_raw, label="repository path", reject_dash=True)
    clean_args = [_validate_cli_arg(arg, label="git argument", reject_dash=False) for arg in args]
    if not clean_args:
        raise Unverified("invalid git command")
    try:
        proc = subprocess.run(
            ["git", "-C", repo_str, *clean_args],
            env=env,
            stdin=subprocess.DEVNULL,
            timeout=timeout,
            capture_output=True,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise Unverified("Git snapshot timed out") from None
    except OSError:
        raise Unverified("Git snapshot unavailable") from None
    stdout = proc.stdout if isinstance(proc.stdout, bytes) else b""
    stderr = proc.stderr if isinstance(proc.stderr, bytes) else b""
    if len(stderr) > MAX_STDERR_BYTES:
        raise Unverified("Git error output exceeded size limit")
    if len(stdout) > MAX_GIT_STDOUT_BYTES:
        raise Unverified("Git snapshot exceeded size limit")
    if proc.returncode:
        detail = _sanitize_error_text((stderr or stdout).decode("utf-8", errors="replace"))
        raise Unverified(f"Git snapshot unavailable: {detail}" if detail else "Git snapshot unavailable")
    return stdout


def _walk_dir_fd(dir_fd, base_path, relative, depth, count, max_depth, max_entries):
    with os.scandir(dir_fd) as it:
        names = []
        for item in it:
            count[0] += 1
            if count[0] > max_entries:
                raise Unverified("deploy input entry count exceeds limit")
            names.append(item.name)
    for name in sorted(names):
        if name in (".", "..") or _has_unsafe_chars(name):
            raise Unverified("unsafe deploy input entry name")
        rel_name = f"{relative}/{name}" if relative else name
        if excluded(rel_name):
            continue
        child_path = base_path / name
        child_stat = os.lstat(name, dir_fd=dir_fd)
        if stat.S_ISDIR(child_stat.st_mode):
            if depth + 1 > max_depth:
                raise Unverified("deploy input directory nesting exceeds limit")
            child_fd = _open_child_dir_fd(dir_fd, name)
            try:
                yield from _walk_dir_fd(child_fd, child_path, rel_name, depth + 1, count, max_depth, max_entries)
            finally:
                os.close(child_fd)
        else:
            yield child_path


def walk_inputs(path, relative="", *, max_depth=MAX_WALK_DEPTH, max_entries=MAX_WALK_ENTRIES):
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        raise Unverified("invalid walk depth limit")
    if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 0:
        raise Unverified("invalid walk entry limit")
    target = Path(path)
    abs_target = Path(os.path.abspath(os.fspath(target)))
    if not abs_target.name:
        scope_fd = _open_dir_fd(abs_target)
        try:
            yield from _walk_dir_fd(scope_fd, target, relative, 0, [0], max_depth, max_entries)
        finally:
            os.close(scope_fd)
        return
    try:
        parent_fd = _open_dir_fd(abs_target.parent)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise Unverified("input scope is symlinked") from None
        raise
    try:
        entry = os.lstat(abs_target.name, dir_fd=parent_fd)
        if not stat.S_ISDIR(entry.st_mode):
            yield target
            return
        scope_fd = _open_child_dir_fd(parent_fd, abs_target.name)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise Unverified("input scope is symlinked") from None
        raise
    finally:
        os.close(parent_fd)
    try:
        yield from _walk_dir_fd(scope_fd, target, relative, 0, [0], max_depth, max_entries)
    finally:
        os.close(scope_fd)


def read_input(path, entry, *, dir_fd=None, max_bytes=MAX_INPUT_BYTES):
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise Unverified("invalid input size limit")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _O_CLOEXEC
    if dir_fd is None:
        fd = os.open(path, flags)
    else:
        name = os.fspath(path)
        if not name or name in (".", "..") or "/" in name or "\\" in name or _has_unsafe_chars(name):
            raise Unverified("unsafe deploy input entry name")
        fd = os.open(name, flags, dir_fd=dir_fd)
    file = None
    try:
        actual = os.fstat(fd)
        if (not stat.S_ISREG(actual.st_mode)
                or (actual.st_dev, actual.st_ino, actual.st_mode) != (entry.st_dev, entry.st_ino, entry.st_mode)):
            raise Unverified("deploy input changed during the scan")
        if actual.st_size > max_bytes:
            raise Unverified("deploy input exceeds size limit")
        file = os.fdopen(fd, "rb")
        chunks = []
        total = 0
        while True:
            chunk = file.read(min(_READ_CHUNK_BYTES, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise Unverified("deploy input exceeds size limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if file is not None:
            file.close()
        else:
            os.close(fd)


def _check_known_link(repo_canon, rel, target):
    if target != KNOWN_LINKS.get(rel):
        raise Unverified("unexpected input type, mode or symlink")
    if Path(target).is_absolute() or _has_unsafe_chars(target):
        raise Unverified("symlink escapes the checkout")
    normalized = posixpath.normpath(posixpath.join(posixpath.dirname(rel), target))
    if normalized == ".." or normalized.startswith("../") or normalized.startswith("/"):
        raise Unverified("symlink escapes the checkout")
    if not (repo_canon / rel).resolve().is_relative_to(repo_canon):
        raise Unverified("symlink escapes the checkout")


def _record_entry(cur_fd, name, rel, entry, *, repo_canon, plugin_id, manifest, committed, found, state):
    mode, oid = committed.get(rel, ("", ""))
    if not oid:
        raise Unverified("untracked or ignored input in an owned deploy scope")
    if stat.S_ISLNK(entry.st_mode) and mode == "120000":
        target = os.readlink(name, dir_fd=cur_fd)
        _check_known_link(repo_canon, rel, target)
        data = os.fsencode(target)
    elif stat.S_ISREG(entry.st_mode) and mode == ("100755" if entry.st_mode & stat.S_IXUSR else "100644"):
        cap = MAX_MANIFEST_BYTES if rel == manifest else MAX_INPUT_BYTES
        data = read_input(name, entry, dir_fd=cur_fd, max_bytes=cap)
    else:
        raise Unverified("unexpected input type, mode or symlink")
    state["bytes"] += len(data)
    if state["bytes"] > MAX_DIGEST_BYTES:
        raise Unverified("deploy inputs exceed total size limit")
    git_hash = hashlib.sha1 if len(oid) == 40 else hashlib.sha256
    if git_hash(f"blob {len(data)}\0".encode() + data).hexdigest() != oid:
        raise Unverified("disk input differs from the committed bytes")
    if rel == manifest:
        metadata = _strict_json_loads(data, max_bytes=MAX_MANIFEST_BYTES, error_msg="plugin manifest is malformed")
        if not isinstance(metadata, dict) or metadata.get("id") != plugin_id:
            raise Unverified("plugin manifest identity does not match the deploy scope")
    found[rel] = (mode, hashlib.sha256(data).hexdigest())


def _scan_dir_fd(dir_fd, rel_prefix, scope_rel, depth, count, context):
    with os.scandir(dir_fd) as it:
        names = []
        for item in it:
            count[0] += 1
            if count[0] > MAX_WALK_ENTRIES:
                raise Unverified("deploy input entry count exceeds limit")
            names.append(item.name)
    for name in sorted(names):
        if name in (".", "..") or _has_unsafe_chars(name):
            raise Unverified("unsafe deploy input entry name")
        inner = f"{scope_rel}/{name}" if scope_rel else name
        if excluded(inner):
            continue
        rel = f"{rel_prefix}/{name}"
        entry = os.lstat(name, dir_fd=dir_fd)
        if stat.S_ISDIR(entry.st_mode):
            if depth + 1 > MAX_WALK_DEPTH:
                raise Unverified("deploy input directory nesting exceeds limit")
            child_fd = _open_child_dir_fd(dir_fd, name)
            try:
                _scan_dir_fd(child_fd, rel, inner, depth + 1, count, context)
            finally:
                os.close(child_fd)
        else:
            _record_entry(dir_fd, name, rel, entry, **context)


def fingerprint(repo, env, plugin_id, revision):
    if not isinstance(plugin_id, str) or plugin_id not in INPUTS:
        raise Unverified("unknown plugin deploy scope")
    if (not isinstance(revision, str) or not revision or revision.startswith("-")
            or _has_unsafe_chars(revision) or any(ch.isspace() for ch in revision)):
        raise Unverified("invalid revision")
    source = f"plugins/{plugin_id}"
    manifest = f"{source}/paseo-plugin.json"
    scopes = (source, *INPUTS[plugin_id])
    for scope in scopes:
        _validate_scope_path(scope)
    # ls-tree records committed modes and blobs. Walking separately includes untracked
    # and ignored files even when git status or index stat caching would hide them.
    tree = git_bytes(repo, env, "ls-tree", "-rz", revision, "--", *scopes)
    committed = {}
    for entry in tree.split(b"\0"):
        if not entry:
            continue
        if b"\t" not in entry:
            raise Unverified("Git snapshot is malformed")
        meta, name = entry.split(b"\t", 1)
        try:
            meta_parts = meta.decode("ascii").split()
        except UnicodeDecodeError:
            raise Unverified("Git snapshot is malformed") from None
        if len(meta_parts) != 3:
            raise Unverified("Git snapshot is malformed")
        mode, kind, oid = meta_parts
        if not FULL_OID.fullmatch(oid):
            raise Unverified("Git snapshot is malformed")
        rel = os.fsdecode(name)
        if _has_unsafe_chars(rel):
            raise Unverified("Git snapshot is malformed")
        scope = next((item for item in scopes if rel == item or rel.startswith(f"{item}/")), None)
        if scope is None:
            raise Unverified("Git snapshot returned an unexpected path")
        if scope != rel and excluded(rel.removeprefix(f"{scope}/")):
            continue
        if kind != "blob":
            raise Unverified("an input is a nested Git checkout")
        if rel in committed:
            raise Unverified("Git snapshot contains duplicate path")
        committed[rel] = mode, oid
    if manifest not in committed:
        raise Unverified("plugin manifest is absent from the committed input set")

    abs_repo = Path(os.path.abspath(os.fspath(repo)))
    repo_canon = Path(_canonicalize_darwin_root(os.fspath(abs_repo)))
    try:
        repo_fd = _open_dir_fd(abs_repo)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise Unverified("input scope is symlinked") from None
        raise
    found = {}
    state = {"bytes": 0}
    count = [0]
    context = {
        "repo_canon": repo_canon,
        "plugin_id": plugin_id,
        "manifest": manifest,
        "committed": committed,
        "found": found,
        "state": state,
    }
    try:
        for scope in scopes:
            parts = _validate_scope_path(scope)
            parent_fd = os.dup(repo_fd)
            try:
                for part in parts[:-1]:
                    next_fd = _open_child_dir_fd(parent_fd, part)
                    os.close(parent_fd)
                    parent_fd = next_fd
                leaf = parts[-1]
                entry = os.lstat(leaf, dir_fd=parent_fd)
                if stat.S_ISLNK(entry.st_mode) and scope not in KNOWN_LINKS:
                    raise Unverified("input scope is symlinked")
                if stat.S_ISDIR(entry.st_mode):
                    scope_fd = _open_child_dir_fd(parent_fd, leaf)
                    try:
                        _scan_dir_fd(scope_fd, scope, "", 0, count, context)
                    finally:
                        os.close(scope_fd)
                else:
                    _record_entry(parent_fd, leaf, scope, entry, **context)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise Unverified("input scope is symlinked") from None
                raise
            finally:
                os.close(parent_fd)
    finally:
        os.close(repo_fd)
    if found.keys() != committed.keys():
        raise Unverified("committed deploy input is missing")
    return hashlib.sha256(json.dumps([SCHEME, sorted(found.items())],
                                     ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def directory_source(row):
    installation = row.get("installation")
    identity = installation.get("identity") if isinstance(installation, dict) else None
    path = row.get("path")
    if not isinstance(path, str) or not path or _has_unsafe_chars(path) or not Path(path).is_absolute():
        return None
    # Older Paseo rows may have an explicit source but no installation identity.
    if row.get("npm") is not None or row.get("remote") or row.get("source") == "git":
        return None
    if isinstance(identity, dict):
        return path if identity.get("kind") == "directory" and identity.get("path") == path else None
    return path if row.get("source") == "directory" else None


def paseo_json(profile, *argv, timeout=DEFAULT_PASEO_TIMEOUT):
    timeout = _validate_timeout(timeout)
    try:
        profile_raw = os.fspath(profile)
    except TypeError:
        raise Unverified("invalid Paseo profile") from None
    profile_str = _validate_cli_arg(profile_raw, label="Paseo profile", reject_dash=True)
    if not argv:
        raise Unverified("invalid Paseo command")
    clean_argv = [_validate_cli_arg(arg, label="Paseo argument", reject_dash=True) for arg in argv]
    try:
        proc = subprocess.run(
            ["paseo", "--home", profile_str, *clean_argv, "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise Unverified("Paseo request timed out") from None
    except OSError:
        raise Unverified("Paseo CLI is unavailable") from None
    stdout = proc.stdout if isinstance(proc.stdout, str) else ""
    stderr = proc.stderr if isinstance(proc.stderr, str) else ""
    if _utf8_byte_len(stderr) > MAX_STDERR_BYTES:
        raise Unverified("Paseo error output exceeded size limit")
    if proc.returncode:
        detail = _sanitize_error_text(stderr or stdout[:MAX_STDERR_BYTES])
        raise Unverified(f"Paseo request failed: {detail}" if detail else "Paseo request failed")
    if _utf8_byte_len(stdout) > MAX_PASEO_STDOUT_BYTES:
        raise Unverified("Paseo response exceeded size limit")
    data = _strict_json_loads(stdout, max_bytes=MAX_PASEO_STDOUT_BYTES, error_msg="Paseo response is not JSON")
    if not isinstance(data, (dict, list)):
        raise Unverified("Paseo response is not JSON")
    return data


def daemon_epoch(profile, call):
    status = call(profile, "daemon", "status")
    if not isinstance(status, dict) or (status.get("home"), status.get("localDaemon"),
                                      status.get("connectedDaemon")) != (str(profile), "running", "reachable"):
        raise Unverified("local daemon identity is unavailable")
    keys = ("serverId", "startedAt", "pid", "workerPid")
    server, started, supervisor, worker = (status.get(key) for key in keys)
    if not (isinstance(server, str) and re.fullmatch(r"srv_[A-Za-z0-9_-]+", server)
            and isinstance(started, (str, int)) and not isinstance(started, bool) and started
            and all(type(pid) is int and pid > 1 for pid in (supervisor, worker))):
        raise Unverified("local daemon epoch is incomplete")
    return {key: status[key] for key in keys} | {"profile": str(profile)}


def coord_artifact(source, profile):
    # This identifies the configured artifact on disk, independent of any running code.
    if not isinstance(source, str) or not source or _has_unsafe_chars(source):
        return None
    try:
        profile_str = os.fspath(profile)
    except TypeError:
        return None
    if not isinstance(profile_str, str) or not profile_str or _has_unsafe_chars(profile_str):
        return None
    plugin = Path(source)
    if not plugin.is_absolute() or ".." in plugin.parts:
        return None
    profile_path = Path(profile_str)
    if not profile_path.is_absolute() or ".." in profile_path.parts:
        return None
    root = profile_path.parent / ".local/share/djbclark-ade/coord"
    current = root / "current"
    target_str = None
    open_fds = []
    try:
        root_fd = _open_dir_fd(root)
        open_fds.append(root_fd)
        if plugin == current / "plugins/ade-coord":
            target_str = os.readlink("current", dir_fd=root_fd)
            if _has_unsafe_chars(target_str):
                return None
            target = Path(target_str)
            if target.parts != ("releases", target.name) or target_str != f"releases/{target.name}":
                return None
            plugin = root / target / "plugins/ade-coord"
        release = plugin.parent.parent
        if (plugin.parts[-2:] != ("plugins", "ade-coord") or release.parent != root / "releases"
                or not RELEASE_NAME.fullmatch(release.name)):
            return None
        releases_fd = _open_child_dir_fd(root_fd, "releases")
        open_fds.append(releases_fd)
        release_fd = _open_child_dir_fd(releases_fd, release.name)
        open_fds.append(release_fd)
        plugins_fd = _open_child_dir_fd(release_fd, "plugins")
        open_fds.append(plugins_fd)
        ade_coord_fd = _open_child_dir_fd(plugins_fd, "ade-coord")
        open_fds.append(ade_coord_fd)
        fd = os.open(".archive-sha256", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _O_CLOEXEC, dir_fd=release_fd)
        file = None
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022
                    or st.st_size > MAX_ARCHIVE_SHA_BYTES):
                return None
            file = os.fdopen(fd, "rb")
            raw = file.read(MAX_ARCHIVE_SHA_BYTES + 1)
        finally:
            if file is not None:
                file.close()
            else:
                os.close(fd)
        if len(raw) > MAX_ARCHIVE_SHA_BYTES:
            return None
        digest = raw.decode("ascii").strip()
        if target_str is not None and os.readlink("current", dir_fd=root_fd) != target_str:
            return None
    except (OSError, ValueError, RuntimeError, Unverified):
        return None
    finally:
        for dir_fd in reversed(open_fds):
            os.close(dir_fd)
    return digest if is_digest(digest) and digest.startswith(release.name.split("-")[1]) else None


def snapshot(repo, profile, env, call):
    """Read-only inventory, bracketed by local daemon epoch observations."""
    try:
        before = daemon_epoch(profile, call)
    except Unverified:
        before = None
    rows = call(profile, "plugin", "ls")
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise Unverified("Paseo plugin list is malformed")
    try:
        epoch = before if before == daemon_epoch(profile, call) else None
    except Unverified:
        epoch = None

    try:
        rev = git_bytes(repo, env, "rev-parse", "--verify", "HEAD").decode("ascii").strip()
        revision = rev if FULL_OID.fullmatch(rev) else None
    except (UnicodeDecodeError, Unverified):
        revision = None
    result = []
    seen = set()
    for row in rows:
        pid, source = row.get("id"), directory_source(row)
        if not isinstance(pid, str) or not source:
            continue
        if pid in seen:
            raise Unverified("duplicate directory plugin identity")
        seen.add(pid)
        checkout, detail = None, None
        artifact = coord_artifact(source, profile) if pid == "ade-coord" else None
        if pid not in INPUTS:
            detail = "no ADE deploy scope for this plugin"
        elif not revision:
            detail = "checkout revision is unknown"
        else:
            try:
                checkout = fingerprint(repo, env, pid, revision)
            except (OSError, RuntimeError, subprocess.TimeoutExpired, Unverified) as exc:
                detail = str(exc) if isinstance(exc, Unverified) else "deploy inputs could not be read"
        result.append({"id": pid, "configured_source": source, "enabled": row.get("enabled") is True,
                       "status": row.get("status"), "checkout_revision": revision,
                       "source_matches_checkout": pid in INPUTS and source == str(repo / "plugins" / pid),
                       "checkout_fingerprint": checkout, "fingerprint_issue": detail,
                       "dependency_artifact": artifact, "loaded_digest": None})
    return sorted(result, key=lambda row: row["id"]), epoch


def run_local_plugins(rep, repo, *, git_env, call=paseo_json):
    rep.update(plugin_schema=1, plugin_fingerprint_scheme=SCHEME, plugin_daemon_epoch=None,
               plugins=[], plugin_observation_error=None)
    try:
        if "HOME" in os.environ:
            _validate_env_path(os.environ["HOME"], allow_tilde=False, home=Path("/"), label="HOME")
        home = Path.home()
        home = _validate_env_path(os.fspath(home), allow_tilde=False, home=home, label="HOME")
        profile = home / ".paseo"
        if os.environ.get("PASEO_HOST"):
            raise Unverified("remote or alternate Paseo profile is selected")
        paseo_home_raw = os.environ.get("PASEO_HOME")
        if paseo_home_raw is not None and paseo_home_raw != "":
            selected = _validate_env_path(paseo_home_raw, allow_tilde=True, home=home, label="PASEO_HOME")
            if selected != profile:
                raise Unverified("remote or alternate Paseo profile is selected")
        try:
            home_fd = _open_dir_fd(home)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise Unverified("default Paseo profile is symlinked") from None
            raise
        try:
            st = os.lstat(".paseo", dir_fd=home_fd)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise Unverified("default Paseo profile is symlinked")
        except FileNotFoundError:
            pass
        finally:
            os.close(home_fd)
        rep["plugins"], rep["plugin_daemon_epoch"] = snapshot(Path(repo), profile, git_env, call)
        return True
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired, Unverified) as exc:
        rep["plugin_observation_error"] = str(exc) if isinstance(exc, Unverified) else "local plugin evidence unavailable"
        return False
