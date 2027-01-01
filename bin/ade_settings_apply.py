#!/usr/bin/env python3
"""ade-settings-apply: narrow merge of agents/claude/settings.json.tmpl into the live ~/.claude/settings.json.

    ade-settings-apply [--apply] [--template PATH] [--live PATH] [--home DIR] [--json]
                       [--allow-env-add NAME]... [--allow-env-remove NAME]...
    ade-settings-apply --render-template [--template PATH] [--live PATH]   # print the merged result as a template

Only ADE-owned parts are applied (operator ruling 2026-11-15, queue "st-apply"):

  R1. hooks whose command runs a script under the djbclark-ade checkout (``~/src/djbclark-ade/...``) or one of
      ``~/.claude/hooks/`` / ``~/.claude/helpers/``, matched per event by (script path, first non-flag argument).
      The live form wins when both exist (a live ``|| exit 0`` wrapper is kept, no unwrapped duplicate is added);
      a template hook with no live twin is added as its own group. Other hooks (paseo, collie, ...) are never applied.
  R1b. ``permissions.deny`` is a union: template entries missing from live are appended, a live entry is never removed.
  R2. everything else: live wins and is never removed or overwritten. A key the template has and live lacks is
      added (lead ruling 2026-11-15, proposed to cover the sandbox block and model settings); a differing value
      (model, deniedMcpServers) is only listed ("template differs, not applied"), and so are non-ADE hooks.
  R2b. ``env`` is never auto-added or removed. The caller names the keys, one flag per direction: ``--allow-env-add
      NAME`` adds NAME when the template has it and live lacks it (also when live has no ``env`` block at all);
      ``--allow-env-remove NAME`` removes NAME from live only when the template no longer has it (the template
      dropped it on purpose; a stale or wrong template that still carries it removes nothing). An existing value is
      never changed (a flag flipping from "0" to "1" is still only listed as "value differs"). ``ade update``
      passes neither flag.
  R3. dry-run by default (key-path diff, never values). ``--apply`` copies the live file to
      ``settings.json.bak-<UTC stamp>`` (mode kept), then writes a temp file beside and ``os.replace``s it onto the
      realpath. It refuses (exit 1, nothing written) if any live key path would disappear, except exactly the
      ``/env/NAME`` paths that R2b removed (named with ``--allow-env-remove`` and reported by ``merge``), and exactly
      the ``/modelSettings/<model>/autoCompactWindow`` paths that R2c rewrote.
  R2c. ``modelSettings[<model>].autoCompactWindow`` of exactly ``"auto"`` is rewritten to the ADE window (the template's entry
      for that model, else the template's top-level ``autoCompactWindow``, 300000). Claude Code saves ``"auto"`` itself (the
      one-time "Autocompact now defaults to 400k tokens" prompt, ``/autocompact auto``) and a per-model value beats the
      top-level key, so ``auto`` silently turns the 300k window into the model's 400k default (2026-12-05, issue #1301).
      Any other live value (a number saved with ``/autocompact 500k``) is a deliberate choice and stays untouched.

Exit 0 ok (including "nothing to do"), 1 refused, 2 usage or unreadable input. The whole live file is read, but no value is printed
except the `/sandbox` block a dry-run would add; `--render-template` refuses a secret-shaped key or value (key paths only in the message).
"""
from __future__ import annotations

import argparse
import copy
import errno
import json
import math
import os
import re
import secrets
import stat
import sys
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

HOME_TAG = "{{ .home }}"
# A command's script is found under the checkout or ~/.claude hooks/helpers (the dedupe key); it is ADE-OWNED, and only then added, when it
# also resolves (symlinks followed) into the djbclark-ade tree and exists (adversary A1: never add an entry whose script is missing).
_SCRIPT = re.compile(r"~/(?:\.claude/(?:hooks|helpers)/|src/djbclark-ade/)\S+")
# R2 adds an absent key only under these paths (adversary A1: `env`, helpers, plugins, marketplaces and the like are never auto-added).
ADD_ABSENT = ("/sandbox", "/modelSettings", "/skillOverrides")
_OPS = {"||", "&&", ";", "|", "&"}

_MAX_FILE_BYTES = 4 * 1024 * 1024
_MAX_JSON_DEPTH = 64
_READ_CHUNK_BYTES = 65536
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_BAD_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_LONE_SURROGATE = re.compile(r"[\ud800-\udfff]")
_ANSI_OSC = re.compile(r"(?:\x1b\]|\x9d)(?:[^\x07\x1b\x9c]|\x1b(?!\\))*(?:\x07|\x1b\\|\x9c|$)")
_ANSI_DCS = re.compile(r"(?:\x1b[P^_X]|[\x90\x98\x9e\x9f])(?:[^\x07\x1b\x9c]|\x1b(?!\\))*(?:\x07|\x1b\\|\x9c|$)")
_ANSI_CSI = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ANSI_ESC = re.compile(r"\x1b[@-Z\\-_]")
_URL = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s'\"<>)]+)")
_IPV6_HOST_RE = re.compile(r"^\[[0-9a-fA-F:.]+\](?::([0-9]+))?$")
_HOST_LABEL_PORT_RE = re.compile(r"^([A-Za-z0-9.-]+):([0-9]+)$")


def _is_valid_port(port_str: str) -> bool:
    return port_str.isdigit() and 1 <= len(port_str) <= 5 and 1 <= int(port_str) <= 65535


def _is_host_domain(seg: str) -> bool:
    if not seg:
        return False
    m6 = _IPV6_HOST_RE.match(seg)
    if m6:
        return m6.group(1) is None or _is_valid_port(m6.group(1))
    mp = _HOST_LABEL_PORT_RE.match(seg)
    if mp:
        return _is_valid_port(mp.group(2)) or "." in mp.group(1) or mp.group(1).lower() == "localhost"
    return "." in seg or seg.lower() == "localhost"


def _is_clean_authority(prefix: str) -> bool:
    if not prefix or "@" in prefix:
        return False
    m6 = _IPV6_HOST_RE.match(prefix)
    if m6:
        return m6.group(1) is None or _is_valid_port(m6.group(1))
    mp = _HOST_LABEL_PORT_RE.match(prefix)
    if mp:
        return _is_valid_port(mp.group(2))
    return bool(re.fullmatch(r"[A-Za-z0-9.-]+", prefix)) and ("." in prefix or prefix.lower() == "localhost")


def _scrub_url(m: re.Match[str]) -> str:
    scheme, rest = m.group(1), m.group(2)
    base = rest.split("?", 1)[0].split("#", 1)[0]
    if "@" not in base:
        return scheme + base
    slash = base.find("/")
    if slash == -1:
        return scheme + "[redacted]@" + base.rsplit("@", 1)[1]
    prefix = base[:slash]
    after = base[slash:]
    cut = prefix.rfind("@") if "@" in prefix else -1
    for i, ch in enumerate(after):
        if ch != "@":
            continue
        pos = slash + i
        if after[i - 1] != "/":
            cut = pos
            continue
        if i == 1:
            if ":" in prefix or not _is_clean_authority(prefix):
                seg = after[i + 1 :].split("/", 1)[0]
                if _is_host_domain(seg):
                    cut = pos
        elif not _is_clean_authority(prefix):
            seg = after[i + 1 :].split("/", 1)[0]
            if _is_host_domain(seg):
                cut = pos
    if cut == -1:
        return scheme + base
    return scheme + "[redacted]@" + base[cut + 1 :]


def _close_quietly(fd: int | None) -> None:
    if fd is None or fd < 0:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _sanitize_err(value: object) -> str:
    s = str(value)
    s = _ANSI_OSC.sub("", s)
    s = _ANSI_DCS.sub("", s)
    s = _ANSI_CSI.sub("", s)
    s = _ANSI_ESC.sub("", s)
    s = _URL.sub(_scrub_url, s)
    s = "".join(
        " " if ch in "\r\n\t" else ch
        for ch in s
        if ch in "\r\n\t" or unicodedata.category(ch) not in _BAD_CATEGORIES
    )
    if len(s) > 512:
        s = s[:512] + "..."
    return s


def _validate_cli_text(label: str, value: str) -> str:
    if not isinstance(value, str) or not value or not value.strip():
        raise ValueError(f"{label} must be non-empty")
    if value != value.strip():
        raise ValueError(f"{label} must not have leading or trailing whitespace")
    if "\x00" in value or any(unicodedata.category(ch) in _BAD_CATEGORIES for ch in value):
        raise ValueError(f"{label} contains forbidden control, format, or surrogate characters")
    return value


def _safe_home() -> str:
    raw = os.environ.get("HOME")
    if raw is None or not raw or not raw.strip():
        raise ValueError("HOME is unset or blank")
    _validate_cli_text("HOME", raw)
    if not os.path.isabs(raw):
        raise ValueError("HOME must be an absolute path")
    if ".." in Path(raw).parts:
        raise ValueError("HOME must not contain parent-directory traversal")
    return raw


_DARWIN_SYSTEM_ROOT_SYMLINKS = frozenset({"var", "tmp", "etc"})


def _darwin_private_root_target(root_fd: int, part: str) -> str | None:
    if sys.platform != "darwin" or part not in _DARWIN_SYSTEM_ROOT_SYMLINKS:
        return None
    try:
        st = os.lstat(part, dir_fd=root_fd)
    except OSError:
        return None
    if not stat.S_ISLNK(st.st_mode) or st.st_uid != 0:
        return None
    try:
        target = os.readlink(part, dir_fd=root_fd)
    except OSError:
        return None
    expected = f"private/{part}"
    if target not in (expected, "/" + expected):
        return None
    return expected


def _open_dir_nofollow(directory: Path) -> int:
    path_str = os.fspath(directory)
    if "\x00" in path_str:
        raise ValueError("directory path contains NUL")
    if directory.is_absolute():
        cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | _O_CLOEXEC)
        parts = directory.parts[1:]
        at_root = True
    else:
        cur_fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | _O_CLOEXEC)
        parts = directory.parts
        at_root = False
    try:
        for part in parts:
            if not part or part == ".":
                continue
            if at_root and part in _DARWIN_SYSTEM_ROOT_SYMLINKS:
                priv_target = _darwin_private_root_target(cur_fd, part)
                if priv_target is not None:
                    priv_fd = os.open("private", os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
                    _close_quietly(cur_fd)
                    cur_fd = priv_fd
                    next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
                    _close_quietly(cur_fd)
                    cur_fd = next_fd
                    at_root = False
                    continue
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
            _close_quietly(cur_fd)
            cur_fd = next_fd
            at_root = False
        return cur_fd
    except BaseException:
        _close_quietly(cur_fd)
        raise


def _resolve_regular_path(path: Path) -> Path:
    try:
        resolved = os.path.realpath(path, strict=True)
    except (OSError, RuntimeError, ValueError) as e:
        raise OSError(f"cannot resolve path: {e}") from e
    real = Path(resolved)
    if not real.name or real.name in (".", ".."):
        raise OSError("path does not refer to a regular file")
    return real


def _verify_regular_in_dir(dir_fd: int, name: str) -> os.stat_result:
    st = os.lstat(name, dir_fd=dir_fd)
    if not stat.S_ISREG(st.st_mode):
        raise OSError("target is not a regular file")
    return st


def _fstat_regular_mode(dir_fd: int, name: str) -> int:
    _verify_regular_in_dir(dir_fd, name)
    rfd = os.open(name, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, dir_fd=dir_fd)
    try:
        st = os.fstat(rfd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("target is not a regular file")
        return stat.S_IMODE(st.st_mode)
    finally:
        _close_quietly(rfd)


def _validate_positive_int(label: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{label} must be a positive integer")
    return value


def _read_regular_bytes(path: Path, *, max_bytes: int = _MAX_FILE_BYTES) -> bytes:
    limit = _validate_positive_int("max_bytes", max_bytes)
    real = _resolve_regular_path(path)
    dir_fd = _open_dir_nofollow(real.parent)
    fd: int | None = None
    try:
        _verify_regular_in_dir(dir_fd, real.name)
        fd = os.open(real.name, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("target is not a regular file")
        if st.st_size > limit:
            raise ValueError(f"file exceeds maximum size ({limit} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(_READ_CHUNK_BYTES, limit - total + 1)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError(f"file exceeds maximum size ({limit} bytes)")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        _close_quietly(fd)
        _close_quietly(dir_fd)


def _reject_json_constant(token: str):
    raise ValueError(f"non-standard JSON constant: {token}")


def _parse_strict_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON number")
    return val


def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict:
    obj: dict = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate JSON key")
        obj[k] = v
    return obj


def _validate_json_tree(root: object, max_depth: int) -> None:
    stack: list[tuple[object, int]] = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            if _LONE_SURROGATE.search(node):
                raise ValueError("JSON string contains lone surrogate")
        elif isinstance(node, dict):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError(f"JSON nesting exceeds maximum depth ({max_depth})")
            for k, v in node.items():
                if isinstance(k, str) and _LONE_SURROGATE.search(k):
                    raise ValueError("JSON key contains lone surrogate")
                stack.append((v, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError(f"JSON nesting exceeds maximum depth ({max_depth})")
            for v in node:
                stack.append((v, next_depth))


def _loads_strict_json(raw: str | bytes | bytearray | memoryview, *, max_bytes: int = _MAX_FILE_BYTES, max_depth: int = _MAX_JSON_DEPTH):
    limit = _validate_positive_int("max_bytes", max_bytes)
    depth_limit = _validate_positive_int("max_depth", max_depth)
    if isinstance(raw, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(raw)
        if len(raw_bytes) > limit:
            raise ValueError(f"JSON input exceeds maximum size ({limit} bytes)")
        text = raw_bytes.decode("utf-8")
    elif isinstance(raw, str):
        if len(raw) > limit:
            raise ValueError(f"JSON input exceeds maximum size ({limit} bytes)")
        try:
            encoded_len = len(raw.encode("utf-8"))
        except UnicodeEncodeError as e:
            raise ValueError("JSON input contains lone surrogate") from e
        if encoded_len > limit:
            raise ValueError(f"JSON input exceeds maximum size ({limit} bytes)")
        text = raw
    else:
        raise ValueError("JSON input must be str or bytes")
    try:
        data = json.loads(
            text,
            strict=True,
            parse_constant=_reject_json_constant,
            parse_float=_parse_strict_float,
            object_pairs_hook=_reject_dup_keys,
        )
    except (RecursionError, OverflowError) as e:
        raise ValueError("JSON nesting or numeric limit exceeded") from e
    except ValueError as e:
        if "int_max_str_digits" in str(e) or "Exceeds the limit" in str(e):
            raise ValueError("JSON integer exceeds maximum digit limit") from e
        raise
    _validate_json_tree(data, depth_limit)
    return data


def _check_depth_and_cycles(root: object, max_depth: int = _MAX_JSON_DEPTH) -> None:
    seen_active: set[int] = set()
    stack: list[tuple[bool, object, int]] = [(False, root, 0)]
    while stack:
        exiting, node, depth = stack.pop()
        if exiting:
            seen_active.discard(id(node))
            continue
        if isinstance(node, (dict, list)):
            nid = id(node)
            if nid in seen_active:
                raise ValueError("cyclic structure is not allowed")
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError(f"nesting depth exceeds maximum ({max_depth})")
            seen_active.add(nid)
            stack.append((True, node, depth))
            if isinstance(node, dict):
                for v in node.values():
                    if isinstance(v, (dict, list)):
                        stack.append((False, v, next_depth))
            else:
                for v in node:
                    if isinstance(v, (dict, list)):
                        stack.append((False, v, next_depth))


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write returned 0 bytes")
        written += n


def render(text: str, home: str) -> str:
    return text.replace(HOME_TAG, json.dumps(home)[1:-1])


def unrender(text: str, home: str) -> str:
    """Home path back to the tag, only where it is a whole path prefix (not /Users/djbclarkX)."""
    h = re.escape(json.dumps(home)[1:-1])
    return re.sub(r"(?<![\w.-])" + h + r"(?=[/\\\"\s']|$)", HOME_TAG.replace("\\", "\\\\"), text)


def default_roots(home: str) -> list:
    return [Path(__file__).resolve().parent.parent, Path(home) / "src" / "djbclark-ade"]


def is_ade_owned(script: str, home: str, roots) -> bool:
    real = Path(os.path.realpath(script.replace("~", home, 1)))
    if not real.exists():
        return False
    for r in roots:
        try:
            real.relative_to(Path(os.path.realpath(r)))
            return True
        except ValueError:
            continue
    return False


def _norm(cmd: str, home: str) -> str:
    c = cmd.replace('"', "").replace("'", "")
    for h, to in (("${HOME}", "~"), ("$HOME", "~"), (home.rstrip("/") + "/", "~/")):
        c = c.replace(h, to)
    return c


def hook_key(cmd: str, home: str):
    """(script path, graft-hooks subcommand or "") for a command that runs a checkout or ~/.claude hooks/helpers script, else None.

    The key is the script path alone (adversary A2: redirections, `[ ... ]` guards and flags must not change it); only graft-hooks.cjs
    registers several hooks per event, told apart by their subcommand."""
    c = _norm(cmd, home)
    m = _SCRIPT.search(c)
    if not m:
        return None
    script = m.group(0).rstrip(";")
    rest = c[m.end():].split()
    arg = rest[0] if script.endswith("graft-hooks.cjs") and rest and rest[0] not in _OPS and not rest[0].startswith("-") else ""
    return (script, arg)


def _hooks(d: dict) -> list:
    out = []
    for ev, groups in (d.get("hooks") or {}).items():
        for g in groups:
            for h in g.get("hooks", []):
                out.append((ev, g, h))
    return out


def key_paths(d, prefix="") -> set:
    """Every dict key path, bounded in depth and safe against cyclic dicts."""
    out = set()
    if not isinstance(d, dict):
        return out
    seen_active: set[int] = set()
    stack: list[tuple[bool, object, str, int]] = [(False, d, prefix, 0)]
    while stack:
        exiting, node, p, depth = stack.pop()
        if exiting:
            seen_active.discard(id(node))
            continue
        if not isinstance(node, dict):
            continue
        nid = id(node)
        if nid in seen_active:
            raise ValueError("cyclic structure in key_paths")
        if depth >= _MAX_JSON_DEPTH:
            raise ValueError(f"nesting depth exceeds maximum ({_MAX_JSON_DEPTH})")
        seen_active.add(nid)
        stack.append((True, node, p, depth))
        for k, v in node.items():
            q = f"{p}/{k}"
            out.add(q)
            if isinstance(v, dict):
                stack.append((False, v, q, depth + 1))
    return out


_SECRET_KEY = re.compile(r"(?i)(token|secret|passw|api[_-]?key|credential|private[_-]?key|authorization|apikeyhelper|awsauthrefresh|otelheadershelper)")
_SECRET_VAL = re.compile(r"(?i)(sk-[a-z0-9_-]{16,}|gh[pousr]_[a-z0-9]{20,}|xox[abp]-[a-z0-9-]{10,}|AKIA[0-9A-Z]{16}|bearer\s+\S{12,}|[a-f0-9]{40,}|-----BEGIN|github_pat_[a-z0-9_]{20,}|AIza[0-9A-Za-z_-]{35}|eyJ[\w-]+\.[\w-]+\.|[?&](api_?key|token|key)=\S|\b[A-Z_]*(KEY|TOKEN|SECRET)=\S)")


def secret_paths(d, p="") -> list:
    """Key paths holding a secret-shaped key (non-empty string value) or value. Never returns a value."""
    out = []
    seen_active: set[int] = set()
    stack: list[tuple[str, object, str, int]] = [("enter", d, p, 0)]
    while stack:
        kind, node, cur_p, depth = stack.pop()
        if kind == "exit":
            seen_active.discard(id(node))
            continue
        if kind == "hit":
            out.append(cur_p)
            continue
        if isinstance(node, dict):
            nid = id(node)
            if nid in seen_active:
                raise ValueError("cyclic structure in secret_paths")
            if depth >= _MAX_JSON_DEPTH:
                raise ValueError(f"nesting depth exceeds maximum ({_MAX_JSON_DEPTH})")
            seen_active.add(nid)
            stack.append(("exit", node, cur_p, depth))
            items = list(node.items())
            for k, v in reversed(items):
                q = f"{cur_p}/{k}"
                if isinstance(v, str) and v and _SECRET_KEY.search(str(k)):
                    stack.append(("hit", None, q, depth))
                else:
                    stack.append(("enter", v, q, depth + 1))
        elif isinstance(node, list):
            nid = id(node)
            if nid in seen_active:
                raise ValueError("cyclic structure in secret_paths")
            if depth >= _MAX_JSON_DEPTH:
                raise ValueError(f"nesting depth exceeds maximum ({_MAX_JSON_DEPTH})")
            seen_active.add(nid)
            stack.append(("exit", node, cur_p, depth))
            for i in range(len(node) - 1, -1, -1):
                stack.append(("enter", node[i], f"{cur_p}[{i}]", depth + 1))
        elif isinstance(node, str) and _SECRET_VAL.search(node):
            out.append(cur_p)
    return out


def ade_window(tmpl: dict, model: str):
    """The ADE auto-compact window for a model: the template's per-model entry, else its top-level value, else None."""
    ent = (tmpl.get("modelSettings") or {}).get(model)
    for v in (ent.get("autoCompactWindow") if isinstance(ent, dict) else None, tmpl.get("autoCompactWindow")):
        if isinstance(v, int) and not isinstance(v, bool) and v > 0:
            return v
    return None


def merge(live: dict, tmpl: dict, home: str, roots=None, allow_env_add: Iterable[str] = (),
          allow_env_remove: Iterable[str] = (), removed: list | None = None, rewritten: list | None = None):
    """Return (merged, added, not_applied): added/not_applied are lists of key-path strings.

    allow_env_add names env keys that may be added (in the template, absent from live, also when live has no env block);
    allow_env_remove names env keys that may be removed (in live, absent from the template). Both empty by default:
    auto-adding or dropping an env key is exactly the adversary A1 concern ADD_ABSENT avoids, so each is a narrow,
    caller-named opt-in (mirrors codex-env-policy-apply --allow-set-keys). A removal is also appended to ``added`` as
    a path string, and its path is appended to ``removed`` when a list is given, so the caller can exempt exactly
    those paths from the "live key would disappear" refusal. Values are never changed or reported, with one exception
    (R2c): a live ``modelSettings[<model>].autoCompactWindow`` or top-level ``autoCompactWindow`` of exactly ``"auto"``
    becomes the ADE window, and its path is appended to ``rewritten`` when a list is given (the caller exempts it from the same refusal).
    """
    allow_add, allow_remove = frozenset(allow_env_add), frozenset(allow_env_remove)
    _check_depth_and_cycles(live)
    _check_depth_and_cycles(tmpl)
    roots = default_roots(home) if roots is None else roots
    merged = copy.deepcopy(live)
    added, skipped = [], []
    # R1 hooks
    live_keys = {(ev, hook_key(h.get("command", ""), home)) for ev, _, h in _hooks(live)}
    live_twin = {(ev, hook_key(h.get("command", ""), home)): (g, h) for ev, g, h in _hooks(live)}
    live_cmds = {h.get("command") for _, _, h in _hooks(live)}
    for ev, g, h in _hooks(tmpl):
        k = hook_key(h.get("command", ""), home)
        if k is None:
            if h.get("command") in live_cmds:
                continue
            skipped.append(f"/hooks/{ev} (not ADE-owned: {h.get('command', '')[:40]!r})")
            continue
        if (ev, k) in live_keys:
            tw = live_twin.get((ev, k))
            if tw and (tw[0].get("matcher") != g.get("matcher") or tw[1].get("timeout") != h.get("timeout")):
                skipped.append(f"/hooks/{ev}: ADE hook {k[0]} differs in matcher/timeout (live kept)")
            continue
        if not is_ade_owned(k[0], home, roots):
            skipped.append(f"/hooks/{ev}: {k[0]} not added (script missing or not in the djbclark-ade tree)")
            continue
        live_keys.add((ev, k))
        grp = {kk: copy.deepcopy(vv) for kk, vv in g.items() if kk != "hooks"}
        grp["hooks"] = [copy.deepcopy(h)]
        merged.setdefault("hooks", {}).setdefault(ev, []).append(grp)
        added.append(f"/hooks/{ev}: {k[0]}" + (f" {k[1]}" if k[1] else ""))
    # R1b deny union
    if tmpl.get("permissions", {}).get("deny"):
        cur = merged.setdefault("permissions", {}).setdefault("deny", [])
        new_deny = [e for e in tmpl["permissions"]["deny"] if e not in cur]
        cur.extend(new_deny)
        if new_deny:
            added.append(f"/permissions/deny: +{len(new_deny)} entries")
    # R2: a key ABSENT from live is added; a present one is never touched (a differing value is only listed)
    other_hooks = {}

    seen_active: set[tuple[int, int]] = set()
    stack: list[tuple[str, object, object, object, str, int]] = [("enter", live, tmpl, merged, "", 0)]
    while stack:
        kind, a, b, m, p, depth = stack.pop()
        if kind == "exit":
            seen_active.discard((id(a), id(b)))
            continue
        if kind == "log_add":
            added.append(p)
            continue
        if kind == "log_skip":
            skipped.append(p)
            continue
        if kind == "log_remove":
            added.append(f"{p} (key removed from live; --allow-env-remove)")
            if removed is not None:
                removed.append(p)
            continue
        if kind == "drop_empty_env":
            if isinstance(m, dict) and p in m and not m[p]:
                del m[p]
                skipped.append("/env (template only; not on the add list)")
            continue
        if p in ("/hooks", "/permissions/deny"):
            continue
        if isinstance(a, dict) and isinstance(b, dict):
            pair = (id(a), id(b))
            if pair in seen_active:
                raise ValueError("cyclic structure in merge")
            if depth >= _MAX_JSON_DEPTH:
                raise ValueError(f"nesting depth exceeds maximum ({_MAX_JSON_DEPTH})")
            seen_active.add(pair)
            stack.append(("exit", a, b, None, p, depth))
            pending: list[tuple[str, object, object, object, str, int]] = []
            for k in sorted(set(a) | set(b)):
                if k in a and k in b:
                    pending.append(("enter", a[k], b[k], m[k], f"{p}/{k}", depth + 1))
                elif k in b:
                    path = f"{p}/{k}"
                    if any(path == r or path.startswith(r + "/") or p == r for r in ADD_ABSENT) or (p == "/env" and k in allow_add):
                        m[k] = copy.deepcopy(b[k])
                        pending.append(("log_add", None, None, None, f"{path} (key absent from live)", depth))
                    elif path == "/env" and allow_add and isinstance(b[k], dict):
                        # live has no env block: build one holding only the named keys (an empty result is dropped again)
                        m[k] = {}
                        pending.append(("enter", {}, b[k], m[k], path, depth + 1))
                        pending.append(("drop_empty_env", None, None, m, k, depth))
                    else:
                        pending.append(("log_skip", None, None, None, f"{path} (template only; not on the add list)", depth))
                elif k in a:
                    path = f"{p}/{k}"
                    if path == "/env" and allow_remove and isinstance(a[k], dict):
                        pending.append(("enter", a[k], {}, m[k], path, depth + 1))  # the template dropped its whole env block: only the named keys go
                    elif p == "/env" and k in allow_remove:
                        del m[k]
                        pending.append(("log_remove", None, None, None, path, depth))
            stack.extend(reversed(pending))
        elif a != b:
            skipped.append(f"{p} (value differs)")
    # R2c: a per-model "auto" beats the top-level autoCompactWindow, so it is the one live value the apply replaces
    ms = merged.get("modelSettings")
    for model, ent in (ms.items() if isinstance(ms, dict) else ()):
        if not isinstance(ent, dict) or ent.get("autoCompactWindow") != "auto":
            continue
        win = ade_window(tmpl, model)
        if win is None:
            continue
        path = f"/modelSettings/{model}/autoCompactWindow"
        ent["autoCompactWindow"] = win
        skipped[:] = [x for x in skipped if x != f"{path} (value differs)"]
        added.append(f"{path} (\"auto\" replaced by the ADE window)")
        if rewritten is not None:
            rewritten.append(path)
    # R2c, top level: a live top-level "auto" (Claude Code's own 400k prompt writes it back) becomes the template's window
    top = tmpl.get("autoCompactWindow")
    if (merged.get("autoCompactWindow") == "auto" and isinstance(top, int) and not isinstance(top, bool) and top > 0):
        merged["autoCompactWindow"] = top
        skipped[:] = [x for x in skipped if x != "/autoCompactWindow (value differs)"]
        added.append('/autoCompactWindow ("auto" replaced by the ADE window)')
        if rewritten is not None:
            rewritten.append("/autoCompactWindow")
    lr = ((live.get("sandbox") or {}).get("filesystem") or {}).get("denyRead")
    tr = ((tmpl.get("sandbox") or {}).get("filesystem") or {}).get("denyRead")
    if isinstance(lr, list) and isinstance(tr, list):
        extra = [e for e in tr if e not in lr]
        merged["sandbox"]["filesystem"]["denyRead"] = lr + extra
        if extra:
            added.append(f"/sandbox/filesystem/denyRead: +{len(extra)} entries")
        skipped[:] = [x for x in skipped if not x.startswith("/sandbox/filesystem/denyRead ")]
    for s_ in [x for x in skipped if x.startswith("/hooks/") and "(not ADE-owned" in x]:
        ev = s_.split(" ")[0]
        other_hooks[ev] = other_hooks.get(ev, 0) + 1
    skipped[:] = [x for x in skipped if not (x.startswith("/hooks/") and "(not ADE-owned" in x)] + [f"{ev}: {n} non-ADE hook(s)" for ev, n in other_hooks.items()]
    return merged, added, skipped


def _lost(a, b, p, out):
    seen_active: set[int] = set()
    stack: list[tuple[str, object, object, str, int]] = [("enter", a, b, p, 0)]
    while stack:
        kind, cur_a, cur_b, cur_p, depth = stack.pop()
        if kind == "exit":
            seen_active.discard(id(cur_a))
            continue
        if kind == "missing":
            out.append(cur_p)
            continue
        if isinstance(cur_a, dict):
            if not isinstance(cur_b, dict):
                out.append(cur_p or "/")
                continue
            aid = id(cur_a)
            if aid in seen_active:
                raise ValueError("cyclic structure in refuse_if_dropped")
            if depth >= _MAX_JSON_DEPTH:
                raise ValueError(f"nesting depth exceeds maximum ({_MAX_JSON_DEPTH})")
            seen_active.add(aid)
            stack.append(("exit", cur_a, None, cur_p, depth))
            items = list(cur_a.items())
            for k, v in reversed(items):
                q = f"{cur_p}/{k}"
                if k not in cur_b:
                    stack.append(("missing", None, None, q, depth))
                else:
                    stack.append(("enter", v, cur_b[k], q, depth + 1))
        elif isinstance(cur_a, list):
            try:
                lost_elem = not isinstance(cur_b, list) or any(x not in cur_b for x in cur_a)
            except RecursionError as e:
                raise ValueError("nesting depth exceeds maximum in list comparison") from e
            if lost_elem:
                out.append(cur_p + " (list element)")
        else:
            try:
                differs = cur_a != cur_b
            except RecursionError as e:
                raise ValueError("nesting depth exceeds maximum in value comparison") from e
            if differs:
                out.append(cur_p + " (value)")


def refuse_if_dropped(live: dict, merged: dict, allowed: Iterable[str] = ()) -> list:
    """Key paths, list elements or values of live that merged lacks or changed (never expected).

    ``allowed`` are exact key paths ``merge`` reported as removed on purpose (``/env/NAME``); they, and anything
    below them, are not counted. Nothing else is exempt."""
    out: list = []
    _lost(live, merged, "", out)
    ok = tuple(allowed)
    return sorted(x for x in out if not any(x == r or x.startswith(r + "/") or x.startswith(r + " (") for r in ok))


def backup_path(live: Path) -> Path:
    return live.with_name(live.name + ".bak-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))


def write_backup(live: Path, data: bytes, bk: Path) -> Path:
    """Exclusive create with the live file's mode (never overwrites an earlier backup; a collision gets a numeric suffix)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError("backup data must be bytes")
    if not bk.name or bk.name in (".", "..") or "/" in bk.name or "\x00" in bk.name:
        raise ValueError("invalid backup filename")
    real = _resolve_regular_path(live)
    real_dir_fd = _open_dir_nofollow(real.parent)
    try:
        mode = _fstat_regular_mode(real_dir_fd, real.name)
    finally:
        _close_quietly(real_dir_fd)

    payload = bytes(data)
    bk_dir_fd = _open_dir_nofollow(bk.parent)
    try:
        for n in range(100):
            cand = bk if n == 0 else bk.with_name(bk.name + f".{n}")
            cand_name = cand.name
            fd: int | None = None
            created = False
            try:
                fd = os.open(
                    cand_name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                    mode,
                    dir_fd=bk_dir_fd,
                )
                created = True
                os.fchmod(fd, mode)
                _write_all(fd, payload)
                os.fsync(fd)
                os.fsync(bk_dir_fd)
                return cand
            except FileExistsError:
                if created:
                    raise
                continue
            except BaseException:
                _close_quietly(fd)
                fd = None
                if created:
                    try:
                        os.unlink(cand_name, dir_fd=bk_dir_fd)
                    except OSError:
                        pass
                raise
            finally:
                _close_quietly(fd)
        raise OSError("no free backup name")
    finally:
        _close_quietly(bk_dir_fd)


def write_atomic(live: Path, data: dict) -> None:
    payload = (json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    real = _resolve_regular_path(live)
    dir_fd = _open_dir_nofollow(real.parent)
    tmp_name: str | None = None
    fd: int | None = None
    try:
        mode = _fstat_regular_mode(dir_fd, real.name)
        prefix = real.name[:200]
        for _ in range(100):
            cand = f"{prefix}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(
                    cand,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | _O_NOFOLLOW | _O_CLOEXEC,
                    mode,
                    dir_fd=dir_fd,
                )
            except FileExistsError:
                continue
            tmp_name = cand
            break
        if fd is None or tmp_name is None:
            raise OSError("no free temporary filename")
        os.fchmod(fd, mode)
        _write_all(fd, payload)
        os.fsync(fd)
        _close_quietly(fd)
        fd = None
        os.replace(tmp_name, real.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        os.fsync(dir_fd)
    except BaseException:
        _close_quietly(fd)
        fd = None
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        _close_quietly(fd)
        _close_quietly(dir_fd)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--render-template", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--home")
    ap.add_argument("--live")
    ap.add_argument("--template")
    ap.add_argument("--allow-env-add", action="append", default=[], metavar="NAME",
                    help="env key the apply may ADD (in the template, absent from live, also with no live env block); repeatable; none by default")
    ap.add_argument("--allow-env-remove", action="append", default=[], metavar="NAME",
                    help="env key the apply may REMOVE (in live, no longer in the template); repeatable; none by default; "
                         "a key the template still has is never removed, and no value is ever changed")
    try:
        a = ap.parse_args(argv)
        try:
            home = _safe_home() if a.home is None else _validate_cli_text("--home", a.home)
            live_raw = _validate_cli_text("--live", a.live) if a.live is not None else str(Path(home) / ".claude" / "settings.json")
            tmpl_raw = (
                _validate_cli_text("--template", a.template)
                if a.template is not None
                else str(Path(__file__).resolve().parent.parent / "agents" / "claude" / "settings.json.tmpl")
            )
            allow_env_add = [_validate_cli_text("--allow-env-add", name) for name in a.allow_env_add]
            allow_env_remove = [_validate_cli_text("--allow-env-remove", name) for name in a.allow_env_remove]
        except ValueError as e:
            print(f"ade-settings-apply: invalid argument: {_sanitize_err(e)}", file=sys.stderr)
            return 2
        live_p = Path(live_raw)
        tmpl_p = Path(tmpl_raw)
        try:
            live_bytes = _read_regular_bytes(live_p)
            live = _loads_strict_json(live_bytes)
            if not isinstance(live, dict):
                raise ValueError("live settings must be a JSON object")
            tmpl_bytes = _read_regular_bytes(tmpl_p)
            tmpl = _loads_strict_json(render(tmpl_bytes.decode("utf-8"), home))
            if not isinstance(tmpl, dict):
                raise ValueError("template settings must be a JSON object")
        except (OSError, ValueError) as e:
            print(f"ade-settings-apply: cannot read inputs: {e.__class__.__name__}: {_sanitize_err(e)}", file=sys.stderr)
            return 2
        removed: list = []
        rewritten: list = []
        merged, added, skipped = merge(live, tmpl, home, allow_env_add=allow_env_add, allow_env_remove=allow_env_remove, removed=removed,
                                       rewritten=rewritten)
        if a.render_template:
            bad = secret_paths(merged)
            if bad:
                safe_bad = ", ".join(_sanitize_err(x) for x in bad)
                print("ade-settings-apply: --render-template REFUSED, secret-shaped entries at: " + safe_bad, file=sys.stderr)
                return 1
            print(unrender(json.dumps(merged, indent=2, ensure_ascii=False, allow_nan=False), home))
            return 0
        dropped = refuse_if_dropped(live, merged, [*removed, *rewritten])
        rep = {"live": str(live_p), "added": added, "removed": removed, "rewritten": rewritten, "not_applied": skipped, "dropped": dropped, "applied": False, "backup": None,
               "sandbox_added": merged.get("sandbox") if "sandbox" not in live else None}
        rc = 0
        if dropped:
            rc = 1
            safe_dropped = ", ".join(_sanitize_err(x) for x in dropped)
            print("ade-settings-apply: REFUSED, live key paths would disappear: " + safe_dropped, file=sys.stderr)
        elif a.apply and merged != live:
            try:
                current_bytes = _read_regular_bytes(live_p)
            except (OSError, ValueError) as e:
                print(f"ade-settings-apply: cannot re-read live file: {e.__class__.__name__}: {_sanitize_err(e)}", file=sys.stderr)
                return 2
            if current_bytes != live_bytes:
                print("ade-settings-apply: live file changed while merging; nothing written, rerun", file=sys.stderr)
                return 1
            try:
                real_live = _resolve_regular_path(live_p)
                try:
                    pfd = _open_dir_nofollow(live_p.parent)
                except OSError as e:
                    if e.errno not in (errno.ELOOP, errno.ENOTDIR):
                        raise
                    bk = backup_path(real_live)
                else:
                    _close_quietly(pfd)
                    bk = backup_path(live_p)
                bk = write_backup(live_p, live_bytes, bk)
                write_atomic(live_p, merged)
            except (OSError, ValueError) as e:
                print(f"ade-settings-apply: cannot write live file: {e.__class__.__name__}: {_sanitize_err(e)}", file=sys.stderr)
                return 2
            rep.update(applied=True, backup=str(bk))
        if a.json:
            print(json.dumps(rep, indent=2, allow_nan=False))
        else:
            verb = "applied" if rep["applied"] else ("would add" if added else "nothing to add")
            print(f"settings: {verb}: {len(added)} item(s) from the template" + (f" (backup {rep['backup']})" if rep["backup"] else ""))
            for x in added:
                print("  + " + x)
            for x in skipped:
                print("  template differs, not applied: " + x)
            if rep["sandbox_added"] is not None:  # it changes Bash behaviour for every new session: show all of it
                print("  the /sandbox block added:")
                for ln in json.dumps(rep["sandbox_added"], indent=2, allow_nan=False).splitlines():
                    print("    " + ln)
        return rc
    except KeyboardInterrupt:
        print("ade-settings-apply: interrupted", file=sys.stderr)
        return 130
    except (OverflowError, RecursionError) as e:
        print(f"ade-settings-apply: limit exceeded: {e.__class__.__name__}: {_sanitize_err(e)}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print(f"ade-settings-apply: error: {e.__class__.__name__}: {_sanitize_err(e)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
