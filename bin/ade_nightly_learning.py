"""Offline nightly-learning admission primitives; no runner or adoption authority."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import stat
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

_MAX_JSON_BYTES = 1 * 1024 * 1024
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


def _has_control_chars(text: str) -> bool:
    return any(ord(c) < 32 or 0x7F <= ord(c) <= 0x9F for c in text)


def _coerce_path(path) -> Path:
    if isinstance(path, (bytes, bytearray, bool)):
        raise ValueError("invalid path")
    try:
        raw = os.fspath(path)
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid path") from exc
    if not isinstance(raw, str) or not raw or not raw.strip() or _has_control_chars(raw):
        raise ValueError("invalid path")
    if raw.lstrip().startswith("~"):
        if raw != raw.lstrip():
            raise ValueError("invalid path")
        if (raw == "~" or raw.startswith("~/")) and not os.environ.get("HOME", "").strip():
            raise ValueError("invalid path")
        try:
            p = Path(raw).expanduser()
        except (RuntimeError, ValueError, OSError) as exc:
            raise ValueError("invalid path") from exc
        if str(p).startswith("~"):
            raise ValueError("invalid path")
    else:
        p = Path(raw)
    if (
        raw.endswith(("/", os.sep))
        or (os.altsep and raw.endswith(os.altsep))
        or raw in {".", ".."}
        or raw.endswith("/.")
        or raw.endswith("/..")
        or not p.name
        or p.name in {".", ".."}
    ):
        raise ValueError("invalid path")
    return p


def _unique_json_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _reject_nonfinite(token):
    raise ValueError("non-finite JSON number")


def _read_json_file(path):
    path = _coerce_path(path)
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("expected regular file")
        if st.st_size > _MAX_JSON_BYTES:
            raise ValueError("JSON file exceeds size limit")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, _MAX_JSON_BYTES + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_JSON_BYTES:
                raise ValueError("JSON file exceeds size limit")
            chunks.append(chunk)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        text = b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid UTF-8 JSON input") from exc
    return json.loads(text, object_pairs_hook=_unique_json_pairs, parse_constant=_reject_nonfinite)


def natural(value, *, positive=False):
    if type(value) is not int or value < (1 if positive else 0):
        raise ValueError("expected integer token count")
    return value


def validate_ledger(data):
    if not isinstance(data, dict) or set(data) != {"schema_version", "limit", "reservations"}:
        raise ValueError("invalid budget ledger")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ValueError("unsupported budget ledger")
    natural(data["limit"], positive=True)
    if not isinstance(data["reservations"], dict):
        raise ValueError("invalid reservations")
    for call_id, tokens in data["reservations"].items():
        if not isinstance(call_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", call_id):
            raise ValueError("invalid call id")
        natural(tokens, positive=True)
    if sum(data["reservations"].values()) > data["limit"]:
        raise ValueError("ledger exceeds budget")
    return data


@contextmanager
def locked(path):
    # Stable sidecar inode: replacing the ledger must not replace its lock.
    path = _coerce_path(path)
    lock_path = path.with_name(path.name + ".lock")
    fd = os.open(
        lock_path,
        os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
        0o600,
    )
    acquired = False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("lock path is not a regular file")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        acquired = True
        yield
    finally:
        if acquired:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def atomic_write(path, data):
    path = _coerce_path(path)
    if path.is_symlink():
        raise ValueError("refusing to overwrite symlink")
    try:
        st = path.lstat()
    except FileNotFoundError:
        pass
    else:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError("refusing to overwrite symlink")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("refusing to overwrite non-regular file")
    fd, name = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    fd_owned = True
    try:
        os.fchmod(fd, 0o600)
        out = os.fdopen(fd, "w", encoding="utf-8")
        fd_owned = False
        with out:
            json.dump(data, out, sort_keys=True, allow_nan=False)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
        dir_fd = os.open(path.parent, os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
        try:
            os.fsync(dir_fd)
        finally:
            try:
                os.close(dir_fd)
            except OSError:
                pass
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(name)
        except OSError:
            pass


def init_budget(path, limit):
    natural(limit, positive=True)
    path = _coerce_path(path)
    with locked(path):
        if path.exists() or path.is_symlink():
            raise ValueError("budget already exists; cannot reset or increase it")
        atomic_write(path, {"schema_version": 1, "limit": limit, "reservations": {}})


def reserve(path, call_id, tokens):
    """Charge a complete worst-case call bound before returning admission."""
    natural(tokens, positive=True)
    if not isinstance(call_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", call_id):
        raise ValueError("invalid call id")
    path = _coerce_path(path)
    with locked(path):
        data = validate_ledger(_read_json_file(path))
        used = sum(data["reservations"].values())
        if call_id in data["reservations"]:
            return {"admitted": False, "reason": "duplicate-call", "remaining": data["limit"] - used}
        if tokens > data["limit"] - used:
            return {"admitted": False, "reason": "budget-exhausted", "remaining": data["limit"] - used}
        data["reservations"][call_id] = tokens
        atomic_write(path, data)
        return {"admitted": True, "reason": "reserved", "remaining": data["limit"] - used - tokens}


def classify(proposal):
    """Classify a trusted review manifest, never trust a proposal's self-label."""
    if not isinstance(proposal, dict) or set(proposal) != {"changes", "injection"}:
        raise ValueError("expected changes and injection")
    changes = proposal["changes"]
    if not isinstance(changes, list) or not changes:
        raise ValueError("expected nonempty changes")
    injection = proposal["injection"]
    if not isinstance(injection, str) or injection not in {"clear", "suspected", "unknown"}:
        raise ValueError("invalid injection assessment")
    standing = False
    local = True
    seen = set()
    for change in changes:
        if not isinstance(change, dict) or set(change) != {"path", "effect"}:
            raise ValueError("expected path and reviewed effect")
        path, effect = change["path"], change["effect"]
        if not isinstance(path, str) or not path or "\\" in path or _has_control_chars(path):
            raise ValueError("invalid repository path")
        parts = path.split("/")
        if PurePosixPath(path).is_absolute() or any(p in {"", ".", ".."} for p in parts) or path in seen:
            raise ValueError("noncanonical or duplicate repository path")
        seen.add(path)
        if not isinstance(effect, str) or effect not in {"skill-local", "standing-order", "other", "unknown"}:
            raise ValueError("invalid reviewed effect")
        policy_path = parts[-1].upper() in {"AGENTS.MD", "CLAUDE.MD", "GEMINI.MD"} or path == "cursor/home-agents.mdc"
        standing |= policy_path or effect == "standing-order"
        local &= len(parts) >= 3 and parts[0] == "skills" and effect == "skill-local" and not policy_path
    kind = "standing-order" if standing else "skill-only" if local else "other"
    return {
        "schema_version": 1, "classification": kind,
        "proposal_allowed": injection == "clear",
        "blocked_reason": None if injection == "clear" else "injection-" + injection,
        "reviewed_adoption_candidate": kind == "skill-only" and injection == "clear",
        "adoption_authorized": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init")
    init.add_argument("ledger", type=str)
    init.add_argument("--limit", type=int, required=True)
    charge = commands.add_parser("reserve")
    charge.add_argument("ledger", type=str)
    charge.add_argument("--call-id", required=True)
    charge.add_argument("--tokens", type=int, required=True)
    proposal = commands.add_parser("classify")
    proposal.add_argument("manifest", type=str)
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            init_budget(args.ledger, args.limit)
            result = {"initialized": True}
        elif args.command == "reserve":
            result = reserve(args.ledger, args.call_id, args.tokens)
        else:
            result = classify(_read_json_file(_coerce_path(args.manifest)))
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        return 0 if result.get("admitted", result.get("proposal_allowed", True)) else 3
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError, RecursionError):
        # No payload, filenames or provider text in error output.
        print(json.dumps({"error": "invalid or unavailable admission input", "adoption_authorized": False}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
