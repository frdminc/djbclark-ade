"""Fork enrollment inspection and fail-closed ADE installer containment.

Foundation only: validates policy and holds managed installer commands. It does
not qualify artifacts, execute adapters, synchronize forks or promote releases.
The installer always reads policy beside this module, never from a catalog's
--root, an environment override or caller-supplied qualification evidence.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tomllib
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

POLICY_PATH = Path(__file__).resolve().parent.parent / "config" / "forks.toml"
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_MAX_POLICY_BYTES = 1_048_576
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
IDENTIFIER = re.compile(r"^[a-z0-9][a-z0-9._-]*\Z")
NPM_PACKAGE = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*\Z")
TAG_PREFIX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*\Z")
BRANCH_CHANNEL_REF = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._/-]*\Z")


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in value)


def _sanitize(value: object) -> str:
    return _CTRL_RE.sub(lambda match: f"\\x{ord(match.group(0)):02x}", str(value))


def _valid_channel(value: object) -> bool:
    if not isinstance(value, str):
        return False
    if IDENTIFIER.fullmatch(value):
        return True
    if value.startswith("branch:"):
        branch = value.removeprefix("branch:")
        if (
            not BRANCH_CHANNEL_REF.fullmatch(branch)
            or branch.endswith("/")
            or branch.endswith(".")
            or ".." in branch
            or "//" in branch
        ):
            return False
        parts = branch.split("/")
        return all(part and not part.startswith(".") and not part.endswith(".lock") for part in parts)
    return False
STRATEGIES = {"merge", "patch-queue", "master-snapshot"}
FIELDS = {
    "id", "owner", "upstream", "fork", "channel", "tag_prefix", "strategy",
    "compatibility_group", "catalog_ids", "npm_packages", "required_features",
    "patch_manifest",
}


class PolicyError(ValueError):
    """Unreadable, unsupported or ambiguous enrollment policy."""


def _coerce_policy_path(raw: object) -> Path:
    if isinstance(raw, (bool, bytes, bytearray)) or not isinstance(raw, (str, os.PathLike)):
        raise PolicyError("invalid fork policy path")
    try:
        text = os.fspath(raw)
    except TypeError as error:
        raise PolicyError("invalid fork policy path") from error
    if not isinstance(text, str):
        raise PolicyError("invalid fork policy path")
    if (
        not text
        or text.strip() == ""
        or text != text.strip()
        or _has_ctrl(text)
        or text.endswith("/")
        or text.endswith(os.sep)
        or bool(os.altsep and text.endswith(os.altsep))
        or text in (".", "..")
        or text.split("/")[-1] in ("", ".", "..")
        or text.split(os.sep)[-1] in ("", ".", "..")
    ):
        raise PolicyError(f"invalid fork policy path: {_sanitize(text)}")
    if text.startswith("~"):
        home = os.environ.get("HOME", "")
        if not home.strip() or _has_ctrl(home):
            raise PolicyError(f"cannot expand fork policy path without valid HOME: {_sanitize(text)}")
        try:
            expanded = os.path.expanduser(text)
        except (OSError, RuntimeError, ValueError) as error:
            raise PolicyError(f"invalid fork policy path: {_sanitize(text)}") from error
        if (
            not expanded
            or expanded.strip() == ""
            or expanded != expanded.strip()
            or expanded.startswith("~")
            or _has_ctrl(expanded)
            or expanded.endswith("/")
            or expanded.endswith(os.sep)
            or bool(os.altsep and expanded.endswith(os.altsep))
            or expanded in (".", "..")
            or expanded.split("/")[-1] in ("", ".", "..")
            or expanded.split(os.sep)[-1] in ("", ".", "..")
        ):
            raise PolicyError(f"invalid fork policy path: {_sanitize(text)}")
        text = expanded
    return Path(text)


def _read_regular_file_utf8(path: Path, *, max_bytes: int = _MAX_POLICY_BYTES) -> str:
    safe_path = _sanitize(path)
    if max_bytes < 0:
        raise PolicyError("invalid fork policy size limit")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise PolicyError(f"cannot read fork policy {safe_path}: {type(error).__name__}") from error
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PolicyError(f"cannot read fork policy {safe_path}: not a regular file")
        if st.st_size > max_bytes:
            raise PolicyError(f"cannot read fork policy {safe_path}: exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise PolicyError(f"cannot read fork policy {safe_path}: exceeds {max_bytes} bytes")
        return b"".join(chunks).decode("utf-8")
    except (OSError, UnicodeError) as error:
        raise PolicyError(f"cannot read fork policy {safe_path}: {type(error).__name__}") from error
    finally:
        os.close(fd)


def load_policy(path: str | os.PathLike[str] | None = None) -> list[dict[str, Any]]:
    """Validate the complete policy; empty or damaged policy never means unmanaged."""
    resolved_path = _coerce_policy_path(POLICY_PATH if path is None else path)
    raw_text = _read_regular_file_utf8(resolved_path)
    try:
        data = tomllib.loads(raw_text)
    except (OSError, UnicodeError, ValueError, RecursionError) as error:
        raise PolicyError(f"cannot read fork policy {_sanitize(resolved_path)}: {type(error).__name__}") from error
    if set(data) != {"schema_version", "component"} or type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        raise PolicyError("fork policy requires schema_version=1 and component array only")
    rows = data["component"]
    if not isinstance(rows, list) or not rows:
        raise PolicyError("fork policy requires a nonempty component array")
    ids: set[str] = set()
    catalog_ids: set[str] = set()
    enrolled_npm_packages: set[str] = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) - FIELDS:
            raise PolicyError("unknown fork component fields")
        for key in ("id", "owner", "compatibility_group"):
            value = row.get(key)
            if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
                raise PolicyError(f"invalid fork component {key}")
        if not _valid_channel(row.get("channel")):
            raise PolicyError("invalid fork component channel")
        if row["id"] in ids:
            raise PolicyError(f"duplicate fork id: {row['id']}")
        ids.add(row["id"])
        if not isinstance(row.get("strategy"), str) or row["strategy"] not in STRATEGIES:
            raise PolicyError(f"invalid strategy for {row['id']}")
        for key in ("upstream", "fork"):
            value = row.get(key)
            if not isinstance(value, str) or _has_ctrl(value) or any(c.isspace() for c in value):
                raise PolicyError(f"invalid {key} URL for {row['id']}")
            try:
                url = urlsplit(value)
                hostname = url.hostname or ""
                path_parts = [part for part in url.path.split("/") if part]
                valid = (
                    url.scheme == "https"
                    and bool(hostname)
                    and hostname not in (".", "..")
                    and not _has_ctrl(hostname)
                    and not any(c.isspace() for c in hostname)
                    and bool(path_parts)
                    and all(part not in (".", "..") for part in path_parts)
                    and not _has_ctrl(url.path)
                    and not any(c.isspace() for c in url.path)
                    and "@" not in url.netloc
                    and not (url.username or url.password or url.query or url.fragment or url.port is not None)
                    and "?" not in value
                    and "#" not in value
                )
            except ValueError:
                valid = False
            if not valid:
                raise PolicyError(f"{key} must be a credential-free HTTPS repository URL")
        for key in ("catalog_ids", "required_features"):
            values = row.get(key)
            if not isinstance(values, list) or (key == "required_features" and not values):
                raise PolicyError(f"{key} must be an array for {row['id']}")
            if any(not isinstance(v, str) or not IDENTIFIER.fullmatch(v) for v in values) or len(set(values)) != len(values):
                raise PolicyError(f"invalid or duplicate {key} for {row['id']}")
        for cid in row["catalog_ids"]:
            if cid in catalog_ids:
                raise PolicyError(f"catalog id enrolled twice: {cid}")
            catalog_ids.add(cid)
        npm_packages = row.get("npm_packages")
        if npm_packages is not None:
            if not isinstance(npm_packages, list):
                raise PolicyError(f"npm_packages must be an array for {row['id']}")
            if (
                any(
                    not isinstance(v, str)
                    or not NPM_PACKAGE.fullmatch(v)
                    or ".." in v
                    for v in npm_packages
                )
                or len(set(npm_packages)) != len(npm_packages)
            ):
                raise PolicyError(f"invalid or duplicate npm_packages for {row['id']}")
            for pkg in npm_packages:
                if pkg in enrolled_npm_packages:
                    raise PolicyError(f"npm package enrolled twice: {pkg}")
                enrolled_npm_packages.add(pkg)
        manifest = row.get("patch_manifest")
        if row["strategy"] == "patch-queue" and not isinstance(manifest, str):
            raise PolicyError(f"patch-queue requires patch_manifest for {row['id']}")
        if manifest is not None and (
            not isinstance(manifest, str)
            or not manifest
            or _has_ctrl(manifest)
            or manifest != manifest.strip()
            or manifest.endswith("/")
            or "//" in manifest
            or "\\" in manifest
            or manifest in (".", "..")
            or Path(manifest).is_absolute()
            or PurePosixPath(manifest).is_absolute()
            or any(part in ("", ".", "..") for part in manifest.split("/"))
            or any(part in (".", "..") for part in PurePosixPath(manifest).parts)
            or any(part in (".", "..") for part in Path(manifest).parts)
        ):
            raise PolicyError("patch_manifest must be a portable repository-relative path")
        tag_prefix = row.get("tag_prefix")
        if tag_prefix is not None and (
            not isinstance(tag_prefix, str)
            or not TAG_PREFIX.fullmatch(tag_prefix)
            or tag_prefix.endswith("/")
            or ".." in tag_prefix
            or "//" in tag_prefix
        ):
            raise PolicyError(f"invalid tag_prefix for {row['id']}")
    return rows


def installer_hold(component_id: str) -> str | None:
    """Re-read trusted policy immediately before execution; no allow override.

    Unavailable policy holds every installer command. An enrolled catalog ID is
    held even when the candidate catalog changes its source/argv. Adapters and
    evidence verification must land before any managed command can be released.
    """
    if not isinstance(component_id, str) or _has_ctrl(component_id) or not component_id:
        return "fork_policy_unavailable: invalid component id; installer execution held"
    try:
        rows = load_policy()
    except PolicyError:
        return "fork_policy_unavailable: installer execution held; restore trusted config/forks.toml"
    for row in rows:
        if component_id in row["catalog_ids"]:
            return f"fork_managed: {row['id']} requires a qualified promotion adapter; generic install/update/repair refused"
    return None


def inspect_policy(rows: list[dict[str, Any]], ids: list[str] | tuple[str, ...] | set[str]) -> dict[str, Any]:
    """Report enrollment, never infer qualification from valid configuration."""
    if not isinstance(rows, list):
        raise PolicyError("fork policy rows must be a list of component dictionaries")
    row_ids: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            raise PolicyError("fork policy rows must be a list of component dictionaries")
        row_id = row.get("id")
        catalog_ids = row.get("catalog_ids")
        if not isinstance(row_id, str) or not row_id or _has_ctrl(row_id):
            raise PolicyError("fork policy row has invalid id")
        if not isinstance(catalog_ids, list) or any(not isinstance(cid, str) or not cid or _has_ctrl(cid) for cid in catalog_ids):
            raise PolicyError(f"fork policy row {_sanitize(row_id)} has invalid catalog_ids")
        row_ids.add(row_id)
    if not isinstance(ids, (list, tuple, set)) or any(not isinstance(item, str) for item in ids):
        raise PolicyError("requested fork ids must be a sequence or set of strings")
    unknown = set(ids) - row_ids
    if unknown:
        raise PolicyError("unknown fork id(s): " + ", ".join(_sanitize(item) for item in sorted(unknown)))
    return {
        "schema_version": 1,
        "policy_valid": True,
        "stage": "containment",
        "components": [
            {
                **row,
                "upstream_revision": None,
                "candidate_revision": None,
                "installed_revision": None,
                "running_revision": None,
                "eligible": False,
                "authorized": False,
                "reason": "qualification_unavailable",
                "detail": "enrollment only; feature IDs are requirements, not test results; runtime not observed",
                "installer_action": "hold" if row["catalog_ids"] else "outside-ade-catalog",
            }
            for row in rows if not ids or row["id"] in ids
        ],
    }


def main(argv: list[str] | None = None) -> int:
    try:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("command", choices=("status", "check"))
        parser.add_argument("--id", action="append", default=[], help="enrollment ID; repeatable")
        parser.add_argument("--policy", type=str, default=None, help="inspect another policy (does not override installer enforcement)")
        parser.add_argument("--json", action="store_true")
        args = parser.parse_args(argv)
        try:
            report = inspect_policy(load_policy(args.policy), args.id)
        except PolicyError as error:
            safe_error = _sanitize(error)
            if args.json:
                print(
                    json.dumps(
                        {"schema_version": 1, "policy_valid": False, "eligible": False, "error": safe_error},
                        allow_nan=False,
                    )
                )
            else:
                print(f"ade-fork: {safe_error}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
        else:
            print("ade-fork: policy valid; qualification and activation unavailable")
            for row in report["components"]:
                print(f"  {_sanitize(row['id'])}: {_sanitize(row['installer_action'])}; eligible=false; runtime unknown")
        # check is a readiness check, not a policy-lint success masquerading as
        # permission to install. Every enrolled component is held in this phase.
        return 1 if args.command == "check" else 0
    except KeyboardInterrupt:
        return 130
