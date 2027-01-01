#!/usr/bin/env -S python3 -I
"""Durable local claims and receipts for caller-owned external effects."""
from __future__ import annotations

import argparse
import json
import math
import os
import sqlite3
import stat
import sys
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator
from uuid import uuid4

_APPLICATION_ID = 0x4144454C
_BUSY_TIMEOUT_S = 5
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_EFFECTS = """CREATE TABLE effects (
    effect_key TEXT PRIMARY KEY NOT NULL,
    action_digest TEXT NOT NULL,
    owner TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    claim_token TEXT NOT NULL,
    lease_until REAL NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('claimed', 'committed', 'failed')),
    outcome TEXT,
    CHECK ((status = 'claimed') = (outcome IS NULL))
)"""


class EffectError(Exception):
    """The ledger did not grant the requested operation."""


class StaleEpoch(EffectError):
    """The supplied owner and epoch are not current."""


class EffectConflict(EffectError):
    """The key is already bound to a different action or is settled."""


class EffectBusy(EffectError):
    """The current owner already holds a live claim for this key."""


class EffectUncertain(EffectError):
    """A claim has no durable outcome and requires external reconciliation."""


class EffectFailed(EffectError):
    """A previous claim recorded a terminal failure for this key."""

    def __init__(self, error: Any) -> None:
        super().__init__("effect already recorded a failure")
        self.error = error


@dataclass(frozen=True)
class Replay:
    """A committed outcome. Only a Claim grants permission to attempt the effect."""

    result: Any


@dataclass(frozen=True)
class Claim:
    _ledger: EffectLedger
    effect_key: str
    owner: str
    epoch: int
    _token: str

    def commit(self, result: Any) -> None:
        self._ledger._settle(self, "committed", result)

    def fail(self, error: Any) -> None:
        """Record a known terminal failure. Leave ambiguous outcomes unsettled."""
        self._ledger._settle(self, "failed", error)


def _check_private_file(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise EffectError(f"expected an owner-only regular ledger file: {path}")
    return True


def _ledger_initialized(db: sqlite3.Connection) -> bool:
    application_id, has_schema = db.execute(
        """SELECT (SELECT application_id FROM pragma_application_id),
                  EXISTS (SELECT 1 FROM sqlite_schema)"""
    ).fetchone()
    if application_id == _APPLICATION_ID:
        return True
    if application_id == 0 and not has_schema:
        return False
    raise EffectError("database belongs to a different application")


def _enable_wal(db: sqlite3.Connection) -> None:
    deadline = time.monotonic() + _BUSY_TIMEOUT_S
    while True:
        try:
            if db.execute("PRAGMA journal_mode").fetchone()[0] == "wal":
                return
            if db.execute("PRAGMA journal_mode = WAL").fetchone()[0] != "wal":
                raise EffectError("could not enable SQLite WAL")
            return
        except sqlite3.OperationalError as exc:
            # Concurrent first opens can see BUSY before SQLite's busy handler runs.
            primary_code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
            if primary_code != sqlite3.SQLITE_BUSY or time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def _validate_text(value: str, name: str) -> None:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError(f"{name} must be a nonempty string without NUL characters")


def _validate_authority(owner: str, epoch: int) -> None:
    _validate_text(owner, "owner")
    if type(epoch) is not int or not 0 < epoch < 2**63:
        raise ValueError("epoch must be a positive SQLite integer")


def _authority(db: sqlite3.Connection) -> tuple[str, int] | None:
    row = db.execute("SELECT owner, epoch FROM lead_epoch WHERE singleton = 1").fetchone()
    return tuple(row) if row is not None else None


def _has_ctrl(value: str) -> bool:
    return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _sanitize(value: object) -> str:
    return "".join(
        f"\\x{ord(ch):02x}" if ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F else ch
        for ch in str(value)
    )


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token}")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON float: {token}")
    return value


def _loads_strict(text: str) -> Any:
    if not isinstance(text, str):
        raise EffectError("corrupt ledger outcome JSON")
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_json_pairs,
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
        )
    except (ValueError, TypeError, RecursionError) as exc:
        raise EffectError("corrupt ledger outcome JSON") from exc


def _safe_home() -> Path | None:
    raw = os.environ.get("HOME", "")
    if not raw.strip() or _has_ctrl(raw):
        return None
    home = Path(raw)
    return home if home.is_absolute() else None


def _coerce_ledger_path(raw: object, *, label: str = "ledger path") -> Path:
    if isinstance(raw, bool) or isinstance(raw, (bytes, bytearray)):
        raise ValueError(f"{label} must be a str or os.PathLike[str]")
    if isinstance(raw, os.PathLike):
        text = os.fspath(raw)
    elif isinstance(raw, str):
        text = raw
    else:
        raise ValueError(f"{label} must be a str or os.PathLike[str]")
    if not isinstance(text, str):
        raise ValueError(f"{label} must be a str or os.PathLike[str]")
    if not text or not text.strip():
        raise ValueError(f"{label} must not be empty or contain only whitespace")
    if _has_ctrl(text):
        raise ValueError(f"{label} must not contain control characters")
    seps = ("/", os.sep) + ((os.altsep,) if os.altsep else ())
    normalized = text
    for sep in seps:
        if sep != "/":
            normalized = normalized.replace(sep, "/")
    if normalized.split("/")[-1] in ("", ".", ".."):
        raise ValueError(f"{label} must refer to a file, not a directory")
    if text.startswith("~"):
        if len(text) == 1:
            raise ValueError(f"{label} must refer to a file, not a directory")
        if text[1] not in seps:
            raise ValueError(f"{label} must not use ~user expansion")
        home = _safe_home()
        if home is None:
            raise ValueError(f"{label} requires a valid absolute HOME for ~ expansion")
        expanded = Path(str(home) + text[1:])
    else:
        expanded = Path(text)
    return expanded.absolute()


class EffectLedger:
    """One SQLite database per lead ownership chain on a local filesystem."""

    def __init__(self, path: Path | str | None = None) -> None:
        if path is None:
            configured = os.environ.get("ADE_EFFECT_LEDGER_DB", "")
            if configured:
                self.path = _coerce_ledger_path(configured, label="ADE_EFFECT_LEDGER_DB")
            else:
                home = _safe_home()
                if home is None:
                    raise ValueError(
                        "HOME must be set to a valid absolute path when ADE_EFFECT_LEDGER_DB is unset"
                    )
                self.path = (home / ".local" / "state" / "ade" / "effect-ledger.sqlite").absolute()
        else:
            self.path = _coerce_ledger_path(path)

    def _check_files(self) -> bool:
        exists = _check_private_file(self.path)
        for suffix in ("-wal", "-shm", "-journal"):
            _check_private_file(Path(str(self.path) + suffix))
        return exists

    def _check_parent(self) -> None:
        parent = self.path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode):
            raise EffectError("ledger directory must be a real directory")
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
            raise EffectError("ledger directory must be owner-controlled")

    def _prepare(self) -> None:
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._check_parent()
        if self._check_files():
            return
        try:
            fd = os.open(
                self.path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                0o600,
            )
        except FileExistsError:
            self._check_files()
        else:
            with os.fdopen(fd, "wb") as handle:
                os.fchmod(handle.fileno(), 0o600)

    def _connect(self, mode: str) -> sqlite3.Connection:
        self._check_parent()
        db = sqlite3.connect(
            f"{self.path.as_uri()}?mode={mode}",
            uri=True,
            timeout=_BUSY_TIMEOUT_S,
            isolation_level=None,
        )
        db.row_factory = sqlite3.Row
        return db

    @contextmanager
    def _write(self, *, create: bool = False) -> Iterator[sqlite3.Connection]:
        if create:
            self._prepare()
        elif not self._check_files():
            raise StaleEpoch("no active lead epoch in this ledger")
        with closing(self._connect("rw")) as db:
            if not _ledger_initialized(db) and not create:
                raise StaleEpoch("no active lead epoch in this ledger")
            _enable_wal(db)
            db.execute("PRAGMA synchronous = FULL")
            with db:
                db.execute("BEGIN IMMEDIATE")
                if create and not _ledger_initialized(db):
                    db.execute("""CREATE TABLE lead_epoch (
                        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                        owner TEXT NOT NULL, epoch INTEGER NOT NULL
                    )""")
                    db.execute(_EFFECTS)
                    db.execute(f"PRAGMA application_id = {_APPLICATION_ID}")
                yield db

    def advance_epoch(self, owner: str, epoch: int) -> None:
        """Record an independently verified lead grant before admitting claims."""
        _validate_authority(owner, epoch)
        with self._write(create=True) as db:
            current = _authority(db)
            if current == (owner, epoch):
                return
            if current is not None and epoch <= current[1]:
                raise StaleEpoch("lead epoch must increase on an ownership change")
            db.execute("INSERT OR REPLACE INTO lead_epoch VALUES (1, ?, ?)", (owner, epoch))

    def claim(self, effect_key: str, action_digest: str, owner: str, epoch: int,
              lease_s: float) -> Claim | Replay:
        _validate_text(effect_key, "effect_key")
        _validate_text(action_digest, "action_digest")
        _validate_authority(owner, epoch)
        if type(lease_s) not in (int, float):
            raise ValueError("lease_s must be positive and finite")
        try:
            valid_lease = math.isfinite(lease_s) and lease_s > 0
        except OverflowError as exc:
            raise ValueError("lease_s must be positive and finite") from exc
        if not valid_lease:
            raise ValueError("lease_s must be positive and finite")
        with self._write() as db:
            if _authority(db) != (owner, epoch):
                raise StaleEpoch("claim requires the current lead owner and epoch")
            now = time.time()
            row = db.execute("SELECT * FROM effects WHERE effect_key = ?", (effect_key,)).fetchone()
            if row is not None:
                if row["action_digest"] != action_digest:
                    raise EffectConflict("effect key is bound to a different action digest")
                if row["status"] == "committed":
                    return Replay(_loads_strict(row["outcome"]))
                if row["status"] == "failed":
                    raise EffectFailed(_loads_strict(row["outcome"]))
                if (row["owner"], row["epoch"]) != (owner, epoch) or row["lease_until"] <= now:
                    raise EffectUncertain("unsettled effect requires reconciliation")
                raise EffectBusy("effect already has a live claim")
            try:
                lease_until = now + lease_s
            except OverflowError as exc:
                raise ValueError("lease_s must yield a representable future deadline") from exc
            if not math.isfinite(lease_until) or lease_until <= now:
                raise ValueError("lease_s must yield a representable future deadline")
            token = uuid4().hex
            db.execute(
                "INSERT INTO effects VALUES (?, ?, ?, ?, ?, ?, 'claimed', NULL)",
                (effect_key, action_digest, owner, epoch, token, lease_until),
            )
        return Claim(self, effect_key, owner, epoch, token)

    def _settle(self, claim: Claim, status: str, outcome: Any) -> None:
        if not isinstance(claim, Claim):
            raise ValueError("claim must be a Claim")
        if status not in ("committed", "failed"):
            raise ValueError("status must be 'committed' or 'failed'")
        try:
            encoded = json.dumps(outcome, allow_nan=False, ensure_ascii=True)
        except (ValueError, TypeError, RecursionError) as exc:
            raise ValueError("outcome must be strict JSON-serializable") from exc
        with self._write() as db:
            if _authority(db) != (claim.owner, claim.epoch):
                raise StaleEpoch("settlement requires the current lead owner and epoch")
            row = db.execute(
                """SELECT status, lease_until FROM effects
                   WHERE effect_key = ? AND owner = ? AND epoch = ? AND claim_token = ?""",
                (claim.effect_key, claim.owner, claim.epoch, claim._token),
            ).fetchone()
            if row is None or row["status"] != "claimed":
                raise EffectConflict("effect claim is missing or already settled")
            if row["lease_until"] <= time.time():
                raise EffectUncertain("expired effect requires reconciliation")
            db.execute(
                "UPDATE effects SET status = ?, outcome = ? WHERE effect_key = ?",
                (status, encoded, claim.effect_key),
            )

    def _read(self, key: str | None, *, show_outcome: bool = False) -> list[dict[str, Any]]:
        if not self._check_files():
            return []
        with closing(self._connect("ro")) as db, db:
            db.execute("BEGIN")
            if not _ledger_initialized(db):
                return []
            current = _authority(db)
            columns = "effect_key, action_digest, owner, epoch, lease_until, status"
            if show_outcome:
                columns += ", outcome"
            query = f"SELECT {columns} FROM effects"
            if key is None:
                rows = db.execute(query + " ORDER BY effect_key").fetchall()
            else:
                rows = db.execute(query + " WHERE effect_key = ?", (key,)).fetchall()
        now = time.time()
        records = []
        for row in rows:
            record = dict(row)
            if record["status"] == "claimed" and (
                current != (record["owner"], record["epoch"]) or record["lease_until"] <= now
            ):
                record["status"] = "uncertain"
            if show_outcome and record["outcome"] is not None:
                record["outcome"] = _loads_strict(record["outcome"])
            records.append(record)
        return records

    def inspect(self, effect_key: str, *, show_outcome: bool = False) -> dict[str, Any] | None:
        _validate_text(effect_key, "effect_key")
        records = self._read(effect_key, show_outcome=show_outcome)
        return records[0] if records else None

    def list(self) -> list[dict[str, Any]]:
        return self._read(None)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--db",
        type=str,
        default=None,
        help="ledger path (default: ADE_EFFECT_LEDGER_DB)",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect", help="show one effect as JSON")
    inspect.add_argument("effect_key")
    inspect.add_argument("--show-outcome", action="store_true")
    commands.add_parser("list", help="show effect metadata as a JSON array")
    try:
        args = parser.parse_args(argv)
        ledger = EffectLedger(args.db)
        result = (
            ledger.inspect(args.effect_key, show_outcome=args.show_outcome)
            if args.command == "inspect" else ledger.list()
        )
        print(json.dumps(result, sort_keys=True, allow_nan=False))
    except KeyboardInterrupt:
        return 130
    except (EffectError, OSError, sqlite3.Error, ValueError) as exc:
        print(f"ade_effect_ledger: {_sanitize(exc)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
