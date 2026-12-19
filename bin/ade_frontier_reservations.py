"""The shared, machine-wide frontier-capacity reservation ledger (2026-12-05; docs/gates.md "Frontier reservations").

The ledger serializes frontier headroom reservations across leads and concurrent plans.

A reservation is a row `{id, kind, pool, holder, repo, slice, consumers, estimate_pct, created, until, state, released_at,
settle_until}`:

* `held`: the consumer is launching or running. Its `estimate_pct` is subtracted from the pool's headroom. It stays held THROUGH COMPLETION:
  until `release` (the consumer finished) or `until` (a TTL ceiling, `renew` extends it), never just until launch.
* `settling`: released, but the pool's quota reading may not yet include what the consumer spent. The estimate keeps being
  subtracted from headroom until a reading CAPTURED AFTER `released_at`
  arrives (refreshed reconciliation: the next plan re-reads fresh quota instead of trusting the estimate). An unreconciled
  `settling` row is NEVER silently dropped on timeout: once `settle_until <= now` (`SETTLE_MAX_S`) passes without a post-release
  reading (`not reconciled(row, reading_at)`), its estimate stays subtracted AND admission fails closed (`reserve` refuses with
  exit 75, and `plan`/`adjust` unroute `frontier` on that pool and its `shares_pool` peers) until a verified post-release reading
  arrives (`aiuse --available --live`). The reading time is supplied by the caller per row (`reading_at`: an epoch, or a callable
  `row -> epoch | None`, so each pool is judged by ITS OWN reading's capture time, not the payload's); unknown means "not yet
  reconciled". Pruning invariant: a write may prune a `settling` row ONLY when it is BOTH `reconciled(row, reading_at)` AND past
  `settle_until` (never early before `settle_until`, and never on timeout while unreconciled).
* Auto-release (#1631): `auto_release_terminal` settles a `held` row exactly as `release` does when EVERY attached consumer is
  `closed` or archived (a caller-supplied census; anything unreadable, unknown, live or absent leaves it held). Lazy: the callers
  are the ledger readers (`route_agent.py ls`, `plan`, `reserve`), not a daemon or hook.
* `consumers` are the full agent ids that actually draw on the pool (`reserve --consumer`, `attach` after launch), so one
  coordinator can prove which consumers hold a pool (`ls --pool P --json`).

Locking and storage copy bin/load-watch's agent reservations: an exclusive flock on `<ledger>.lock`, a write to a temp file in the
same directory, fsync, then `os.replace`. Fail closed (the one deliberate difference): a ledger that exists but does not parse or
fails the schema is NEVER treated as empty and never overwritten; every caller gets a `LedgerError` and refuses frontier work.
A ledger that does not exist is empty. Nothing here imports route_agent: the caller supplies the peer pool names and an
`admit` callback, so the module is testable alone.
"""
from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import fcntl
import json
import math
import os
import stat
import random
import sys
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA = 1
LEDGER_ENV = "ADE_FRONTIER_RESERVATIONS"          # tests and rehearsals; unset = the real path below
DEFAULT_LEDGER_PATH = Path.home() / ".local/state/djbclark-ade/frontier-reservations.json"
DEFAULT_TTL_S = 3 * 3600.0                        # one cross-family review fits; `renew` extends a longer one
MAX_TTL_S = 24 * 3600.0
SETTLE_MAX_S = 30 * 60.0                          # aiuse refreshes every 15 min; past two cycles unreconciled -> fail admission closed
LOCK_WAIT_S = 20.0                                # > default ROUTE_AGENT_PASEO_TIMEOUT (15 s) so a slow census inside _locked does not time out concurrent ledger ops
CLOCK_SKEW_MARGIN_S = 5.0                         # cross-host reconciliation clock-skew margin (docs/fleet-load-distribution.md §VIII)
NATS_CAS_MAX_RETRIES = 8                          # CAS retry bound on concurrent cross-host ledger updates
STATES = ("held", "settling")
TERMINAL_CONSUMER_STATUSES = frozenset({"closed", "archived"})   # the only statuses that count as "finished" for auto-release
LIVE_CONSUMER_STATUSES = frozenset({"initializing", "idle", "running"})   # known not-finished statuses; any other word is "unknown"
AUTO_RELEASE_AUDIT_NAME = "frontier-auto-releases.jsonl"          # beside the ledger: one line per auto-release
MAX_EPOCH = 1e11                                  # year 5138: anything past it is corrupt, not a timestamp
Reading = float | Callable[[dict[str, Any]], float | None] | None


class LedgerError(Exception):
    """The ledger cannot be read, parsed or written: the caller fails closed."""


class Refused(Exception):
    """`reserve` was refused; `reason` says which."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def ledger_path() -> Path:
    env = (os.environ.get(LEDGER_ENV) or "").strip()
    if env:
        return Path(env).expanduser()
    return DEFAULT_LEDGER_PATH


def _canonical_ledger_path(path: Path | None = None) -> Path:
    """Resolve the single canonical non-symlink, non-hardlinked ledger path `(parent.resolve() / name)` for read, flock,
    and replace.

    Refuses any symlink leaf path, any hardlinked ledger file (`st_nlink > 1`), and any alternate/case-variant file inside
    the production state directory (`DEFAULT_LEDGER_PATH.parent`) when selected via `ADE_FRONTIER_RESERVATIONS`, so
    production claims and locks never split across two files or two locks (Round-4 HIGH-2, CodeRabbit #4817077285/#4817077291)."""
    raw = ledger_path() if path is None else Path(path).expanduser()
    try:
        if raw.is_symlink():
            raise LedgerError(f"refusing symlink frontier ledger path: {raw}")
        canon = raw.parent.resolve() / raw.name
        if canon.is_symlink():
            raise LedgerError(f"refusing symlink frontier ledger path: {canon}")
        if canon.exists() and canon.stat().st_nlink > 1:
            raise LedgerError(f"refusing hardlinked frontier ledger path: {canon}")
        if path is None:
            default_raw = DEFAULT_LEDGER_PATH.expanduser()
            default_canon = default_raw.parent.resolve() / default_raw.name
            if not is_isolated_ledger() and canon != default_canon:
                raise LedgerError(
                    f"refusing alternate frontier ledger path {canon} in production state directory "
                    f"(unset {LEDGER_ENV} or use exact {default_canon} for production, or use an isolated directory for tests)"
                )
    except LedgerError:
        raise
    except OSError as exc:
        raise LedgerError(f"cannot resolve frontier ledger path {raw}: {exc.__class__.__name__}") from exc
    return canon


DEFAULT_PASEO_HOME = Path.home() / ".paseo"


def is_isolated_ledger() -> bool:
    """True only when ADE_FRONTIER_RESERVATIONS is explicitly set to a non-symlink path in a DIFFERENT directory
    from DEFAULT_LEDGER_PATH.parent (never the same directory, APFS case-variant basename, or hardlink; Round-5 HIGH-2)."""
    env = (os.environ.get(LEDGER_ENV) or "").strip()
    if not env:
        return False
    try:
        raw = ledger_path()
        if raw.is_symlink():
            return False
        canon = raw.parent.resolve() / raw.name
        if canon.is_symlink():
            return False
        default_raw = DEFAULT_LEDGER_PATH.expanduser()
        default_parent = default_raw.parent.resolve()
        cand_parent = canon.parent
        # Same directory (case-folded path or filesystem identity) is NEVER treated as an isolated test fixture.
        if cand_parent.as_posix().casefold() == default_parent.as_posix().casefold():
            return False
        if default_parent.exists() and cand_parent.exists() and os.path.samefile(cand_parent, default_parent):
            return False
        default_file = default_parent / default_raw.name
        if default_file.exists() and canon.exists() and os.path.samefile(canon, default_file):
            return False
        return True
    except OSError:
        return False


def resolve_paseo_home(raw: str | Path) -> Path:
    """Expand and lexically resolve `PASEO_HOME` identically to native Paseo (`paseo/packages/server/src/server/paseo-home.ts`):
    only bare `~` and `~/...` expand to `Path.home()`; repeated slashes (`~//.paseo`, `~///.paseo`) stay under `Path.home()`
    (matching Node `path.join`, never Python `Path / '/...'` root-reset); `~user` stays a literal relative path; and lexical
    normalization matches Node `path.resolve` without following symlinks (Round-9 & Round-10 MEDIUM-1)."""
    text = os.fspath(raw)
    if text == "~":
        expanded = os.fspath(Path.home())
    elif text.startswith("~/"):
        expanded = f"{os.fspath(Path.home())}/{text[2:]}"
    else:
        expanded = text
    joined = expanded if expanded.startswith("/") else f"{os.getcwd()}/{expanded}"
    norm = os.path.normpath(joined)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return Path(norm)


def canonical_production_paseo_home() -> str:
    """Canonical path of the local production Paseo home (`~/.paseo`), passed explicitly to production subprocesses."""
    return str(resolve_paseo_home(DEFAULT_PASEO_HOME).resolve())


def production_daemon_error(env: dict[str, str] | os._Environ[str] | None = None) -> str | None:
    """Pin the production frontier boundary end-to-end: when using the production ledger (`not is_isolated_ledger()`),
    refuse any non-default Paseo daemon target or binary override so census, admission, launch, and recovery all consult
    the exact same local production Paseo daemon (`~/.paseo`, Round-5 MEDIUM-3, Round-6 MEDIUM-1 & Round-9 MEDIUM-1).
    Returns an error string or None."""
    if is_isolated_ledger():
        return None
    env_map = os.environ if env is None else env
    if "PASEO_HOME" in env_map:
        raw_home = env_map["PASEO_HOME"]
        if not isinstance(raw_home, str) or not raw_home or raw_home != raw_home.strip():
            return (
                "production frontier ledger refuses empty or whitespace-padded PASEO_HOME "
                "(unset PASEO_HOME or set it to the exact ~/.paseo path)"
            )
        try:
            cand_raw = resolve_paseo_home(raw_home)
            default_raw = resolve_paseo_home(DEFAULT_PASEO_HOME)
            cand_home = cand_raw.resolve()
            default_home = default_raw.resolve()
            same = (
                cand_home == default_home
                or (cand_raw.exists() and default_raw.exists() and os.path.samefile(cand_raw, default_raw))
            )
            if not same:
                return (
                    "production frontier ledger requires default PASEO_HOME (~/.paseo); "
                    "refusing non-default PASEO_HOME override"
                )
        except (OSError, RuntimeError) as exc:
            return f"cannot verify default PASEO_HOME for production frontier ledger: {exc.__class__.__name__}"
    for var in (
        "PASEO_HOST",
        "PASEO_DAEMON_URL",
        "PASEO_TARGET",
        "ADE_WORKER_RUN_PASEO",
        "ADE_PASEO_BIN",
        "ROUTE_AGENT_PASEO",
        "ROUTE_AGENT_PASEO_BIN",
        "ROUTE_AGENT_PASEO_LS_JSON",
    ):
        if var in env_map and env_map[var] != "":
            return (
                f"production frontier ledger refuses {var} override "
                "(census, admission, launch, and recovery must target the local ~/.paseo production daemon; "
                "use an isolated ADE_FRONTIER_RESERVATIONS directory for tests)"
            )
    return None


def _num(x: Any) -> bool:
    if not isinstance(x, (int, float)) or isinstance(x, bool):
        return False
    try:
        return math.isfinite(x)
    except OverflowError:                   # a JSON integer too large for a float (hundreds of digits): not a number we can hold
        return False


def _epoch(x: Any) -> bool:
    return _num(x) and 0 <= x < MAX_EPOCH


OVERRIDABLE_FRONTIER_FLOORS = frozenset({
    "frontier1_min_left", "frontier1_window_min_left", "frontier2_min_left",
})


def _valid_override_gates(gates: Any) -> bool:
    return gates is None or (
        isinstance(gates, list)
        and all(isinstance(gate, str) and gate in OVERRIDABLE_FRONTIER_FLOORS for gate in gates)
    )


def _valid_launch_claim(val: Any) -> bool:
    return val is None or (isinstance(val, str) and bool(val))


def _valid_auto_released(val: Any) -> bool:
    """Optional `{at, consumers: {id: status}}` record `auto_release_terminal` leaves on the row it settled (#1631)."""
    return val is None or (
        isinstance(val, dict) and _epoch(val.get("at")) and isinstance(val.get("consumers"), dict)
        and all(isinstance(k, str) and k and isinstance(v, str) and v for k, v in val["consumers"].items()))


def qualify_consumer(agent_id: str, server_id: str | None = None) -> str:
    """Return host-qualified `<server_id>:<agent_id>` when `server_id` is provided and not already qualified."""
    aid = agent_id.strip()
    if not aid:
        raise ValueError("consumer id must be a non-empty string")
    if server_id and ":" not in aid:
        sid = server_id.strip()
        if not sid or ":" in sid:
            raise ValueError(f"invalid server_id: {server_id!r}")
        return f"{sid}:{aid}"
    return aid


def parse_consumer(cid: str) -> tuple[str | None, str]:
    """Split `<server_id>:<agent_id>` into `(server_id, agent_id)`, or `(None, cid)` for legacy local ids."""
    if ":" in cid:
        sid, aid = cid.split(":", 1)
        if sid and aid:
            return sid, aid
    return None, cid


def _is_cross_host_row(row: dict[str, Any]) -> bool:
    return bool(row.get("target_server_id") or row.get("origin_server_id"))


def _valid_optional_server_id(val: Any) -> bool:
    return val is None or (isinstance(val, str) and bool(val.strip()) and ":" not in val)


def _valid_row(x: Any) -> bool:
    return (isinstance(x, dict)
            and all(isinstance(x.get(k), str) and x[k] for k in ("id", "pool", "holder", "kind"))
            and x.get("state") in STATES
            and all(_epoch(x.get(k)) for k in ("created", "until"))
            and _num(x.get("estimate_pct")) and 0 <= x["estimate_pct"] <= 100
            and isinstance(x.get("consumers"), list) and all(isinstance(c, str) and c for c in x["consumers"])
            and all(isinstance(x.get(k, ""), str) for k in ("repo", "slice"))
            and _valid_launch_claim(x.get("launch_claim"))
            and _valid_auto_released(x.get("auto_released"))
            and _valid_override_gates(x.get("operator_override"))
            and isinstance(x.get("override_pending", False), bool)
            and _valid_optional_server_id(x.get("origin_server_id"))
            and _valid_optional_server_id(x.get("target_server_id"))
            and (x["state"] == "held" or (_epoch(x.get("released_at")) and _epoch(x.get("settle_until")))))


def _valid_watermarks(x: Any) -> dict[str, float] | None:
    if x is None:
        return {}
    if not isinstance(x, dict):
        return None
    out: dict[str, float] = {}
    for k, v in x.items():
        if not isinstance(k, str) or not k or not _epoch(v):
            return None
        out[k] = float(v)
    return out


def _parse_ledger_payload(data: Any, label: str) -> tuple[list[dict[str, Any]], dict[str, float]]:
    if not isinstance(data, dict) or data.get("schema") != SCHEMA or not isinstance(data.get("r"), list):
        raise LedgerError(f"{label} has no schema {SCHEMA} reservation list")
    bad = [i for i, x in enumerate(data["r"]) if not _valid_row(x)]
    if bad:
        raise LedgerError(f"{label} row(s) {bad} fail the schema")
    ids = [x["id"] for x in data["r"]]
    if len(set(ids)) != len(ids):
        raise LedgerError(f"{label} repeats a reservation id")
    if "reconciled_at" in data:
        if data["reconciled_at"] is None:
            raise LedgerError(f"{label} has an invalid reconciled_at watermark table")
        watermarks = _valid_watermarks(data["reconciled_at"])
    else:
        watermarks = {}
    if watermarks is None:
        raise LedgerError(f"{label} has an invalid reconciled_at watermark table")
    return data["r"], watermarks


class NatsCasConflict(Exception):
    """Raised by a NatsLedgerBackend on JetStream expected-sequence mismatch."""

    def __init__(self, current: dict[str, Any] | None = None) -> None:
        super().__init__("CAS_CONFLICT")
        self.current = current or {}


class CoordNatsLedgerBackend:
    """Default shared NATS CAS backend backed by `bin/ade_coord.py` (`ade.fleet.v1.frontier.ledger`)."""

    KEY = "frontier.ledger"

    def _coord(self):
        import sys
        bdir = str(Path(__file__).resolve().parent)
        if bdir not in sys.path:
            sys.path.insert(0, bdir)
        import ade_coord  # noqa: PLC0415
        return ade_coord

    def get(self) -> tuple[int, dict[str, Any] | None]:
        coord = self._coord()
        try:
            res = coord.call("fleet state get", {"key": self.KEY})
        except Exception as exc:  # noqa: BLE001 - fail closed on NATS/daemon error
            raise LedgerError(f"shared NATS frontier ledger get failed (failing closed): {exc}") from exc
        if not isinstance(res, dict):
            raise LedgerError("shared NATS frontier ledger returned non-object response")
        seq = res.get("seq", 0)
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            raise LedgerError(f"shared NATS frontier ledger returned invalid seq: {seq!r}")
        rec = res.get("record")
        if rec is not None and not isinstance(rec, dict):
            raise LedgerError("shared NATS frontier ledger returned invalid record")
        return seq, rec

    def cas(self, expected_seq: int, record: dict[str, Any]) -> int:
        coord = self._coord()
        try:
            res = coord.call("fleet state cas", {"key": self.KEY, "expected_seq": expected_seq, "record": record})
        except Exception as exc:  # noqa: BLE001
            if type(exc).__name__ == "FleetConflict":
                raise NatsCasConflict(getattr(exc, "current", None)) from exc
            raise LedgerError(f"shared NATS frontier ledger CAS failed (failing closed): {exc}") from exc
        if not isinstance(res, dict) or not isinstance(res.get("seq"), int):
            raise LedgerError("shared NATS frontier ledger CAS returned invalid response")
        return int(res["seq"])


def _fleet_config_nats_ledger_enabled() -> bool:
    """Return True iff tracked config/fleet.toml (or site overlay) enables `frontier_nats_ledger`.
    Fails closed (`LedgerError`) if fleet configuration exists but is invalid/corrupt."""
    bdir = str(Path(__file__).resolve().parent)
    if bdir not in sys.path:
        sys.path.insert(0, bdir)
    try:
        import ade_fleet_config as afc  # noqa: PLC0415
    except ImportError:
        return False
    try:
        return bool(afc.load_fleet_config().frontier_nats_ledger)
    except afc.FleetConfigError as exc:
        raise LedgerError(f"cannot resolve frontier_nats_ledger from fleet config (failing closed): {exc}") from exc


def _resolve_nats_backend(path: Path | None, nats_backend: Any) -> Any:
    """Return active NATS backend when explicitly supplied, enabled via `ADE_FLEET_FRONTIER_NATS=1`,
    or enabled via `config/fleet.toml` `[fleet].frontier_nats_ledger = true` (env var takes precedence)."""
    if nats_backend is not None:
        return nats_backend
    if path is not None or is_isolated_ledger():
        return None
    raw_flag = os.environ.get("ADE_FLEET_FRONTIER_NATS")
    if raw_flag is not None and raw_flag.strip() != "":
        flag = raw_flag.strip().lower()
        if flag in ("1", "true", "yes"):
            return CoordNatsLedgerBackend()
        return None
    if _fleet_config_nats_ledger_enabled():
        return CoordNatsLedgerBackend()
    return None


def _build_payload(rows: list[dict[str, Any]], watermarks: dict[str, float] | None = None) -> dict[str, Any]:
    if not all(_valid_row(x) for x in rows):
        raise ValueError("refusing to write invalid reservation row")
    payload: dict[str, Any] = {"schema": SCHEMA, "r": rows}
    if watermarks:
        clean_wm = _valid_watermarks(watermarks)
        if clean_wm is None:
            raise ValueError("refusing to write invalid reconciled_at watermarks")
        payload["reconciled_at"] = clean_wm
    return payload


def nats_mirror_path(path: Path | None = None) -> Path:
    """Separate read-only mirror file beside the canonical ledger so NATS mode never overwrites local-only rows."""
    canon = _canonical_ledger_path(path)
    return canon.with_name(f"{canon.name}.nats-mirror.json")


def _assert_no_unmigrated_local_rows(canon: Path) -> None:
    """Fail closed if a local production ledger still holds rows/watermarks when NATS mode is enabled."""
    try:
        fd = os.open(canon, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return
    except OSError as exc:
        raise LedgerError(f"cannot inspect local frontier ledger {canon} before NATS access: {exc.__class__.__name__}") from exc
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            text = fh.read()
        data = json.loads(text)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise LedgerError(
            f"local frontier ledger {canon} is unreadable ({exc}); inspect/drain it before enabling ADE_FLEET_FRONTIER_NATS=1"
        ) from exc
    local_rows, local_wm = _parse_ledger_payload(data, str(canon))
    if local_rows or local_wm:
        raise LedgerError(
            f"refusing NATS frontier mode while local ledger {canon} still has {len(local_rows)} row(s) "
            f"and {len(local_wm)} watermark(s); run `ade-fleet frontier migrate` (or drain local reservations) "
            "before enabling ADE_FLEET_FRONTIER_NATS=1 / frontier_nats_ledger=true"
        )


def _assert_no_active_nats_mirror(canon: Path) -> None:
    """Fail closed in local mode if a sibling `.nats-mirror.json` exists, preventing split-brain admission
    after NATS mode has been activated on this host."""
    if canon.name.endswith(".nats-mirror.json"):
        return
    mirror = canon.with_name(f"{canon.name}.nats-mirror.json")
    try:
        st = os.lstat(mirror)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise LedgerError(f"cannot inspect NATS frontier mirror {mirror}: {exc.__class__.__name__}") from exc
    if st is not None:
        raise LedgerError(
            f"refusing local frontier ledger mode while NATS mirror {mirror} exists; "
            "set ADE_FLEET_FRONTIER_NATS=1 (or remove the stale mirror after draining fleet state)"
        )


def _write_nats_mirror(canon: Path, rows: list[dict[str, Any]], wm: dict[str, float], *, strict: bool = False) -> None:
    mirror = nats_mirror_path(canon)
    if strict:
        with _locked(mirror):
            _write_state(mirror, rows, wm)
        return
    with contextlib.suppress(LedgerError):
        with _locked(mirror):
            _write_state(mirror, rows, wm)


def _unique_archive_path(canon: Path, archive_ts: str) -> Path:
    base = canon.with_name(f"{canon.name}.migrated-{archive_ts}")
    for idx in range(100):
        cand = base if idx == 0 else canon.with_name(f"{canon.name}.migrated-{archive_ts}-{idx}")
        if cand.is_symlink():
            raise LedgerError(f"refusing symlink frontier archive path: {cand}")
        if not cand.exists():
            return cand
    raise LedgerError(f"too many existing migrated frontier archive files for {archive_ts}")


def _resolve_migration_origin_server_id(explicit: str | None = None) -> str:
    """Resolve a non-empty host server_id for carried settling rows so cross-host clock-skew margin (+5 s) always applies."""
    if explicit is not None:
        if not _valid_optional_server_id(explicit):
            raise ValueError("origin_server_id must be a non-empty string without ':'")
        return explicit
    bdir = str(Path(__file__).resolve().parent)
    if bdir not in sys.path:
        sys.path.insert(0, bdir)
    try:
        import ade_fleet_config as afc  # noqa: PLC0415

        cfg = afc.load_fleet_config()
        local_name = cfg.detect_local_host()
        host = cfg.host_by_name(local_name) if local_name else None
        if host and _valid_optional_server_id(host.server_id):
            return host.server_id
    except Exception:  # noqa: BLE001 - safe fallback identifier below
        pass
    return "migrated-local"


def migrate_local_to_nats(
    path: Path | None = None,
    *,
    nats_backend: Any = None,
    dry_run: bool = False,
    allow_settling: bool = False,
    origin_server_id: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Safely migrate a host's local frontier ledger (rows/watermarks) into shared NATS CAS state.

    Closes docs/fleet-load-distribution.md §XII.D (`HIGH-3`):
    - Refuses fail-closed (raises `Refused`) if any `held` reservation or pending `launch_claim` exists locally.
    - Refuses `settling` rows unless `allow_settling=True` (when allowed, carries them into NATS untouched).
    - Monotonically merges `reconciled_at` watermarks (`max(remote, local)`) via CAS on `ade.fleet.v1.frontier.ledger`.
    - Writes the sibling `.nats-mirror.json` and atomically archives the local ledger to
      `<ledger>.migrated-<YYYYMMDDTHHMMSSZ>` (mode 0600) so NATS mode activates cleanly with zero bricking.
    """
    t = time.time() if now is None else float(now)
    canon = _canonical_ledger_path(path)
    backend = nats_backend if nats_backend is not None else CoordNatsLedgerBackend()

    with _locked(canon):
        try:
            fd = os.open(canon, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return {
                "ok": True,
                "status": "already_clean",
                "dry_run": bool(dry_run),
                "local_ledger": str(canon),
                "archived_local_path": None,
                "nats_seq": None,
                "migrated_rows": [],
                "merged_watermarks": {},
                "active_rows_blocking": [],
            }
        except OSError as exc:
            raise LedgerError(f"cannot open local frontier ledger {canon}: {exc.__class__.__name__}") from exc

        try:
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                data = json.loads(fh.read())
        except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise LedgerError(f"local frontier ledger {canon} is unreadable ({exc})") from exc

        local_rows, local_wm = _parse_ledger_payload(data, str(canon))

        # Fail closed on any held or pending-launch-claim rows; gate settling rows unless allow_settling=True.
        held_blocking = [
            r for r in local_rows
            if r.get("state") == "held" or r.get("launch_claim") is not None
        ]
        if held_blocking:
            ids = ", ".join(str(r.get("id") or "?") for r in held_blocking)
            raise Refused(
                f"refusing migration while {len(held_blocking)} held/in-flight reservation(s) remain active: {ids}"
            )

        settling_rows = [r for r in local_rows if r.get("state") == "settling"]
        if settling_rows and not allow_settling:
            ids = ", ".join(str(r.get("id") or "?") for r in settling_rows)
            raise Refused(
                f"refusing migration while {len(settling_rows)} settling row(s) remain ({ids}); "
                "wait for reconciliation or re-run with --allow-settling to carry them into NATS"
            )
        if settling_rows:
            mig_origin = _resolve_migration_origin_server_id(origin_server_id)
            stamped_settling: list[dict[str, Any]] = []
            for r in settling_rows:
                row_copy = dict(r)
                if not row_copy.get("origin_server_id"):
                    row_copy["origin_server_id"] = mig_origin
                if not row_copy.get("target_server_id"):
                    row_copy["target_server_id"] = row_copy["origin_server_id"]
                stamped_settling.append(row_copy)
            settling_rows = stamped_settling

        archive_ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(t))
        archive_path = _unique_archive_path(canon, archive_ts)

        if dry_run:
            seq, remote_rec = backend.get()
            remote_rows, remote_wm = (
                _parse_ledger_payload(remote_rec, "nats:ade.fleet.v1.frontier.ledger")
                if remote_rec is not None
                else ([], {})
            )
            by_id = {str(r["id"]): r for r in remote_rows}
            for r in settling_rows:
                by_id.setdefault(str(r["id"]), r)
            merged_wm = dict(remote_wm)
            for pool, ts_val in local_wm.items():
                prev = merged_wm.get(pool)
                if prev is None or ts_val > prev:
                    merged_wm[pool] = ts_val
            return {
                "ok": True,
                "status": "dry_run",
                "dry_run": True,
                "local_ledger": str(canon),
                "archived_local_path": str(archive_path),
                "nats_seq": seq,
                "migrated_rows": [str(r["id"]) for r in settling_rows],
                "merged_watermarks": merged_wm,
                "active_rows_blocking": [],
            }

        # CAS loop merging local watermarks (and optional carried settling rows) into shared NATS ledger.
        new_seq: int | None = None
        final_rows: list[dict[str, Any]] = []
        final_wm: dict[str, float] = {}
        seq, remote_rec = backend.get()
        for _attempt in range(NATS_CAS_MAX_RETRIES):
            remote_rows, remote_wm = (
                _parse_ledger_payload(remote_rec, "nats:ade.fleet.v1.frontier.ledger")
                if remote_rec is not None
                else ([], {})
            )
            by_id = {str(r["id"]): r for r in remote_rows}
            for r in settling_rows:
                by_id.setdefault(str(r["id"]), r)
            merged_rows = list(by_id.values())
            merged_wm = dict(remote_wm)
            for pool, ts_val in local_wm.items():
                prev = merged_wm.get(pool)
                if prev is None or ts_val > prev:
                    merged_wm[pool] = ts_val
            if remote_rec is not None and merged_rows == remote_rows and merged_wm == remote_wm:
                new_seq = seq
                final_rows = merged_rows
                final_wm = merged_wm
                break
            payload = _build_payload(merged_rows, merged_wm)
            try:
                new_seq = backend.cas(seq, payload)
                final_rows = merged_rows
                final_wm = merged_wm
                break
            except NatsCasConflict as conflict:
                cur = conflict.current
                if isinstance(cur, dict) and isinstance(cur.get("seq"), int):
                    seq = int(cur["seq"])
                    remote_rec = cur.get("record")
                else:
                    seq, remote_rec = backend.get()
                continue
        if new_seq is None:
            raise LedgerError("frontier ledger migration exceeded CAS retry budget")

        _write_nats_mirror(canon, final_rows, final_wm, strict=True)
        os.replace(canon, archive_path)
        with contextlib.suppress(OSError):
            os.chmod(archive_path, 0o600)

        return {
            "ok": True,
            "status": "migrated",
            "dry_run": False,
            "local_ledger": str(canon),
            "archived_local_path": str(archive_path),
            "nats_seq": new_seq,
            "migrated_rows": [str(r["id"]) for r in settling_rows],
            "merged_watermarks": final_wm,
            "active_rows_blocking": [],
        }


def read_state(path: Path | None = None, *, nats_backend: Any = None) -> tuple[list[dict[str, Any]], dict[str, float]]:
    """`(rows, reconciled_watermarks)` from the ledger (or shared NATS CAS backend). Fail-closed on error."""
    backend = _resolve_nats_backend(path, nats_backend)
    canon = _canonical_ledger_path(path)
    if backend is not None:
        _assert_no_unmigrated_local_rows(canon)
        _seq, rec = backend.get()
        if rec is None:
            return [], {}
        rows, wm = _parse_ledger_payload(rec, "nats:ade.fleet.v1.frontier.ledger")
        return rows, wm
    _assert_no_active_nats_mirror(canon)
    try:
        fd = os.open(canon, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return [], {}
    except OSError as exc:
        raise LedgerError(f"cannot read {canon}: {exc.__class__.__name__}") from exc
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise LedgerError(f"cannot read {canon}: {exc.__class__.__name__}") from exc
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise LedgerError(f"{canon} is not valid JSON ({exc}); move it aside after checking who holds what") from exc
    return _parse_ledger_payload(data, str(canon))


def read_rows(path: Path | None = None) -> list[dict[str, Any]]:
    """Every row (expired ones included: the caller prunes). Missing file: []. Anything unparsable: LedgerError."""
    return read_state(path)[0]


def _validate_consumers(consumers: list[str] | None) -> list[str]:
    out = list(consumers or [])
    if any(not isinstance(c, str) or not c for c in out):
        raise ValueError("consumer ids must be non-empty strings")
    return sorted(set(out))


def _write_state(path: Path, rows: list[dict[str, Any]], watermarks: dict[str, float] | None = None) -> None:
    canon = _canonical_ledger_path(path)
    payload = _build_payload(rows, watermarks)
    tmp = canon.with_name(f"{canon.name}.tmp{os.getpid()}")
    try:
        canon.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=1, sort_keys=True))
            fh.flush()
            os.fsync(fh.fileno())
        if canon.is_symlink():
            raise LedgerError(f"refusing symlink frontier ledger path: {canon}")
        os.replace(tmp, canon)
    except OSError as exc:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise LedgerError(f"cannot write {canon}: {exc.__class__.__name__}") from exc


def _run_atomic_tx(
    path: Path | None,
    nats_backend: Any,
    tx_fn: Callable[[list[dict[str, Any]], dict[str, float]], tuple[list[dict[str, Any]], dict[str, float], Any, bool]],
) -> Any:
    """Run a read-modify-write transaction under local flock OR shared NATS CAS retries.

    `tx_fn(raw_rows, raw_wm)` returns `(new_rows, new_wm, result, should_write)`.
    """
    backend = _resolve_nats_backend(path, nats_backend)
    canon = _canonical_ledger_path(path)
    if backend is None:
        _assert_no_active_nats_mirror(canon)
        with _locked(canon):
            raw_rows, raw_wm = read_state(canon)
            new_rows, new_wm, result, should_write = tx_fn(raw_rows, raw_wm)
            if should_write:
                _write_state(canon, new_rows, new_wm)
            return result

    _assert_no_unmigrated_local_rows(canon)
    seq, rec = backend.get()
    for _attempt in range(NATS_CAS_MAX_RETRIES):
        if rec is None:
            raw_rows, raw_wm = [], {}
        else:
            raw_rows, raw_wm = _parse_ledger_payload(rec, "nats:ade.fleet.v1.frontier.ledger")
        new_rows, new_wm, result, should_write = tx_fn(raw_rows, raw_wm)
        if not should_write:
            return result
        payload = _build_payload(new_rows, new_wm)
        try:
            backend.cas(seq, payload)
        except NatsCasConflict as conflict:
            cur = conflict.current
            if isinstance(cur, dict) and isinstance(cur.get("seq"), int):
                seq = int(cur["seq"])
                rec = cur.get("record")
            else:
                seq, rec = backend.get()
            continue
        _write_nats_mirror(canon, new_rows, new_wm)
        return result
    raise LedgerError(f"shared NATS frontier ledger CAS failed after {NATS_CAS_MAX_RETRIES} concurrent retries")


def _write_rows(path: Path, rows: list[dict[str, Any]]) -> None:
    _write_state(path, rows)


@contextlib.contextmanager
def _locked(path: Path) -> Iterator[None]:
    """Exclusive flock on `<canonical-ledger>.lock`, waiting at most LOCK_WAIT_S (then LedgerError: fail toward not launching)."""
    canon = _canonical_ledger_path(path)
    lock_path = canon.with_name(canon.name + ".lock")
    try:
        canon.parent.mkdir(parents=True, exist_ok=True)
        if lock_path.is_symlink():
            raise LedgerError(f"refusing symlink frontier ledger lock: {lock_path}")
        fd = os.open(lock_path, os.O_CREAT | os.O_APPEND | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
        fh = os.fdopen(fd, "a")
    except OSError as exc:
        raise LedgerError(f"cannot open the ledger lock beside {canon}: {exc.__class__.__name__}") from exc
    try:
        deadline = time.monotonic() + LOCK_WAIT_S
        while True:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise LedgerError(f"ledger lock busy for {LOCK_WAIT_S:g}s ({canon})") from exc
                time.sleep(0.02)
        yield
    finally:
        fh.close()                                  # closing drops the flock


def has_pending_launch_claim(row: dict[str, Any]) -> bool:
    """True when a held row has an unresolved launch in progress (must stay charged across TTL expiry and release)."""
    return row.get("state") == "held" and bool(row.get("launch_claim"))


def is_held(row: dict[str, Any], now: float) -> bool:
    return row["state"] == "held" and (row["until"] > now or bool(row.get("launch_claim")))


def reconciled(row: dict[str, Any], reading_at: Reading, *, clock_skew_margin_s: float = 0.0) -> bool:
    """Was a quota reading of this row's pool captured after the row's release? (None or a None result: unknown, so no.)
    Cross-host rows automatically add CLOCK_SKEW_MARGIN_S (+5.0 s) to guard cross-host clock drift."""
    if row.get("state") != "settling":
        return False
    at = reading_at(row) if callable(reading_at) else reading_at
    margin = max(CLOCK_SKEW_MARGIN_S, clock_skew_margin_s) if _is_cross_host_row(row) else clock_skew_margin_s
    return at is not None and at >= (row["released_at"] + margin)


def is_settling(row: dict[str, Any], now: float, reading_at: Reading) -> bool:
    """A released row whose estimate still counts: no verified post-release reading has arrived yet (never dropped on timeout)."""
    if row["state"] != "settling":
        return False
    return not reconciled(row, reading_at)


def is_settling_timed_out(row: dict[str, Any], now: float, reading_at: Reading) -> bool:
    """True when an unreconciled settling row has aged past SETTLE_MAX_S (admission must fail closed on its pool and peers)."""
    return row["state"] == "settling" and row["settle_until"] <= now and not reconciled(row, reading_at)


def timed_out_settling(rows: list[dict[str, Any]], now: float, reading_at: Reading) -> list[dict[str, Any]]:
    """Every unreconciled settling row past `settle_until`."""
    return [x for x in rows if is_settling_timed_out(x, now, reading_at)]


def _keep_on_write(row: dict[str, Any], now: float, reading_at: Reading = None) -> bool:
    """Pruning invariant for writes: keep `held` rows while unexpired OR while a `launch_claim` is pending; drop a `settling`
    row ONLY when BOTH reconciled AND past `settle_until`."""
    if row["state"] == "held":
        return row["until"] > now or bool(row.get("launch_claim"))
    if row["state"] == "settling":
        return row["settle_until"] > now or not reconciled(row, reading_at)
    return False


def _prune_for_write(
    rows: list[dict[str, Any]], watermarks: dict[str, float], now: float, reading_at: Reading = None,
) -> tuple[list[dict[str, Any]], dict[str, float]]:
    """Filter rows for a write and advance per-pool reconciliation watermarks for every pruned settling row."""
    keep: list[dict[str, Any]] = []
    wm = dict(watermarks)
    for x in rows:
        if _keep_on_write(x, now, reading_at):
            keep.append(x)
        elif x["state"] == "settling":
            p = x["pool"]
            wm[p] = max(wm.get(p, 0.0), float(x["released_at"]))
    return keep, wm


def stale_watermarks_for(
    watermarks: dict[str, float],
    reading_at: Reading,
    pools: set[str] | frozenset[str] | None = None,
    *,
    clock_skew_margin_s: float = 0.0,
) -> dict[str, float]:
    """Pools whose pruned-release reconciliation watermark is NOT covered by `reading_at` (None or older)."""
    stale: dict[str, float] = {}
    for p, ts in watermarks.items():
        if pools is not None and p not in pools:
            continue
        at = reading_at({"pool": p}) if callable(reading_at) else reading_at
        if at is None or at < (ts + clock_skew_margin_s):
            stale[p] = ts
    return stale


def active(rows: list[dict[str, Any]], now: float, reading_at: Reading = None) -> list[dict[str, Any]]:
    """The rows that still matter: held and unexpired, or settling and unreconciled."""
    return [x for x in rows if is_held(x, now) or is_settling(x, now, reading_at)]


def new_id(now: float) -> str:
    return f"fr-{int(now * 1000):x}-{random.randrange(1 << 24):06x}"


def audit_operator_override(*, holder: str, pool: str, model: str, gates: list[str],
                            reason: str, reservation: str, operation: str) -> None:
    """Append one bounded private JSONL record before an audited override can launch."""
    if len(reason) > 500:
        reason = reason[:486] + " … [truncated]"
    path = Path.home() / ".local/state/djbclark-ade/frontier-overrides.jsonl"
    record = (json.dumps({
        "utc": datetime.now(timezone.utc).isoformat(), "holder": holder, "pool": pool,
        "model": model, "bypassed_gates": gates, "reason": reason,
        "reservation": reservation, "operation": operation,
        "paseo_agent_id": os.environ.get("PASEO_AGENT_ID"), "ppid": os.getppid(), "cwd": os.getcwd(),
    }) + "\n").encode()
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
                raise OSError("audit file is not a private regular file owned by the caller")
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            size = os.fstat(fd).st_size
            if os.write(fd, record) != len(record):
                os.ftruncate(fd, size)
                raise OSError("short audit write")
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        raise Refused(f"frontier override audit failed: {exc}") from exc


def reserve(*, pool: str, holder: str, peers: set[str] | frozenset[str], estimate_pct: float,
            audit_override: Callable[[dict[str, Any]], None] | None = None,
            override_gates: list[str] | None = None,
            ttl: float = DEFAULT_TTL_S, repo: str = "", slice_: str = "", consumers: list[str] | None = None,
            kind: str = "frontier", admit: Callable[[list[dict[str, Any]]], str | None] | None = None,
            unreserved: Callable[[list[dict[str, Any]]], list[dict[str, Any]]] | None = None,
            now: float | None = None, reading_at: Reading = None,
            origin_server_id: str | None = None, target_server_id: str | None = None,
            path: Path | None = None, nats_backend: Any = None) -> dict[str, Any]:
    """Atomically take one frontier slot on `pool` (local flock or shared NATS CAS)."""
    if not holder or not pool:
        raise ValueError("pool and holder are required")
    if not isinstance(kind, str) or not kind:
        raise ValueError("kind must be a non-empty string")
    if not (math.isfinite(ttl) and 0 < ttl <= MAX_TTL_S):
        raise ValueError(f"ttl must be in (0, {MAX_TTL_S:g}] seconds")
    if not (math.isfinite(estimate_pct) and 0 <= estimate_pct <= 100):
        raise ValueError("estimate_pct must be a finite percentage in [0, 100]")
    if not _valid_optional_server_id(origin_server_id) or not _valid_optional_server_id(target_server_id):
        raise ValueError("origin_server_id and target_server_id must be non-empty strings without ':'")
    backend = _resolve_nats_backend(path, nats_backend)
    if backend is not None and not origin_server_id:
        raise Refused(
            "shared NATS frontier ledger requires origin_server_id so cross-host recovery and clock-skew "
            "reconciliation always identify the owning host"
        )
    eff_target_server_id = target_server_id or (origin_server_id if backend is not None else None)
    clean_consumers = _validate_consumers(consumers)
    names = set(peers) | {pool}
    wm_margin = CLOCK_SKEW_MARGIN_S if (origin_server_id or eff_target_server_id or backend is not None) else 0.0

    def tx(raw_rows: list[dict[str, Any]], raw_wm: dict[str, float]):
        t = time.time() if now is None else now
        keep, wm = _prune_for_write(raw_rows, raw_wm, t, reading_at)
        stale_wm = stale_watermarks_for(wm, reading_at, names, clock_skew_margin_s=wm_margin)
        if stale_wm:
            ps = ", ".join(sorted(stale_wm))
            raise Refused(
                f"quota reading for {ps} predates or cannot verify pruned release reconciliation watermark; "
                "refresh quota via `aiuse --available --live` and retry"
            )
        counted = [x for x in keep if x["state"] == "held" or not reconciled(x, reading_at)]
        stale = [x for x in counted if is_settling_timed_out(x, t, reading_at) and x["pool"] in names]
        if stale:
            ids = ", ".join(x["id"] for x in stale)
            raise Refused(
                f"unreconciled settling reservation(s) timed out past {int(SETTLE_MAX_S)}s on {pool}: {ids}; "
                "refresh quota via `aiuse --available --live` so a post-release reading reconciles them"
            )
        extra = list(unreserved(keep)) if unreserved is not None else []
        effective = counted + extra
        if admit is not None:
            why = admit(effective)
            if why:
                raise Refused(why)
        t_commit = time.time() if now is None else now
        stale_post = [x for x in counted if is_settling_timed_out(x, t_commit, reading_at) and x["pool"] in names]
        if stale_post:
            ids = ", ".join(x["id"] for x in stale_post)
            raise Refused(
                f"unreconciled settling reservation(s) timed out past {int(SETTLE_MAX_S)}s on {pool}: {ids}; "
                "refresh quota via `aiuse --available --live` so a post-release reading reconciles them"
            )
        row: dict[str, Any] = {
            "id": new_id(t_commit), "kind": kind, "pool": pool, "holder": holder, "repo": repo, "slice": slice_,
            "consumers": clean_consumers, "estimate_pct": float(estimate_pct), "created": t_commit,
            "until": t_commit + ttl, "state": "held",
        }
        if audit_override is not None:
            row["override_pending"] = True
            row["operator_override"] = list(override_gates or [])
        if origin_server_id:
            row["origin_server_id"] = origin_server_id
        if eff_target_server_id:
            row["target_server_id"] = eff_target_server_id
        return keep + [row], wm, row, True

    row = _run_atomic_tx(path, nats_backend, tx)
    if audit_override is None:
        return row

    def finish_audit(rows: list[dict[str, Any]], wm: dict[str, float], *, success: bool):
        index = next((i for i, current in enumerate(rows) if current == row), None)
        if index is None:
            raise Refused("pending override reservation changed before audit finalization")
        updated = dict(row)
        updated.pop("override_pending")
        replacement = [updated] if success else []
        return rows[:index] + replacement + rows[index + 1:], wm, updated, True

    try:
        audit_override(row)
    except Refused:
        _run_atomic_tx(path, nats_backend, lambda rows, wm: finish_audit(rows, wm, success=False))
        raise
    return _run_atomic_tx(path, nats_backend, lambda rows, wm: finish_audit(rows, wm, success=True))


def claim_launch(rid: str, *, claim_token: str, holder: str | None = None,
                 allowed_holders: set[str] | frozenset[str] | None = None,
                 peers: set[str] | frozenset[str] | None = None,
                 origin_server_id: str | None = None, target_server_id: str | None = None,
                 pinned_server_id: str | None = None,
                 now: float | None = None, path: Path | None = None, nats_backend: Any = None) -> dict[str, Any]:
    """Atomically bind a single owner-authorized launch to active `held` reservation `rid` under local flock or NATS CAS.

    A host-pinned launch requires both stored server IDs to match its verified local server before any change.
    """
    if not isinstance(claim_token, str) or not claim_token:
        raise ValueError("claim_token must be a non-empty string")
    if not _valid_optional_server_id(origin_server_id) or not _valid_optional_server_id(target_server_id):
        raise ValueError("origin_server_id and target_server_id must be non-empty strings without ':'")
    if not _valid_optional_server_id(pinned_server_id):
        raise ValueError("pinned_server_id must be a non-empty string without ':'")
    owners = set(allowed_holders) if allowed_holders is not None else ({holder} if holder else None)

    def tx(raw_rows: list[dict[str, Any]], raw_wm: dict[str, float]):
        t = time.time() if now is None else now
        keep, wm = _prune_for_write(raw_rows, raw_wm, t)
        idx = next((i for i, x in enumerate(keep) if x["id"] == rid), None)
        if idx is None:
            raw_hit = next((x for x in raw_rows if x["id"] == rid), None)
            if raw_hit is not None and raw_hit["state"] == "held" and raw_hit["until"] <= t:
                raise Refused(f"frontier reservation {rid!r} has expired")
            raise Refused(f"frontier reservation {rid!r} was not found in the ledger")
        row = dict(keep[idx])
        if row["state"] != "held":
            raise Refused(f"frontier reservation {rid!r} is in state {row['state']!r}, not 'held'")
        if row.get("override_pending"):
            raise Refused(f"frontier reservation {rid!r} is awaiting override audit")
        if row.get("launch_claim") or row["consumers"]:
            raise Refused(
                f"frontier reservation {rid!r} is already claimed/assigned "
                f"(launch_claim={row.get('launch_claim')!r}, consumers={row['consumers']}); reserve a separate slot"
            )
        if row["until"] <= t:
            raise Refused(f"frontier reservation {rid!r} has expired")
        if owners is not None and row["holder"] not in owners:
            raise Refused(f"frontier reservation {rid!r} is held by {row['holder']!r}, not {holder or sorted(owners)!r}")
        if peers is not None and row["pool"] not in peers:
            raise Refused(f"frontier reservation {rid!r} is for pool {row['pool']!r}, not {sorted(peers)}")
        if pinned_server_id is not None and (
            row.get("origin_server_id") != pinned_server_id
            or row.get("target_server_id") != pinned_server_id
            or origin_server_id not in (None, pinned_server_id)
            or target_server_id not in (None, pinned_server_id)
        ):
            raise Refused(f"frontier reservation {rid!r} is not pinned to local server {pinned_server_id!r}")
        row["launch_claim"] = claim_token
        if origin_server_id:
            row["origin_server_id"] = origin_server_id
        if target_server_id:
            row["target_server_id"] = target_server_id
        keep[idx] = row
        return keep, wm, row, True

    return _run_atomic_tx(path, nats_backend, tx)


def verify_remote_claim(
    rid: str,
    *,
    claim_token: str,
    target_server_id: str,
    now: float | None = None,
    path: Path | None = None,
    nats_backend: Any = None,
) -> dict[str, Any]:
    """Target-side verification for `--remote-frontier-claim-token` (CRITICAL-2, §VIII):
    proves `(id == rid, state == 'held', until > now, launch_claim == claim_token, target_server_id == local_server_id)`."""
    if not claim_token or not target_server_id:
        raise ValueError("claim_token and target_server_id are required")
    rows, _wm = read_state(path, nats_backend=nats_backend)
    t = time.time() if now is None else now
    row = next((x for x in rows if x["id"] == rid), None)
    if row is None:
        raise Refused(f"remote frontier reservation {rid!r} was not found in the shared ledger")
    if row["state"] != "held":
        raise Refused(f"remote frontier reservation {rid!r} is in state {row['state']!r}, not 'held'")
    if row["until"] <= t:
        raise Refused(f"remote frontier reservation {rid!r} has expired")
    if row.get("launch_claim") != claim_token:
        raise Refused(f"remote frontier reservation {rid!r} launch_claim token mismatch")
    if row.get("target_server_id") != target_server_id:
        raise Refused(
            f"remote frontier reservation {rid!r} targets {row.get('target_server_id')!r}, not local {target_server_id!r}"
        )
    if row["consumers"]:
        raise Refused(f"remote frontier reservation {rid!r} already has bound consumer(s) {row['consumers']}")
    return dict(row)


def unclaim_launch(rid: str, *, claim_token: str, now: float | None = None, path: Path | None = None,
                   nats_backend: Any = None) -> bool:
    """Release a pending `launch_claim` ONLY after a definite pre-spawn launch failure (never on uncertain outcome)."""
    def tx(raw_rows: list[dict[str, Any]], raw_wm: dict[str, float]):
        t = time.time() if now is None else now
        keep, wm = _prune_for_write(raw_rows, raw_wm, t)
        changed = False
        for i, x in enumerate(keep):
            if x["id"] == rid and x["state"] == "held" and x.get("launch_claim") == claim_token and not x["consumers"]:
                updated = dict(x)
                updated.pop("launch_claim", None)
                keep[i] = updated
                changed = True
                break
        return keep, wm, changed, changed

    return bool(_run_atomic_tx(path, nats_backend, tx))


def _mutate(rid: str, fn: Callable[[dict[str, Any], float], dict[str, Any] | None], *, now: float | None,
            holder: str | None, path: Path | None, reading_at: Reading = None,
            nats_backend: Any = None) -> dict[str, Any] | None:
    """Apply `fn(row, now)` to the active row `rid` under local flock or NATS CAS."""
    def tx(raw_rows: list[dict[str, Any]], raw_wm: dict[str, float]):
        t = time.time() if now is None else now
        keep, wm = _prune_for_write(raw_rows, raw_wm, t, reading_at)
        out: list[dict[str, Any]] = []
        hit: dict[str, Any] | None = None
        for x in keep:
            if x["id"] == rid and (holder is None or x["holder"] == holder):
                hit = fn(dict(x), t)
                if hit is not None:
                    out.append(hit)
                else:
                    hit = x
            else:
                out.append(x)
        return out, wm, hit, True

    return _run_atomic_tx(path, nats_backend, tx)


def recover_launch(
    rid: str,
    *,
    holder: str,
    consumer: str | None = None,
    settle: bool = False,
    operator_confirmed: bool = False,
    verify_consumer: Callable[[dict[str, Any], str], str | None] | None = None,
    verify_no_live_claim: Callable[[dict[str, Any]], str | None] | None = None,
    ttl: float | None = None,
    now: float | None = None,
    path: Path | None = None,
    nats_backend: Any = None,
) -> dict[str, Any]:
    """Holder-authorized recovery for a stuck pending `launch_claim` (local flock or shared NATS CAS)."""
    if not isinstance(holder, str) or not holder.strip():
        raise ValueError("holder is required for launch recovery")
    if bool(consumer) == bool(settle):
        raise ValueError("recover_launch requires exactly one of consumer or settle=True")
    if ttl is not None and not (math.isfinite(ttl) and 0 < ttl <= MAX_TTL_S):
        raise ValueError(f"ttl must be in (0, {MAX_TTL_S:g}] seconds")
    if consumer is not None:
        if verify_consumer is None:
            raise ValueError("verify_consumer callback is required for consumer recovery")
        clean_consumers = _validate_consumers([consumer])
    else:
        clean_consumers = []
        if not operator_confirmed:
            raise Refused(
                "recover --settle requires --operator-confirmed after confirming that the launcher has exited "
                "and cannot still submit, and no creation request is in flight on the daemon "
                "(Paseo CLI has no server-side create receipt, so an empty census alone cannot free an unresolved slot)"
            )
        if verify_no_live_claim is None:
            raise ValueError("verify_no_live_claim callback is required for settle recovery")

    def tx(raw_rows: list[dict[str, Any]], raw_wm: dict[str, float]):
        t = time.time() if now is None else now
        keep, wm = _prune_for_write(raw_rows, raw_wm, t)
        idx = next((i for i, x in enumerate(keep) if x["id"] == rid), None)
        if idx is None:
            raise Refused(f"frontier reservation {rid!r} was not found in the ledger")
        row = dict(keep[idx])
        if row["state"] != "held" or not row.get("launch_claim"):
            raise Refused(f"frontier reservation {rid!r} has no pending launch claim to recover")
        if row["holder"] != holder:
            raise Refused(f"frontier reservation {rid!r} is held by {row['holder']!r}, not {holder!r}")
        if consumer is not None:
            if any(c not in clean_consumers for c in row["consumers"]):
                raise Refused(
                    f"frontier reservation {rid!r} already has competing consumer(s) {row['consumers']}"
                )
            err = verify_consumer(dict(row), clean_consumers[0])
            if err:
                raise Refused(err)
            t_commit = time.time() if now is None else now
            ext = DEFAULT_TTL_S if ttl is None else ttl
            row["consumers"] = sorted(set(row["consumers"]) | set(clean_consumers))
            row.pop("launch_claim", None)
            row["until"] = max(row["until"], t_commit + ext)
            keep[idx] = row
            return keep, wm, row, True
        if row["consumers"]:
            raise Refused(
                f"frontier reservation {rid!r} already has bound consumer(s) {row['consumers']}; "
                "cannot recover with --settle (use normal `release`)"
            )
        err = verify_no_live_claim(dict(row))
        if err:
            raise Refused(err)
        t_commit = time.time() if now is None else now
        row.pop("launch_claim", None)
        row.update(state="settling", released_at=t_commit, settle_until=t_commit + SETTLE_MAX_S)
        keep[idx] = row
        return keep, wm, row, True

    return _run_atomic_tx(path, nats_backend, tx)


def release(rid: str, *, unused: bool = False, holder: str | None = None, now: float | None = None,
            reading_at: Reading = None, path: Path | None = None, nats_backend: Any = None) -> dict[str, Any] | None:
    """The consumer finished: `held` becomes `settling`."""
    def fn(row: dict[str, Any], t: float) -> dict[str, Any] | None:
        if row["state"] == "held" and row.get("launch_claim"):
            raise Refused(
                f"frontier reservation {rid!r} has a pending launch claim; "
                "cannot release while launch is in progress or unresolved"
            )
        if unused:
            if row["state"] == "held" and row["consumers"]:
                raise Refused(
                    f"frontier reservation {rid!r} already has bound consumer(s) {row['consumers']}; "
                    "cannot release with --unused (use normal `release` so the estimate settles)"
                )
            return None if row["state"] == "held" else row
        if row["state"] == "held":
            row.update(state="settling", released_at=t, settle_until=t + SETTLE_MAX_S)
        return row
    got = _mutate(rid, fn, now=now, holder=holder, path=path, reading_at=reading_at, nats_backend=nats_backend)
    return None if unused and got is not None and got["state"] != "held" else got


def _is_auto_release_candidate(row: dict[str, Any], now: float) -> bool:
    """A live `held` row with bound consumers and no pending launch or override: the only kind auto-release may settle."""
    return (row["state"] == "held" and row["until"] > now and bool(row["consumers"])
            and not row.get("launch_claim") and not row.get("override_pending"))


def _auto_release_verdict(row: dict[str, Any], statuses: Any, why: str | None) -> tuple[bool, str, str, dict[str, str]]:
    """`(release, blocked, reason, statuses)`: release only when the census names EVERY consumer with a terminal status.
    `blocked` is "" (released), "live" (a consumer is still running/idle: the normal case) or "incomplete" (census unusable)."""
    if why or not isinstance(statuses, dict):
        return False, "incomplete", why or "consumer census returned no statuses", {}
    clean: dict[str, str] = {}
    for cid in row["consumers"]:
        st = statuses.get(cid)
        if not isinstance(st, str) or not st.strip():
            return False, "incomplete", f"no status for consumer {cid!r}", {}
        clean[cid] = st.strip().lower()
    active = {c: st for c, st in clean.items() if st not in TERMINAL_CONSUMER_STATUSES}
    if not active:
        return True, "", "all consumers terminal", clean
    unknown = {c: st for c, st in active.items() if st not in LIVE_CONSUMER_STATUSES}
    if unknown:
        return False, "incomplete", "unknown consumer status: " + ", ".join(f"{c}={st}" for c, st in unknown.items()), clean
    return False, "live", "consumer(s) still active: " + ", ".join(f"{c}={st}" for c, st in active.items()), clean


def _append_auto_release_audit(canon: Path, record: dict[str, Any]) -> str | None:
    """Append one JSONL line beside the ledger. Best effort (the settled row itself carries the same facts); returns an error text."""
    path = canon.with_name(AUTO_RELEASE_AUDIT_NAME)
    line = (json.dumps(record, sort_keys=True) + "\n").encode()
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
                raise OSError("audit file is not a private regular file owned by the caller")
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            if os.write(fd, line) != len(line):
                raise OSError("short audit write")
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        return f"{path}: {exc.__class__.__name__}"
    return None


def auto_release_terminal(
    census: Callable[[dict[str, Any]], tuple[dict[str, str] | None, str | None]], *,
    now: float | None = None, reading_at: Reading = None, path: Path | None = None, nats_backend: Any = None,
) -> list[dict[str, Any]]:
    """Settle every `held` reservation whose consumers are ALL terminal, exactly as `release` would (#1631).

    `census(row)` returns `({consumer_id: status}, None)` or `(None, why)`. Only `closed` and `archived` are terminal; a
    consumer that is running or idle, has an unknown status, was not found, or could not be inspected leaves the row `held`
    (fail closed), as does a row with no consumers, a pending `launch_claim` or a pending override. A settled row carries
    `auto_released = {at, consumers}` and one line goes to `frontier-auto-releases.jsonl` beside the ledger. Idempotent:
    a `settling` row is never a candidate.

    The census is slow (`paseo ls -a`, a peer host), so it NEVER runs under the ledger lock: (1) an unlocked snapshot read
    picks the candidate rows (none: return `[]` without locking or calling `census`); (2) `census` runs on each snapshot row
    with no lock held; (3) one short transaction re-reads the ledger and settles a row ONLY if it is still exactly the
    snapshot row (same state, consumers, TTL, claim and override: any `attach`, `renew`, `release`, claim or expiry in between
    changes it) and the census named every consumer terminal; a changed row stays held and is reported `blocked: "changed"`.
    Returns one decision per candidate: `{id, released, blocked, reason, consumers}`. Raises `LedgerError` like any ledger
    operation."""
    t0 = time.time() if now is None else now
    snapshot, _ = read_state(path, nats_backend=nats_backend)
    seen_rows = {x["id"]: dict(x) for x in snapshot if _is_auto_release_candidate(x, t0)}
    if not seen_rows:
        return []
    verdicts: dict[str, dict[str, Any]] = {}
    for rid, x in seen_rows.items():                # no lock held: a slow census cannot starve attach/renew/release/reserve
        try:
            statuses, why = census(dict(x))
        except Exception as exc:  # noqa: BLE001 - any census failure must leave the slot held
            statuses, why = None, f"consumer census raised {exc.__class__.__name__}"
        release_it, blocked, reason, seen = _auto_release_verdict(x, statuses, why)
        verdicts[rid] = {"id": rid, "pool": x["pool"], "holder": x["holder"], "released": release_it,
                         "blocked": blocked, "reason": reason, "consumers": seen}
    if not any(v["released"] for v in verdicts.values()):
        return list(verdicts.values())
    final: dict[str, dict[str, Any]] = {}

    def tx(raw_rows: list[dict[str, Any]], raw_wm: dict[str, float]):
        final.clear()                               # a NATS CAS retry re-runs the transaction
        final.update({rid: dict(v) for rid, v in verdicts.items()})
        t = time.time() if now is None else now
        keep, wm = _prune_for_write(raw_rows, raw_wm, t, reading_at)
        out: list[dict[str, Any]] = []
        wrote = False
        present: set[str] = set()
        for x in keep:
            present.add(x["id"])
            d = final.get(x["id"])
            if d is None or not d["released"]:
                out.append(x)
                continue
            if x != seen_rows[x["id"]] or not _is_auto_release_candidate(x, t):
                d.update(released=False, blocked="changed", reason="reservation changed while the consumer census ran")
                out.append(x)
                continue
            t_commit = time.time() if now is None else now
            settled = dict(x)
            settled.update(state="settling", released_at=t_commit, settle_until=t_commit + SETTLE_MAX_S,
                           auto_released={"at": t_commit, "consumers": dict(d["consumers"])})
            out.append(settled)
            wrote = True
        for rid, d in final.items():                # a row pruned or dropped meanwhile cannot be settled
            if d["released"] and rid not in present:
                d.update(released=False, blocked="changed", reason="reservation disappeared while the consumer census ran")
        return out, wm, None, wrote

    _run_atomic_tx(path, nats_backend, tx)
    canon = _canonical_ledger_path(path)
    for d in final.values():
        if d["released"]:
            err = _append_auto_release_audit(canon, {
                "utc": datetime.now(timezone.utc).isoformat(), "reservation": d["id"], "pool": d["pool"],
                "holder": d["holder"], "consumers": d["consumers"], "operation": "auto-release",
                "paseo_agent_id": os.environ.get("PASEO_AGENT_ID")})
            if err:
                d["audit_error"] = err
    return list(final.values())


def renew(rid: str, ttl: float, *, holder: str | None = None, now: float | None = None,
          reading_at: Reading = None, path: Path | None = None, nats_backend: Any = None) -> dict[str, Any] | None:
    """Push a held row's `until` to now + ttl (never shortening it). None: not an active held reservation."""
    if not (math.isfinite(ttl) and 0 < ttl <= MAX_TTL_S):
        raise ValueError(f"ttl must be in (0, {MAX_TTL_S:g}] seconds")
    def fn(row: dict[str, Any], t: float) -> dict[str, Any] | None:
        if row["state"] == "held":
            row["until"] = max(row["until"], t + ttl)
        return row
    got = _mutate(rid, fn, now=now, holder=holder, path=path, reading_at=reading_at, nats_backend=nats_backend)
    return got if got is not None and got["state"] == "held" else None


def attach(rid: str, consumers: list[str], *, holder: str | None = None, claim_token: str | None = None,
           expected_target_server_id: str | None = None,
           now: float | None = None, reading_at: Reading = None,
           path: Path | None = None, nats_backend: Any = None) -> dict[str, Any] | None:
    """Record the consumer agent id(s) on an active `held` reservation once they exist."""
    clean_consumers = _validate_consumers(consumers)
    attached_ok = {"ok": False}

    def fn(row: dict[str, Any], t: float) -> dict[str, Any] | None:
        attached_ok["ok"] = False
        if row["state"] != "held" or row["until"] <= t or row.get("override_pending"):
            return row
        pending = row.get("launch_claim")
        if claim_token is None:
            if pending:
                return row
        else:
            if pending != claim_token:
                return row
            if expected_target_server_id is not None and row.get("target_server_id") != expected_target_server_id:
                return row
            if any(c not in clean_consumers for c in row["consumers"]):
                return row
            row.pop("launch_claim", None)
        row["consumers"] = sorted(set(row["consumers"]) | set(clean_consumers))
        attached_ok["ok"] = True
        return row

    got = _mutate(rid, fn, now=now, holder=holder, path=path, reading_at=reading_at, nats_backend=nats_backend)
    return got if attached_ok["ok"] else None


@dataclass
class View:
    """What a reader (plan, ls) sees: the active rows, any stale pruned-release watermarks, or the error."""
    rows: list[dict[str, Any]]
    error: str | None = None
    stale_watermarks: dict[str, float] = field(default_factory=dict)


def view(*, now: float | None = None, reading_at: Reading = None, path: Path | None = None,
         nats_backend: Any = None) -> View:
    """An unlocked read (local atomic file or shared NATS CAS backend). Never raises."""
    t = time.time() if now is None else now
    try:
        rows, wm = read_state(path, nats_backend=nats_backend)
        wm_margin = CLOCK_SKEW_MARGIN_S if (_resolve_nats_backend(path, nats_backend) is not None or any(_is_cross_host_row(r) for r in rows)) else 0.0
        return View(active(rows, t, reading_at), None, stale_watermarks_for(wm, reading_at, clock_skew_margin_s=wm_margin))
    except LedgerError as exc:
        return View([], str(exc))


def unsettled(rows: list[dict[str, Any]], now: float, reading_at: Reading) -> bool:
    """Is some released row still waiting for a reading captured after its release? (`plan` then re-reads fresh quota.)"""
    return any(is_settling(x, now, reading_at) for x in rows)
