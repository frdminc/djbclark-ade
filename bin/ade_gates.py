"""ade_gates: the frontier-model allowance, from code defaults and config/gates.toml [frontier] (docs/gates.md).

Imported by bin/route_agent.py (frontier quota floors; Choice.dispatch → paseo run) and
claude/hooks/frontier_agent_gate.py (the Agent-tool hook). The acp-dispatch grant path was deleted 2026-11-14.
Not a program. Since 2026-11-07 (slim-down E7) this is the
frontier half only: the Claude quota gates (the fleet governor, the quota guard, the gate profile tool and their
[governor]/[quota_guard]/[profiles] tables) were deleted, and the Claude reading the allowance needs comes from
route_agent's merged quota snapshot (`aiuse --available --json` plus `paseo usage ls --json`) instead of the quota
guard's state file.

Since 2026-11-09 (S1 consumer adoption), `load_frontier` reads through `ade_config.load_effective` so a local
`ade-config set` / `~/.config/djbclark-ade/local.toml` overlay applies; when `config/ade.toml` is absent the effective
tree still projects legacy `config/gates.toml` (and `GATES_TOML` isolates that domain). Fail-closed numbers are unchanged.

  load_frontier(now) -> (thresholds, info)                 the effective [frontier] gate
  read_guard_state() -> dict | None                        the Claude reading for the allowance (route_agent.claude_quota_state)
  judged_guard_block(state, t, now) -> str | None          why claude's judged frontier use is not allowed now, or None
  frontier_reason(text) -> (reason, problem)               a `frontier-reason` line, checked

The code default (FRONTIER_DEFAULTS) is the FAIL-SAFE, all closed: no judged use, one frontier slice per pool per wave,
no Agent-tool calls without asking. It applies when gates.toml is missing, unreadable or its [frontier] table holds a
non-number. The standing allowance is gates.toml's [frontier] baseline: a "higher is looser" key (every key but
`*_min_left`) may rise to its `[floors.frontier]` bound and takes the code default above it; a `*_min_left` key is never
looser (lower) than the code default. There is no env override of the numbers (an agent must not widen the allowance
from its environment); GATES_TOML redirects the file (tests). info keys: source ("gates.toml" | "code"), toml_error,
toml_path, baseline, baseline_guarded ({key: the file's value that was replaced}), profile (always None: gate profiles
were deleted with the quota gates; kept so older readers of `info["profile"]` still work).
"""
from __future__ import annotations

import math
import os
import stat
import sys
import tomllib
import unicodedata
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

FRONTIER_DEFAULTS = {
    "frontier1_judged": 0.0,                 # 1 = an agent may pick the claude frontier model on its own judgment
    "frontier2_judged": 0.0,                 # same for the codex frontier model
    "frontier1_agent_calls_per_day": 0.0,    # Agent-tool frontier-1 calls allowed without asking per New York day (0: always ask)
    "frontier1_min_left": 15.0,              # percent of the frontier-1 (Fable) cap that must be left (the old guard's watch_fable)
    "frontier1_window_min_left": 30.0,       # percent left on the tightest Claude window (was the quota guard's tight level)
    "frontier2_min_left": 60.0,              # percent left on the binding window of non-Claude frontier pools
}
FRONTIER_REASON_MIN, FRONTIER_REASON_MAX = 10, 200
GUARD_STATE_MAX_AGE_S = 30 * 60              # a Claude reading older than this proves nothing about the window
_MAX_TOML_BYTES = 1024 * 1024                # 1 MiB cap for legacy direct TOML reads
_LOGGED: set[str] = set()


def toml_path() -> Path:
    """Legacy gates path (tests still set GATES_TOML). Effective reads go through ade_config."""
    raw = (os.environ.get("GATES_TOML") or "").strip()
    if raw and "\x00" not in raw:
        return Path(raw)
    return Path(__file__).resolve().parent.parent / "config" / "gates.toml"


def is_num(v: Any) -> bool:
    """A finite number a float can hold: bool, nan, inf and an integer too large for a float are not numbers."""
    if not isinstance(v, (int, float)) or isinstance(v, bool):
        return False
    try:
        num = float(v)
    except OverflowError:
        return False
    return math.isfinite(num) and abs(num) < 1e300


def _log_once(msg: str) -> None:
    if msg not in _LOGGED:
        _LOGGED.add(msg)
        print(f"ade_gates: {msg}", file=sys.stderr)


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(value: Any) -> datetime | None:
    """A timezone-aware ISO time whose offset is zero (Z or +00:00); anything else is None."""
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.strip())
        if dt.tzinfo is None or dt.utcoffset() != timedelta(0):
            return None
        return dt.astimezone(UTC)
    except (ValueError, OverflowError):
        return None


NY = ZoneInfo("America/New_York")


def ny_date(dt: datetime) -> str:
    """The America/New_York calendar date (the Agent-tool hook's daily cap)."""
    return dt.astimezone(NY).date().isoformat()


def read_toml() -> tuple[dict[str, Any] | None, str | None]:
    """Legacy direct reader kept for tests (FIFO / non-regular probes). Prefer load_frontier."""
    path = toml_path()
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                return None, f"{path}: not a regular file"
            if st.st_size > _MAX_TOML_BYTES:
                return None, f"{path}: exceeds {_MAX_TOML_BYTES} byte limit"
            raw = fh.read(_MAX_TOML_BYTES + 1)
        if len(raw) > _MAX_TOML_BYTES:
            return None, f"{path}: exceeds {_MAX_TOML_BYTES} byte limit"
        return tomllib.loads(raw.decode("utf-8", errors="strict")), None
    except OSError as e:
        return None, f"{path}: {e.strerror or e}"
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, ValueError, RecursionError) as e:
        return None, f"{path}: not valid TOML ({e})"


def code_direction(key: str) -> str:
    """"lower" for a `*_min_left` key (lower is looser), "higher" for every other frontier key. From the code, never the file."""
    return "lower" if key.endswith("_min_left") else "higher"


def load_frontier(now: datetime | None = None) -> tuple[dict[str, float], dict[str, Any]]:
    """The effective `frontier` gate via ade_config.load_effective (legacy gates.toml when ade.toml is absent).

    `now` is accepted for the older signature (a gate profile used to depend on it) and ignored.
    """
    _ = now  # signature compatibility
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    import ade_config

    root = Path(__file__).resolve().parent.parent
    try:
        eff = ade_config.load_effective(root=root, domains=ade_config.ROUTER_DOMAINS)
    except ade_config.ConfigError as e:
        info: dict[str, Any] = {
            "source": "code",
            "toml_error": str(e),
            "toml_path": str(toml_path()),
            "baseline": dict(FRONTIER_DEFAULTS),
            "profile": None,
            "baseline_guarded": {},
        }
        _log_once(f"{e}; using the closed code defaults for frontier")
        return dict(FRONTIER_DEFAULTS), info

    gates = eff.data.get("gates") if isinstance(eff.data, dict) else None
    frontier = gates.get("frontier") if isinstance(gates, dict) else None
    ginfo = eff.provenance.get("gates_info") if isinstance(eff.provenance, dict) else None
    if not isinstance(ginfo, dict):
        ginfo = {}
    raw_guarded = ginfo.get("baseline_guarded")
    info = {
        "source": ginfo.get("source") or "code",
        "toml_error": ginfo.get("toml_error"),
        "toml_path": eff.provenance.get("gates_source") or str(toml_path()),
        "baseline": dict(frontier) if isinstance(frontier, dict) else dict(FRONTIER_DEFAULTS),
        "profile": None,
        "baseline_guarded": dict(raw_guarded) if isinstance(raw_guarded, dict) else {},
    }
    if info["toml_error"]:
        _log_once(f"{info['toml_error']}; using the closed code defaults for frontier")
    if not isinstance(frontier, dict) or not frontier:
        return dict(FRONTIER_DEFAULTS), info
    out = dict(FRONTIER_DEFAULTS)
    for k, v in frontier.items():
        if k in out and is_num(v):
            num = float(v)
            out[k] = 0.0 if num == 0.0 else num
    return out, info


def frontier_reason(text: Any) -> tuple[str | None, str | None]:
    """(reason, problem) for a `frontier-reason`: (None, None) when missing or blank (closed treatment), (None, why) when
    given but not one line of FRONTIER_REASON_MIN..MAX characters, else (the stripped one-line reason, None)."""
    if text is None:
        return None, None
    if not isinstance(text, str):
        return None, "a frontier-reason must be text"
    s = text.strip()
    if not s:
        return None, None
    if any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in s):
        return None, "a frontier-reason is one line, no control or format character"
    if not FRONTIER_REASON_MIN <= len(s) <= FRONTIER_REASON_MAX:
        return None, f"a frontier-reason is {FRONTIER_REASON_MIN}-{FRONTIER_REASON_MAX} characters (got {len(s)})"
    return s, None


def read_guard_state() -> Any:
    """The Claude reading the allowance judges: route_agent.claude_quota_state(), built from the merged quota snapshot
    (`aiuse --available --json` and `paseo usage ls --json`). None when route_agent cannot be imported or the read fails;
    `judged_guard_block` fails closed on None. Kept under its old name (it read the quota guard's state file until
    2026-11-07) so the hook keeps its import surface."""
    try:
        here = str(Path(__file__).resolve().parent)
        if here not in sys.path:
            sys.path.insert(0, here)
        import route_agent
        return route_agent.claude_quota_state()
    except Exception as e:  # noqa: BLE001 - an unreadable reading is the closed treatment, never a crash
        _log_once(f"the Claude quota reading failed ({type(e).__name__}: {str(e)[:120]})")
        return None


def judged_guard_block(state: Any, t: dict[str, float], now: datetime) -> str | None:
    """Why the claude frontier model's judged use is NOT allowed by the Claude reading (`read_guard_state`), or None when it
    is. Fails closed: a missing, unknown (a Paseo report that is not `available` with no other source), stale (older than
    GUARD_STATE_MAX_AGE_S), future-dated or windowless reading blocks, and so do a tightest Claude window under
    `frontier1_window_min_left` (the quota guard's old tight/critical stop signal) and a Fable cap under `frontier1_min_left`.
    `t` is the effective `frontier` gate."""
    if not isinstance(state, dict):
        return "the Claude quota reading is missing or unreadable"
    unknown = state.get("unknown")
    if unknown:
        return f"the Claude quota is unknown ({str(unknown)[:120]})"
    checked = parse_utc(state.get("checked_at"))
    if checked is None:
        return "the Claude quota reading has no usable time"
    if not isinstance(now, datetime):
        return "the Claude quota reading has no usable time"
    if now.tzinfo is None:
        now_utc = now.replace(tzinfo=UTC)
    else:
        try:
            now_utc = now.astimezone(UTC)
        except (OverflowError, OSError, ValueError):
            return "the Claude quota reading has no usable time"
    age = (now_utc - checked).total_seconds()
    if not -60 <= age <= GUARD_STATE_MAX_AGE_S:
        return f"the Claude quota reading is {age / 60:.0f} min old (limit {GUARD_STATE_MAX_AGE_S // 60})"
    left = state.get("remaining")
    if not is_num(left):
        return "the Claude quota reading has no window percentage"
    thresholds = t if isinstance(t, dict) else {}
    floor = thresholds.get("frontier1_window_min_left")
    if not is_num(floor):
        floor = FRONTIER_DEFAULTS["frontier1_window_min_left"]
    if left < floor:
        return f"the Claude subscription has {left:g}% left on its tightest window (floor {floor:g}%): the closed rules apply"
    fable = state.get("fable_left")
    if not is_num(fable):
        return "the frontier-1 cap reading (fable_left) is missing"
    fable_floor = thresholds.get("frontier1_min_left")
    if not is_num(fable_floor):
        fable_floor = FRONTIER_DEFAULTS["frontier1_min_left"]
    if fable < fable_floor:
        return f"the frontier-1 cap has {fable:g}% left (floor {fable_floor:g}%)"
    return None
