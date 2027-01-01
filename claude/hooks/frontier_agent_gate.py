#!/usr/bin/env python3
"""PreToolUse (Agent): log and ask before an Agent-tool sub-agent runs on a frontier model.

Operator 2026-10-18: Fable is scarce. Out-of-process slices go through `paseo run` and the
frontier allowance in `ade_gates` / `config/ade.toml [gates.frontier]`, but an Agent-tool sub-agent never
passes that path: `fable-deep` and `model: fable` reached it unseen (the opencodex
`ocx-*` sub-agents that also did were retired with the proxy on 2026-10-19). Each such call is appended to ~/.local/state/frontier-gate/agent-calls.jsonl and returns
"ask", so the operator confirms it. Skipped when ACP_OPERATOR_APPROVED names `frontier-agent` or `fable-deep` (any
frontier sub-agent this session) or FRONTIER_GATE_OFF=1. The script fails open on any error it catches before the call is known
to be a frontier call; after that an error asks (an approved session still passes), never allows. An error it cannot catch (an
import or startup failure, a timeout, a missing file) blocks the Agent/Task call, because the settings entry has `onFailure: block`
(docs/gates.md decision 7); the live path is a symlink into the shared djbclark-ade checkout, so that checkout must keep this file.

Frontier allowance (2026-10-27, docs/gates.md "Frontier allowance"; config/ade.toml [gates.frontier] is the standing baseline).
In order, a call is allowed without asking only when ALL hold; the first failure asks and the ask text names it:
  1. the effective gate has frontier1_judged >= 1 and frontier1_agent_calls_per_day >= 1 (code default, used when gates.toml is
     missing or unreadable: 0, always ask);
  2. the Claude reading (ade_gates.read_guard_state: route_agent's merged quota snapshot, `aiuse --available --json` plus
     `paseo usage ls --json`, since 2026-11-07) is known and fresh (30 min), its tightest window holds at least
     frontier1_window_min_left and the frontier-1 cap (`fable_left`) at least frontier1_min_left; the reads are bounded to 5 s
     each here (ROUTE_AGENT_AIUSE_TIMEOUT, ROUTE_AGENT_PASEO_TIMEOUT) so the hook stays inside its 15 s settings timeout;
  3. the sub-agent prompt has a line `frontier-reason: TEXT`, TEXT one line of 10-200 characters;
  4. fewer than frontier1_agent_calls_per_day calls were allowed today (America/New_York) per the log AND the day counter
     file (agent-calls-day.json): the larger counts, so truncating one file does not reset the cap. A log that is not a
     regular file, has an unparsable row or a row dated in the future asks.
An allowed call is logged with `decision: "allowed-judged"` and the reason. Any error in these
steps, or in the state directory, the lock (polled for 5 s, then asks) or the log append, asks; it never allows. State files
are opened O_NOFOLLOW|O_NONBLOCK and checked with fstat on the opened fd (log and counter reads included, no stat then open),
so a planted symlink or FIFO asks at once, and a file swapped in during the read cannot make it block. The decision, the
counter write (first) and the log append run under one lock, so parallel calls cannot both take the last slot.
"""

import errno
import fcntl
import json
import math
import os
import re
import secrets
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

UTC = timezone.utc  # datetime.UTC needs Python 3.11; settings.json blocks on a hook that cannot start (macOS /usr/bin/python3 is 3.9)

FRONTIER_AGENTS = {"fable-deep": "Fable"}
STATE_DIR = Path.home() / ".local/state/frontier-gate"
LOG = STATE_DIR / "agent-calls.jsonl"
DAY_COUNTER = STATE_DIR / "agent-calls-day.json"
LOCK = STATE_DIR / "agent-calls.lock"
LOCK_WAIT = 5.0   # s to poll for the state lock before asking
REASON_LINE = re.compile(r"^[ \t]*frontier-reason:[ \t]*(.*?)[ \t]*$", re.MULTILINE)
APPROVAL_KEYWORDS = {"frontier-agent", "fable-deep"}   # `fable-deep` accepted until the tiers migration drops it (design C6)


def _gates():
    """ade_gates from this checkout's bin/ (the hook is a symlink or copy of claude/hooks/ in the repo)."""
    for cand in (Path(__file__).resolve().parents[2] / "bin", Path.home() / "src/djbclark-ade/bin"):
        if (cand / "ade_gates.py").is_file():
            sys.path.insert(0, str(cand))
            import ade_gates
            return ade_gates
    raise ImportError("ade_gates.py not found")


def _open_regular(path, flags, mode=0o600):
    """An fd on a regular file, never a symlink (O_NOFOLLOW), never blocking on a FIFO (O_NONBLOCK: ENXIO with no reader)."""
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, mode)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, f"{path.name} is not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _guard_state(g):
    """The Claude reading (`ade_gates.read_guard_state`), each quota read bounded to 5 s unless the caller set a bound."""
    os.environ.setdefault("ROUTE_AGENT_AIUSE_TIMEOUT", "5")
    os.environ.setdefault("ROUTE_AGENT_PASEO_TIMEOUT", "5")
    return g.read_guard_state()


def _read_state(path):
    """The text of a state file, None when it is absent. One open does the type check (`_open_regular`: a symlink, FIFO or other
    special file raises), so a file swapped in after a stat cannot make the read block."""
    try:
        fd = _open_regular(path, os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(fd) as fh:
        return fh.read()


def _count_today(g, now):
    """Allowed-judged calls today per the log and the day counter; raises ValueError on any sign of tampering."""
    today = g.ny_date(now)
    logged = 0
    text = _read_state(LOG)
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict):
            raise ValueError("agent-calls.jsonl has a non-object row")
        at = row.get("at")
        if not isinstance(at, (int, float)) or isinstance(at, bool):
            raise ValueError("agent-calls.jsonl has a row without a usable past time")
        try:
            at_f = float(at)
        except OverflowError:
            raise ValueError("agent-calls.jsonl has a row without a usable past time") from None
        if not math.isfinite(at_f) or at_f > now.timestamp() + 60:
            raise ValueError("agent-calls.jsonl has a row without a usable past time")
        try:
            at_dt = datetime.fromtimestamp(at_f, UTC)
        except (OverflowError, OSError, ValueError):
            raise ValueError("agent-calls.jsonl has a row without a usable past time") from None
        if row.get("decision") == "allowed-judged" and g.ny_date(at_dt) == today:
            logged += 1
    counted = 0
    text = _read_state(DAY_COUNTER)
    if text is not None:
        day = json.loads(text)
        if not isinstance(day, dict):
            raise ValueError("agent-calls-day.json is not an object")
        if day.get("day") == today:
            n = day.get("n")
            if type(n) is not int or n < 0:
                raise ValueError("agent-calls-day.json has an unusable count")
            counted = n
    return max(logged, counted), today


def _judged(g, tool_input, now, ctx):
    """(allowed, why, extra): the frontier allowance for this call; the caller holds the lock. Never allows on an error.
    Sets ctx["live"] once the gate has an allowance to explain (past step 1), so a closed-gate ask never mentions it."""
    t, _ = g.load_frontier(now)
    if t["frontier1_judged"] < 1 or t["frontier1_agent_calls_per_day"] < 1:
        return False, None, {}      # closed gate (gates.toml unreadable, or closed by a PR): no allowance to explain
    ctx["live"] = True
    extra = {}
    why = g.judged_guard_block(_guard_state(g), t, now)
    if why:
        return False, why, extra
    prompt = tool_input.get("prompt")
    m = REASON_LINE.search(prompt) if isinstance(prompt, str) else None
    reason, problem = g.frontier_reason(m.group(1) if m else None)
    if reason is None:
        return False, problem or "the prompt has no `frontier-reason: TEXT` line", extra
    used, today = _count_today(g, now)
    cap = int(t["frontier1_agent_calls_per_day"])
    if used >= cap:
        return False, f"{used} of {cap} frontier Agent-tool calls are already used today", extra
    return True, None, {**extra, "frontier_reason": reason, "day": today, "n_today": used + 1}


def _write_counter(today, n):
    tmp = DAY_COUNTER.with_name(f".{DAY_COUNTER.name}.{os.getpid()}.{secrets.token_hex(4)}")
    fd = _open_regular(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps({"day": today, "n": n}))
        os.replace(tmp, DAY_COUNTER)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _append_log(row):
    with os.fdopen(_open_regular(LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT), "a") as fh:
        fh.write(json.dumps(row) + "\n")


def _take_lock():
    """The state lock, polled without blocking for LOCK_WAIT seconds; raises TimeoutError when another process keeps it."""
    fd = _open_regular(LOCK, os.O_WRONLY | os.O_CREAT)
    deadline = time.monotonic() + LOCK_WAIT
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"{LOCK.name} is held by another process") from None
                time.sleep(0.05)
    except BaseException:
        os.close(fd)
        raise


def _ask(agent, model, what, note):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "ask",
        "permissionDecisionReason": (
            f"Frontier sub-agent: {agent or 'model ' + model} runs on {what}, which is scarce (operator "
            "2026-10-18). Approve only if this really needs it; ordinary judgment is Opus at high first "
            "(model: opus; next, route_agent.py plan --kinds judgment → its ade-worker-run … -- dispatch line while "
            "codex gpt-6.1-sol quota is plentiful, 2026-10-25), everyday work goes through that dispatch line." + note)}}))


try:
    data = json.load(sys.stdin)
    if data.get("tool_name") not in ("Agent", "Task") or os.environ.get("FRONTIER_GATE_OFF"):
        sys.exit(0)
    tool_input = data.get("tool_input") or {}
    agent = str(tool_input.get("subagent_type") or "")
    model = str(tool_input.get("model") or "")
    what = FRONTIER_AGENTS.get(agent) or ("Fable" if "fable" in model.lower() else "Mythos" if "mythos" in model.lower() else "")
    if not what:
        sys.exit(0)
    approved = bool(APPROVAL_KEYWORDS & {x.strip() for x in os.environ.get("ACP_OPERATOR_APPROVED", "").split(",")})
except Exception:  # noqa: BLE001 - before the call is classified a gate must never break the tool
    sys.exit(0)

# From here the call is a frontier call: any error asks (approved sessions still pass), it never allows.
ctx: dict = {}
lock_fd = None
try:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    row = {"at": time.time(), "session": data.get("session_id"), "cwd": data.get("cwd"),
           "subagent_type": agent, "model": model, "frontier": what,
           "description": tool_input.get("description"), "approved_env": approved}
    lock_fd = _take_lock()
    allowed, why = False, None
    if not approved:
        try:
            allowed, why, extra = _judged(_gates(), tool_input, datetime.now(UTC), ctx)
            row.update(extra)
        except Exception as e:  # noqa: BLE001 - an error inside the allowance asks, never allows
            allowed, why = False, f"the allowance check failed ({type(e).__name__}: {str(e)[:120]})"
    row["decision"] = "allowed-approved" if approved else "allowed-judged" if allowed else "asked"
    if why:
        row["ask_reason"] = why
    if allowed:
        _write_counter(row["day"], row["n_today"])    # before the row: a failed write must not leave an `allowed-judged` row for a call that asks
    _append_log(row)
except Exception as e:  # noqa: BLE001 - the gate's own state is unusable: ask, never allow
    if approved:
        sys.exit(0)
    _ask(agent, model, what, f" The gate could not use its own state ({type(e).__name__}: {str(e)[:120]}), so it asks.")
    sys.exit(0)
finally:
    if lock_fd is not None:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)
if approved or allowed:
    sys.exit(0)
_ask(agent, model, what, (
    f" The frontier allowance (config/ade.toml [gates.frontier]) was not applied: {why}. To use it "
    "add a line `frontier-reason: TEXT` (one line, 10-200 characters, why this is significantly better than Opus 5.5) "
    "to the sub-agent prompt.") if why and ctx.get("live") else "")
