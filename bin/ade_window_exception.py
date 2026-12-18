"""Per-session context-window exception: request, operator approval, ledger (issue #1301 part 2, 2026-12-05).

The default Claude auto-compact window stays 300000 (docs/context-hygiene.md section 2). A session whose work
really needs more (a long migration, a whole-corpus read) asks for one exception, the operator approves it with a
fresh sudo-ask Allow dialog (a mouse click on Allow; sudo-ask's final step is a NOPASSWD `sudo -k /usr/bin/printf`
here, so no Touch ID is asked), and `bin/ade-self-session handoff --window-exception ID` launches the
successor with `CLAUDE_CODE_AUTO_COMPACT_WINDOW=<window>` (the env var beats every settings scope, `--autocompact`
and `/autocompact`: code.claude.com/docs/en/model-config). Nothing in `~/.claude` changes; the exception ends with
that one session. This module is the ledger and the checks; the launch is `ade_self_session.py`.

Ledger: `<state>/ledger.jsonl`, append-only, one JSON event per line, folded on read:

    requested  id, agent, window, reason, expires_epoch, digest      (first valid line for an id wins)
    approved   id, digest, approved_by                                (only after the dialog succeeds)
    reserved   id, digest, token                                      (a handoff is about to launch: single use is taken here)
    consumed   id, successor                                          (the handoff created the successor)

A `reserved` exception is not usable. It is written under the ledger lock BEFORE the successor launch, so a launch that
times out, returns a bad receipt or fails to write `consumed` can never be repeated with the same id. A reserved
exception whose launch failed stays spent (it never goes back to `approved`): the operator files and approves a new
request. That costs one more dialog and closes the reuse edge for good.

Fail closed: an id with no `approved` line whose digest matches its `requested` line, an expired or already
consumed or reserved one, a different agent, a window outside 300001..1000000, malformed or unreadable ledger lines: no
exception, the default window stays. The ledger is a record, not a lock against a same-user agent that edits it
(the same stated limit as `ade-merge-ready approve-post`); the dialog text shows the operator exactly what is
approved.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import pwd
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

sys.dont_write_bytecode = True

DEFAULT_WINDOW = 300_000  # the ADE default (settings.json autoCompactWindow); an exception must exceed it
MAX_WINDOW = 1_000_000  # Claude Code's native 1M models; a larger value is refused, not clamped
APPROVAL_TTL_S = 24 * 3600  # an approved exception must be used by a handoff within this
MAX_TTL_S = 7 * 24 * 3600
REASON_MAX = 200
LEDGER_READ_MAX = 4 * 1024 * 1024
STATE_ENV = "ADE_WINDOW_EXCEPTION_STATE"
ENV_VAR = "CLAUDE_CODE_AUTO_COMPACT_WINDOW"
LABEL = "ade.window_exception"
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ID_RE = re.compile(r"wx-[0-9a-f]{12}")


def _account_home() -> Path:
    """The account's home directory from the password database, never `$HOME` (an agent can repoint that), as
    `bin/ade-merge-ready` `_account_home()` does."""
    return Path(pwd.getpwuid(os.getuid()).pw_dir)


SUDO_ASK = _account_home() / ".local" / "bin" / "sudo-ask"
AUTH_TIMEOUT = 700  # sudo-ask waits up to 600 s for a click
DIALOG_COST_MAX = 620  # sudo-ask cuts its argv display at 700 characters; a cut dialog hides the reason


class WindowExceptionError(Exception):
    """A refused request, approval or use; the message says why. Always means: no exception."""


def state_dir() -> Path:
    raw = os.environ.get(STATE_ENV)
    return Path(raw) if raw else _account_home() / ".local/state/djbclark-ade/window-exceptions"


def _ledger_path() -> Path:
    return state_dir() / "ledger.jsonl"


def _now() -> float:
    return time.time()


def _iso(epoch: float) -> str:
    return datetime.datetime.fromtimestamp(epoch, datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def clean_reason(text) -> str:
    """One printable line of at most REASON_MAX characters; empty or non-text is refused."""
    if not isinstance(text, str):
        raise WindowExceptionError("a reason is required")
    one = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    if not one:
        raise WindowExceptionError("a reason is required")
    if len(one) > REASON_MAX:
        raise WindowExceptionError(f"reason is longer than {REASON_MAX} characters")
    return one


def check_window(window) -> int:
    if isinstance(window, bool) or not isinstance(window, int) or not DEFAULT_WINDOW < window <= MAX_WINDOW:
        raise WindowExceptionError(
            f"window must be a whole number of tokens above the default {DEFAULT_WINDOW} and at most {MAX_WINDOW}")
    return window


def _digest(agent: str, window: int, reason: str, expires_epoch: int) -> str:
    body = json.dumps([agent, window, reason, expires_epoch], separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(body.encode()).hexdigest()


@contextlib.contextmanager
def _locked():
    """The ledger lock (an exclusive flock on `ledger.lock`), held while a read-check-append is made."""
    d = state_dir()
    d.mkdir(parents=True, mode=0o700, exist_ok=True)
    lock = os.open(d / "ledger.lock", os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield
    finally:
        os.close(lock)


def _append_unlocked(event: dict) -> None:
    fd = os.open(_ledger_path(), os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, (json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def _append(event: dict) -> None:
    with _locked():
        _append_unlocked(event)


def _events() -> list[dict]:
    try:
        fd = os.open(_ledger_path(), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise WindowExceptionError(f"ledger unreadable ({type(exc).__name__}): no exception") from None
    try:
        raw = os.read(fd, LEDGER_READ_MAX + 1)
    finally:
        os.close(fd)
    if len(raw) > LEDGER_READ_MAX:
        raise WindowExceptionError("ledger larger than its read limit: no exception")
    out = []
    for line in raw.decode("utf-8", "replace").splitlines():
        try:
            ev = json.loads(line)
        except (ValueError, RecursionError):
            continue  # a torn, foreign or absurdly nested line grants nothing (and never raises past here)
        if isinstance(ev, dict) and isinstance(ev.get("id"), str) and ID_RE.fullmatch(ev["id"]):
            out.append(ev)
    return out


def fold(events: list[dict]) -> dict[str, dict]:
    """id -> {id, status requested|approved|reserved|consumed, agent, window, reason, expires_epoch, successor, ...}.

    The first valid `requested` line for an id wins (an invalid first line is skipped, so a later valid one counts);
    `approved` and `reserved` count only with the matching digest; `reserved` only after an approval; `consumed`
    only after a reservation."""
    states: dict[str, dict] = {}
    for ev in events:
        eid = ev["id"]
        kind = ev.get("event")
        cur = states.get(eid)
        if kind == "requested" and cur is None:
            try:
                agent, window, reason, exp = ev["agent"], ev["window"], ev["reason"], ev["expires_epoch"]
                if (not (isinstance(agent, str) and UUID_RE.fullmatch(agent)) or isinstance(exp, bool)
                        or not isinstance(exp, int) or ev.get("digest") != _digest(agent, check_window(window),
                                                                                  clean_reason(reason), exp)):
                    continue
            except (KeyError, WindowExceptionError):
                continue
            states[eid] = {"id": eid, "status": "requested", "agent": agent, "window": window, "reason": reason,
                           "expires_epoch": exp, "digest": ev["digest"], "requested_at": ev.get("ts"),
                           "successor": None}
        elif cur is None:
            continue
        elif kind == "approved" and cur["status"] == "requested" and ev.get("digest") == cur["digest"]:
            cur.update(status="approved", approved_by=str(ev.get("approved_by", ""))[:80], approved_at=ev.get("ts"))
        elif (kind == "reserved" and cur["status"] == "approved" and ev.get("digest") == cur["digest"]
              and isinstance(ev.get("token"), str)):
            cur.update(status="reserved", token=ev["token"][:120], reserved_at=ev.get("ts"))
        elif kind == "consumed" and cur["status"] == "reserved":
            succ = ev.get("successor")
            if isinstance(succ, str) and UUID_RE.fullmatch(succ):
                cur.update(status="consumed", successor=succ, consumed_at=ev.get("ts"))
    return states


def load() -> dict[str, dict]:
    return fold(_events())


def request(agent: str, window, reason, *, ttl_s: int = APPROVAL_TTL_S, now: float | None = None) -> dict:
    """Record a pending request for `agent` (a full Paseo agent UUID). Returns its state."""
    if not isinstance(agent, str) or not UUID_RE.fullmatch(agent):
        raise WindowExceptionError("agent must be a full agent UUID (PASEO_AGENT_ID)")
    window = check_window(window)
    reason = clean_reason(reason)
    if isinstance(ttl_s, bool) or not isinstance(ttl_s, int) or not 60 <= ttl_s <= MAX_TTL_S:
        raise WindowExceptionError(f"ttl must be 60..{MAX_TTL_S} seconds")
    stamp = _now() if now is None else now
    exp = int(stamp) + ttl_s
    eid = "wx-" + uuid.uuid4().hex[:12]
    event = {"event": "requested", "id": eid, "ts": _iso(stamp), "agent": agent, "window": window,
             "reason": reason, "expires_epoch": exp, "digest": _digest(agent, window, reason, exp)}
    dialog_text(event)  # refuse at request time a request whose dialog could not show its reason
    _append(event)
    return load()[eid]


def dialog_text(state: dict) -> str:
    text = (f"ADE context-window exception {state['id']}: agent {state['agent']} may run one successor at "
            f"{state['window']} tokens (default {DEFAULT_WINDOW}) until handoff, valid to "
            f"{_iso(state['expires_epoch'])}. Reason: {state['reason']}")
    # sudo-ask's quote_arg wraps the whole argument in single quotes and turns each `'` into `'\''` (4 characters);
    # it cuts the displayed argv at 700. A cut dialog would hide the reason, so count the worst case here.
    cost = sum(1 if (c.isalnum() and c.isascii()) or c in "._-/" else 4 if c == "'" else 2 if c.isascii()
               else 4 * len(c.encode()) for c in text)
    if cost > DIALOG_COST_MAX:
        raise WindowExceptionError("request text is too long for one confirmation dialog; shorten the reason")
    return text


def _auth_env() -> dict[str, str]:
    """A scrubbed environment for sudo-ask (a bash script: an inherited BASH_ENV, ENV, SHELLOPTS or exported
    function can make it exit 0 before its dialog). Never copy the caller's env."""
    pw = pwd.getpwuid(os.getuid())
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": pw.pw_dir, "USER": pw.pw_name, "LOGNAME": pw.pw_name}
    if os.environ.get("LANG"):
        env["LANG"] = os.environ["LANG"]
    return env


def confirm_with_operator(text: str) -> None:
    """The operator's fresh confirmation through `sudo-ask --no-window -k`: an Allow dialog showing `text` (a mouse
    click; the final `sudo -k /usr/bin/printf` is NOPASSWD on this machine, so Touch ID is not asked). Raises
    WindowExceptionError unless it exits 0. sudo-ask is found through the password database, never `$HOME`, and when
    it is missing this REFUSES: there is no fallback, because `sudo -k /usr/bin/true` is NOPASSWD here, shows no text
    and would record an approval nobody gave. Never skipped by a flag or env var."""
    if not (SUDO_ASK.is_file() and os.access(SUDO_ASK, os.X_OK)):
        raise WindowExceptionError(f"sudo-ask not found at {SUDO_ASK}: no confirmation dialog possible, nothing approved")
    argv = [str(SUDO_ASK), "--no-window", "-k", "/usr/bin/printf", "%s\\n", text]
    try:
        p = subprocess.run(argv, stdout=subprocess.DEVNULL, timeout=AUTH_TIMEOUT, env=_auth_env(), check=False)
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise WindowExceptionError(f"confirmation failed ({type(exc).__name__}); nothing approved") from None
    if p.returncode != 0:
        raise WindowExceptionError("the operator did not confirm (refused or authentication failed); nothing approved")


def approve(eid: str, *, confirm=confirm_with_operator, now: float | None = None) -> dict:
    """Ask the operator and, only on success, record the approval. `confirm` is the tests' seam."""
    states = load()
    st = states.get(eid)
    if st is None:
        raise WindowExceptionError(f"no such exception request: {eid}")
    if st["status"] != "requested":
        raise WindowExceptionError(f"{eid} is already {st['status']}")
    if (_now() if now is None else now) >= st["expires_epoch"]:
        raise WindowExceptionError(f"{eid} request has expired; file a new one")
    confirm(dialog_text(st))
    _append({"event": "approved", "id": eid, "ts": _iso(_now() if now is None else now), "digest": st["digest"],
             "approved_by": "operator via sudo-ask"})
    return load()[eid]


def _check_usable(st, eid: str, predecessor: str, now: float | None) -> dict:
    if st is None:
        raise WindowExceptionError(f"no such window exception: {eid}")
    if st["status"] != "approved":
        raise WindowExceptionError(f"{eid} is {st['status']}, not approved and unused: no exception")
    if st["agent"] != predecessor:
        raise WindowExceptionError(f"{eid} was approved for agent {st['agent']}, not the handing-off agent")
    if (_now() if now is None else now) >= st["expires_epoch"]:
        raise WindowExceptionError(f"{eid} approval has expired; file a new request")
    check_window(st["window"])
    return st


def resolve_for_handoff(eid, predecessor: str, *, now: float | None = None) -> dict:
    """The approved, unexpired, unreserved, unconsumed exception `eid` bound to `predecessor`, else WindowExceptionError."""
    if not isinstance(eid, str) or not ID_RE.fullmatch(eid):
        raise WindowExceptionError("window exception id must look like wx-<12 hex>")
    return _check_usable(load().get(eid), eid, predecessor, now)


def reserve(eid, predecessor: str, token: str, *, now: float | None = None) -> dict:
    """Take the single use BEFORE the successor launch: under the ledger lock, re-check that `eid` is still approved,
    unexpired and for `predecessor`, then append `reserved` (bound to the handoff `token`). A reserved exception is
    not usable and is never released: a launch that fails afterwards leaves it spent and needs a new request."""
    if not isinstance(eid, str) or not ID_RE.fullmatch(eid):
        raise WindowExceptionError("window exception id must look like wx-<12 hex>")
    if not isinstance(token, str) or not token:
        raise WindowExceptionError("a handoff token is required to reserve an exception")
    with _locked():
        st = _check_usable(fold(_events()).get(eid), eid, predecessor, now)
        _append_unlocked({"event": "reserved", "id": eid, "ts": _iso(_now() if now is None else now),
                          "digest": st["digest"], "token": token})
    return load()[eid]


def consume(eid: str, successor: str, token: str) -> dict:
    """Mark `eid` used by the successor the handoff created (single use). The ledger line is the reason/approval record.
    Only a `reserved` exception whose reservation carries this handoff `token` can be consumed: an `approved` one was
    never taken by any handoff, and another handoff's reservation is not ours to spend."""
    if not isinstance(successor, str) or not UUID_RE.fullmatch(successor):
        raise WindowExceptionError("successor must be a full agent UUID")
    if not isinstance(token, str) or not token:
        raise WindowExceptionError("a handoff token is required to consume an exception")
    with _locked():
        st = fold(_events()).get(eid)
        if st is None or st["status"] != "reserved":
            raise WindowExceptionError(f"{eid} is not a reserved unused exception")
        if st.get("token") != token:
            raise WindowExceptionError(f"{eid} was reserved by another handoff token")
        _append_unlocked({"event": "consumed", "id": eid, "ts": _iso(_now()), "successor": successor})
    return load()[eid]


def exception_for_agent(agent_id) -> dict | None:
    """The consumed exception whose successor is `agent_id` (what that session really runs at), else None.

    Used by `bin/context-watch`. It is the window the session was LAUNCHED with; a Paseo resume or daemon restart
    may drop `--env` (docs/context-hygiene.md), after which Claude compacts at the default again and only the
    session's own hook (which reads its real environment) is exact. Any ledger problem: None."""
    if not isinstance(agent_id, str) or not UUID_RE.fullmatch(agent_id):
        return None
    try:
        states = load()
    except WindowExceptionError:
        return None
    found = None
    for st in sorted(states.values(), key=lambda s: s.get("consumed_at") or ""):
        if st["status"] == "consumed" and st["successor"] == agent_id:
            found = st
    return found


def _show(st: dict) -> str:
    return (f"{st['id']} {st['status']} agent {st['agent']} window {st['window']} "
            f"expires {_iso(st['expires_epoch'])} successor {st.get('successor') or '-'} reason: {st['reason']}")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="ade-window-exception", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("request", help="ask for one larger window for a coming handoff successor")
    r.add_argument("--window", required=True, type=int, help=f"tokens, {DEFAULT_WINDOW + 1}..{MAX_WINDOW}")
    r.add_argument("--reason", required=True)
    r.add_argument("--agent", default=os.environ.get("PASEO_AGENT_ID"), help="default: PASEO_AGENT_ID")
    r.add_argument("--ttl-hours", type=float, default=APPROVAL_TTL_S / 3600)
    a = sub.add_parser("approve", help="operator approval: opens the sudo-ask Allow dialog; records only on success")
    a.add_argument("id")
    s = sub.add_parser("show")
    s.add_argument("id")
    sub.add_parser("list")
    args = p.parse_args(argv)
    try:
        if args.cmd == "request":
            st = request(args.agent or "", args.window, args.reason, ttl_s=int(args.ttl_hours * 3600))
            print(json.dumps(st, sort_keys=True))
            print(f"requested {st['id']}: now run `ade-window-exception approve {st['id']}` "
                  "(the operator clicks Allow in the sudo-ask dialog), then `ade-self-session handoff --window-exception "
                  f"{st['id']} ...`", file=sys.stderr)
        elif args.cmd == "approve":
            print(json.dumps(approve(args.id), sort_keys=True))
        elif args.cmd == "show":
            st = load().get(args.id)
            if st is None:
                raise WindowExceptionError(f"no such exception: {args.id}")
            print(json.dumps(st, sort_keys=True))
        else:
            for st in sorted(load().values(), key=lambda s: s["expires_epoch"]):
                print(_show(st))
    except WindowExceptionError as exc:
        print(f"ade-window-exception: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
