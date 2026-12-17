"""ade-queue-age: read-only observer of Paseo agent message queues (docs/queue-age.md).

Plan C of docs/agent-operations-roadmap.md and step 3 of docs/messaging-architecture.md "Implementation order":
it reads `paseo agent queue <id> --json` for every non-archived agent on each host and reports queued items that
sit too long. It is STRICTLY observe-only: it never promotes, resends, steers, interrupts, cancels, archives or
clicks anything. The only things it ever writes are its own dedup state (`--notify`, never under `--dry-run`) and
one batched notice to the standing watcher (or `hermes-ping`).

Finding kinds (one per queued item, stable key = host + agent id + item id):
  held-idle     item held=true, agent not running, item older than --grace (default 60 s)
  stuck-idle    item not held, agent idle with no pending permission, older than --stuck-after (default 120 s)
  aged-running  agent running (or compacting), item older than its delivery-class budget
                (class 0 30 s, 1 120 s, 2 300 s, 3 or none 1800 s)

Exit 0 no findings, 1 findings, 2 usage or runtime error, 3 no host reachable.

Every subprocess call is an argv list with a timeout and goes through an injectable `run` callable, so tests use fakes.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR, EXIT_NO_HOST = 0, 1, 2, 3

DEFAULT_GRACE_S = 60.0
DEFAULT_STUCK_AFTER_S = 120.0
DEFAULT_CLASS_BUDGET_S = {0: 30.0, 1: 120.0, 2: 300.0}
DEFAULT_OTHER_BUDGET_S = 1800.0
DEFAULT_TIMEOUT_S = 20.0
DEFAULT_WORKERS = 4
PREVIEW_CHARS = 60
MAX_NOTIFY_LINES = 20
LOCAL = "local"
NOTICE_MARKER = "ade-queue-age:"  # first words of our own notice: never notified about again

STATE_DEFAULT = Path("~/.local/state/djbclark-ade/queue-age/seen.json")

# (rc, stdout, stderr); rc 124 = timeout, 127 = not runnable
RunResult = tuple[int, str, str]
Runner = Callable[[list[str], float], RunResult]


def real_run(argv: list[str], timeout: float) -> RunResult:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout:g}s"
    except (FileNotFoundError, PermissionError, OSError) as exc:
        return 127, "", f"{type(exc).__name__}: {exc}"
    return r.returncode, r.stdout, r.stderr


# ---------------------------------------------------------------- scrubbing

_SCRUB = [
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\b(?:token|secret|password|passwd|api[_-]?key)\s*[=:]\s*\S+"),
    re.compile(r"\bey[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{6,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{8,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}"),
    re.compile(r"\bxox[A-Za-z]?-?[A-Za-z0-9-]{6,}"),
    re.compile(r"\bAKIA[0-9A-Z]{12,}"),
    re.compile(r"\b[0-9a-fA-F]{32,}\b"),
    re.compile(r"[A-Za-z0-9+/_-]{40,}={0,2}"),
]


def scrub(text: str) -> str:
    """Replace secret-shaped substrings with [REDACTED] (a simple shape filter, not a guarantee)."""
    for pat in _SCRUB:
        text = pat.sub("[REDACTED]", text)
    return text


def preview(text: object, limit: int = PREVIEW_CHARS) -> str:
    """One line, scrubbed first and cut after, so a token cut in half never survives."""
    if not isinstance(text, str):
        return ""
    one = scrub(" ".join(text.split()))
    return one if len(one) <= limit else one[: max(0, limit - 3)] + "..."


# ---------------------------------------------------------------- model

@dataclass
class Thresholds:
    grace_s: float = DEFAULT_GRACE_S
    stuck_after_s: float = DEFAULT_STUCK_AFTER_S
    class_budget_s: dict = field(default_factory=lambda: dict(DEFAULT_CLASS_BUDGET_S))
    other_budget_s: float = DEFAULT_OTHER_BUDGET_S

    def budget(self, delivery_class: Optional[int]) -> float:
        if isinstance(delivery_class, int) and not isinstance(delivery_class, bool) and delivery_class in self.class_budget_s:
            return self.class_budget_s[delivery_class]
        return self.other_budget_s


@dataclass
class Finding:
    kind: str
    host: str
    agent_id: str
    agent_name: str
    item_id: str
    seq: Optional[int]
    age_s: float
    delivery_class: Optional[int]
    sender_kind: str
    held: bool
    preview: str
    advice: str
    context: dict
    self_notice: bool = False

    @property
    def key(self) -> str:
        return f"{self.host}|{self.agent_id}|{self.item_id}"

    @property
    def dedup_key(self) -> str:
        return f"{self.key}|{self.kind}"


@dataclass
class HostReport:
    host: str
    status: str = "ok"  # ok | unavailable
    reason: str = ""
    agents_checked: int = 0
    queued_items: int = 0
    errors: int = 0


def parse_ts(value: object) -> Optional[float]:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _load_json(text: str) -> object:
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def host_args(host: str) -> list[str]:
    return [] if host == LOCAL else ["--host", host]


ADVICE = {
    "held-idle": "needs a human up-arrow click or a new prompt",
    "stuck-idle": "drain did not happen while the agent is idle",
    "aged-running": "waiting longer than its delivery-class budget",
}


def classify_item(item: dict, readiness: Optional[dict], ls_running: bool, now: float, th: Thresholds
                  ) -> tuple[Optional[str], float, Optional[int]]:
    """Return (kind or None, age_s, delivery_class) for one queue item. Pure."""
    enq = parse_ts(item.get("enqueuedAt"))
    if enq is None:
        return None, 0.0, None
    age = max(0.0, now - enq)
    cls = item.get("deliveryClass")
    cls = cls if isinstance(cls, int) and not isinstance(cls, bool) else None
    state = item.get("state")
    if state not in (None, "queued"):
        return None, age, cls
    if readiness:
        running = bool(readiness.get("isRunning"))
        busy = running or bool(readiness.get("isCompacting"))
        perms = int(readiness.get("pendingPermissionsCount") or 0)
    else:
        running = ls_running
        busy = ls_running
        perms = 0
    held = bool(item.get("held"))
    if busy:
        return ("aged-running" if age > th.budget(cls) else None), age, cls
    if held:
        return ("held-idle" if age > th.grace_s else None), age, cls
    if perms == 0 and age > th.stuck_after_s:
        return "stuck-idle", age, cls
    return None, age, cls


def make_findings(host: str, agent: dict, queue: dict, now: float, th: Thresholds) -> tuple[list[Finding], int]:
    """Findings for one agent's queue payload; also the number of queued items seen."""
    items = queue.get("items")
    if not isinstance(items, list):
        return [], 0
    readiness = queue.get("readiness") if isinstance(queue.get("readiness"), dict) else None
    ls_running = agent.get("status") == "running"
    agent_id = str(queue.get("agentId") or agent.get("id") or "")
    out: list[Finding] = []
    seen_items = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        seen_items += 1
        kind, age, cls = classify_item(item, readiness, ls_running, now, th)
        if kind is None:
            continue
        sender = item.get("sender") if isinstance(item.get("sender"), dict) else {}
        ctx: dict = {}
        if readiness:
            ctx = {
                "steer_blocked_reason": readiness.get("steerBlockedReason"),
                "pending_permissions": readiness.get("pendingPermissionsCount"),
                "is_running": readiness.get("isRunning"),
                "is_compacting": readiness.get("isCompacting"),
            }
        text = item.get("text")
        out.append(Finding(
            kind=kind, host=host, agent_id=agent_id, agent_name=str(agent.get("name") or ""),
            item_id=str(item.get("id") or ""), seq=item.get("seq") if isinstance(item.get("seq"), int) else None,
            age_s=round(age, 1), delivery_class=cls, sender_kind=str(sender.get("kind") or "?"),
            held=bool(item.get("held")), preview=preview(text), advice=ADVICE[kind], context=ctx,
            self_notice=isinstance(text, str) and text.lstrip().startswith(NOTICE_MARKER),
        ))
    return out, seen_items


# ---------------------------------------------------------------- collection

def collect_host(host: str, run: Runner, paseo: str, th: Thresholds, now: float, timeout: float, workers: int
                 ) -> tuple[HostReport, list[Finding]]:
    rep = HostReport(host=host)
    ha = host_args(host)
    rc, out, err = run([paseo, "daemon", "status", "--json", *ha], timeout)
    status = _load_json(out) if rc == 0 else None
    if not isinstance(status, dict):
        rep.status, rep.reason = "unavailable", f"daemon status failed (rc={rc}): {_one_line(err or out)}"
        return rep, []
    features = status.get("features")
    if not isinstance(features, dict) or features.get("queueReadinessApi") is not True:
        rep.status, rep.reason = "unavailable", "daemon lacks queueReadinessApi"
        return rep, []
    rc, out, err = run([paseo, "ls", "-a", "-g", "--json", *ha], timeout)
    agents = _load_json(out) if rc == 0 else None
    if not isinstance(agents, list):
        rep.status, rep.reason = "unavailable", f"agent list failed (rc={rc}): {_one_line(err or out)}"
        return rep, []
    live = [a for a in agents if isinstance(a, dict) and a.get("id") and not a.get("archivedAt")]
    live.sort(key=lambda a: str(a["id"]))

    def one(agent: dict) -> tuple[dict, Optional[dict]]:
        rc2, out2, _ = run([paseo, "agent", "queue", str(agent["id"]), "--json", *ha], timeout)
        payload = _load_json(out2) if rc2 == 0 else None
        return agent, payload if isinstance(payload, dict) else None

    findings: list[Finding] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for agent, payload in pool.map(one, live):
            rep.agents_checked += 1
            if payload is None:
                rep.errors += 1
                continue
            f, n = make_findings(host, agent, payload, now, th)
            rep.queued_items += n
            findings.extend(f)
    if live and rep.errors == len(live):
        rep.status, rep.reason = "unavailable", "every agent queue call failed"
        return rep, []
    findings.sort(key=lambda f: (f.agent_id, f.seq if f.seq is not None else 0, f.item_id))
    return rep, findings


def _one_line(text: str, limit: int = 120) -> str:
    return scrub(" ".join((text or "").split()))[:limit]


# ---------------------------------------------------------------- dedup state

def load_seen(path: Path) -> tuple[dict, bool]:
    """Return ({dedup_key: first_seen_iso}, ok). A missing file is fine; a corrupt one is ok=False and reads empty."""
    try:
        raw = path.read_text()
    except FileNotFoundError:
        return {}, True
    except OSError:
        return {}, False
    data = _load_json(raw)
    if not isinstance(data, dict) or not isinstance(data.get("seen"), dict):
        return {}, False
    return {str(k): v for k, v in data["seen"].items()}, True


def save_seen(path: Path, seen: dict) -> None:
    """Atomic 0600 write: temp file beside the target, fsync, os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w") as fh:
            os.fchmod(fh.fileno(), 0o600)
            json.dump({"version": 1, "seen": seen}, fh, indent=1, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def update_seen(seen: dict, findings: list[Finding], reports: list[HostReport], now_iso: str) -> tuple[dict, list[Finding]]:
    """Return (new seen map, new findings). Keys of an unavailable host are kept so its return does not re-notify."""
    reachable = {r.host for r in reports if r.status == "ok"}
    current = {f.dedup_key for f in findings}
    nxt = {k: v for k, v in seen.items() if k in current or k.split("|", 1)[0] not in reachable}
    new = []
    for f in findings:
        if f.dedup_key not in nxt:
            nxt[f.dedup_key] = now_iso
            new.append(f)
    return nxt, new


# ---------------------------------------------------------------- notify

def notice_text(new: list[Finding]) -> str:
    lines = [f"{NOTICE_MARKER} {len(new)} new queued-message finding(s). Observe-only report: nothing was resent, "
             "promoted or cancelled. Inspect with `paseo agent queue <agent id> --json`."]
    for f in new[:MAX_NOTIFY_LINES]:
        lines.append(f"- [{f.kind}] host={f.host} agent={f.agent_id} ({f.agent_name or '?'}) item={f.item_id} "
                     f"seq={f.seq} age={f.age_s:.0f}s class={f.delivery_class} sender={f.sender_kind}: {f.advice}"
                     f" | {f.preview}")
    if len(new) > MAX_NOTIFY_LINES:
        lines.append(f"- ... and {len(new) - MAX_NOTIFY_LINES} more (run ade-queue-age for the full list)")
    return "\n".join(lines)  # ids are plain UUIDs; every preview was scrubbed when the finding was built


def hermes_line(new: list[Finding]) -> str:
    kinds = sorted({f.kind for f in new})
    return f"djbclark-ade: queue-age {len(new)} new queued-message finding(s) ({', '.join(kinds)}); run bin/ade-queue-age"


def watcher_target(run: Runner, load_watch: str, timeout: float) -> Optional[str]:
    rc, out, _ = run([load_watch, "watcher", "show", "--json"], timeout)
    data = _load_json(out) if rc == 0 else None
    if not isinstance(data, dict) or data.get("channel") != "paseo":
        return None
    target = data.get("target")
    return target if isinstance(target, str) and target.strip() else None


def send_notice(new: list[Finding], run: Runner, paseo: str, load_watch: str, hermes_ping: str, timeout: float
                ) -> tuple[bool, str]:
    """Send one batched notice. Returns (ok, route). Tries the standing watcher first, then hermes-ping."""
    target = watcher_target(run, load_watch, timeout)
    if target:
        rc, _, err = run([paseo, "send", "--json", "--no-wait", "--behavior", "queue", "--", target, notice_text(new)], timeout)
        if rc == 0:
            return True, f"paseo:{target}"
        print(f"ade-queue-age: watcher send failed (rc={rc}): {_one_line(err)}; falling back to hermes-ping", file=sys.stderr)
    rc, _, err = run([hermes_ping, hermes_line(new)], timeout)
    if rc == 0:
        return True, "hermes-ping"
    print(f"ade-queue-age: hermes-ping failed (rc={rc}): {_one_line(err)}", file=sys.stderr)
    return False, "none"


# ---------------------------------------------------------------- output

def render_table(reports: list[HostReport], findings: list[Finding]) -> str:
    lines = []
    for r in reports:
        extra = f" ({r.reason})" if r.reason else ""
        lines.append(f"host {r.host}: {r.status}{extra}; agents={r.agents_checked} queued={r.queued_items} errors={r.errors}")
    if not findings:
        lines.append("no queue-age findings")
        return "\n".join(lines)
    cols = ["KIND", "HOST", "AGENT", "NAME", "SEQ", "AGE", "CLS", "SENDER", "HELD", "ITEM", "PREVIEW"]
    rows = [cols] + [[
        f.kind, f.host, f.agent_id, f.agent_name[:24], "" if f.seq is None else str(f.seq), f"{f.age_s:.0f}s",
        "-" if f.delivery_class is None else str(f.delivery_class), f.sender_kind, "yes" if f.held else "no",
        f.item_id, f.preview] for f in findings]
    widths = [max(len(row[i]) for row in rows) for i in range(len(cols) - 1)]
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(cols) - 1)) + "  " + row[-1])
    for f in findings:
        ctx = f.context
        if ctx:
            lines.append(f"  {f.kind} {f.agent_id} item {f.item_id}: steerBlockedReason={ctx.get('steer_blocked_reason')} "
                         f"pendingPermissions={ctx.get('pending_permissions')} -> {f.advice}")
    return "\n".join(lines)


def build_json(reports: list[HostReport], findings: list[Finding], th: Thresholds, now_iso: str, code: int,
               notify: Optional[dict]) -> dict:
    doc = {
        "generatedAt": now_iso,
        "exit": code,
        "thresholds": {"graceS": th.grace_s, "stuckAfterS": th.stuck_after_s,
                       "classBudgetS": {str(k): v for k, v in sorted(th.class_budget_s.items())},
                       "otherBudgetS": th.other_budget_s},
        "hosts": [asdict(r) for r in reports],
        "findings": [{**asdict(f), "key": f.key} for f in findings],
    }
    if notify is not None:
        doc["notify"] = notify
    return doc


# ---------------------------------------------------------------- main

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ade-queue-age", description="Read-only observer of Paseo agent message queues (docs/queue-age.md). "
        "Exit 0 no findings, 1 findings, 2 usage/runtime error, 3 no host reachable.")
    p.add_argument("--host", action="append", default=[], metavar="H",
                   help="extra daemon host (repeatable), passed to paseo --host; the local daemon is always checked unless --no-local")
    p.add_argument("--no-local", action="store_true", help="do not check the local daemon")
    p.add_argument("--json", action="store_true", help="structured output")
    p.add_argument("--notify", action="store_true",
                   help="send each NEW finding once, batched, to the standing watcher (else hermes-ping)")
    p.add_argument("--dry-run", action="store_true", help="write nothing and send nothing; print what --notify would do")
    p.add_argument("--grace", type=float, default=DEFAULT_GRACE_S, help="held-idle grace in seconds (default 60)")
    p.add_argument("--stuck-after", type=float, default=DEFAULT_STUCK_AFTER_S, help="stuck-idle age in seconds (default 120)")
    for c, d in DEFAULT_CLASS_BUDGET_S.items():
        p.add_argument(f"--budget-class{c}", type=float, default=d, help=f"aged-running budget for delivery class {c} (default {d:g} s)")
    p.add_argument("--budget-other", type=float, default=DEFAULT_OTHER_BUDGET_S,
                   help="aged-running budget for class 3 or no class (default 1800 s)")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="per subprocess timeout in seconds (default 20)")
    p.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help="parallel queue reads per host (default 4)")
    p.add_argument("--state-file", default=None, help=f"dedup state (default {STATE_DEFAULT})")
    p.add_argument("--paseo", default="paseo", help="paseo binary (default: paseo)")
    p.add_argument("--load-watch", default=None, help="load-watch binary (default: bin/load-watch beside this script)")
    p.add_argument("--hermes-ping", default=None, help="hermes-ping binary (default: from PATH)")
    return p


def main(argv: Optional[list[str]] = None, run: Runner = real_run, now: Optional[float] = None,
         stdout=None, stderr=None) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code in (0, None) else EXIT_ERROR
    nums = [args.grace, args.stuck_after, args.budget_other, args.timeout, *(getattr(args, f"budget_class{c}") for c in DEFAULT_CLASS_BUDGET_S)]
    if any(n < 0 for n in nums) or args.timeout <= 0 or args.workers < 1:
        print("ade-queue-age: thresholds must be >= 0, --timeout > 0, --workers >= 1", file=err)
        return EXIT_ERROR
    hosts = list(dict.fromkeys(([] if args.no_local else [LOCAL]) + args.host))
    if not hosts:
        print("ade-queue-age: no host to check (--no-local without --host)", file=err)
        return EXIT_ERROR
    th = Thresholds(grace_s=args.grace, stuck_after_s=args.stuck_after, other_budget_s=args.budget_other,
                    class_budget_s={c: getattr(args, f"budget_class{c}") for c in DEFAULT_CLASS_BUDGET_S})
    t_now = now if now is not None else datetime.now(timezone.utc).timestamp()
    now_iso = datetime.fromtimestamp(t_now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    reports: list[HostReport] = []
    findings: list[Finding] = []
    for h in hosts:
        rep, fnd = collect_host(h, run, args.paseo, th, t_now, args.timeout, args.workers)
        reports.append(rep)
        findings.extend(fnd)

    notify_info: Optional[dict] = None
    notify_failed = False
    if args.notify:
        state = Path(args.state_file).expanduser() if args.state_file else STATE_DEFAULT.expanduser()
        lock = None
        try:
            if not args.dry_run:
                state.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                lock = open(str(state) + ".lock", "a")
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    print("ade-queue-age: another run holds the state lock", file=err)
                    return EXIT_ERROR
            seen, ok = load_seen(state)
            if not ok:
                print(f"ade-queue-age: warning: {state} unreadable or corrupt, treating as empty", file=err)
            nxt, new = update_seen(seen, findings, reports, now_iso)
            to_send = [f for f in new if not f.self_notice]
            notify_info = {"new": len(new), "sent": 0, "route": None, "dryRun": args.dry_run}
            if to_send:
                if args.dry_run:
                    notify_info["wouldSend"] = notice_text(to_send)
                else:
                    load_watch = args.load_watch or str(Path(__file__).resolve().parent / "load-watch")
                    hp = args.hermes_ping or shutil.which("hermes-ping") or "hermes-ping"
                    sent, route = send_notice(to_send, run, args.paseo, load_watch, hp, args.timeout)
                    notify_info["route"] = route
                    if sent:
                        notify_info["sent"] = len(to_send)
                    else:
                        notify_failed = True
                        nxt = {k: v for k, v in nxt.items() if k not in {f.dedup_key for f in to_send}}  # retry next run
            if not args.dry_run and nxt != seen:
                save_seen(state, nxt)
        except OSError as exc:
            print(f"ade-queue-age: state error: {exc}", file=err)
            return EXIT_ERROR
        finally:
            if lock is not None:
                lock.close()

    if all(r.status != "ok" for r in reports):
        code = EXIT_NO_HOST
    elif notify_failed:
        code = EXIT_ERROR
    elif findings:
        code = EXIT_FINDINGS
    else:
        code = EXIT_OK

    if args.json:
        print(json.dumps(build_json(reports, findings, th, now_iso, code, notify_info), indent=1, sort_keys=True), file=out)
    else:
        print(render_table(reports, findings), file=out)
        if notify_info:
            if args.dry_run and notify_info.get("wouldSend"):
                print("dry-run: would send:\n" + notify_info["wouldSend"], file=out)
            elif notify_info["sent"]:
                print(f"notified {notify_info['sent']} new finding(s) via {notify_info['route']}", file=out)
    return code
