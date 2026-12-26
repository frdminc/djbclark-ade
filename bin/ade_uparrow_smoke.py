"""ade-uparrow-smoke: the per-host "never press up-arrow" acceptance gate (docs/uparrow-smoke.md).

Operator ruling 2026-12-18: "I want to never have to manually hit an up arrow." Under Paseo Fork 15+ every queued message
drains by itself once its agent is idle (even the operator's own typed text after a Stop) and an aged item soft-steers at a
tool boundary while the agent runs. This tool proves that on ONE host without a GUI action: it starts a throwaway scratch
agent, sends one item of each kind, and reads back whether each arrived. It sends only to its own scratch agent(s).

Cases (id, kind):
  a peer_idle              a local peer message while the agent is idle
  b peer_long_class1       a local peer message (delivery class 1) during a long turn; promotion at about 120 s
  c sourceless_after_stop  a script send with no PASEO_AGENT_ID, made through ADE's own origin helper, queued during a long turn that is then Stopped
  d human_after_stop       a human-source prompt (no origin at all) queued during a long turn that is then Stopped
  e peer_long_class3       a class 3 item during a long turn (default 600 s; `--class3-wait S` shortens it); skipped by `--quick`
  f cross_host             a cross-host peer item, only with `--peer-host URL`

Delivered means: the case's nonce shows in the agent's timeline AND no queue item still carries it. Mechanism: `idle_drain`
(delivered after the agent went idle, or, for b/e/f, after the long turn had ended: no promotion shown), `soft_steer` (reached the
running long turn, which then carried on; the agent could steer), `doorbell` (the same, but it cannot steer: ADE's PostToolUse
doorbell path), `none` (not delivered). The promotion cases b/e/f also need `promoted: true` (a further `sleep` tool call or the
turn's own `long-done` reply after the item), else they fail.

Receipt: schema `ade.uparrow-smoke.receipt/v1`, written atomically (0600) under ~/.local/state/djbclark-ade/uparrow-smoke/.
It ends with a read-only `ade-queue-age` scan of the host that must show 0 held-idle and 0 stuck-idle.
held-closed, held-error, held-initializing and held-other are not up-arrow failures and do not fail this scan.
Exit 0 everything delivered (and promoted, for b/e/f) and the scan clean; 1 something was not delivered or the scan found held-idle/stuck-idle;
2 usage error; 3 the daemon is unreadable or the scratch agent could not start (fail closed).
The scratch agent, its sender twin and their workspaces are always archived, even on failure and on SIGTERM/SIGHUP/SIGINT
(SIGKILL cannot be caught); a cleanup that fails turns a pass into exit 1.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from typing import Any, Callable, Optional, Sequence

sys.path[:0] = [d for d in (os.path.dirname(os.path.realpath(__file__)),) if d not in sys.path]
import ade_send_origin  # noqa: E402

SCHEMA = "ade.uparrow-smoke.receipt/v1"
EXIT_OK, EXIT_UNDELIVERED, EXIT_USAGE, EXIT_UNREADABLE = 0, 1, 2, 3
ORIGIN_LABEL = "ade:uparrow-smoke"
LOCAL_NAMES = {"", "local", "localhost", "127.0.0.1"}
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
MECHANISMS = ("idle_drain", "soft_steer", "doorbell", "none")
CASE_KINDS = {
    "a": "peer_idle", "b": "peer_long_class1", "c": "sourceless_after_stop",
    "d": "human_after_stop", "e": "peer_long_class3", "f": "cross_host",
}
TICK_S = 20  # one `sleep` per tool call: a tool boundary every ~20 s is what soft steer needs
CONTINUE_S = 2 * TICK_S + 40  # how long to look for the long turn carrying on after the item (two ticks and slack)

Runner = Callable[[Sequence[str], Optional[dict], float], "tuple[int, str, str]"]


def utc_iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(time.time() if ts is None else ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def state_dir(env: dict | None = None) -> Path:
    e = os.environ if env is None else env
    base = e.get("ADE_STATE_DIR") or str(Path(e.get("HOME") or str(Path.home())) / ".local" / "state" / "djbclark-ade")
    return Path(base) / "uparrow-smoke"


def default_runner(argv: Sequence[str], env: Optional[dict], timeout: float) -> "tuple[int, str, str]":
    try:
        r = subprocess.run(list(argv), capture_output=True, text=True, env=env, timeout=timeout, check=False,
                           stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout:g}s"
    except OSError as exc:
        return 127, "", str(exc)
    return r.returncode, r.stdout or "", r.stderr or ""


def write_atomic_json(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".receipt-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def host_args_for(host: str) -> list[str]:
    h = (host or "").strip()
    if h in LOCAL_NAMES or h == socket.gethostname() or h == socket.gethostname().split(".")[0]:
        return []
    return ["--host", h]


class SmokeError(Exception):
    """A setup failure: the daemon is unreadable or the scratch agent could not start (exit 3)."""


class Smoke:
    def __init__(self, *, paseo: str, host: str, peer_host: str | None, quick: bool, provider: str, mode: str | None,
                 class1_wait: float, class3_wait: float | None, idle_wait: float, poll: float, sender_id: str | None,
                 self_url: str | None, runner: Runner = default_runner, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic, env: dict | None = None, out_dir: Path | None = None,
                 queue_age_cmd: Sequence[str] | None = None, scratch_root: Path | None = None) -> None:
        self.paseo, self.host, self.peer_host, self.quick = paseo, host, peer_host, quick
        self.provider, self.mode = provider, mode
        self.class1_wait, self.class3_wait, self.idle_wait, self.poll = class1_wait, class3_wait, idle_wait, poll
        self.sender_id, self.self_url = sender_id, self_url
        self.runner, self.sleep, self.clock = runner, sleep, clock
        self.base_env = dict(os.environ if env is None else env)
        self.hargs = host_args_for(host)
        self.run_id = secrets.token_hex(4)
        self.out_dir = out_dir or state_dir(self.base_env)
        self.scratch_root = scratch_root or self.out_dir
        self.queue_age_cmd = list(queue_age_cmd) if queue_age_cmd else [
            sys.executable, "-I", str(Path(__file__).resolve().parent / "ade-queue-age")]
        self.agents: list[dict] = []  # created scratch agents: {role, id, host_args, workspace, dir}
        self.cases: list[dict] = []
        self.daemon: dict = {}
        self.cleanup: list[dict] = []
        self.interrupted = False
        self.cleaning = False
        self.queue_age: dict = {}

    # ------------------------------------------------------------------ plumbing
    def env(self, *, agent_id: str | None = None, origin_off: bool = False, strip_origin: bool = True) -> dict:
        e = dict(self.base_env)
        e.pop("PASEO_AGENT_ID", None)
        if strip_origin:
            e.pop("PASEO_SEND_ORIGIN", None)
        e.pop("ADE_SEND_ORIGIN_OFF", None)
        if origin_off:
            e["ADE_SEND_ORIGIN_OFF"] = "1"  # no helper and no shim fallback may add an origin: a true human-source send
        if agent_id:
            e["PASEO_AGENT_ID"] = agent_id
        return e

    def cli(self, args: Sequence[str], *, hargs: Sequence[str] | None = None, env: dict | None = None,
            timeout: float = 60) -> "tuple[int, str, str]":
        return self.runner([self.paseo, *(self.hargs if hargs is None else hargs), *args],
                           self.env() if env is None else env, timeout)

    def cli_json(self, args: Sequence[str], **kw: Any) -> Any:
        rc, out, _ = self.cli(args, **kw)
        if rc != 0:
            return None
        try:
            return json.loads(out)
        except ValueError:
            return None

    # ------------------------------------------------------------------ daemon + scratch agents
    def probe_daemon(self) -> None:
        data = self.cli_json(["daemon", "status", "--json"], timeout=30)
        if not isinstance(data, dict):
            raise SmokeError("daemon unreadable: `paseo daemon status --json` gave no JSON")
        feats = data.get("features") if isinstance(data.get("features"), dict) else {}
        self.daemon = {
            "daemonVersion": data.get("daemonVersion"), "forkBuild": data.get("forkBuild"),
            "serverId": data.get("serverId"), "hostname": data.get("hostname"),
            "systemMessageOrigin": feats.get(ade_send_origin.FEATURE) is True,
            "queueReadinessApi": feats.get("queueReadinessApi") is True,
        }
        if not self.daemon["queueReadinessApi"]:
            raise SmokeError("daemon has no queueReadinessApi: cannot read queues (fail closed)")

    def start_agent(self, role: str, prompt: str, *, hargs: Sequence[str] | None = None) -> str:
        hargs = list(self.hargs if hargs is None else hargs)
        wdir = self.scratch_root / f"ws-{self.run_id}-{role}"
        wdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        args = ["run", "--json", "--no-wait", "--provider", self.provider, "--label", "ade.kind=smoke",
                "--label", f"ade.smoke_run={self.run_id}", "--new-workspace", "local", "--cwd", str(wdir)]
        if self.mode:
            args += ["--mode", self.mode]
        args.append(prompt)
        rec: dict = {"role": role, "id": None, "host_args": hargs, "workspace": None, "dir": str(wdir)}
        self.agents.append(rec)  # recorded before the launch result is read: cleanup also covers a half-started one
        rc, out, err = self.cli(args, hargs=hargs, env=self.env(), timeout=120)
        try:
            data = json.loads(out) if rc == 0 else None
        except ValueError:
            data = None
        aid = None
        if isinstance(data, dict):
            for key in ("id", "agentId"):
                if isinstance(data.get(key), str):
                    aid = data[key]
                    break
            if aid is None and isinstance(data.get("agent"), dict):
                aid = data["agent"].get("id")
            ws = data.get("workspaceId")
            if not isinstance(ws, str) and isinstance(data.get("workspace"), dict):
                ws = data["workspace"].get("id")
            rec["workspace"] = ws if isinstance(ws, str) else None
        if not isinstance(aid, str) or not UUID_RE.fullmatch(aid):
            raise SmokeError(f"scratch agent ({role}) did not start: rc={rc} {(err or out).strip()[:160]}")
        rec["id"] = aid
        if not rec["workspace"]:
            info = self.cli_json(["agent", "inspect", aid, "--json"], hargs=hargs, timeout=30)
            if isinstance(info, dict):
                rec["workspace"] = info.get("WorkspaceId") or info.get("workspaceId")
        if not rec["workspace"]:
            rec["workspace"] = self.find_workspace(str(wdir), hargs)
        return aid

    def find_workspace(self, cwd: str, hargs: Sequence[str] | None = None) -> Optional[str]:
        """`paseo run` and `agent inspect` carry no workspace id on every build: the scratch directory is unique, so match on it."""
        rows = self.cli_json(["workspace", "ls", "--json"], hargs=hargs, timeout=60)
        for w in rows if isinstance(rows, list) else []:
            if isinstance(w, dict) and isinstance(w.get("workspaceId"), str) and isinstance(w.get("cwd"), str) \
                    and os.path.realpath(w["cwd"]) == os.path.realpath(cwd):
                return w["workspaceId"]
        return None

    # ------------------------------------------------------------------ readbacks
    def queue(self, aid: str, hargs: Sequence[str] | None = None) -> Optional[dict]:
        d = self.cli_json(["agent", "queue", "--json", "--", aid], hargs=hargs, timeout=30)
        return d if isinstance(d, dict) else None

    def timeline_items(self, aid: str, hargs: Sequence[str] | None = None) -> list:
        d = self.cli_json(["logs", aid, "--tail", "400", "--json"], hargs=hargs, timeout=60)
        items = d.get("items") if isinstance(d, dict) else None
        return items if isinstance(items, list) else []

    def timeline_text(self, aid: str, hargs: Sequence[str] | None = None) -> str:
        items = self.timeline_items(aid, hargs)
        return json.dumps(items) if items else ""

    def continued_after(self, items: list, nonce: str, trigger: str) -> bool:
        """The long turn was still going when `nonce` arrived: after the first timeline item that carries it, the turn kept working
        (a further `sleep` tool call) or ended with its own `long-done <trigger>` reply. The prompt quotes `long-done`, so only an
        assistant message counts; the item's own `paseo-agent-message` tool call never counts as a `sleep`."""
        first = next((n for n, i in enumerate(items) if nonce in json.dumps(i)), None)
        if first is None:
            return False
        for i in items[first + 1:]:
            if not isinstance(i, dict):
                continue
            text = json.dumps(i)
            if i.get("type") == "assistant_message" and f"long-done {trigger}" in str(i.get("text", "")):
                return True
            if i.get("type") == "tool_call" and "paseo-agent-message" not in text and f"sleep {TICK_S}" in text:
                return True
        return False

    def running(self, aid: str, hargs: Sequence[str] | None = None) -> Optional[bool]:
        q = self.queue(aid, hargs)
        r = q.get("readiness") if isinstance(q, dict) else None
        return bool(r.get("isRunning") or r.get("isCompacting")) if isinstance(r, dict) else None

    def can_steer(self, aid: str) -> bool:
        q = self.queue(aid)
        r = q.get("readiness") if isinstance(q, dict) else None
        return bool(r.get("canSteer")) if isinstance(r, dict) else True

    def still_queued(self, aid: str, nonce: str) -> bool:
        q = self.queue(aid)
        return nonce in json.dumps(q.get("items", [])) if isinstance(q, dict) else True  # unreadable counts as still queued

    def wait_until(self, pred: Callable[[], bool], timeout: float) -> bool:
        end = self.clock() + timeout
        while True:
            if pred():
                return True
            if self.clock() >= end:
                return False
            self.sleep(self.poll)

    def wait_idle_after(self, aid: str, nonce: str, timeout: float, min_count: int = 1) -> bool:
        """Idle again, with the text that started the last turn visible in the timeline (`min_count` 2: prompt and reply)."""
        def done() -> bool:
            return self.running(aid) is False and self.timeline_text(aid).count(nonce) >= min_count
        return self.wait_until(done, timeout)

    # ------------------------------------------------------------------ sends
    def send(self, target: str, text: str, *, env: dict, extra: Sequence[str] = (), hargs: Sequence[str] | None = None) -> dict:
        argv = ["send", "--json", "--no-wait", "--behavior", "queue", *extra, "--", target, text]
        rc, out, err = self.cli(argv, hargs=hargs, env=env, timeout=90)
        try:
            body = json.loads(out)
        except ValueError:
            body = {}
        status = body.get("status") if isinstance(body, dict) else None
        return {"rc": rc, "status": status if isinstance(status, str) else "unknown", "stderr": (err or "").strip()[:200]}

    @staticmethod
    def accepted(r: dict) -> bool:
        return r["rc"] == 0 and r["status"] in ("sent", "queued", "completed")

    def rejected(self, c: dict, r: dict) -> bool:
        """A send the CLI did not accept is a failed case on the spot: nothing may later read as delivered."""
        if self.accepted(r):
            return False
        c["detail"] = f"send was not accepted (rc={r['rc']}, status {r['status']}) {r['stderr']}".strip()
        self.cases.append(c)
        return True

    def peer_env(self) -> dict:
        return self.env(agent_id=self.sender_id)

    def long_turn_prompt(self, nonce: str, ticks: int) -> str:
        return (f"SMOKE {nonce}: run the shell command `sleep {TICK_S}` as a separate shell tool call, {ticks} times in a row, "
                f"one call at a time (never combine, loop or background them). If a message arrives in between, handle it "
                f"first. When all {ticks} calls are done, reply `long-done {nonce}`.")

    def ack_prompt(self, nonce: str) -> str:
        return f"SMOKE {nonce}: reply with exactly `ack {nonce}` and nothing else."

    # ------------------------------------------------------------------ one case
    def observe(self, case: dict, aid: str, nonce: str, limit: float, trigger: str | None = None) -> None:
        """Poll until the nonce is in the timeline and out of the queue, or `limit` seconds pass. Fills the verdict fields.

        `trigger` is the nonce of the long turn the item was sent into (None: the agent was idle, a plain drain is the point). With a
        trigger the case is a promotion case: the item must reach the turn while it is still running. That is shown by the turn
        carrying on after it (`continued_after`), looked for for `CONTINUE_S` seconds. An item that arrives only once the turn is
        over is an idle drain, which proves nothing about promotion: `promoted` is False and the case fails."""
        start = self.clock()
        ok = self.wait_until(lambda: nonce in json.dumps(self.timeline_items(aid)) and not self.still_queued(aid, nonce), limit)
        case["delivered"] = ok
        case["wait_s"] = round(self.clock() - start, 1)
        if not ok:
            case["delivered_at"] = None
            case["mechanism"] = "none"
            q = self.queue(aid)
            items = q.get("items") if isinstance(q, dict) else None
            held = [i for i in items if isinstance(i, dict) and nonce in json.dumps(i)] if isinstance(items, list) else []
            case["detail"] = (f"not delivered after {limit:g}s; "
                              + (f"still queued held={held[0].get('held')} state={held[0].get('state')}" if held else "not in the queue or the timeline"))
            if trigger is not None:
                case["promoted"] = False
            return
        case["delivered_at"] = utc_iso()
        if trigger is None:
            case["mechanism"] = "idle_drain"
            return
        promoted = self.wait_until(lambda: self.continued_after(self.timeline_items(aid), nonce, trigger), CONTINUE_S)
        case["promoted"] = promoted
        if promoted:
            case["mechanism"] = "soft_steer" if self.can_steer(aid) else "doorbell"
        else:
            case["mechanism"] = "idle_drain"
            case["detail"] = ("arrived but the long turn did not carry on after it (it had already ended, or never ran as designed): "
                              "no promotion shown")

    def new_case(self, cid: str, nonce: str) -> dict:
        return {"id": cid, "kind": CASE_KINDS[cid], "nonce": nonce, "sent_at": None, "delivered_at": None, "delivered": False,
                "mechanism": "none", "detail": "", "skipped": False}

    def skip(self, cid: str, why: str) -> None:
        c = self.new_case(cid, "-")
        c.update(skipped=True, delivered=None, detail=why)
        self.cases.append(c)

    def start_long_turn(self, aid: str, nonce: str, ticks: int) -> bool:
        self.wait_until(lambda: self.running(aid) is False, 90)  # an earlier case's short turn is over first
        r = self.send(aid, self.long_turn_prompt(nonce, ticks), env=self.peer_env())
        if r["status"] not in ("sent", "queued", "completed"):
            return False
        return self.wait_until(lambda: self.running(aid) is True, 90)

    def case_a(self, aid: str) -> None:
        nonce = f"SMK-{self.run_id}-a"
        c = self.new_case("a", nonce)
        c["sent_at"] = utc_iso()
        r = self.send(aid, self.ack_prompt(nonce), env=self.peer_env())
        c["receipt"] = {"status": r["status"]}
        if self.rejected(c, r):
            return
        self.observe(c, aid, nonce, self.idle_wait)
        self.cases.append(c)
        self.wait_idle_after(aid, nonce, self.idle_wait)

    def long_case(self, cid: str, aid: str, *, extra: Sequence[str], window: float, ticks: int, env: dict | None = None,
                  hargs: Sequence[str] | None = None) -> None:
        nonce = f"SMK-{self.run_id}-{cid}"
        trig = f"SMK-{self.run_id}-T{cid}"
        c = self.new_case(cid, nonce)
        if not self.start_long_turn(aid, trig, ticks):
            c["detail"] = "could not start the long turn on the scratch agent"
            self.cases.append(c)
            return
        c["sent_at"] = utc_iso()
        r = self.send(aid, self.ack_prompt(nonce), env=env or self.peer_env(), extra=extra, hargs=hargs)
        c["receipt"] = {"status": r["status"], "extra": list(extra)}
        if self.rejected(c, r):
            self.wait_idle_after(aid, trig, ticks * TICK_S + 120)
            return
        self.observe(c, aid, nonce, window, trigger=trig)
        self.cases.append(c)
        self.wait_idle_after(aid, trig, ticks * TICK_S + 120)  # the long turn ends before the next case

    def stop_case(self, cid: str, aid: str, *, env: dict) -> None:
        """The item is queued while a long turn runs, THEN the turn is stopped: that is the moment a fork 13 daemon holds a
        human-source item for the GUI up-arrow. A send after the agent is already idle would just start a turn and prove nothing."""
        nonce = f"SMK-{self.run_id}-{cid}"
        trig = f"SMK-{self.run_id}-T{cid}"
        c = self.new_case(cid, nonce)
        if not self.start_long_turn(aid, trig, 6):
            c["detail"] = "could not start the long turn on the scratch agent"
            self.cases.append(c)
            return
        c["sent_at"] = utc_iso()
        r = self.send(aid, self.ack_prompt(nonce), env=env)
        c["receipt"] = {"status": r["status"]}
        if self.rejected(c, r):
            return
        if not self.wait_until(lambda: self.still_queued(aid, nonce), 30):
            c["detail"] = f"the item never showed in the queue during the long turn (status {r['status']}); nothing to Stop-hold"
            self.cases.append(c)
            return
        rc, _, err = self.cli(["agent", "stop", aid], timeout=60)
        if rc != 0 or not self.wait_until(lambda: self.running(aid) is False, 60):
            c["detail"] = f"could not Stop the scratch agent (rc={rc}) {err.strip()[:120]}"
            self.cases.append(c)
            return
        self.observe(c, aid, nonce, self.idle_wait)
        self.cases.append(c)

    def case_f(self, aid: str) -> None:
        peer = self.peer_host or ""
        if not self.self_url:
            self.skip("f", "cross-host needs --self-url (this host's own daemon URL as the peer host reaches it)")
            return
        pid = self.start_agent("peer", f"SMOKE {self.run_id}: reply `ready`.", hargs=["--host", peer])
        nonce = f"SMK-{self.run_id}-f"
        trig = f"SMK-{self.run_id}-Tf"
        c = self.new_case("f", nonce)
        if not self.start_long_turn(aid, trig, 12):
            c["detail"] = "could not start the long turn on the scratch agent"
            self.cases.append(c)
            return
        c["sent_at"] = utc_iso()
        # Explicit Class 1 (120 s promotion budget): the default is Class 3 (600 s), which the observation window below cannot cover.
        extra = ["--delivery-class", "1"]
        r = self.send(aid, self.ack_prompt(nonce), env=self.env(agent_id=pid), extra=extra, hargs=["--host", self.self_url])
        c["receipt"] = {"status": r["status"], "peer_agent": pid, "extra": extra}
        if self.rejected(c, r):
            return
        self.observe(c, aid, nonce, self.class1_wait + 90, trigger=trig)
        self.cases.append(c)
        self.wait_idle_after(aid, trig, 12 * TICK_S + 120)

    # ------------------------------------------------------------------ queue-age gate + cleanup
    def scan_queue_age(self) -> None:
        argv = [*self.queue_age_cmd, "--json"]
        if self.hargs:
            argv += ["--no-local", "--host", self.hargs[1]]
        rc, out, err = self.runner(argv, self.env(), 180)
        try:
            doc = json.loads(out)
        except ValueError:
            doc = None
        if not isinstance(doc, dict) or rc not in (0, 1):
            self.queue_age = {"ok": False, "error": f"ade-queue-age rc={rc} {(err or out).strip()[:160]}",
                              "held_idle": None, "stuck_idle": None}
            return
        found = [f for f in doc.get("findings", []) if isinstance(f, dict)]
        # Only these two kinds fail the gate. A held item on a closed, error or initializing
        # agent is a different kind (docs/queue-age.md) and must not be counted as held-idle.
        held = [f for f in found if f.get("kind") == "held-idle"]
        stuck = [f for f in found if f.get("kind") == "stuck-idle"]
        mine = {a["id"] for a in self.agents if a.get("id")}
        self.queue_age = {
            "ok": not held and not stuck, "held_idle": len(held), "stuck_idle": len(stuck), "findings": len(found),
            "scratch_held_or_stuck": sum(1 for f in held + stuck if f.get("agent_id") in mine),
            "agents": sorted({str(f.get("agent_id")) for f in held + stuck})[:10],
        }

    def archive_all(self) -> None:
        for rec in reversed(self.agents):
            aid, hargs = rec.get("id"), rec.get("host_args") or []
            row = {"role": rec["role"], "agent": aid, "workspace": rec.get("workspace"), "agent_archived": None, "workspace_archived": None,
                   "scratch_dir": bool(rec.get("dir"))}
            if aid:
                rc, _, _ = self.cli(["agent", "archive", aid], hargs=hargs, timeout=60)
                if rc != 0:  # our own scratch agent: stop its turn, then archive it
                    self.cli(["agent", "stop", aid], hargs=hargs, timeout=60)
                    rc, _, _ = self.cli(["agent", "archive", "--force", aid], hargs=hargs, timeout=60)
                    if rc != 0:
                        rc, _, _ = self.cli(["agent", "archive", aid], hargs=hargs, timeout=60)
                row["agent_archived"] = rc == 0
            if not rec.get("workspace") and rec.get("dir"):
                rec["workspace"] = row["workspace"] = self.find_workspace(str(rec["dir"]), hargs)
            if rec.get("workspace"):
                rc, _, _ = self.cli(["workspace", "archive", str(rec["workspace"])], hargs=hargs, timeout=60)
                row["workspace_archived"] = rc == 0
            d = rec.get("dir")
            if d:
                try:
                    p = Path(d)
                    if p.parent == self.scratch_root and p.name.startswith("ws-"):
                        shutil.rmtree(p, ignore_errors=True)  # an empty scratch directory this run made
                except OSError:
                    pass
            self.cleanup.append(row)

    # ------------------------------------------------------------------ run
    def run(self) -> tuple[int, dict]:
        started = utc_iso()
        t0 = self.clock()
        setup_error: str | None = None
        try:
            self.probe_daemon()
            if self.sender_id is None and self.base_env.get("PASEO_AGENT_ID"):
                self.sender_id = self.base_env["PASEO_AGENT_ID"]
            aid = self.start_agent("target", f"SMOKE {self.run_id}: you are a throwaway smoke-test agent. Do exactly what each "
                                   f"message says, nothing else. Reply `ready {self.run_id}` now.")
            if self.sender_id is None:
                self.sender_id = self.start_agent("sender", f"SMOKE {self.run_id}-s: reply `ready` and then stay idle.")
            if not self.wait_idle_after(aid, f"ready {self.run_id}", 180, min_count=2):
                raise SmokeError("scratch agent never became idle after its first turn")
            self.case_a(aid)
            self.long_case("b", aid, extra=["--delivery-class", "1"], window=self.class1_wait + 90, ticks=int((self.class1_wait + 100) // TICK_S) + 1)
            system_env = ade_send_origin.origin_env(
                ORIGIN_LABEL, self.env(), paseo=self.paseo, host_args=self.hargs,
                probe=lambda *_: self.daemon.get("systemMessageOrigin") is True, cache=False)
            if system_env.get(ade_send_origin.ENV_VAR):
                self.stop_case("c", aid, env=system_env)
            else:
                self.skip("c", "system origin unavailable: requires client compatibility opt-in and daemon support")
            self.stop_case("d", aid, env=self.env(origin_off=True))
            if self.quick:
                self.skip("e", "--quick skips the 600 s class 3 case")
            else:
                extra = ["--max-queue-wait", f"{self.class3_wait:g}"] if self.class3_wait else []
                wait = self.class3_wait if self.class3_wait else 600.0
                self.long_case("e", aid, extra=extra, window=wait + 90, ticks=int((wait + 100) // TICK_S) + 1)
            if self.peer_host:
                self.case_f(aid)
            else:
                self.skip("f", "no --peer-host given")
            self.scan_queue_age()
        except SmokeError as exc:
            setup_error = str(exc)
        except BaseException as exc:  # noqa: BLE001 - always clean up, then say what happened
            if isinstance(exc, KeyboardInterrupt):
                self.interrupted = True
                setup_error = "interrupted (SIGINT/SIGTERM/SIGHUP): the run is incomplete"
            else:
                setup_error = f"{type(exc).__name__}: {exc}"
        finally:
            self.cleaning = True  # a second signal must not abort the cleanup (main()'s handler ignores it from here on)
            self.archive_all()
        failed = [c["id"] for c in self.cases if c.get("delivered") is False or c.get("promoted") is False
                  or (c["id"] == "c" and c.get("skipped"))]
        scratch_started = any(a.get("id") for a in self.agents if a["role"] == "target")
        if self.interrupted:
            code = EXIT_UNDELIVERED  # an interrupted run is a failed run, never "daemon unreadable"
        elif setup_error and (not self.cases or not scratch_started):
            code = EXIT_UNREADABLE
        elif setup_error or failed or not self.queue_age.get("ok"):
            code = EXIT_UNDELIVERED
        else:
            code = EXIT_OK
        leaks = [r for r in self.cleanup if r.get("agent_archived") is False or r.get("workspace_archived") is False
                 or (r.get("scratch_dir") and r.get("workspace_archived") is None)]  # a workspace we made but could not find leaked
        if leaks and code == EXIT_OK:
            code = EXIT_UNDELIVERED  # a scratch agent or workspace that stayed behind is a failed run, not a pass
            setup_error = setup_error or f"cleanup failed for {len(leaks)} scratch agent(s)/workspace(s): see `cleanup`"
        receipt = {
            "schema": SCHEMA, "run_id": self.run_id, "host": self.host or "local", "started_at": started, "finished_at": utc_iso(),
            "duration_s": round(self.clock() - t0, 1), "quick": self.quick, "provider": self.provider, "daemon": self.daemon,
            "scratch": [{"role": r["role"], "id": r.get("id"), "workspace": r.get("workspace")} for r in self.agents],
            "cases": self.cases, "queue_age": self.queue_age, "cleanup": self.cleanup,
            "failed": failed, "error": setup_error, "exit": code,
            "result": {EXIT_OK: "pass", EXIT_UNDELIVERED: "fail", EXIT_UNREADABLE: "error"}[code],
        }
        return code, receipt


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ade-uparrow-smoke", description="Per-host never-press-up-arrow acceptance gate (docs/uparrow-smoke.md)")
    sub = p.add_subparsers(dest="cmd")
    r = sub.add_parser("run", help="run the smoke test on one host")
    r.add_argument("--host", required=True, help="the host's name (this machine's own hostname or `local` = local daemon) or a daemon URL")
    r.add_argument("--peer-host", help="a second host's daemon URL: adds the cross-host case f (needs --self-url)")
    r.add_argument("--self-url", help="this host's daemon URL as the peer host reaches it (case f only)")
    r.add_argument("--quick", action="store_true", help="skip the 600 s class 3 case e")
    r.add_argument("--json", action="store_true", help="print the receipt JSON on stdout")
    r.add_argument("--provider", default=os.environ.get("ADE_SMOKE_PROVIDER", "claude/haiku"), help="scratch agent provider/model (cheapest)")
    r.add_argument("--mode", default=None, help="provider mode (default bypassPermissions for claude/*)")
    r.add_argument("--class1-wait", type=float, default=120.0, help="class 1 promotion seconds (default 120)")
    r.add_argument("--class3-wait", type=float, default=None, help="shorten the class 3 wait with the fork's --max-queue-wait (default 600 s)")
    r.add_argument("--idle-wait", type=float, default=60.0, help="seconds an idle-agent delivery may take (default 60)")
    r.add_argument("--poll", type=float, default=3.0, help="seconds between readbacks (default 3)")
    r.add_argument("--sender", help="agent id used as the peer sender (default $PASEO_AGENT_ID, else a second scratch agent)")
    r.add_argument("--paseo", default=os.environ.get("ADE_PASEO_BIN") or "paseo", help="paseo binary")
    r.add_argument("--out", help="receipt path (default <state>/uparrow-smoke/receipt-<host>-<run>.json)")
    return p


def main(argv: Sequence[str] | None = None, *, runner: Runner = default_runner, sleep: Callable[[float], None] = time.sleep,
         queue_age_cmd: Sequence[str] | None = None, scratch_root: Path | None = None, out_dir: Path | None = None) -> int:
    try:
        args = build_parser().parse_args(list(sys.argv[1:] if argv is None else argv))
    except SystemExit as exc:
        return EXIT_USAGE if exc.code not in (0, None) else 0
    if args.cmd != "run":
        build_parser().print_usage(sys.stderr)
        return EXIT_USAGE
    for name in ("class1_wait", "idle_wait", "poll"):
        if getattr(args, name) <= 0:
            print(f"ade-uparrow-smoke: --{name.replace('_', '-')} must be positive", file=sys.stderr)
            return EXIT_USAGE
    if args.class3_wait is not None and args.class3_wait <= 0:
        print("ade-uparrow-smoke: --class3-wait must be positive", file=sys.stderr)
        return EXIT_USAGE
    if args.sender and not UUID_RE.fullmatch(args.sender):
        print("ade-uparrow-smoke: --sender must be a full lowercase agent UUID", file=sys.stderr)
        return EXIT_USAGE
    if args.host.startswith("-") or (args.peer_host or "").startswith("-") or (args.self_url or "").startswith("-"):
        print("ade-uparrow-smoke: a host must not start with '-'", file=sys.stderr)
        return EXIT_USAGE
    if args.peer_host and not args.self_url:
        print("ade-uparrow-smoke: --peer-host needs --self-url (case f)", file=sys.stderr)
        return EXIT_USAGE
    mode = args.mode if args.mode is not None else ("bypassPermissions" if args.provider.startswith("claude") else None)
    smoke = Smoke(paseo=args.paseo, host=args.host, peer_host=args.peer_host, quick=args.quick, provider=args.provider, mode=mode,
                  class1_wait=args.class1_wait, class3_wait=args.class3_wait, idle_wait=args.idle_wait, poll=args.poll,
                  sender_id=args.sender, self_url=args.self_url, runner=runner, sleep=sleep, clock=time.monotonic, queue_age_cmd=queue_age_cmd,
                  scratch_root=scratch_root, out_dir=out_dir)
    # a `timeout`, a tool kill or a launchd stop must still archive the scratch agents: turn the signals into KeyboardInterrupt
    def _interrupt(signum, _frame):  # noqa: ANN001
        if smoke.cleaning:
            return  # already cleaning up: a second signal (timeout -k, Ctrl-C twice) must not leave scratch agents behind
        raise KeyboardInterrupt(f"signal {signum}")
    saved = {}
    for name in ("SIGTERM", "SIGHUP", "SIGINT"):
        sig = getattr(signal, name, None)
        try:
            if sig is not None:
                saved[sig] = signal.signal(sig, _interrupt)
        except ValueError:  # not the main thread (a test runner): no handler, the finally block still runs on exceptions
            pass
    try:
        code, receipt = smoke.run()
    finally:
        for sig, old in saved.items():
            signal.signal(sig, old)
    safe_host = re.sub(r"[^A-Za-z0-9._-]", "_", receipt["host"])[:60]
    path = Path(args.out) if args.out else smoke.out_dir / f"receipt-{safe_host}-{smoke.run_id}.json"
    try:
        write_atomic_json(path, receipt)
        receipt["receipt_path"] = str(path)
    except OSError as exc:
        print(f"ade-uparrow-smoke: could not write the receipt: {exc}", file=sys.stderr)
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        print(f"ade-uparrow-smoke: {receipt['result']} on {receipt['host']} (exit {code}); receipt {path}")
        for c in receipt["cases"]:
            state = "skipped" if c.get("skipped") else ("NOT DELIVERED" if not c["delivered"] else "NOT PROMOTED" if c.get("promoted") is False else "delivered")
            print(f"  {c['id']} {c['kind']}: {state} via {c['mechanism']} {c.get('detail', '')}".rstrip())
        qa = receipt["queue_age"]
        print(f"  queue-age: held-idle={qa.get('held_idle')} stuck-idle={qa.get('stuck_idle')} {qa.get('error', '')}".rstrip())
    return code


if __name__ == "__main__":
    sys.exit(main())
