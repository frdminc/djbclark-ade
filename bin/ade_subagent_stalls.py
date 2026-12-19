"""Detect Agent-tool sub-agents that died mid-run, and notify (never act). Module behind `bin/ade-subagent-stalls`.

Why (2026-11-22, docs/subagent-stalls.md): a background Claude Code sub-agent (the Agent tool) was killed mid-run while its parent
sat idle, and nothing noticed for about 14 hours; one SendMessage resumed it from its transcript and lost nothing. This module is the
detector the evidence file proposed ("fix 1"): a zero-token scan the machine's watcher (fleet-watch) calls.

A STUB is an agent-report file `<reports>/<session>/<name>-report.md` whose first line is `STATUS: working` and that has no
`<report>.done` (the delivery footer, docs/dispatch-footer.md, makes every sub-agent write one first). A stub is STALLED when the
transcript that writes it (`<projects>/<proj>/<session>/subagents/agent-<id>.jsonl`) has not been written for more than `stale_min`
minutes AND its last message record is not a final assistant message (a real model's `end_turn`/`stop_sequence`; Claude Code's synthetic
API-error and REPL inner-tool records are not finishes). Stubs older than `max_age_h`, and stubs with a `<report>.stall-ack` file, are skipped.

Linking a stub to its transcript, never guessing (agent_footer_gate.py derives the report path from the launch):
  1. the transcript's FIRST record (the sub-agent's prompt, which carries the filled footer) names the stub's absolute path as ITS OWN
     report (the footer's delivery line, a `Report path:` / `Report:` label, or the only `*-report.md` path in the prompt);
  2. else, only when that prompt names no `*-report.md` path at all, the transcript sits in the stub's session directory and its
     `description` (the `.meta.json` next to it) slugs to the stub's name, which is how the hook builds a path it derived itself.
  A stub no transcript links to is `unlinked` (a `paseo run` worker's stub, or a transcript that is gone); it is reported, never
  matched by luck. Several transcripts for one stub (a resumed or relaunched agent): the stub is stalled only when EVERY one of them is.

A pending tool call is not a stall: when the last message is an assistant `tool_use` the tool may still be running (a 25-minute
`bgrun` test run, a `wait-file --timeout 1500`), so that case waits `tool_grace_min` (default 35: just over the 30-minute foreground
cap) or the call's own `timeout` plus 5 minutes, whichever is longer.

Notify mode only pings (`hermes-ping`) and, for a parent that is a live IDLE Paseo agent, sends it one resume instruction through the ADE
send guard shim (`paseo send --json --no-wait --behavior queue -- <id>`; the shim redirects a handed-off parent, docs/archived-send-guard.md). It never resumes,
restarts, archives or kills anything itself; the parent, told, does the resuming. Each stall has a class (2026-12-05, issue 1297): an
API-error ending (credits, quota, login) and a second stall after a resume notice are never sent one, a resume notice goes out at most once
per agent id (the `resumed` record in seen.json, kept 14 days), and every decision is one line in `<state>/stall-audit.jsonl`. Per stall, each action repeats at most once per `repeat_h` (6 h) and at most `max_notices` (2) times in
all; `max_pings` caps pings and sends per run, repeats included. The state is `<state>/seen.json`, written atomically under a lock. Both tools are called by the absolute paths in `Config`: nothing
here looks at PATH, and no function reads the real home unless `Config.home` is it.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import math
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

_BIN_DIR = str(Path(__file__).resolve().parent)
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)
import ade_paseo_client as paseo_client  # noqa: E402
try:  # Fork 15+ system send origin (docs/uparrow-smoke.md); a partial copy of bin/ (ade-selfeval's `-I` copy) just sends unmarked
    from ade_send_origin import origin_env_for_argv
except ImportError:
    def origin_env_for_argv(label, argv, env=None, **kw):  # noqa: ARG001
        return env

STUB_FIRST_LINE = "STATUS: working"
FINAL_STOP_REASONS = frozenset({"end_turn", "stop_sequence"})
TOOL_CALL_DEFAULT_GRACE_MIN = 35.0
TOOL_TIMEOUT_MARGIN_MIN = 5.0
LINK_MTIME_SLACK_S = 300.0              # a transcript last written >5 min before the stub's last write cannot have written the stub
MAX_FIRST_RECORD_BYTES = 4 * 1024 * 1024
MAX_TAIL_BYTES = 64 * 1024 * 1024
CHUNK = 256 * 1024
NOTIFY_TIMEOUT_S = 60
AGENT_ID_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z_-]*")         # a Paseo agent id never starts with `-` (it is passed to `paseo` as an argument)
SHIM_PATH = "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"     # the send guard shim needs python3; the caller's PATH may be a launchd one
MAX_LISTED = 10
GUARD_SHIM = Path(__file__).resolve().parent.parent / "libexec/agent-bin/paseo"   # the checkout's `paseo` send guard (docs/archived-send-guard.md)

# Wait kinds (docs/wait-kinds.md, ruled 2026-12-05; step 2: issue #1554).
WAIT_KINDS = frozenset({
    "ci", "review-bot", "lead", "operator", "peer-ack",
    "quota", "load-admit", "tool", "backoff", "infra",
})
WAIT_UNTIL_REQUIRED = frozenset({"quota", "tool", "backoff"})
WAIT_CAP_KINDS = frozenset({"tool", "backoff"})
WAIT_DEADLINE_KINDS = frozenset({"quota", "tool", "backoff"})
# docs/wait-kinds.md V.1.a (2026-12-18): for an Agent-tool sub-agent only these kinds are read; any other kind on its stub is
# ignored (today's rule), so an `operator`/`lead`/... line can never mask a sub-agent that died mid tool call.
SUBAGENT_WAIT_KINDS = frozenset({"tool", "backoff"})
WAIT_WHAT_MAX = 80
WAIT_CI_FLOOR_MIN = 20.0
WAIT_CI_DEFAULT_MIN = 45.0
WAIT_UNTIL_CAP_LIMITS = (60.0, 240.0)
WAIT_HOLD_MAX_S = 3600.0
WAIT_MAX_BOUNDS_BYTES = 64 * 1024
WAIT_STATE_DELAYED = "wait-delayed"
WAIT_SEED_BOUNDS: dict[str, float] = {
    "ci": 2.0,              # multiplier on per-repo median (min 20 min, default 45 min without history)
    "review-bot": 30.0,
    "lead": 60.0,
    "operator": 720.0,      # 12 hours
    "peer-ack": 30.0,       # second-stage bound
    "quota": 15.0,          # slack after `until`
    "load-admit": 30.0,
    "tool": 5.0,            # slack after `until` (or `until_cap`)
    "backoff": 5.0,         # slack after `until` (or `until_cap`)
    "infra": 30.0,
    "until_cap": 120.0,     # cap for `tool` and `backoff` (limits 60..240 min)
}
# Token-shape scrub (same patterns as bin/ade_selfeval.py, docs/wait-kinds.md IV.5).
WAIT_SCRUBBERS = (
    re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])S[AOUCNX][A-Z2-7]{56}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]+){0,2}"),
    re.compile(r"-----BEGIN [A-Z ]*(?:PRIVATE KEY|CERTIFICATE|PUBLIC KEY|SIGNATURE)[A-Z ]*-----"),
)
WAIT_REDACTED = "[redacted]"
WAIT_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
WAIT_LINE_RE = re.compile(r"^WAITING:\s+(\S+)\s+(.+?)\s*$")
WAIT_UNTIL_SUFFIX_RE = re.compile(r"^(?P<what>.+?)\s+until\s+(?P<until>\S+)\s*$")
WAIT_UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?Z$")
WAIT_PR_RE = re.compile(r"(?:(?P<repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+))?#(?P<num>\d+)\b")
WAIT_HEAD_RE = re.compile(r"\b(?:head|sha)\s*[:=]?\s*(?P<sha>[0-9a-fA-F]{7,40})\b", re.IGNORECASE)
TOOL_INTERRUPTED_RE = re.compile(r"(?i)\b(?:interrupted|cancelled|canceled|timed out)\b")

# The own-report patterns of claude/hooks/agent_footer_gate.py, simplified (that file runs at import and cannot be imported).
_LEFT = r"(?<![\w.~$@+/-])"
_PATH = r"(/[\w.@~+/-]+-report\.md)"
_END = r"(?![\w-])"
FOOTER_DELIVERY = re.compile(r"deliverable to `" + _LEFT + _PATH + r"`")
REPORT_LABEL = re.compile(r"(?im)^[ \t>]{0,6}(?:(?:[A-Za-z]?\d+[a-z]?[.)]|[-*])[ \t]+)?[*_`]*report(?:[ \t]+(?:path|file))?[*_`]*[ \t]*(?:is|:|=)[*_`]*[ \t]*`?"
                          + _LEFT + _PATH + _END)
ANY_REPORT_PATH = re.compile(_LEFT + _PATH + _END)

# Stall classes (2026-12-05, operator ruling on issue 1297 finding 4: classify, and gate the resume notice by class).
CLASS_PROGRESS = "progress-stop"      # the transcript went silent: a killed tool, a lost turn, a pending call past its grace
CLASS_INFRA = "infra-kill"            # the last tool result reports a kill exit code: the process was killed, not the work wrong
CLASS_API = "api-error-quota"         # Claude Code's synthetic API-error ending (credits, quota, authentication): never resumed
CLASS_WORK = "work-failure"           # it stalled again after a resume notice was sent for it: the operator decides, no second resume
RESUMABLE_CLASSES = frozenset({CLASS_PROGRESS, CLASS_INFRA})
INFRA_EXIT_CODES = frozenset({137, 144})            # SIGKILL, and the code of the 2026-11-22 kill (docs/subagent-stalls.md)
EXIT_CODE_RE = re.compile(r"\s*Exit code (\d{1,3})\b")
RESUMED_KEEP_S = 14 * 86400.0                       # how long the once-per-agent resume record is kept
MAX_COMMAND_SHOWN = 160
MAX_CALL_LOOKBACK = 40       # records read back from the final tool results to find the calls that produced them
# A last shell command that may have had an outward effect before it died: the resume notice tells the parent to check first.
SIDE_EFFECT_RE = re.compile(
    r"(?P<git_push>\bgit\s+(?:\S+\s+)*?push\b)"
    r"|(?P<gh_write>\bgh\s+(?:pr|issue|release|repo|label|secret|workflow|run)\s+(?:create|merge|comment|edit|close|reopen|delete|review|ready|rerun|cancel|set)\b)"
    r"|(?P<gh_api_write>\bgh\s+api\b.*(?:-X\s*|--method[\s=]+)(?:POST|PATCH|PUT|DELETE)\b|\bgh\s+api\b.*\s-[fF]\s)"
    r"|(?P<paseo_write>\bpaseo\s+(?:send|run|agent\s+(?:archive|stop|update))\b)"
    r"|(?P<sudo>\bsudo\b)"
    r"|(?P<curl_write>\bcurl\b.*(?:-X\s*|--request[\s=]+)(?:POST|PATCH|PUT|DELETE)\b)",
    re.IGNORECASE)
# The words a notice may use for a side effect. The command itself is model-written transcript text (it can carry what an untrusted
# PR or page put in the sub-agent's context), so it never enters a message to the parent or the operator: only one of these fixed
# labels does (Cursor security review on PR 1307). The command, on one line and cut to MAX_COMMAND_SHOWN characters, stays in
# `--json` (`last_command`) for a person who looks.
SIDE_EFFECT_LABEL = {"git_push": "git push", "gh_write": "a gh write", "gh_api_write": "a gh api write",
                     "paseo_write": "a paseo send, run or agent change", "sudo": "sudo", "curl_write": "a curl write"}


CONTINUATION_RE = re.compile(r"\\\r?\n")


def _one_line(command: str) -> str:
    """`command` as one line: backslash-newline continuations joined (so `gh api ... \\` + `-X POST` is judged as one call) and every
    other run of whitespace, newlines included, folded to one space."""
    return " ".join(CONTINUATION_RE.sub(" ", command).split())


def side_effect_label(command: str | None) -> str | None:
    """The fixed label of the first side-effect pattern `command` matches, or None."""
    m = SIDE_EFFECT_RE.search(CONTINUATION_RE.sub(" ", command or ""))
    return SIDE_EFFECT_LABEL.get(m.lastgroup or "") if m else None


class StallError(Exception):
    """A usage or environment error: exit 2."""


@dataclass
class Config:
    home: Path
    reports_dir: Path
    projects_dir: Path
    paseo_agents_dir: Path
    state_dir: Path
    no_report_dir: Path | None = None        # ~/.local/state/djbclark-ade/no-report (launch receipts for paseo run workers)
    waits_dir: Path | None = None            # ~/.local/state/djbclark-ade/waits (bounds.json + waits.jsonl)
    stale_min: float = 10.0
    max_age_h: float = 48.0
    tool_grace_min: float = TOOL_CALL_DEFAULT_GRACE_MIN
    repeat_h: float = 6.0
    now: float = field(default_factory=time.time)
    hermes_ping: Path | None = None
    paseo: Path | None = None                # the real paseo: `agent inspect` goes straight to it
    paseo_guard: Path | None = None          # the ADE send guard shim (libexec/agent-bin/paseo): every `send` goes through it; None: via `paseo`
    repo: str = "djbclark-ade"
    dry_run: bool = False
    baseline: bool = False
    max_pings: int = 5
    max_notices: int = 2                     # per stall and per action: the first announcement and one repeat, then silence
    redirect_probe: Any = None               # (cfg, parent, warnings) -> redirect target | None; default `handed_off_to` (tests inject)
    max_inspects: int = 40                 # `paseo agent inspect` / guard probes per run; none after the first timeout
    paseo_url: str | None = None           # optional explicit Paseo loopback daemon URL (ADE_PASEO_URL / --daemon-url)
    paseo_client: Any = None               # optional injected PaseoClient (for offline tests)
    use_daemon: bool = False               # True: use loopback daemon API (zero subprocesses) for inspect & send-guard probes
    resume_send: bool = True               # False (--no-resume-send): never send a parent a resume notice; pings only
    wait_sender: Any = None                # optional injected (lead, text) -> "sent"|"later"|"unknown"|"refused" (defaults to ade_no_report.make_sender)
    worker_probe: Any = None               # optional injected (cfg, worker_id, warnings, run_state) -> status str | None


def make_config(home: Path, **over: Any) -> Config:
    """A Config under `home` (never the real home implicitly): the stock locations, any of them overridden by keyword."""
    home = Path(home)
    cfg = Config(home=home, reports_dir=home / ".local/state/agent-reports", projects_dir=home / ".claude/projects",
                 paseo_agents_dir=home / ".paseo/agents", state_dir=home / ".local/state/djbclark-ade/subagent-stalls",
                 no_report_dir=home / ".local/state/djbclark-ade/no-report",
                 waits_dir=home / ".local/state/djbclark-ade/waits")
    for key, value in over.items():
        if not hasattr(cfg, key):
            raise TypeError(f"unknown Config field {key}")
        setattr(cfg, key, value)
    return cfg


# ---------------------------------------------------------------- wait kinds (docs/wait-kinds.md)

@dataclass
class WaitInfo:
    kind: str
    what: str               # scrubbed + truncated to WAIT_WHAT_MAX chars
    until_ts: float | None
    until_iso: str | None
    key: str                # stable wait identity key (PR@head for ci/review-bot when parseable, else sha256[:16] of raw <what>)


def _parse_utc_iso(text: str) -> float | None:
    if not isinstance(text, str) or not WAIT_UTC_ISO_RE.fullmatch(text):
        return None
    try:
        return datetime.fromisoformat(text[:-1] + "+00:00").timestamp()
    except ValueError:
        return None


def _iso_utc(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def scrub_wait_what(text: str, limit: int = WAIT_WHAT_MAX) -> str:
    """Scrub token shapes and control characters from `<what>` and bound it to `limit` chars (docs/wait-kinds.md IV.5)."""
    cleaned = " ".join(WAIT_CONTROL_RE.sub(" ", str(text)).split())
    for rx in WAIT_SCRUBBERS:
        cleaned = rx.sub(WAIT_REDACTED, cleaned)
    cleaned = cleaned[:limit].rstrip()
    for rx in WAIT_SCRUBBERS:
        cleaned = rx.sub(WAIT_REDACTED, cleaned)
    return cleaned


def _wait_identity_key(kind: str, raw_what: str) -> str:
    raw_hash = hashlib.sha256(raw_what.encode("utf-8", "replace")).hexdigest()[:16]
    if kind in ("ci", "review-bot"):
        m_pr = WAIT_PR_RE.search(raw_what)
        m_head = WAIT_HEAD_RE.search(raw_what)
        if m_pr and m_head:
            repo = m_pr.group("repo")
            pr_part = f"{repo}#{m_pr.group('num')}" if repo else f"#{m_pr.group('num')}"
            return f"{pr_part}@{m_head.group('sha').lower()}"
    return raw_hash


def parse_waiting_line(line: str) -> WaitInfo | None:
    """Parse `WAITING: <kind> <what> [until <UTC ISO-8601, Z>]`. Returns None when absent or invalid (docs/wait-kinds.md III-IV)."""
    if not isinstance(line, str):
        return None
    m = WAIT_LINE_RE.match(line.strip())
    if not m:
        return None
    kind, rest = m.group(1), m.group(2).strip()
    if kind not in WAIT_KINDS or not rest:
        return None
    until_ts: float | None = None
    until_iso: str | None = None
    raw_what = rest
    um = WAIT_UNTIL_SUFFIX_RE.match(rest)
    if um:
        cand_what, cand_until = um.group("what").strip(), um.group("until")
        ts = _parse_utc_iso(cand_until)
        if ts is not None:
            raw_what = cand_what
            until_ts = ts
            until_iso = cand_until
        elif kind in WAIT_UNTIL_REQUIRED:
            return None
        elif any(ch.isdigit() for ch in cand_until) and any(sep in cand_until for sep in ("-", ":", "T", "+")):
            return None
    elif kind in WAIT_UNTIL_REQUIRED:
        return None
    if not raw_what:
        return None
    return WaitInfo(
        kind=kind,
        what=scrub_wait_what(raw_what, WAIT_WHAT_MAX),
        until_ts=until_ts,
        until_iso=until_iso,
        key=_wait_identity_key(kind, raw_what),
    )


def read_waiting_from_report(path: Path) -> WaitInfo | None:
    """Read a live `WAITING:` line from lines 1-5 of `path` (docs/wait-kinds.md IV.2-IV.3).

    Valid only while line 1 is `STATUS: working`, the report does not end with `DONE`, and `<path>.done` does not exist.
    Bounded head/tail reads; never reads a huge report whole.
    """
    try:
        if Path(str(path) + ".done").exists():
            return None
        with open(path, "rb") as f:
            head = f.read(4096).decode("utf-8", "replace")
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 4096))
            tail = f.read(4096).decode("utf-8", "replace")
    except OSError:
        return None
    head_lines = head.splitlines()
    if not head_lines or head_lines[0].strip() != STUB_FIRST_LINE:
        return None
    tail_nonempty = [ln.strip() for ln in tail.splitlines() if ln.strip()]
    if tail_nonempty and tail_nonempty[-1] == "DONE":
        return None
    for ln in head_lines[:5]:
        if ln.strip().startswith("WAITING:"):
            return parse_waiting_line(ln)
    return None


def load_wait_bounds(waits_dir: Path | None) -> dict[str, float]:
    """Read tuned bounds from `<waits_dir>/bounds.json`, falling back to seeds when missing, corrupt, or re-seeded (VI-A.3)."""
    bounds = dict(WAIT_SEED_BOUNDS)
    if waits_dir is None:
        return bounds
    path = Path(waits_dir) / "bounds.json"
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return bounds
            raw = f.read(WAIT_MAX_BOUNDS_BYTES + 1)
        if len(raw) > WAIT_MAX_BOUNDS_BYTES:
            return bounds
        data = json.loads(raw)
    except (OSError, ValueError):
        return bounds
    if not isinstance(data, dict):
        return bounds
    kinds_map = data.get("kinds") if isinstance(data.get("kinds"), dict) else data

    def _apply_entry(name: str, entry: Any) -> None:
        if not isinstance(entry, dict) or name not in WAIT_SEED_BOUNDS:
            return
        seed = WAIT_SEED_BOUNDS[name]
        stored_seed = entry.get("seed")
        val = entry.get("value")
        if (not isinstance(stored_seed, (int, float)) or isinstance(stored_seed, bool)
                or not isinstance(val, (int, float)) or isinstance(val, bool)
                or not math.isfinite(stored_seed) or not math.isfinite(val)):
            return
        if abs(float(stored_seed) - seed) > 1e-6:
            return                                    # operator re-seeded this kind: drop entry, start from new seed
        if name == "until_cap":
            lo, hi = WAIT_UNTIL_CAP_LIMITS
        elif name in WAIT_DEADLINE_KINDS:
            lo, hi = seed, 3.0 * seed
        else:
            lo, hi = 0.5 * seed, 3.0 * seed
        bounds[name] = max(lo, min(hi, float(val)))

    for kind in WAIT_KINDS:
        _apply_entry(kind, kinds_map.get(kind))
    if "until_cap" in data:
        _apply_entry("until_cap", data.get("until_cap"))
    elif "until_cap" in kinds_map:
        _apply_entry("until_cap", kinds_map.get("until_cap"))
    return bounds


def wait_bound_for(wait: WaitInfo, first_seen: float, bounds: dict[str, float], *, max_age_h: float = 48.0,
                   ci_median_min: float | None = None) -> tuple[float, str, float, float] | None:
    """Return `(bound_s, bound_source, deadline_ts, slack_s)` for `wait`, or None if invalid (e.g. quota beyond horizon)."""
    kind = wait.kind
    if kind == "ci":
        if ci_median_min is not None and ci_median_min > 0:
            mult = float(bounds.get("ci", WAIT_SEED_BOUNDS["ci"]))
            raw_min = mult * ci_median_min
            if raw_min < WAIT_CI_FLOOR_MIN:
                bound_s, source = WAIT_CI_FLOOR_MIN * 60.0, "floor"
            else:
                bound_s, source = raw_min * 60.0, "tuned"
        else:
            bound_s, source = WAIT_CI_DEFAULT_MIN * 60.0, "default"
        return bound_s, source, first_seen + bound_s, 0.0
    if kind == "quota":
        if wait.until_ts is None:
            return None
        max_horizon_s = max(0.0, max_age_h * 3600.0 - 3.0 * WAIT_SEED_BOUNDS["quota"] * 60.0)
        if wait.until_ts - first_seen > max_horizon_s:
            return None
        slack_s = float(bounds.get("quota", WAIT_SEED_BOUNDS["quota"])) * 60.0
        deadline_ts = wait.until_ts + slack_s
        return max(0.0, deadline_ts - first_seen), "until", deadline_ts, slack_s
    if kind in WAIT_CAP_KINDS:
        if wait.until_ts is None:
            return None
        slack_s = float(bounds.get(kind, WAIT_SEED_BOUNDS[kind])) * 60.0
        cap_s = float(bounds.get("until_cap", WAIT_SEED_BOUNDS["until_cap"])) * 60.0
        cap_deadline = first_seen + cap_s
        if wait.until_ts > cap_deadline:
            deadline_ts = cap_deadline + slack_s
            return cap_s + slack_s, "cap", deadline_ts, slack_s
        deadline_ts = wait.until_ts + slack_s
        return max(0.0, deadline_ts - first_seen), "until", deadline_ts, slack_s
    bound_s = float(bounds.get(kind, WAIT_SEED_BOUNDS[kind])) * 60.0
    return bound_s, "tuned", first_seen + bound_s, 0.0


def wait_id(report: str, kind: str, key: str) -> str:
    return f"{report}|{kind}|{key}"


def load_launch_receipts(no_report_dir: Path | None) -> dict[str, dict]:
    """Index valid launch receipts under `<no_report_dir>/receipts/*.json` by report path (newest `created_at` wins)."""
    out: dict[str, dict] = {}
    if no_report_dir is None:
        return out
    rd = Path(no_report_dir) / "receipts"
    if not rd.is_dir():
        return out
    import ade_no_report as nr
    for p in sorted(rd.glob("*.json")):
        rec = nr.load_receipt(p)
        if rec is None:
            continue
        rep = rec["report"]
        prev = out.get(rep)
        if prev is None or float(rec.get("created_at", 0.0)) >= float(prev.get("created_at", 0.0)):
            out[rep] = rec
    return out


def paseo_agent_record(cfg: Config, agent_id: str) -> dict | None:
    """Read a Paseo agent's local state record under `cfg.paseo_agents_dir`, or None."""
    if not cfg.paseo_agents_dir.is_dir() or not AGENT_ID_RE.fullmatch(agent_id):
        return None
    for p in cfg.paseo_agents_dir.glob(f"*/{agent_id}.json"):
        try:
            rec = json.loads(p.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(rec, dict) and rec.get("id") == agent_id:
            return rec
    return None


def slug(text: str) -> str:
    """agent_footer_gate.slug: the hook names a derived report `<slug(description)>-report.md` (tests/test_subagent_stalls.py pins parity)."""
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:40].strip("-")
    return s or "subagent"


# ---------------------------------------------------------------- stubs

@dataclass
class Stub:
    path: str
    session: str
    name: str
    mtime: float


def find_stubs(cfg: Config) -> tuple[list[Stub], int]:
    """(stubs younger than max_age_h, how many were skipped as too old). A stub: first line `STATUS: working`, no `.done`."""
    out: list[Stub] = []
    too_old = 0
    if not cfg.reports_dir.is_dir():
        return out, too_old
    for p in sorted(cfg.reports_dir.glob("*/*-report.md")):
        try:
            if not p.is_file():
                continue
            with open(p, "rb") as f:
                first = f.readline(256).decode("utf-8", "replace").strip()
            if first != STUB_FIRST_LINE or Path(str(p) + ".done").exists() or Path(str(p) + ".stall-ack").exists():
                continue                        # `.stall-ack`: the operator's or lead's "known, stop reporting this one" (PR 938 LOW-1)
            mtime = p.stat().st_mtime
        except OSError:
            continue
        if (cfg.now - mtime) / 3600.0 > cfg.max_age_h:
            too_old += 1
            continue
        out.append(Stub(path=str(p), session=p.parent.name, name=p.name, mtime=mtime))
    return out, too_old


# ---------------------------------------------------------------- transcripts

@dataclass
class Transcript:
    path: Path
    session: str
    agent_id: str
    mtime: float


def index_transcripts(cfg: Config, min_mtime: float) -> list[Transcript]:
    out = []
    if not cfg.projects_dir.is_dir():
        return out
    for p in cfg.projects_dir.glob("*/*/subagents/agent-*.jsonl"):
        try:
            st = p.stat()
        except OSError:
            continue
        if st.st_mtime < min_mtime:
            continue
        out.append(Transcript(path=p, session=p.parent.parent.name, agent_id=p.stem[len("agent-"):], mtime=st.st_mtime))
    return out


def _content_text(rec: dict) -> str:
    content = (rec.get("message") or {}).get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(str(b.get("text", "")) for b in content if isinstance(b, dict) and b.get("type") == "text")
    return ""


def prompt_text(t: Transcript) -> str | None:
    """The text of the transcript's first record (the sub-agent's prompt), or None when it cannot be read."""
    try:
        with open(t.path, "rb") as f:
            line = f.readline(MAX_FIRST_RECORD_BYTES)
        rec = json.loads(line)
    except (OSError, ValueError):
        return None
    return _content_text(rec) if isinstance(rec, dict) else None


def description_of(t: Transcript) -> str | None:
    try:
        meta = json.loads(t.path.with_name(t.path.stem + ".meta.json").read_text())
    except (OSError, ValueError):
        return None
    desc = meta.get("description") if isinstance(meta, dict) else None
    return desc if isinstance(desc, str) else None


BRIEF_PATH = re.compile(_LEFT + r"(/[\w.@~+/-]+-brief\.md)" + _END)
OWN_BRIEF_PATH = re.compile(
    r"(?im)(?:^[ \t>]{0,6}(?:(?:[A-Za-z]?\d+[a-z]?[.)]|[-*])[ \t]+)?[*_`]*brief(?:[ \t]+(?:path|file))?[*_`]*[ \t]*(?:is|:|=)[*_`]*[ \t]*`?"
    r"|\byour[ \t]+brief\b[^\n`/:=]{0,40}[:=]?[ \t]*`?)"
    + _LEFT + r"(/[\w.@~+/-]+-brief\.md)" + _END
)
MAX_BRIEF_BYTES = 64 * 1024
MAX_BRIEFS = 3


def _read_brief_paths(paths: list[str], reports_dir: Path | None) -> str:
    if reports_dir is None or not paths:
        return ""
    try:
        root = reports_dir.resolve()
    except OSError:
        return ""
    extra = []
    for name in list(dict.fromkeys(paths))[:MAX_BRIEFS]:
        try:
            p = Path(name).resolve()
            if root not in p.parents or not p.is_file():
                continue
            with open(p, "rb") as f:
                extra.append(f.read(MAX_BRIEF_BYTES).decode("utf-8", "replace"))
        except OSError:
            continue
    return "\n".join(extra)


def brief_texts(text: str, reports_dir: Path | None) -> tuple[str, str]:
    """(text of briefs the prompt claims as its own, text of briefs only mentioned as input) under `reports_dir`."""
    own_paths = list(dict.fromkeys(OWN_BRIEF_PATH.findall(text)))
    own_set = set(own_paths)
    other_paths = [p for p in dict.fromkeys(BRIEF_PATH.findall(text)) if p not in own_set]
    return _read_brief_paths(own_paths, reports_dir), _read_brief_paths(other_paths, reports_dir)


def with_brief_text(text: str, reports_dir: Path | None) -> str:
    """The prompt plus the text of the `*-brief.md` files it names under `reports_dir` (PR 938 round 2, LOW-3): a prompt "Your brief
    is the file X-brief.md" carries the real `Report path:` label in that file, while its own footer names another path, so without
    the brief the stub the worker writes is `unlinked` and its death is never announced. Bounded, regular files only."""
    own, other = brief_texts(text, reports_dir)
    extra = [part for part in (own, other) if part]
    return text + "\n" + "\n".join(extra) if extra else text


def own_reports(text: str) -> tuple[set[str], set[str], set[str]]:
    """(the footer's delivery-line paths, the `Report path:` / `Report:` label paths, every `*-report.md` path the prompt names)."""
    return set(FOOTER_DELIVERY.findall(text)), set(REPORT_LABEL.findall(text)), set(ANY_REPORT_PATH.findall(text))


# link strength, highest first: the prompt's own footer delivery line, the prompt's own Report: label, a label in an owned
# brief (`Your brief ...` / `Brief:`), a label in a brief merely mentioned as input or a bare path mention, the description slug.
_LINK_RANK = {"footer": 4, "label": 3, "brief-label": 2, "brief-mention": 1, "path-mention": 1, "session+description": 0}


def link_stub(stub: Stub, transcripts: list[Transcript], prompts: dict[Path, Any],
              reports_dir: Path | None = None) -> list[tuple[Transcript, str]]:
    """Every transcript the stub links to, as (transcript, how). Empty = unlinked. Only the strongest kind of link present is
    kept (PR 938 LOW-2, round 2; PR 948 LOW-3): a reviewer whose list line `Report: <the writer's report>` or mention of the
    writer's `*-brief.md` is context must not hide the dead writer when it finishes. A relaunch gets the same footer path, so
    every footer-linked transcript still counts."""
    found = []
    for t in transcripts:
        if t.mtime < stub.mtime - LINK_MTIME_SLACK_S:
            continue
        if t.path not in prompts:
            raw = prompt_text(t)
            prompts[t.path] = None if raw is None else (raw, *brief_texts(raw, reports_dir))
        entry = prompts[t.path]
        if entry is None:
            continue
        if isinstance(entry, tuple):
            raw, own_brief, other_brief = entry
        else:
            raw, own_brief, other_brief = entry, "", ""
        footer, labels, named = own_reports(raw)
        ob_footer, ob_labels, ob_named = own_reports(own_brief) if own_brief else (set(), set(), set())
        mb_footer, mb_labels, mb_named = own_reports(other_brief) if other_brief else (set(), set(), set())
        all_labels = footer | labels | ob_footer | ob_labels | mb_footer | mb_labels
        all_named = named | ob_named | mb_named
        if stub.path in footer:
            found.append((t, "footer"))
        elif stub.path in labels:
            found.append((t, "label"))
        elif stub.path in (ob_footer | ob_labels):
            found.append((t, "brief-label"))
        elif stub.path in (mb_footer | mb_labels):
            found.append((t, "brief-mention"))
        elif not all_labels and all_named == {stub.path}:
            found.append((t, "path-mention"))          # a prompt whose only report path is this one, with no label
        elif not all_named and t.session == stub.session:
            desc = description_of(t)
            if desc is not None and slug(desc) + "-report.md" == stub.name:
                found.append((t, "session+description"))
    if found:
        # An agent that merely read the stub's path or mentioned the writer's brief must not mask the writer's death
        # when it finishes: weaker links are dropped once a stronger one exists (PR 938 LOW-2, PR 948 LOW-3).
        best = max(_LINK_RANK[how] for _, how in found)
        found = [(t, "path" if how in ("footer", "label", "brief-label", "brief-mention") else how)
                 for t, how in found if _LINK_RANK[how] == best]
    return found


# ---------------------------------------------------------------- last message

@dataclass
class LastMessage:
    kind: str                 # final | tool_pending | api_error | assistant | user
    tool_timeout_min: float | None = None
    exit_code: int | None = None        # a `user` tool result that starts "Exit code N"
    command: str | None = None          # the Bash command of the last tool call (pending, or the one whose result is last)
    side_label: str | None = None       # the fixed side-effect label of that command, judged on its whole text
    tool_result_error: bool = False     # True if a trailing tool_result was is_error, non-zero exit code, or interrupted
    timestamp: float | None = None      # UTC epoch from the trailing record's `timestamp`, when present


def _record_timestamp(rec: dict) -> float | None:
    ts = rec.get("timestamp")
    if isinstance(ts, (int, float)) and not isinstance(ts, bool) and math.isfinite(ts):
        return float(ts)
    if isinstance(ts, str):
        parsed = _parse_utc_iso(ts)
        if parsed is not None:
            return parsed
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def _tool_results(content: Any) -> list[tuple[str | None, int | None, bool]]:
    """(tool_use_id, exit code, is_errored_or_interrupted) of each tool_result block."""
    out: list[tuple[str | None, int | None, bool]] = []
    if not isinstance(content, list):
        return out
    for block in content:
        if not isinstance(block, dict) or block.get("type") != "tool_result":
            continue
        inner = block.get("content")
        text = inner if isinstance(inner, str) else next(
            (b.get("text") for b in inner if isinstance(b, dict) and isinstance(b.get("text"), str)), None) if isinstance(inner, list) else None
        m = EXIT_CODE_RE.match(text[:200]) if isinstance(text, str) else None
        code = int(m.group(1)) if m else None
        errored = bool(block.get("is_error")) or (code is not None and code != 0) or (
            isinstance(text, str) and bool(TOOL_INTERRUPTED_RE.search(text[:200]))
        )
        tid = block.get("tool_use_id")
        out.append((tid if isinstance(tid, str) else None, code, errored))
    return out


def _bash_command(calls: list[dict]) -> tuple[str | None, str | None]:
    """(command shown, side-effect label) for the Bash calls in `calls`: the first whose whole text matches a side-effect pattern (so a
    finished `git push` beside a later call, or on a later line, is not missed), else the last. Continuation lines are joined before
    matching. The command is shown on one line cut to MAX_COMMAND_SHOWN characters (in --json only); the label is one of
    SIDE_EFFECT_LABEL's fixed words."""
    cmds = [c["input"]["command"] for c in calls
            if c.get("name") == "Bash" and isinstance(c.get("input"), dict) and isinstance(c["input"].get("command"), str)]
    hit = next((c for c in cmds if SIDE_EFFECT_RE.search(CONTINUATION_RE.sub(" ", c))), None)
    chosen = hit if hit is not None else (cmds[-1] if cmds else None)
    return (_one_line(chosen)[:MAX_COMMAND_SHOWN] if chosen is not None else None), side_effect_label(hit)


def _reverse_lines(path: Path):
    """Lines of a file from the end, as bytes, reading at most MAX_TAIL_BYTES; a line cut by that cap is dropped."""
    with open(path, "rb") as f:
        pos = f.seek(0, os.SEEK_END)
        floor = max(0, pos - MAX_TAIL_BYTES)
        tail: deque[bytes] = deque()        # the pieces of the line cut by the previous chunk's start, joined once per line (linear)
        while pos > floor:
            step = min(CHUNK, pos - floor)
            pos -= step
            f.seek(pos)
            parts = f.read(step).split(b"\n")
            if len(parts) == 1:
                tail.appendleft(parts[0])
                continue
            tail.appendleft(parts[-1])
            line = b"".join(tail)
            if line.strip():
                yield line
            for line in reversed(parts[1:-1]):
                if line.strip():
                    yield line
            tail = deque([parts[0]])
        if pos == 0:
            line = b"".join(tail)
            if line.strip():
                yield line


def last_message(path: Path) -> LastMessage | None:
    """Classify the last user/assistant record (attachments, api-request and other bookkeeping records are not messages).
    None when the file cannot be read or holds no message record within the tail cap. A final tool result is `user`, with the exit
    code it reports and the Bash command of the call before it (the classifier and the resume notice read them)."""
    user: LastMessage | None = None
    ids: set[str] = set()                   # tool_use ids of the trailing tool results
    codes: list[int] = []
    errored = False
    calls_found: list[dict] = []
    looked_back = 0
    try:
        for line in _reverse_lines(path):
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if not isinstance(rec, dict) or rec.get("type") not in ("assistant", "user"):
                continue
            msg = rec.get("message") or {}
            blocks = msg.get("content") if isinstance(msg.get("content"), list) else []
            results = _tool_results(msg.get("content")) if rec["type"] == "user" else []
            if user is not None:
                # Before the final tool results: more results of the same batch (parallel calls are one record each), then the
                # assistant records holding the calls that produced them, for their commands (read only by the classifier).
                if results and not calls_found:
                    ids.update(t for t, _, _ in results if t)
                    codes.extend(c for _, c, _ in results if c is not None)
                    errored = errored or any(err for _, _, err in results)
                    continue
                looked_back += 1
                calls = [b for b in blocks if isinstance(b, dict) and b.get("type") == "tool_use"] if rec["type"] == "assistant" else []
                calls_found += [c for c in calls if not ids or c.get("id") in ids]
                if rec["type"] != "assistant" or looked_back >= MAX_CALL_LOOKBACK or (
                        not ids or ids <= {c.get("id") for c in calls_found}):
                    break
                continue
            ts = _record_timestamp(rec)
            if rec["type"] == "user":
                user = LastMessage("user", timestamp=ts)
                if not results:
                    return user                 # a plain prompt (a resume message, a hook text): no tool call to look back for
                ids.update(t for t, _, _ in results if t)
                codes.extend(c for _, c, _ in results if c is not None)
                errored = any(err for _, _, err in results)
                continue
            stop = msg.get("stop_reason")
            calls = [b for b in blocks if isinstance(b, dict) and b.get("type") == "tool_use"]
            # Claude Code writes synthetic assistant records (`model: "<synthetic>"`) with stop_reason `stop_sequence`: an API-error
            # ending ("out of usage credits", "Failed to authenticate", `isApiErrorMessage`) and the inner tool calls of the REPL and
            # Poll tools. Neither is a finished agent (PR 938 MED-1), so a pending tool call is looked for BEFORE the stop reason and a
            # synthetic text record is its own kind.
            if stop == "tool_use" or calls:
                timeouts = [b["input"]["timeout"] for b in calls
                            if isinstance(b.get("input"), dict) and isinstance(b["input"].get("timeout"), (int, float))
                            and not isinstance(b["input"].get("timeout"), bool) and not b["input"].get("run_in_background")]
                shown, label = _bash_command(calls)
                return LastMessage("tool_pending", max(timeouts) / 60000.0 if timeouts else None,
                                   command=shown, side_label=label, timestamp=ts)
            if rec.get("isApiErrorMessage") or msg.get("model") == "<synthetic>":
                return LastMessage("api_error", timestamp=ts)
            if stop in FINAL_STOP_REASONS:
                return LastMessage("final", timestamp=ts)
            return LastMessage("assistant", timestamp=ts)
    except OSError:
        pass
    if user is not None:
        user.exit_code = next((c for c in codes if c in INFRA_EXIT_CODES), codes[0] if codes else None)
        user.command, user.side_label = _bash_command(calls_found)
        user.tool_result_error = errored
    return user


@dataclass
class Assessment:
    transcript: Transcript
    how: str
    idle_min: float
    last: LastMessage | None
    stalled: bool


def assess(cfg: Config, t: Transcript, how: str) -> Assessment:
    idle_min = max(0.0, (cfg.now - t.mtime) / 60.0)
    last = last_message(t.path)
    if last is None or last.kind == "final":
        return Assessment(t, how, idle_min, last, False)         # unreadable is never an alarm; a final message is a finished agent
    threshold = cfg.stale_min
    if last.kind == "tool_pending":
        threshold = max(threshold, cfg.tool_grace_min)
        if last.tool_timeout_min is not None:
            threshold = max(threshold, last.tool_timeout_min + TOOL_TIMEOUT_MARGIN_MIN)
    return Assessment(t, how, idle_min, last, idle_min > threshold)


# ---------------------------------------------------------------- parent (Paseo)

def paseo_parent(cfg: Config, session: str) -> tuple[str | None, bool]:
    """(Paseo agent id whose Claude session is `session`, whether its state file says it is not archived). A live agent wins over an
    archived one; (None, False) when none matches. Reads `<agents>/<cwd slug>/<id>.json` (the daemon's state files)."""
    best: tuple[str, bool] | None = None
    if not cfg.paseo_agents_dir.is_dir():
        return None, False
    for p in cfg.paseo_agents_dir.glob("*/*.json"):
        try:
            text = p.read_text()
            if session not in text:
                continue
            rec = json.loads(text)
        except (OSError, ValueError):
            continue
        if not isinstance(rec, dict):
            continue
        sessions = {(rec.get("persistence") or {}).get("sessionId"), (rec.get("persistence") or {}).get("nativeHandle"),
                    (rec.get("runtimeInfo") or {}).get("sessionId")}
        if session not in sessions or not isinstance(rec.get("id"), str) or not AGENT_ID_RE.fullmatch(rec["id"]):
            continue
        live = not rec.get("archivedAt")
        if best is None or (live and not best[1]):
            best = (rec["id"], live)
    return best if best else (None, False)


# ---------------------------------------------------------------- scan

@dataclass
class Stall:
    report: str
    session_id: str
    agent_id: str
    transcript: str
    idle_min: float
    parent_session: str
    parent_paseo_agent_id: str | None
    parent_live: bool
    last_record: str
    link: str
    suggested_action: str
    cls: str = CLASS_PROGRESS
    exit_code: int | None = None
    last_command: str | None = None
    side_effect: bool = False
    transcript_mtime: float = 0.0
    side_label: str | None = None

    def as_dict(self) -> dict:
        return {"report": self.report, "session_id": self.session_id, "agent_id": self.agent_id, "transcript": self.transcript,
                "idle_min": round(self.idle_min, 1), "parent_session": self.parent_session,
                "parent_paseo_agent_id": self.parent_paseo_agent_id, "parent_live": self.parent_live,
                "last_record": self.last_record, "link": self.link, "suggested_action": self.suggested_action,
                "class": self.cls, "exit_code": self.exit_code, "last_command": self.last_command,
                "last_command_side_effect": self.side_effect}


@dataclass
class TrackedWait:
    """An active valid `WAITING:` line observed during a scan (may or may not yet be past its Delayed bound)."""
    report: str
    wait: WaitInfo
    first_seen: float
    bound_s: float
    bound_source: str
    deadline_ts: float
    slack_s: float
    age_min: float
    link: str                               # "path" | "session+description" | "receipt" | "none"
    agent_id: str | None = None
    transcript: str | None = None
    session_id: str | None = None
    receiver_paseo_id: str | None = None    # lead / parent Paseo agent id for make_sender (None -> hermes-ping)
    receiver_live: bool = False

    @property
    def wid(self) -> str:
        return wait_id(self.report, self.wait.kind, self.wait.key)


@dataclass
class WaitDelayed:
    """A wait past its Delayed bound (docs/wait-kinds.md V.1.b): reported as `wait-delayed`, never as a stall."""
    report: str
    wait: WaitInfo
    first_seen: float
    bound_s: float
    bound_source: str
    deadline_ts: float
    age_min: float
    link: str
    agent_id: str | None = None
    transcript: str | None = None
    session_id: str | None = None
    receiver_paseo_id: str | None = None
    receiver_live: bool = False
    state: str = WAIT_STATE_DELAYED

    def as_dict(self) -> dict:
        return {
            "state": self.state,
            "report": self.report,
            "wait_kind": self.wait.kind,
            "wait_what": self.wait.what,
            "wait_until": self.wait.until_iso,
            "wait_key": self.wait.key,
            "first_seen": self.first_seen,
            "age_min": round(self.age_min, 1),
            "bound_min": round(self.bound_s / 60.0, 1),
            "bound_source": self.bound_source,
            "agent_id": self.agent_id,
            "transcript": self.transcript,
            "session_id": self.session_id,
            "parent_paseo_agent_id": self.receiver_paseo_id,
            "parent_live": self.receiver_live,
            "link": self.link,
        }


@dataclass
class ScanResult:
    stalled: list[Stall] = field(default_factory=list)
    unlinked: list[str] = field(default_factory=list)
    wait_delayed: list[WaitDelayed] = field(default_factory=list)
    active_waits: list[TrackedWait] = field(default_factory=list)
    checked: int = 0
    too_old: int = 0
    warnings: list[str] = field(default_factory=list)


CHECK_FIRST = ("Before it repeats any command that pushes, posts or sends, have it check `git status` and its report stub: "
               "the command may have run before it died.")


def _death_note(cls: str, exit_code: int | None, label: str | None) -> str:
    """What the detector read about the death, for the resume notice: the kill, and a side-effecting last command."""
    parts = []
    if cls == CLASS_INFRA and exit_code is not None:
        parts.append(f"its last tool call was killed (exit code {exit_code})")
    if label:
        parts.append(f"its last command looked like {label}, so it may already have had an outward effect "
                     "(the command itself is in ade-subagent-stalls --json)")
    return ("; ".join(parts) + ". ") if parts else ""


def resume_text(agent_id: str, report: str, note: str = "") -> str:
    return (f"Sub-agent {agent_id} (report {report}) stopped mid-run: its transcript has not grown and its report has no .done. {note}"
            f"Resume it with SendMessage to {agent_id}: \"resume from where you stopped\" (it continues from its transcript). {CHECK_FIRST} "
            "This is the one resume notice for it: if it stops again, the operator is told instead.")


def resume_text_many(items: list[tuple[str, str, str]]) -> str:
    """One message for a parent with several stalled sub-agents: (agent id, report, death note) per line, at most MAX_LISTED."""
    if len(items) == 1:
        return resume_text(*items[0])
    lines = [f"{len(items)} of your sub-agents stopped mid-run (transcript silent, report has no .done). Resume each with SendMessage "
             "to its id, text \"resume from where you stopped\" (it continues from its transcript):"]
    lines += [f"- {a} (report {r}){': ' + n.strip() if n else ''}" for a, r, n in items[:MAX_LISTED]]
    if len(items) > MAX_LISTED:
        lines.append(f"- and {len(items) - MAX_LISTED} more: run ade-subagent-stalls")
    lines.append(CHECK_FIRST + " This is the one resume notice for each: if one stops again, the operator is told instead.")
    return "\n".join(lines)


def suggested_action(agent_id: str, report: str, session: str, paseo_id: str | None, live: bool, cls: str = CLASS_PROGRESS,
                     note: str = "", hold: str | None = None) -> str:
    if cls == CLASS_API:
        return f"do not resume {agent_id} until the quota or authentication problem that ended it is fixed (session {session})"
    if cls == CLASS_WORK:
        return f"{agent_id} stopped again after a resume notice: inspect its transcript before resuming it (session {session})"
    if hold == "already-sent":
        return (f"{agent_id} already got its one resume notice: check whether its parent resumed it before resuming it again "
                f"(session {session})")
    if hold == "weak-link":
        return (f"confirm that {agent_id} owns {report} (it is linked only by a mention of the path) before resuming it "
                f"(session {session})")
    if paseo_id and live:
        return shlex.join(["paseo", "send", "--json", "--no-wait", "--behavior", "queue", "--", paseo_id, resume_text(agent_id, report, note)])
    return f"SendMessage to {agent_id} from session {session} to resume"


def classify(last: LastMessage | None, resumed: dict | None, transcript_mtime: float) -> str:
    """The stall's class. `resumed` is this agent's entry in the once-per-agent resume record (seen.json `resumed`), or None: a
    transcript written after that notice means the agent was resumed and stopped again, which is a work failure."""
    if last is not None and last.kind == "api_error":
        return CLASS_API
    if isinstance(resumed, dict) and transcript_mtime > float(resumed.get("transcript_mtime", 0.0)) + 1.0:
        return CLASS_WORK
    if last is not None and last.kind == "user" and last.exit_code in INFRA_EXIT_CODES:
        return CLASS_INFRA
    return CLASS_PROGRESS


def valid_resumed(raw: Any, now: float) -> dict:
    """The entries of a `resumed` record that are well formed and not expired: a malformed or expired entry is dropped, never a crash
    (adversary review of PR 1307), and the scan and notify judge expiry the same way."""
    if not isinstance(raw, dict):
        return {}
    out = {}
    for agent, e in raw.items():
        if (isinstance(e, dict) and isinstance(e.get("at"), (int, float)) and not isinstance(e.get("at"), bool)
                and isinstance(e.get("transcript_mtime", 0.0), (int, float)) and now - e["at"] <= RESUMED_KEEP_S):
            out[agent] = e
    return out


def read_resumed(cfg: Config) -> dict:
    """The once-per-agent resume record, read without the lock (the scan only classifies; notify re-reads it under the lock)."""
    return valid_resumed(_load_state(cfg.state_dir / "seen.json", []).get("resumed"), cfg.now)


def _is_num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0.0


def valid_wait_entry(entry: Any) -> bool:
    """True when a saved wait record has every field the notify pass indexes (a hand-edited or older entry is dropped, never a
    crash after sends: adversary review of PR 1572, finding 8, 2026-12-18)."""
    if not isinstance(entry, dict):
        return False
    if not all(isinstance(entry.get(k), str) for k in ("report", "kind", "key", "bound_source")):
        return False
    if not all(_is_num(entry.get(k)) for k in ("first_seen", "bound_s", "deadline_ts")):
        return False
    if "slack_s" in entry and not _is_num(entry["slack_s"]):
        return False
    if "last_seen" in entry and not _is_num(entry["last_seen"]):
        return False
    return all(entry.get(k) is None or _is_num(entry.get(k)) for k in ("until_ts", "crossed_at", "hold_started_at"))


def valid_waits(raw: Any) -> dict:
    """The well-formed entries of a saved `waits` record."""
    if not isinstance(raw, dict):
        return {}
    return {k: v for k, v in raw.items() if isinstance(k, str) and valid_wait_entry(v)}


def read_waits_state(cfg: Config) -> dict:
    """Active wait records from `seen.json`, read without the lock (notify re-reads under the lock)."""
    return valid_waits(_load_state(cfg.state_dir / "seen.json", []).get("waits"))


def _same_wait_line(entry: dict, wait: WaitInfo | None) -> bool:
    """True when `wait` carries the same wait identity (kind, key, and `until` timestamp) as `entry`."""
    if wait is None or wait.kind != entry.get("kind") or wait.key != entry.get("key"):
        return False
    saved_until = entry.get("until_ts")
    if saved_until is None and wait.until_ts is None:
        return True
    if _is_num(saved_until) and wait.until_ts is not None:
        return abs(float(saved_until) - wait.until_ts) < 1.0
    return False


def _wait_line_still_standing(cfg: Config, entry: dict) -> bool:
    """True when `entry`'s report is still a live stub carrying the exact same `WAITING:` line."""
    report = str(entry.get("report", ""))
    if not report or Path(report + ".done").exists() or Path(report + ".stall-ack").exists():
        return False
    rep_path = Path(report)
    try:
        st = rep_path.stat()
    except OSError:
        return False
    if (cfg.now - st.st_mtime) / 3600.0 > cfg.max_age_h:
        return False
    return _same_wait_line(entry, read_waiting_from_report(rep_path))


def _resolve_wait_params(wait: WaitInfo, report: str, saved_waits: dict, wait_bounds: dict[str, float],
                         now: float, max_age_h: float) -> tuple[float, float, str, float, float] | None:
    """Return `(first_seen, bound_s, bound_source, deadline_ts, slack_s)`, reusing frozen start-time values when saved."""
    wid = wait_id(report, wait.kind, wait.key)
    saved = saved_waits.get(wid) if isinstance(saved_waits, dict) else None
    if (isinstance(saved, dict)
            and not saved.get("ended")
            and _is_num(saved.get("first_seen"))
            and _is_num(saved.get("bound_s"))
            and _is_num(saved.get("deadline_ts"))
            and isinstance(saved.get("bound_source"), str)
            and ("slack_s" not in saved or _is_num(saved["slack_s"]))):
        first_seen = float(saved["first_seen"])
        bound_s = float(saved["bound_s"])
        bound_source = saved["bound_source"]
        deadline_ts = float(saved["deadline_ts"])
        slack_s = float(saved.get("slack_s", 0.0))
        return first_seen, bound_s, bound_source, deadline_ts, slack_s
    first_seen = now
    calc = wait_bound_for(wait, first_seen, wait_bounds, max_age_h=max_age_h)
    if calc is None:
        return None
    bound_s, bound_source, deadline_ts, slack_s = calc
    return first_seen, bound_s, bound_source, deadline_ts, slack_s


def _append_stall(res: ScanResult, cfg: Config, stub: Stub, a: Assessment, resumed_box: list[dict | None]) -> None:
    t = a.transcript
    paseo_id, live = paseo_parent(cfg, t.session)
    if resumed_box[0] is None:
        resumed_box[0] = read_resumed(cfg)
    resumed = resumed_box[0]
    cls = classify(a.last, resumed.get(t.agent_id), t.mtime)
    command = a.last.command if a.last else None
    label = a.last.side_label if a.last else None
    side_effect = label is not None
    exit_code = a.last.exit_code if a.last else None
    note = _death_note(cls, exit_code, label)
    res.stalled.append(Stall(
        report=stub.path, session_id=t.session, agent_id=t.agent_id, transcript=str(t.path), idle_min=a.idle_min,
        parent_session=t.session, parent_paseo_agent_id=paseo_id, parent_live=live,
        last_record=a.last.kind if a.last else "unknown", link=a.how,
        suggested_action=suggested_action(t.agent_id, stub.path, t.session, paseo_id, live, cls, note,
                                          stall_hold(cls, a.how, t.agent_id, resumed)),
        cls=cls, exit_code=exit_code, last_command=command, side_effect=side_effect, transcript_mtime=t.mtime,
        side_label=label))


def scan(cfg: Config) -> ScanResult:
    res = ScanResult()
    stubs, res.too_old = find_stubs(cfg)
    res.checked = len(stubs)
    if not stubs:
        return res
    transcripts = index_transcripts(cfg, min(s.mtime for s in stubs) - LINK_MTIME_SLACK_S)
    prompts: dict[Path, str | None] = {}
    resumed_box: list[dict | None] = [None]
    wait_bounds: dict[str, float] | None = None
    saved_waits: dict | None = None
    receipts: dict[str, dict] | None = None
    for stub in stubs:
        wait = read_waiting_from_report(Path(stub.path))
        links = link_stub(stub, transcripts, prompts, cfg.reports_dir)
        if links and wait is not None and wait.kind not in SUBAGENT_WAIT_KINDS:
            wait = None                                     # V.1.a: not a sub-agent kind -> no line, today's rule
        if wait is None:
            if not links:
                res.unlinked.append(stub.path)
                continue
            assessed = [assess(cfg, t, how) for t, how in links]
            if not all(a.stalled for a in assessed):
                continue
            _append_stall(res, cfg, stub, max(assessed, key=lambda x: x.transcript.mtime), resumed_box)
            continue
        if wait_bounds is None:
            wait_bounds = load_wait_bounds(cfg.waits_dir)
            saved_waits = read_waits_state(cfg)
        wid = wait_id(stub.path, wait.kind, wait.key)
        saved_entry = (saved_waits or {}).get(wid)
        terminal_same_wait = (
            isinstance(saved_entry, dict) and bool(saved_entry.get("ended")) and _same_wait_line(saved_entry, wait)
        )
        if links:
            assessed = [assess(cfg, t, how) for t, how in links]
            pending = [a for a in assessed if a.last is not None and a.last.kind == "tool_pending"]
            if not pending:
                # V.1.a: for an Agent-tool sub-agent, the line matters only while a tool call is pending.
                if all(a.stalled for a in assessed):
                    _append_stall(res, cfg, stub, max(assessed, key=lambda x: x.transcript.mtime), resumed_box)
                continue
            pa = max(pending, key=lambda x: x.transcript.mtime)
            if terminal_same_wait:
                if saved_entry.get("ended") == "death" and pa.stalled:
                    _append_stall(res, cfg, stub, pa, resumed_box)
                elif all(a.stalled for a in assessed):
                    _append_stall(res, cfg, stub, max(assessed, key=lambda x: x.transcript.mtime), resumed_box)
                continue
            params = _resolve_wait_params(wait, stub.path, saved_waits or {}, wait_bounds, cfg.now, cfg.max_age_h)
            if params is None:
                if all(a.stalled for a in assessed):
                    _append_stall(res, cfg, stub, max(assessed, key=lambda x: x.transcript.mtime), resumed_box)
                continue
            first_seen, bound_s, bound_source, deadline_ts, slack_s = params
            if wait.kind in WAIT_CAP_KINDS and wait.until_ts is not None:
                cap_s = float(wait_bounds.get("until_cap", WAIT_SEED_BOUNDS["until_cap"])) * 60.0
                death_ts = max(wait.until_ts, first_seen + cap_s) + 2.0 * slack_s
                if cfg.now > death_ts and pa.stalled:
                    _append_stall(res, cfg, stub, pa, resumed_box)
                    continue
            paseo_id, live = paseo_parent(cfg, pa.transcript.session)
            age_min = max(0.0, (cfg.now - first_seen) / 60.0)
            tw = TrackedWait(
                report=stub.path, wait=wait, first_seen=first_seen, bound_s=bound_s, bound_source=bound_source,
                deadline_ts=deadline_ts, slack_s=slack_s, age_min=age_min, link=pa.how,
                agent_id=pa.transcript.agent_id, transcript=str(pa.transcript.path), session_id=pa.transcript.session,
                receiver_paseo_id=paseo_id, receiver_live=live,
            )
            res.active_waits.append(tw)
            if cfg.now >= deadline_ts:
                res.wait_delayed.append(WaitDelayed(
                    report=tw.report, wait=tw.wait, first_seen=tw.first_seen, bound_s=tw.bound_s,
                    bound_source=tw.bound_source, deadline_ts=tw.deadline_ts, age_min=tw.age_min,
                    link=tw.link, agent_id=tw.agent_id, transcript=tw.transcript, session_id=tw.session_id,
                    receiver_paseo_id=tw.receiver_paseo_id, receiver_live=tw.receiver_live,
                ))
            continue
        # No Agent-tool transcript links: paseo run worker (or unlinked stub) with a valid WAITING: line.
        if wait.kind == "tool":
            # V.1.a: a `tool` wait whose transcript shows no pending call is a mismatch -> today's rule.
            res.unlinked.append(stub.path)
            continue
        if terminal_same_wait:
            continue
        params = _resolve_wait_params(wait, stub.path, saved_waits or {}, wait_bounds, cfg.now, cfg.max_age_h)
        if params is None:
            res.unlinked.append(stub.path)
            continue
        first_seen, bound_s, bound_source, deadline_ts, slack_s = params
        if receipts is None:
            receipts = load_launch_receipts(cfg.no_report_dir)
        rec = receipts.get(stub.path)
        worker_id: str | None = None
        lead_id: str | None = None
        link_kind = "none"
        if rec is not None:
            worker_id = rec["agent_id"]
            lead_id = rec["lead"]
            link_kind = "receipt"
            local_rec = paseo_agent_record(cfg, worker_id)
            if local_rec is not None and local_rec.get("archivedAt"):
                continue                                    # VI-A.1.b.iii: archived with line standing -> cancelled
        age_min = max(0.0, (cfg.now - first_seen) / 60.0)
        tw = TrackedWait(
            report=stub.path, wait=wait, first_seen=first_seen, bound_s=bound_s, bound_source=bound_source,
            deadline_ts=deadline_ts, slack_s=slack_s, age_min=age_min, link=link_kind,
            agent_id=worker_id, transcript=None, session_id=None,
            receiver_paseo_id=lead_id, receiver_live=bool(lead_id),
        )
        res.active_waits.append(tw)
        if cfg.now >= deadline_ts:
            res.wait_delayed.append(WaitDelayed(
                report=tw.report, wait=tw.wait, first_seen=tw.first_seen, bound_s=tw.bound_s,
                bound_source=tw.bound_source, deadline_ts=tw.deadline_ts, age_min=tw.age_min,
                link=tw.link, agent_id=tw.agent_id, transcript=tw.transcript, session_id=tw.session_id,
                receiver_paseo_id=tw.receiver_paseo_id, receiver_live=tw.receiver_live,
            ))
    return res


# ---------------------------------------------------------------- notify

def stall_key(s: Stall) -> str:
    return f"{s.agent_id}|{s.report}"


def _load_state(path: Path, warnings: list[str]) -> dict:
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {"version": 1, "stalls": {}}
    except (OSError, ValueError) as exc:
        warnings.append(f"seen.json unreadable ({exc}); starting empty")
        return {"version": 1, "stalls": {}}
    if not isinstance(data, dict) or not isinstance(data.get("stalls"), dict):
        warnings.append("seen.json has an unexpected shape; starting empty")
        return {"version": 1, "stalls": {}}
    return data


def _write_atomic(path: Path, data: dict) -> None:
    """Temp file in the same directory, fsync, then rename: a reader never sees half a file."""
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=1, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _run(argv: list[str], warnings: list[str]) -> subprocess.CompletedProcess | None:
    return _run_env(argv, None, warnings)


def _run_env(argv: list[str], env: dict[str, str] | None, warnings: list[str]) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=NOTIFY_TIMEOUT_S, stdin=subprocess.DEVNULL, env=env, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        warnings.append(f"{argv[0]} failed: {exc}")
        return None


def ping_text(cfg: Config, s: Stall, handed_off_to: str | None = None) -> str:
    parent = s.parent_paseo_agent_id or s.parent_session
    note = (f"; parent was handed off to {handed_off_to} (resuming needs the predecessor's session, so no message was sent)"
            if handed_off_to else "")
    note += CLASS_PING_NOTE.get(s.cls, "")
    if s.cls == CLASS_INFRA and s.exit_code is not None:
        note += f"; its last tool call was killed (exit code {s.exit_code})"
    return f"{cfg.repo}: stalled sub-agent {s.agent_id} (report {s.report}), idle {s.idle_min:.0f} min; parent {parent}{note}"


CLASS_PING_NOTE = {
    CLASS_API: f"; class {CLASS_API}: it ended on an API error (credits, quota or login); do not resume it until that is fixed, "
               "so its parent was not told to",
    CLASS_WORK: f"; class {CLASS_WORK}: it stopped again after its one resume notice, so its parent was not told again",
}


def stall_hold(cls: str, link: str, agent_id: str, resumed: dict) -> str | None:
    """The holds that apply to the stall itself, whatever the run's flags: shared by the notice and the suggested action."""
    if cls not in RESUMABLE_CLASSES:
        return cls
    if link == "path-mention":
        return "weak-link"                  # linked only by a bare mention of the path: not sure enough to tell anyone to resume it
    if agent_id in resumed:
        return "already-sent"
    return None


def resume_hold(cfg: Config, s: Stall, resumed: dict) -> str | None:
    """Why this stall gets no resume notice (a reason word), or None when it may get one. The notice is sent at most once per agent id."""
    if not cfg.resume_send:
        return "resume-send-off"
    return stall_hold(s.cls, s.link, s.agent_id, resumed)


def audit(cfg: Config, s: Stall, action: str, detail: str = "") -> None:
    """One JSONL line per decision in `<state>/stall-audit.jsonl` (mode 0600): ids, class and action only, never transcript text."""
    line = json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(cfg.now)), "agent_id": s.agent_id, "report": s.report,
                       "class": s.cls, "parent": s.parent_paseo_agent_id, "action": action, "detail": detail[:200]}, sort_keys=True)
    try:  # the audit is a record, never a reason to lose the run's state (seen.json is written after it: adversary, PR 1307)
        fd = os.open(cfg.state_dir / "stall-audit.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (line + "\n").encode())
        finally:
            os.close(fd)
    except OSError as exc:
        print(f"ade-subagent-stalls: audit line not written ({exc})", file=sys.stderr)


SENDER_OVERRIDE_ENV = ("PASEO_AGENT_ID", "ADE_ALLOW_ARCHIVED_SEND", "ADE_ALLOW_REPLACED_SEND")


def _scrubbed_env() -> dict[str, str]:
    """The environment without the sender identity and the operator's send overrides: neither the launcher exemption nor an
    exported override may apply to this automated send."""
    return {k: v for k, v in os.environ.items() if k not in SENDER_OVERRIDE_ENV}


def _daemon_client(cfg: Config):
    """Return a PaseoClient when daemon mode is active for this Config, else None (use cfg.paseo CLI)."""
    if cfg.paseo_client is not None:
        return cfg.paseo_client
    if cfg.paseo_url is not None or cfg.use_daemon or (os.environ.get(paseo_client.ENV_DAEMON_URL) or "").strip():
        return paseo_client.PaseoClient(url=cfg.paseo_url, timeout=NOTIFY_TIMEOUT_S)
    return None


def handed_off_to(cfg: Config, parent: str, warnings: list[str], run_state: dict | None = None) -> str | None:
    """The agent the send guard would redirect a send to `parent` to (a completed or acknowledged self-handoff), decided here before
    anything is sent: the shim redirects without checking the successor is idle, which would interrupt the new lead's turn and name
    the wrong recipient in the log (PR 938 round 2, LOW-1). A refusal also returns the parent itself: nothing is sent. When the
    guard reports that Paseo could not inspect `parent` (timeout or unreachable daemon), sets `run_state["down"] = True` so no
    further probes run this pass (PR 948 LOW-2)."""
    try:
        daemon = _daemon_client(cfg)
    except paseo_client.DaemonError as exc:
        warnings.append(f"paseo daemon client error for {parent}: {exc}")
        if run_state is not None:
            run_state["down"] = True
        return None
    if daemon is None and cfg.paseo is None:
        return None
    try:
        import ade_send_guard as guard_mod
        if daemon is not None:
            env = _scrubbed_env()
            if cfg.paseo_url:
                env[paseo_client.ENV_DAEMON_URL] = cfg.paseo_url
            d = guard_mod.guard(parent, paseo="paseo", env=env)
        else:
            d = guard_mod.guard(parent, paseo=str(cfg.paseo), env=_scrubbed_env())
    except Exception as exc:  # noqa: BLE001 - the shim stays as the backstop
        warnings.append(f"send guard precheck failed for {parent}: {exc}")
        return None
    if d.action == guard_mod.PASS and "could not inspect" in (d.reason or ""):
        if run_state is not None:
            run_state["down"] = True
        warnings.append(f"send guard could not inspect {parent}: {d.reason}")
        return None
    if d.action == guard_mod.REDIRECT:
        return d.target
    if d.action == guard_mod.REFUSE:
        return parent
    return None


def parent_idle(cfg: Config, paseo_id: str, warnings: list[str], run_state: dict | None = None) -> bool:
    """True only when Paseo says the parent exists, is not archived and is idle: a send to a busy agent would interrupt
    its turn, and one to an archived agent would un-archive it. Uses the loopback daemon API when daemon mode is active
    (zero Node subprocesses); a daemon failure or CLI timeout sets `run_state["down"]` so the rest of the run stops
    inspecting (PR 938 round 2, LOW-5)."""
    try:
        daemon = _daemon_client(cfg)
    except paseo_client.DaemonError as exc:
        warnings.append(f"paseo daemon client error: {exc}")
        if run_state is not None:
            run_state["down"] = True
        return False
    if daemon is not None:
        try:
            info = daemon.inspect_agent(paseo_id, cli_shape=True)
        except paseo_client.AgentNotFoundError:
            return False
        except paseo_client.DaemonError as exc:
            warnings.append(f"paseo daemon inspect failed: {exc}")
            if run_state is not None:
                run_state["down"] = True
            return False
        return isinstance(info, dict) and info.get("Archived") is False and str(info.get("Status", "")).lower() == "idle"
    if cfg.paseo is None:
        warnings.append("no paseo path configured: parent not messaged")
        return False
    proc = _run([str(cfg.paseo), "agent", "inspect", "--json", "--", paseo_id], warnings)
    if proc is None:
        if run_state is not None:
            run_state["down"] = True
        return False
    if proc.returncode != 0:
        return False
    try:
        info = json.loads(proc.stdout)
    except ValueError:
        return False
    return isinstance(info, dict) and info.get("Archived") is False and str(info.get("Status", "")).lower() == "idle"


def _due(entry: dict, action: str, cfg: Config) -> bool:
    """Is `action` (hermes | paseo) owed for this stall: never done, or done fewer than max_notices times and repeat_h ago."""
    last = entry.get(action)
    if not last:
        return True
    return entry.get(action + "_count", 1) < cfg.max_notices and cfg.now - last >= cfg.repeat_h * 3600.0


def _record(entry: dict, action: str, now: float) -> None:
    entry[action] = now
    entry[action + "_count"] = entry.get(action + "_count", 0) + 1


def _send_argv_env(cfg: Config, parent: str, text: str) -> tuple[list[str], dict[str, str] | None]:
    """The send goes through the ADE guard shim when one is configured (it redirects a handed-off parent to its successor and refuses
    an archived one, docs/archived-send-guard.md); the shim finds the real paseo through ADE_REAL_PASEO, never through PATH."""
    if cfg.paseo_guard is not None:
        # an automated send never carries the caller's operator overrides or launcher identity (PR 938 round 2, LOW-1)
        env = {**_scrubbed_env(), "PATH": SHIM_PATH}
        if cfg.paseo is not None:
            env["ADE_REAL_PASEO"] = str(cfg.paseo)
        if cfg.paseo_url:
            env[paseo_client.ENV_DAEMON_URL] = cfg.paseo_url
        elif not cfg.use_daemon and not (env.get(paseo_client.ENV_DAEMON_URL) or "").strip():
            env[paseo_client.ENV_TRANSPORT] = "cli"
        argv = [str(cfg.paseo_guard), "send", "--json", "--no-wait", "--behavior", "queue", "--", parent, text]
        return argv, origin_env_for_argv("ade:subagent-stalls", argv, env, paseo=str(cfg.paseo or "paseo"))
    argv = [str(cfg.paseo), "send", "--json", "--no-wait", "--behavior", "queue", "--", parent, text]
    return argv, origin_env_for_argv("ade:subagent-stalls", argv, None, paseo=str(cfg.paseo))


def _append_waits_jsonl(cfg: Config, rec: dict) -> None:
    """Append one JSONL record to `<waits_dir>/waits.jsonl` (mode 0600, never containing `<what>` text; docs/wait-kinds.md VI-A.1)."""
    if cfg.dry_run or cfg.waits_dir is None:
        return
    try:
        wd = Path(cfg.waits_dir)
        created = not wd.exists()
        wd.mkdir(parents=True, exist_ok=True, mode=0o700)
        if created and wd.stat().st_mode & 0o077:
            wd.chmod(0o700)
        line = json.dumps(rec, sort_keys=True) + "\n"
        fd = os.open(wd / "waits.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
    except OSError as exc:
        print(f"ade-subagent-stalls: waits.jsonl line not written ({exc})", file=sys.stderr)


def _wait_log_base(event: str, now: float, entry: dict) -> dict:
    rec: dict[str, Any] = {
        "event": event,
        "time": _iso_utc(now),
        "report": entry["report"],
        "kind": entry["kind"],
        "key": entry["key"],
        "first_seen": _iso_utc(float(entry["first_seen"])),
        "bound_s": round(float(entry["bound_s"]), 3),
        "bound_source": entry["bound_source"],
    }
    if entry.get("until_ts") is not None:
        rec["until"] = _iso_utc(float(entry["until_ts"]))
    return rec


def wait_notice_text(cfg: Config, tw: TrackedWait) -> str:
    """Informational Delayed notice for a lead or hermes-ping (docs/wait-kinds.md IV.5 & V.1.b; never a resume notice)."""
    who = f"worker {tw.agent_id}" if tw.agent_id else "worker"
    # The report path and `<what>` are data from a stub, not instructions: scrub both and quote them (finding 6, 2026-12-18).
    report = scrub_wait_what(tw.report, 300)
    what = json.dumps(scrub_wait_what(tw.wait.what), ensure_ascii=True)
    until_part = f" (until {tw.wait.until_iso})" if tw.wait.until_iso else ""
    bound_min = tw.bound_s / 60.0
    return (
        f"{cfg.repo}: wait-delayed ({tw.wait.kind}) for {who} (report {report}): "
        f"waiting {tw.age_min:.0f} min (bound {bound_min:.0f} min, {tw.bound_source}) on {what}{until_part}. "
        "Wait is delayed (not resumed automatically)."
    )


def _make_wait_sender(cfg: Config, events: list[str]):
    if cfg.wait_sender is not None:
        return cfg.wait_sender
    import ade_no_report as nr
    return nr.make_sender(
        cfg.home,
        paseo=cfg.paseo,
        paseo_guard=cfg.paseo_guard,
        daemon_url=cfg.paseo_url,
        warnings=events,
    )


def _classify_ended_wait(cfg: Config, entry: dict, stalled_by_report: dict[str, Stall],
                         worker_ended: dict[str, str]) -> tuple[str, float]:
    """Determine `(end_reason, end_time)` for a wait that disappeared from `active_waits` (docs/wait-kinds.md VI-A.1.b & VI-A.2.a)."""
    report = str(entry.get("report", ""))
    kind = str(entry.get("kind", ""))
    key = str(entry.get("key", ""))
    first_seen = float(entry.get("first_seen", cfg.now))
    last_seen = float(entry.get("last_seen", first_seen))
    wid = wait_id(report, kind, key)
    if wid in worker_ended:
        return worker_ended[wid], cfg.now
    if Path(report + ".stall-ack").exists():
        return "lost", last_seen
    rep_path = Path(report)
    try:
        rep_mtime = rep_path.stat().st_mtime
    except OSError:
        return "lost", last_seen
    stall = stalled_by_report.get(report)
    if kind == "tool":
        t_str = entry.get("transcript")
        if not t_str or not Path(t_str).is_file():
            return "lost", last_seen
        t_path = Path(t_str)
        try:
            t_mtime = t_path.stat().st_mtime
        except OSError:
            return "lost", last_seen
        lm = last_message(t_path)
        if stall is not None and (lm is None or lm.kind in ("tool_pending", "api_error")):
            death_t = lm.timestamp if (lm is not None and lm.timestamp is not None) else (
                cfg.now if (lm is not None and lm.kind == "tool_pending") else t_mtime
            )
            return "death", max(first_seen, min(cfg.now, death_t))
        if lm is not None and lm.kind != "tool_pending":
            res_t = lm.timestamp if lm.timestamp is not None else t_mtime
            res_t = max(first_seen, min(cfg.now, res_t))
            if lm.kind == "user" and lm.tool_result_error:
                return "cancelled", res_t
            return "self", res_t
        if stall is not None:
            return "death", cfg.now
        return "lost", last_seen
    cur_wait = read_waiting_from_report(rep_path)
    same_wait = cur_wait is not None and cur_wait.kind == kind and cur_wait.key == key
    if stall is not None and same_wait:
        return "death", max(first_seen, min(cfg.now, stall.transcript_mtime or cfg.now))
    if not same_wait:
        end_t = rep_mtime if first_seen <= rep_mtime <= cfg.now else last_seen
        return "self", end_t
    agent_id = entry.get("agent_id")
    if isinstance(agent_id, str):
        local_rec = paseo_agent_record(cfg, agent_id)
        if local_rec is not None and local_rec.get("archivedAt"):
            return "cancelled", cfg.now
    if (cfg.now - rep_mtime) / 3600.0 > cfg.max_age_h:
        return "lost", last_seen
    return "lost", last_seen


def _probe_worker_status(cfg: Config, worker_id: str, events: list[str], run_state: dict) -> str | None:
    if cfg.worker_probe is not None:
        return cfg.worker_probe(cfg, worker_id, events, run_state)
    local_rec = paseo_agent_record(cfg, worker_id)
    if local_rec is not None and local_rec.get("archivedAt"):
        return "archived"
    if cfg.dry_run or run_state["down"] or run_state["inspects"] >= cfg.max_inspects:
        return None
    try:
        daemon = _daemon_client(cfg)
    except paseo_client.DaemonError as exc:
        events.append(f"paseo daemon client error inspecting worker {worker_id}: {exc}")
        run_state["down"] = True
        return None
    if daemon is not None:
        run_state["inspects"] += 1
        try:
            info = daemon.inspect_agent(worker_id, cli_shape=True)
        except paseo_client.AgentNotFoundError:
            return None
        except paseo_client.DaemonError as exc:
            events.append(f"paseo daemon inspect failed for worker {worker_id}: {exc}")
            run_state["down"] = True
            return None
        if isinstance(info, dict):
            if info.get("Archived"):
                return "archived"
            return str(info.get("Status") or "").lower() or None
        return None
    if cfg.paseo is None or not os.access(cfg.paseo, os.X_OK):
        return None
    run_state["inspects"] += 1
    proc = _run([str(cfg.paseo), "agent", "inspect", "--json", "--", worker_id], events)
    if proc is None:
        run_state["down"] = True
        return None
    if proc.returncode != 0:
        return None
    try:
        info = json.loads(proc.stdout)
    except ValueError:
        return None
    if isinstance(info, dict):
        if info.get("Archived"):
            return "archived"
        return str(info.get("Status") or "").lower() or None
    return None


def notify(cfg: Config, stalls: list[Stall], *, scan_result: ScanResult | None = None) -> list[str]:
    """Announce each stall: a hermes-ping, and one `paseo send` per live idle Paseo parent listing its stalled sub-agents. Each action
    repeats for a stall at most once per repeat_h and at most max_notices times; every ping counts against max_pings per run (a repeat
    too, so an event that orphaned many sub-agents drains over several runs instead of all at once), and so does every send. A stall
    not announced for lack of a slot keeps waiting. When `scan_result` is provided, also tracks `WAITING:` lifecycles in `waits.jsonl`
    and delivers Delayed notices (docs/wait-kinds.md V.1.b, VI-A.1). Returns warnings and event lines (printed to stderr)."""
    events: list[str] = []
    if not cfg.dry_run:
        cfg.state_dir.mkdir(parents=True, exist_ok=True)
    state_file = cfg.state_dir / "seen.json"
    lock = None
    try:
        if not cfg.dry_run:
            lock = open(cfg.state_dir / "seen.lock", "w")
            fcntl.flock(lock, fcntl.LOCK_EX)
        data = _load_state(state_file, events)
        seen = data["stalls"]
        before = json.dumps(data, sort_keys=True)
        resumed = valid_resumed(data.get("resumed"), cfg.now)
        if resumed:
            data["resumed"] = resumed
        else:
            data.pop("resumed", None)
        live_keys = {stall_key(s) for s in stalls}
        pings = 0
        run_state: dict = {"down": False, "inspects": 0}
        decisions: dict[str, str | None] = {}

        def may_inspect() -> bool:
            return not run_state["down"] and run_state["inspects"] < cfg.max_inspects

        def decision(parent: str) -> str | None:
            """Where the guard would redirect a send to `parent` (the parent itself: refused), or None; once per run and parent."""
            if parent not in decisions:
                if cfg.paseo_guard is None or cfg.dry_run or not may_inspect():
                    return None
                run_state["inspects"] += 1
                if cfg.redirect_probe is not None:
                    res = cfg.redirect_probe(cfg, parent, events)
                else:
                    res = handed_off_to(cfg, parent, events, run_state)
                if run_state["down"]:
                    return None
                decisions[parent] = res
            return decisions[parent]

        def check_idle(parent: str) -> bool:
            run_state["inspects"] += 1
            return parent_idle(cfg, parent, events, run_state)

        by_parent: dict[str, list[tuple[Stall, dict]]] = {}
        for s in stalls:
            entry = seen.setdefault(stall_key(s), {"first_seen": cfg.now, "report": s.report, "agent_id": s.agent_id})
            if cfg.baseline:
                entry["baseline"] = True            # known when the watcher was switched on: shown, never announced
                continue
            if entry.get("baseline"):
                continue
            if entry.get("class") != s.cls:
                # A new class is a new episode (a resumed agent that stopped again before any scan saw it healthy keeps its
                # first stall's key): the operator hears of it at once, with its own ping budget (Codex on PR 1307).
                if entry.get("class") is not None:
                    for k in ("hermes_ping", "hermes_ping_count"):
                        entry.pop(k, None)
                entry["class"] = s.cls
            if _due(entry, "hermes_ping", cfg):
                if cfg.dry_run:
                    events.append(f"dry-run: would hermes-ping: {ping_text(cfg, s)}")
                elif pings >= cfg.max_pings:
                    events.append(f"ping cap ({cfg.max_pings} per run): {s.agent_id} waits for the next run")
                elif cfg.hermes_ping is None:
                    events.append("no hermes-ping path configured: not pinged")
                else:
                    redirected = decision(s.parent_paseo_agent_id) if s.parent_paseo_agent_id and s.parent_live else None
                    if redirected == s.parent_paseo_agent_id:
                        redirected = None                   # a refusal is no handoff: the send stage reports it
                    proc = _run([str(cfg.hermes_ping), ping_text(cfg, s, redirected)], events)
                    pings += 1
                    if proc is not None and proc.returncode == 0:
                        _record(entry, "hermes_ping", cfg.now)
                        events.append(f"pinged: {s.agent_id}")
                        audit(cfg, s, "pinged")
                    elif proc is not None:
                        events.append(f"hermes-ping rc={proc.returncode} for {s.agent_id}: {(proc.stderr or '').strip()[:200]}")
                        audit(cfg, s, "ping-failed", f"rc={proc.returncode}")
            if not (s.parent_paseo_agent_id and s.parent_live):
                continue
            hold = resume_hold(cfg, s, resumed)
            if hold is not None:
                if not cfg.dry_run and entry.get("resume_hold") != hold:
                    entry["resume_hold"] = hold          # logged once per reason, not every run
                    audit(cfg, s, "resume-held", hold)
                if cfg.dry_run:
                    events.append(f"dry-run: no resume notice for {s.agent_id} ({hold})")
                continue
            if _due(entry, "paseo_send", cfg):
                by_parent.setdefault(s.parent_paseo_agent_id, []).append((s, entry))
        sends = 0
        parents = sorted(by_parent)
        cursor = data.get("send_cursor")
        if isinstance(cursor, str) and parents:
            start = next((i for i, p in enumerate(parents) if p >= cursor), 0)
            ordered_parents = parents[start:] + parents[:start]
        else:
            ordered_parents = parents
        next_cursor: str | None = None
        for parent in ordered_parents:
            group = by_parent[parent]
            items = [(s.agent_id, s.report, _death_note(s.cls, s.exit_code, s.side_label)) for s, _ in group]
            if cfg.dry_run:
                events.append(f"dry-run: would paseo send {parent} if idle ({len(items)} sub-agent(s))")
            elif sends >= cfg.max_pings:
                if next_cursor is None:
                    next_cursor = parent
                events.append(f"send cap ({cfg.max_pings} per run): parent {parent} waits for the next run")
            elif not may_inspect():
                if next_cursor is None:
                    next_cursor = parent
                events.append(f"inspect cap or paseo unreachable ({run_state['inspects']} of {cfg.max_inspects} used): "
                              f"parent {parent} waits for the next run")
            elif check_idle(parent):
                moved = decision(parent)
                if cfg.paseo_guard is not None and parent not in decisions:
                    if next_cursor is None:
                        next_cursor = parent
                    events.append(f"inspect cap reached before the send guard could be asked: parent {parent} waits for the next run")
                    continue
                if moved:
                    verdict = "refused by the send guard" if moved == parent else f"handed off to {moved}"
                    events.append(f"parent {parent} {verdict}: no message sent (a resume needs the predecessor's own session)")
                    for _, entry in group:
                        _record(entry, "paseo_send", cfg.now)       # decided, not retried every run
                    continue
                argv, env = _send_argv_env(cfg, parent, resume_text_many(items))
                sends += 1
                proc = _run_env(argv, env, events)
                if proc is not None and proc.returncode == 0:
                    for s, entry in group:
                        _record(entry, "paseo_send", cfg.now)
                        resumed[s.agent_id] = {"at": cfg.now, "transcript_mtime": s.transcript_mtime, "report": s.report}
                        audit(cfg, s, "resume-sent")
                    data["resumed"] = resumed
                    events.append(f"sent resume instruction to {parent} ({len(items)} sub-agent(s))")
                elif proc is not None:
                    events.append(f"paseo send rc={proc.returncode} to {parent}: {(proc.stderr or '').strip()[:200]}")
                    for s, _ in group:
                        audit(cfg, s, "resume-send-failed", f"rc={proc.returncode}")
            else:
                events.append(f"parent {parent} is not an idle live agent: not messaged (retried next run)")
        if not cfg.dry_run:
            if next_cursor is not None:
                data["send_cursor"] = next_cursor
            else:
                data.pop("send_cursor", None)
        if not cfg.dry_run:
            for s in stalls:
                entry = seen.get(stall_key(s))
                if (entry and not entry.get("baseline") and not entry.get("hermes_ping") and not entry.get("paseo_send")
                        and not entry.get("resume_hold")):
                    del seen[stall_key(s)]          # nothing delivered: not "seen", so the next run tries again
        for key in [k for k in seen if k not in live_keys]:
            del seen[key]                            # no longer stalled: a later stall of it is new

        # Wait-kinds tracking & Delayed notices (docs/wait-kinds.md V.1.b, VI-A.1).
        if scan_result is not None:
            waits: dict[str, dict] = valid_waits(data.get("waits"))
            worker_ended: dict[str, str] = {}
            live_waits: list[TrackedWait] = []
            for tw in scan_result.active_waits:
                if tw.link == "receipt" and tw.agent_id:
                    status = _probe_worker_status(cfg, tw.agent_id, events, run_state)
                    if status == "archived":
                        worker_ended[tw.wid] = "cancelled"
                        continue
                    if status in ("closed", "errored"):
                        worker_ended[tw.wid] = "death"
                        continue
                live_waits.append(tw)
            live_wids = {tw.wid for tw in live_waits}
            stalled_by_report = {s.report: s for s in stalls}
            for wid in list(waits):
                if wid in live_wids:
                    continue
                entry = waits.get(wid)
                if not isinstance(entry, dict):
                    waits.pop(wid, None)
                    continue
                if entry.get("ended"):
                    if not _wait_line_still_standing(cfg, entry):
                        waits.pop(wid, None)
                    continue
                end_reason, end_time = _classify_ended_wait(cfg, entry, stalled_by_report, worker_ended)
                if not entry.get("baseline"):
                    duration_s = max(0.0, round(end_time - float(entry.get("first_seen", cfg.now)), 3))
                    rec = _wait_log_base("ended", cfg.now, entry)
                    rec["duration_s"] = duration_s
                    rec["end"] = end_reason
                    _append_waits_jsonl(cfg, rec)
                # A tombstone keeps a wait that ended for good from re-arming on the same unchanged line (PR 1572 M3): the
                # wait finished by itself, or an Agent-tool sub-agent's `tool`/`backoff` wait died or was interrupted. A
                # transient end of a `paseo run` worker (`closed` across a daemon restart, archive then unarchive, `lost`)
                # leaves no tombstone: the same standing line re-arms (adversary r2 R1, 2026-12-18).
                permanent = end_reason == "self" or (
                    entry.get("link") != "receipt"
                    and str(entry.get("kind")) in SUBAGENT_WAIT_KINDS
                    and end_reason in ("death", "cancelled")
                )
                if permanent and _wait_line_still_standing(cfg, entry):
                    entry["ended"] = end_reason
                    entry["ended_at"] = cfg.now
                else:
                    waits.pop(wid, None)

            wait_sender_fn = None
            for tw in live_waits:
                wid = tw.wid
                entry = waits.get(wid)
                if not isinstance(entry, dict) or entry.get("ended"):
                    entry = {
                        "report": tw.report,
                        "kind": tw.wait.kind,
                        "key": tw.wait.key,
                        "first_seen": tw.first_seen,
                        "last_seen": cfg.now,
                        "bound_s": tw.bound_s,
                        "bound_source": tw.bound_source,
                        "deadline_ts": tw.deadline_ts,
                        "until_ts": tw.wait.until_ts,
                        "slack_s": tw.slack_s,
                        "agent_id": tw.agent_id,
                        "transcript": tw.transcript,
                        "link": tw.link,
                        "receiver": tw.receiver_paseo_id,
                    }
                    waits[wid] = entry
                else:
                    entry["last_seen"] = cfg.now
                    entry["receiver"] = tw.receiver_paseo_id
                    if tw.agent_id:
                        entry["agent_id"] = tw.agent_id
                    if tw.transcript:
                        entry["transcript"] = tw.transcript
                if cfg.baseline:
                    entry["baseline"] = True
                    continue
                if entry.get("baseline"):
                    continue
                if cfg.now < float(entry["deadline_ts"]):
                    continue
                if entry.get("crossed_at") is None:
                    entry["crossed_at"] = cfg.now
                    _append_waits_jsonl(cfg, _wait_log_base("crossed", cfg.now, entry))

                notice_msg = wait_notice_text(cfg, tw)
                hermes_tried = False

                def _try_hermes(reason: str, _entry: dict = entry, _msg: str = notice_msg, _tw: TrackedWait = tw) -> bool:
                    nonlocal pings, hermes_tried
                    if _entry.get("hermes_pinged_at") is not None:
                        return True
                    hermes_tried = True
                    if cfg.dry_run:
                        events.append(f"dry-run: would hermes-ping wait-delayed ({_tw.wait.kind}, {reason}): {_msg}")
                        return False
                    if pings >= cfg.max_pings:
                        events.append(f"ping cap ({cfg.max_pings} per run): wait-delayed {_tw.report} waits for the next run")
                        return False
                    if cfg.hermes_ping is None:
                        events.append("no hermes-ping path configured: wait-delayed not pinged")
                        return False
                    proc = _run([str(cfg.hermes_ping), _msg], events)
                    pings += 1
                    if proc is not None and proc.returncode == 0:
                        _entry["hermes_pinged_at"] = cfg.now
                        rec_sent = _wait_log_base("sent", cfg.now, _entry)
                        rec_sent["route"] = "hermes-ping"
                        _append_waits_jsonl(cfg, rec_sent)
                        events.append(f"pinged wait-delayed ({_tw.wait.kind}, {reason}): {_tw.report}")
                        return True
                    if proc is not None:
                        events.append(f"hermes-ping rc={proc.returncode} for wait-delayed {_tw.report}: {(proc.stderr or '').strip()[:200]}")
                    return False

                if entry.get("lead_sent_at") is None:
                    prior_outcome = entry.get("lead_outcome")
                    if prior_outcome in ("refused", "unknown"):
                        # V.1.b.i: `unknown` (and guard `refused`) is never retried through Paseo; retry only fallback hermes-ping.
                        if _try_hermes(prior_outcome):
                            entry["lead_sent_at"] = cfg.now
                            entry["lead_route"] = "hermes-ping"
                    elif tw.receiver_paseo_id is None:
                        if _try_hermes("no-receiver"):
                            entry["lead_sent_at"] = cfg.now
                            entry["lead_route"] = "hermes-ping"
                            entry["lead_outcome"] = "no-receiver"
                    elif cfg.dry_run:
                        events.append(f"dry-run: would send wait-delayed ({tw.wait.kind}) to {tw.receiver_paseo_id}")
                    elif sends >= cfg.max_pings:
                        events.append(f"send cap ({cfg.max_pings} per run): wait-delayed {tw.report} waits for the next run")
                    else:
                        if wait_sender_fn is None:
                            wait_sender_fn = _make_wait_sender(cfg, events)
                        try:
                            outcome = wait_sender_fn(tw.receiver_paseo_id, notice_msg)
                        except Exception as exc:  # noqa: BLE001 - a failed send retries on the next run
                            events.append(f"wait-delayed send error for {tw.report}: {type(exc).__name__}: {exc}")
                            outcome = "later"
                        if outcome == "sent":
                            sends += 1
                            entry["lead_sent_at"] = cfg.now
                            entry["lead_route"] = "paseo"
                            entry["lead_outcome"] = "sent"
                            rec_sent = _wait_log_base("sent", cfg.now, entry)
                            rec_sent["route"] = "paseo"
                            _append_waits_jsonl(cfg, rec_sent)
                            events.append(f"sent wait-delayed ({tw.wait.kind}) notice to {tw.receiver_paseo_id}")
                        elif outcome in ("refused", "unknown"):
                            if outcome == "unknown":
                                sends += 1
                            entry["lead_outcome"] = outcome
                            if _try_hermes(outcome):
                                entry["lead_sent_at"] = cfg.now
                                entry["lead_route"] = "hermes-ping"
                        else:
                            if entry.get("hold_started_at") is None:
                                entry["hold_started_at"] = cfg.now
                            hold_limit_s = min(float(entry["bound_s"]), WAIT_HOLD_MAX_S)
                            if cfg.now - float(entry["crossed_at"]) >= hold_limit_s:
                                _try_hermes("hold-limit")

                # V.1.b.iii: for an `operator` wait, send exactly one hermes-ping in the `crossed` sweep.
                if tw.wait.kind == "operator" and entry.get("hermes_pinged_at") is None and not hermes_tried:
                    _try_hermes("operator")

            if waits:
                data["waits"] = waits
            else:
                data.pop("waits", None)

        if not cfg.dry_run and json.dumps(data, sort_keys=True) != before:
            _write_atomic(state_file, data)
    finally:
        if lock is not None:
            lock.close()
    return events


# ---------------------------------------------------------------- CLI

def render_text(res: ScanResult) -> str:
    lines = []
    for s in res.stalled:
        lines.append(f"STALLED sub-agent {s.agent_id} idle {s.idle_min:.0f} min (last record: {s.last_record}, link: {s.link})")
        lines.append(f"  report: {s.report}")
        lines.append(f"  transcript: {s.transcript}")
        lines.append(f"  parent: session {s.parent_session}, paseo {s.parent_paseo_agent_id or '-'}{'' if s.parent_live or not s.parent_paseo_agent_id else ' (archived)'}")
        lines.append(f"  action: {s.suggested_action}")
    for d in res.wait_delayed:
        until_part = f" until {d.wait.until_iso}" if d.wait.until_iso else ""
        lines.append(f"WAIT-DELAYED ({d.wait.kind}) age {d.age_min:.0f} min "
                     f"(bound {d.bound_s / 60.0:.0f} min, source: {d.bound_source}, link: {d.link})")
        lines.append(f"  report: {d.report}")
        lines.append(f"  waiting: {d.wait.what}{until_part}")
        lines.append(f"  receiver: paseo {d.receiver_paseo_id or '-'}")
    for path in res.unlinked:
        lines.append(f"unlinked stub (no sub-agent transcript links to it): {path}")
    delayed_part = f", {len(res.wait_delayed)} wait-delayed" if res.wait_delayed else ""
    lines.append(f"{len(res.stalled)} stalled{delayed_part}, {len(res.unlinked)} unlinked, {res.checked} working stubs checked, "
                 f"{res.too_old} skipped as too old")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="ade-subagent-stalls",
        description=__doc__.split("\n\n")[0],
        epilog="Exit 0 nothing stalled or wait-delayed, 1 stalled sub-agents or wait-delayed stubs found, 2 error.",
    )
    ap.add_argument("--json", action="store_true", help="print stalled sub-agents and wait-delayed stubs as a JSON list")
    ap.add_argument("--notify", action="store_true",
                    help="hermes-ping each new stall, paseo send idle live Paseo parents, log waits.jsonl, and send wait-delayed notices (notify only)")
    ap.add_argument("--dry-run", action="store_true", help="with --notify: print what would be sent; send nothing, write no state")
    ap.add_argument("--stale-min", type=float, default=10.0, help="minutes without transcript growth (default 10)")
    ap.add_argument("--max-age-h", type=float, default=48.0, help="skip stubs older than this many hours (default 48)")
    ap.add_argument("--tool-grace-min", type=float, default=TOOL_CALL_DEFAULT_GRACE_MIN,
                    help="minutes a pending tool call may run before it counts as stalled (default 35)")
    ap.add_argument("--repeat-h", type=float, default=6.0, help="ping the same stall again after this many hours (default 6)")
    ap.add_argument("--home", type=Path, default=None, help="home directory holding .local/state, .claude and .paseo (default: the real one)")
    ap.add_argument("--reports-dir", type=Path)
    ap.add_argument("--projects-dir", type=Path)
    ap.add_argument("--paseo-agents-dir", type=Path)
    ap.add_argument("--state-dir", type=Path)
    ap.add_argument("--no-report-dir", type=Path, help="directory holding no-report launch receipts (default: <home>/.local/state/djbclark-ade/no-report)")
    ap.add_argument("--waits-dir", type=Path, help="directory holding waits.jsonl and bounds.json (default: <home>/.local/state/djbclark-ade/waits)")
    ap.add_argument("--hermes-ping", type=Path, help="absolute path of hermes-ping (default: <home>/.local/bin/hermes-ping)")
    ap.add_argument("--paseo", type=Path, help="absolute path of paseo (default: <home>/.local/bin/paseo)")
    ap.add_argument("--daemon-url", default=None, help="Paseo loopback daemon URL for zero-subprocess inspect/guard probes")
    ap.add_argument("--paseo-guard", type=Path,
                    help="absolute path of the ADE send guard shim every send goes through (default: libexec/agent-bin/paseo of this checkout)")
    ap.add_argument("--max-notices", type=int, default=2,
                    help="announce a stall at most this many times per action (default 2: the first and one repeat); then it is quiet")
    ap.add_argument("--baseline", action="store_true",
                    help="with --notify: record every stall and active wait found now as known, announce nothing (switching the watcher on)")
    ap.add_argument("--max-pings", type=int, default=5, help="at most this many hermes pings, and this many parent sends, per run (default 5), repeats included; the rest wait for the next run")
    ap.add_argument("--max-inspects", type=int, default=40,
                    help="at most this many `paseo agent inspect` and send-guard probes per run (default 40); none after the first timeout")
    ap.add_argument("--no-resume-send", action="store_true",
                    help="with --notify: never send a parent a resume notice, whatever the class; hermes pings only")
    ap.add_argument("--now", type=float, help=argparse.SUPPRESS)
    return ap


def config_from_args(args: argparse.Namespace) -> Config:
    home = args.home if args.home is not None else Path.home()
    over: dict[str, Any] = {"stale_min": args.stale_min, "max_age_h": args.max_age_h, "tool_grace_min": args.tool_grace_min,
                            "repeat_h": args.repeat_h, "dry_run": args.dry_run, "baseline": args.baseline,
                            "max_pings": args.max_pings, "max_notices": args.max_notices,
                            "max_inspects": args.max_inspects, "resume_send": not args.no_resume_send}
    for opt, key in (("reports_dir", "reports_dir"), ("projects_dir", "projects_dir"), ("paseo_agents_dir", "paseo_agents_dir"),
                     ("state_dir", "state_dir"), ("no_report_dir", "no_report_dir"), ("waits_dir", "waits_dir")):
        if getattr(args, opt) is not None:
            over[key] = getattr(args, opt)
    if args.now is not None:
        over["now"] = args.now
    over["hermes_ping"] = args.hermes_ping if args.hermes_ping is not None else Path(home) / ".local/bin/hermes-ping"
    over["paseo"] = args.paseo if args.paseo is not None else Path(home) / ".local/bin/paseo"
    over["paseo_guard"] = args.paseo_guard if args.paseo_guard is not None else GUARD_SHIM
    if args.daemon_url is not None:
        over["paseo_url"] = args.daemon_url
        over["use_daemon"] = True
    elif args.paseo is None and paseo_client.transport_mode() == "daemon":
        over["use_daemon"] = True
    return make_config(home, **over)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if (args.dry_run or args.baseline) and not args.notify:
        print("ade-subagent-stalls: --dry-run and --baseline need --notify", file=sys.stderr)
        return 2
    try:
        cfg = config_from_args(args)
        if cfg.max_notices < 1:
            raise StallError("--max-notices must be at least 1")
        for opt in ("stale_min", "max_age_h", "tool_grace_min", "repeat_h", "max_pings", "max_inspects"):
            if getattr(cfg, opt) < 0:
                raise StallError(f"--{opt.replace('_', '-')} must not be negative")
        for tool in (cfg.hermes_ping, cfg.paseo, cfg.paseo_guard):
            if tool is not None and not tool.is_absolute():
                raise StallError(f"{tool}: tool paths must be absolute")
        if args.notify and not cfg.dry_run and not (cfg.hermes_ping and os.access(cfg.hermes_ping, os.X_OK)):
            raise StallError(f"hermes-ping not executable at {cfg.hermes_ping}; pass --hermes-ping /absolute/path")
        res = scan(cfg)
        events = notify(cfg, res.stalled, scan_result=res) if args.notify else []
    except (StallError, OSError) as exc:
        print(f"ade-subagent-stalls: {exc}", file=sys.stderr)
        return 2
    for line in res.warnings + events:
        print(f"ade-subagent-stalls: {line}", file=sys.stderr)
    if args.json:
        print(json.dumps([s.as_dict() for s in res.stalled] + [d.as_dict() for d in res.wait_delayed], indent=1))
    else:
        print(render_text(res))
    return 1 if (res.stalled or res.wait_delayed) else 0


if __name__ == "__main__":
    sys.exit(main())
