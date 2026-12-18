"""Tests for bin/deadline: registered budgets enforced from outside. Hermetic: temp state dir, fake clock
(DEADLINE_NOW), fake relay / hermes-ping / acp-dispatch / paseo, and real short-lived child processes for the kill path."""
from __future__ import annotations

import json
import os
import plistlib
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "bin" / "deadline"
T0 = 1_800_000_000
# Match bin/ade_sched.PLACEHOLDER_RE — not bare "__" (temp paths may contain it).
_PLACEHOLDER_LEFT = re.compile(r"__[A-Z][A-Z0-9_]*__|@[A-Z][A-Z0-9_]*@")


class Env:
    def __init__(self, tmp: Path):
        self.state = tmp / "state"
        self.log = tmp / "calls.log"
        self.tmp = tmp
        self.children: list[subprocess.Popen] = []
        for name, body in {
            "relay": ('#!/bin/sh\necho "RELAY $@" >> "$DL_LOG"\necho "SENDER $RELAY_SENDER_NAME" >> "$DL_LOG"\necho "PASEOID [$PASEO_AGENT_ID]" >> "$DL_LOG"\ncat >> "$DL_LOG"\necho >> "$DL_LOG"\n'
                      'if [ -f "$DL_RELAY_SLEEP" ]; then sleep "$(cat "$DL_RELAY_SLEEP")"; fi\n'
                      'if [ -f "$DL_RELAY_FAIL" ]; then echo "not sent" >&2; exit "$(cat "$DL_RELAY_FAIL")"; fi\n'),
            "ping": '#!/bin/sh\necho "PING $@" >> "$DL_LOG"\n',
            "dispatch": '#!/bin/sh\necho "DISPATCH $@" >> "$DL_LOG"\nif [ -f "$DL_DISPATCH_SLEEP" ]; then sleep "$(cat "$DL_DISPATCH_SLEEP")"; fi\nif [ -f "$DL_DISPATCH_FAIL" ]; then echo "no eligible route" >&2; exit 3; fi\n',
            "paseo": (f'#!{sys.executable}\nimport os, sys, time\ntime.sleep(float(os.environ.get("FAKE_PASEO_SLEEP") or 0))\n'
                      'open(os.environ["DL_LOG"], "a").write("PASEO " + " ".join(sys.argv[1:]) + "\\n")\n'
                      'a = sys.argv[1:]\n'
                      'if a[:4] == ["ls", "-g", "--background", "--json"]:\n'
                      '    sys.stdout.write(open(os.environ["FAKE_PASEO_LS"]).read())\n'
                      'elif a[0] == "inspect":\n'
                      '    p = os.path.join(os.environ["FAKE_PASEO_DIR"], a[1] + ".json")\n'
                      '    if not os.path.exists(p): sys.exit(1)\n'
                      '    sys.stdout.write(open(p).read())\n'
                      'else:\n    sys.exit(2)\n'),
        }.items():
            p = tmp / name
            p.write_text(body)
            p.chmod(0o755)
        self.paseo_dir = tmp / "paseo-inspect"
        self.paseo_dir.mkdir()
        self.base = {
            "DEADLINE_STATE_DIR": str(self.state), "DL_LOG": str(self.log), "DEADLINE_SETTLE_S": "0.3",
            "DEADLINE_RELAY": str(tmp / "relay"), "DEADLINE_HERMES_PING": str(tmp / "ping"),
            "DEADLINE_ACP_DISPATCH": str(tmp / "dispatch"), "DEADLINE_PASEO": str(tmp / "paseo"),
            "FAKE_PASEO_LS": str(tmp / "ls.json"), "FAKE_PASEO_DIR": str(self.paseo_dir), "DL_RELAY_FAIL": str(tmp / "relay-fails"),
            "DL_RELAY_SLEEP": str(tmp / "relay-sleep"), "DL_DISPATCH_FAIL": str(tmp / "dispatch-fails"), "DL_DISPATCH_SLEEP": str(tmp / "dispatch-sleep"), "DEADLINE_INLINE_WORKER": "1",
        }
        (tmp / "ls.json").write_text("[]")

    def run(self, *args: str, now: float | None = T0, **extra) -> subprocess.CompletedProcess:
        env = {**os.environ, **self.base, **{k: str(v) for k, v in extra.items()}}
        env.pop("DEADLINE_NOW", None)
        if now is not None:
            env["DEADLINE_NOW"] = str(now)
        return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, env=env, timeout=60)

    def child(self, script: str = "trap '' TERM; sleep 60 & sleep 60; wait") -> subprocess.Popen:
        c = subprocess.Popen(["sh", "-c", script], start_new_session=True)
        self.children.append(c)
        return c

    def calls(self, kind: str) -> list[str]:
        if not self.log.exists():
            return []
        return [ln for ln in self.log.read_text().splitlines() if ln.startswith(kind + " ")]

    def record(self, name: str) -> dict:
        return json.loads((self.state / f"{name}.json").read_text())

    def group_alive(self, pgid: int) -> bool:
        out = subprocess.run(["ps", "-A", "-o", "pgid=,stat="], capture_output=True, text=True).stdout
        return any(ln.split()[0] == str(pgid) and not ln.split()[1].startswith("Z") for ln in out.splitlines() if ln.split())

    def cleanup(self) -> None:
        for c in self.children:
            try:
                os.killpg(c.pid, signal.SIGKILL)
            except OSError:
                pass
            c.wait()


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path)
    yield e
    e.cleanup()


def start(env: Env, name: str, *args: str, now: float = T0) -> subprocess.CompletedProcess:
    return env.run("start", name, "--owner", "owner-1", *args, now=now)


def test_budget_expiry_soft_then_hard_group_killed_recovery_once(env):
    c = env.child()
    time.sleep(0.3)   # let the shell start its background sleep
    assert start(env, "job", "--budget", "10", "--grace", "5", "--pid", str(c.pid), "--on-expire", "relay").returncode == 0
    assert env.run("sweep", "--no-agents", now=T0 + 5).stdout == ""
    assert c.poll() is None
    r = env.run("sweep", "--no-agents", now=T0 + 11)
    assert "soft stop" in r.stdout and env.record("job")["state"] == "stopping"
    assert c.poll() is None and env.group_alive(c.pid), "SIGTERM is ignored by the child, so it must still be alive inside the grace"
    assert env.run("sweep", "--no-agents", now=T0 + 14).stdout == "" and env.record("job")["state"] == "stopping", "within grace: quiet, still stopping"
    assert "within grace" in env.run("sweep", "--no-agents", "--dry-run", now=T0 + 14).stdout
    r = env.run("sweep", "--no-agents", now=T0 + 17)
    assert "hard kill" in r.stdout
    c.wait(timeout=5)
    assert not env.group_alive(c.pid), "the whole process group must be dead, grandchildren included"
    rec = env.record("job")
    assert rec["state"] == "expired" and rec["recovery"]["state"] == "done"
    assert len(env.calls("RELAY")) == 1 and "owner-1" in env.calls("RELAY")[0] and "budget exceeded" in env.log.read_text()
    env.run("sweep", "--no-agents", now=T0 + 500)
    assert len(env.calls("RELAY")) == 1, "recovery runs once"


def test_polite_child_stops_on_sigterm_and_recovers_in_the_same_pass(env):
    c = env.child("sleep 60")
    assert start(env, "polite", "--budget", "10", "--pid", str(c.pid)).returncode == 0
    r = env.run("sweep", "--no-agents", now=T0 + 11)
    assert "stopped" in r.stdout and env.record("polite")["state"] == "expired"
    assert len(env.calls("PING")) == 1 and env.calls("RELAY") == [], "kill action: Hermes ping, no owner relay when something was killed"
    c.wait(timeout=5)


def test_heartbeat_staleness_and_beat_carries_checkpoint(env):
    c = env.child("sleep 60")
    cp = str(env.tmp / "state.json")
    assert start(env, "hb", "--budget", "1000", "--heartbeat", "30", "--pid", str(c.pid), "--on-expire", "relay").returncode == 0
    assert env.run("sweep", "--no-agents", now=T0 + 20).stdout == ""
    assert env.run("beat", "hb", "--checkpoint", cp, now=T0 + 25).returncode == 0
    assert env.run("sweep", "--no-agents", now=T0 + 50).stdout == "", "25 s since the beat is inside the 30 s heartbeat"
    r = env.run("sweep", "--no-agents", now=T0 + 60)
    assert "no heartbeat" in r.stdout and env.record("hb")["state"] == "expired"
    assert cp in env.log.read_text(), "the recovery message names the last checkpoint"
    c.wait(timeout=5)


def test_extension_allowed_capped_and_refused_after_expiry(env):
    assert start(env, "ext", "--budget", "10", "--on-expire", "relay").returncode == 0
    assert env.run("extend", "ext", "--by", "6", "--reason", "slow reviewer", now=T0 + 8).returncode == 0
    assert env.run("sweep", "--no-agents", now=T0 + 12).stdout == "", "extended: 16 s budget"
    r = env.run("extend", "ext", "--by", "6", "--reason", "again", now=T0 + 13)
    assert r.returncode == 2 and "cap" in r.stderr, "cap defaults to the original budget (10 s): 6 + 6 refused"
    assert env.run("extend", "ext", "--by", "4", "--reason", "fits", now=T0 + 13).returncode == 0
    assert env.run("extend", "ext", "--by", "1", "--reason", "late", now=T0 + 25).returncode == 2, "past the 20 s budget: refused"
    assert start(env, "late", "--budget", "10", "--on-expire", "relay").returncode == 0
    r = env.run("extend", "late", "--by", "1", "--reason", "too late", now=T0 + 11)
    assert r.returncode == 2 and "BEFORE expiry" in r.stderr
    env.run("sweep", "--no-agents", now=T0 + 30)
    assert env.record("late")["state"] == "expired" and env.record("late")["extended_s"] == 0


def test_pid_reuse_is_never_signalled(env):
    c = env.child("sleep 60")
    assert start(env, "reuse", "--budget", "10", "--pid", str(c.pid), "--on-expire", "relay").returncode == 0
    p = env.state / "reuse.json"
    rec = json.loads(p.read_text())
    rec["pid_start"] = "a different start time"   # what a recycled pid would look like
    rec["pgid_start"] = "a different start time"
    p.write_text(json.dumps(rec))
    r = env.run("sweep", "--no-agents", now=T0 + 50)
    assert "lost (reused)" in r.stdout and env.record("reuse")["state"] == "lost"
    assert c.poll() is None and env.group_alive(c.pid), "a process with another start time must survive"
    assert len(env.calls("RELAY")) == 1 and "deadline reuse:" in env.log.read_text()


def test_lost_process_notifies_owner_once(env):
    c = env.child("sleep 60")
    assert start(env, "gone", "--budget", "1000", "--pid", str(c.pid)).returncode == 0
    os.killpg(c.pid, signal.SIGKILL)
    c.wait()
    assert "lost (gone)" in env.run("sweep", "--no-agents", now=T0 + 5).stdout
    env.run("sweep", "--no-agents", now=T0 + 10)
    assert len(env.calls("RELAY")) == 1 and env.record("gone")["state"] == "lost"


def test_run_returns_rc_and_deregisters(env):
    r = env.run("run", "--budget", "30", "--name", "quick", "--owner", "o", "--", "sh", "-c", "exit 3", now=None, DEADLINE_RUN_POLL="0.05")
    assert r.returncode == 3
    assert env.record("quick")["state"] == "done" and env.record("quick")["rc"] == 3


def test_run_backstop_kills_group_and_returns_124(env):
    t = time.monotonic()
    r = env.run("run", "--budget", "1", "--grace", "1", "--name", "slow", "--owner", "o", "--on-expire", "relay", "--",
                "sh", "-c", "trap '' TERM; sleep 60 & sleep 60; wait", now=None, DEADLINE_RUN_POLL="0.1")
    assert r.returncode == 124 and time.monotonic() - t < 20
    rec = env.record("slow")
    assert rec["state"] == "expired" and rec["recovery"]["state"] == "done" and rec["hard_at"]
    assert not env.group_alive(rec["pgid"])
    assert len(env.calls("RELAY")) == 1


def test_corrupt_record_does_not_stop_the_sweep(env):
    env.state.mkdir(parents=True)
    (env.state / "bad.json").write_text("{not json")
    (env.state / "wrongname.json").write_text(json.dumps({"name": "other"}))
    assert start(env, "good", "--budget", "5", "--on-expire", "relay").returncode == 0
    r = env.run("sweep", "--no-agents", now=T0 + 10)
    assert r.returncode == 0 and "bad: corrupt record quarantined" in r.stdout
    assert env.record("good")["state"] == "expired"
    assert "corrupt" in env.run("ls").stdout


def test_dry_run_changes_nothing(env):
    assert start(env, "dry", "--budget", "5", "--on-expire", "relay").returncode == 0
    r = env.run("sweep", "--dry-run", "--no-agents", now=T0 + 10)
    assert "would stop" in r.stdout and env.record("dry")["state"] == "running" and env.calls("RELAY") == []


def test_the_retired_reroute_action_is_refused_and_points_at_relay(env):
    """2026-11-07 (slim-down E7): the acp-dispatch shim has no `reroute`, so `--on-expire reroute:RECORD` exits 2 naming relay."""
    r = start(env, "rr", "--budget", "5", "--on-expire", "reroute:/x/jobs/rec.json")
    assert r.returncode == 2 and "retired" in r.stderr and "relay" in r.stderr
    assert not (env.state / "rr.json").exists() and env.calls("DISPATCH") == []


def test_duplicate_live_name_refused_and_terminal_name_reusable(env):
    assert start(env, "dup", "--budget", "50", "--on-expire", "notify").returncode == 0
    assert start(env, "dup", "--budget", "50", "--on-expire", "notify").returncode == 2
    assert env.run("done", "dup").returncode == 0
    assert start(env, "dup", "--budget", "50", "--on-expire", "notify").returncode == 0
    assert env.run("beat", "nope").returncode == 1


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_agent_idle_alerts_once_per_hour_and_never_kills(env):
    agents = [{"id": f"{c}" * 8 + "-0000", "shortId": c * 7, "name": f"agent {c}", "status": "running"} for c in "abcd"]
    agents.append({"id": "eeeeeeee-0000", "shortId": "eeeeeee", "name": "idle one", "status": "idle"})
    (env.tmp / "ls.json").write_text(json.dumps(agents))
    upd = {"a": T0 - 40 * 60, "b": T0 - 5 * 60, "c": T0 - 90 * 60}   # d: no UpdatedAt at all
    for c, ts in upd.items():
        (env.paseo_dir / f"{c * 8}-0000.json").write_text(json.dumps({"UpdatedAt": iso(ts), "Status": "running"}))
    (env.paseo_dir / "dddddddd-0000.json").write_text(json.dumps({"Status": "running"}))
    # agent c holds a live deadline record: owner is its id
    assert env.run("start", "cjob", "--owner", "cccccccc-0000", "--budget", "100000", "--on-expire", "notify", now=T0).returncode == 0
    r = env.run("sweep", "--agents-now", now=T0 + 1)
    relays = env.calls("RELAY")
    assert len(relays) == 1 and relays[0].startswith("RELAY aaaaaaaa-0000 --message-file -"), (relays, r.stdout, r.stderr)
    assert len(env.calls("PING")) == 1 and "no progress for 40 min" in env.calls("PING")[0]
    assert "if a command hangs, stop it" in env.log.read_text()
    env.run("sweep", "--agents-now", now=T0 + 600)
    assert len(env.calls("RELAY")) == 1, "at most once per agent per hour"
    env.run("sweep", "--agents-now", now=T0 + 3700)   # an hour on: a is re-alerted, and b is now idle too
    assert [ln.split()[1] for ln in env.calls("RELAY")] == ["aaaaaaaa-0000", "aaaaaaaa-0000", "bbbbbbbb-0000"]
    assert not [ln for ln in env.calls("PASEO") if ln.split()[1] not in ("ls", "inspect")], "alert only: never stop, delete or send through paseo"
    ls = env.run("ls", "--agents", now=T0 + 1).stdout
    assert "skipped: last activity unreadable" in ls and "holds a deadline" in ls


def test_agent_scan_is_throttled_without_force(env):
    (env.tmp / "ls.json").write_text(json.dumps([{"id": "aaaaaaaa-0000", "shortId": "aaaaaaa", "name": "x", "status": "running"}]))
    (env.paseo_dir / "aaaaaaaa-0000.json").write_text(json.dumps({"UpdatedAt": iso(T0 - 7200)}))
    env.run("sweep", now=T0)
    n = len(env.calls("PASEO"))
    env.run("sweep", now=T0 + 60)
    assert len(env.calls("PASEO")) == n, "second sweep inside 5 min must not call paseo again"


def plist_of(out: str) -> dict:
    """The XML plist inside `--dry-run` output (ade_sched prefixes `# <path>` and appends `# run:` lines)."""
    return plistlib.loads(out[out.index("<?xml"):out.index("</plist>") + len("</plist>")].encode())


def test_install_dry_run_renders_a_valid_plist(env, tmp_path):
    ade = tmp_path / "ade"
    (ade / "bin").mkdir(parents=True)
    (ade / "config/launchd").mkdir(parents=True)
    shutil.copy(SCRIPT, ade / "bin/deadline")
    shutil.copy(ROOT / "config/launchd/com.djbclark.deadline-sweep.plist", ade / "config/launchd/")
    r = env.run("install", "--backend", "launchd", "--agents", "on", "--ade", str(ade), "--dry-run")
    assert r.returncode == 0, r.stderr
    p = plist_of(r.stdout)
    assert p["Label"] == "com.djbclark.deadline-sweep" and p["StartInterval"] == 60
    pa = p["ProgramArguments"]
    assert pa[:2] == [f"{ade.resolve()}/bin/ade-job-run", "--lock-dir"] and os.path.isabs(pa[2]) and pa[2].endswith("/admission")
    assert pa[3:] == ["com.djbclark.deadline-sweep", "--", f"{ade.resolve()}/bin/deadline", "sweep"]
    assert not _PLACEHOLDER_LEFT.search(r.stdout), r.stdout


def _fake_sched(tmp: Path, linger: str = "yes") -> dict:
    """Fake systemctl/loginctl that log their argv (tests/test_ade_sched.py pattern); returns the env that points ade_sched at them."""
    b = tmp / "fakebin"
    b.mkdir(exist_ok=True)
    log = tmp / "sched.log"
    for name, body in (("systemctl", f'echo "systemctl $*" >> "{log}"\ncase "$*" in --version) echo "systemd 255 (255.4)";; esac\nexit 0\n'),
                       ("loginctl", f'echo "loginctl $*" >> "{log}"\necho "{linger}"\n')):
        (b / name).write_text("#!/bin/sh\n" + body)
        (b / name).chmod(0o755)
    (tmp / "home").mkdir(exist_ok=True)
    return {"ADE_SCHED_SYSTEMCTL": str(b / "systemctl"), "ADE_SCHED_LOGINCTL": str(b / "loginctl"),
            "ADE_SCHED_UNIT_DIR": str(tmp / "units"), "ADE_SCHED_LAUNCH_AGENTS": str(tmp / "agents"),
            "ADE_SCHED_LOCK": str(tmp / "lock/l"), "HOME": str(tmp / "home"), "USER": "tester"}


def _mk_ade(tmp_path: Path) -> Path:
    ade = tmp_path / "ade"
    (ade / "bin").mkdir(parents=True)
    (ade / "config/launchd").mkdir(parents=True)
    shutil.copy(SCRIPT, ade / "bin/deadline")
    shutil.copy(ROOT / "config/launchd/com.djbclark.deadline-sweep.plist", ade / "config/launchd/")
    return ade


def test_install_dry_run_systemd_renders_timer_and_service(env, tmp_path):
    ade = _mk_ade(tmp_path)
    r = env.run("install", "--backend", "systemd", "--ade", str(ade), "--dry-run", **_fake_sched(tmp_path))
    assert r.returncode == 0, r.stderr
    assert "OnUnitActiveSec=60s" in r.stdout and "KillMode=process" in r.stdout
    assert f"DEADLINE_STATE_DIR={env.state.resolve()}" in r.stdout
    assert not _PLACEHOLDER_LEFT.search(r.stdout), r.stdout
    assert f"{ade.resolve()}/bin/deadline" in r.stdout and not (tmp_path / "units").exists()


def test_install_agents_off_adds_no_agents_to_execstart(env, tmp_path):
    ade = _mk_ade(tmp_path)
    fk = _fake_sched(tmp_path)
    r = env.run("install", "--backend", "systemd", "--agents", "off", "--ade", str(ade), "--dry-run", **fk)
    line = next(ln for ln in r.stdout.splitlines() if ln.startswith("ExecStart="))
    assert line.endswith('"sweep" "--no-agents"') and "agent scan off" in r.stderr
    on = env.run("install", "--backend", "systemd", "--agents", "on", "--ade", str(ade), "--dry-run", **fk).stdout
    assert "--no-agents" not in on


def test_install_agents_auto_looks_for_paseo_on_the_job_path(env, tmp_path):
    ade = _mk_ade(tmp_path)
    # Hermetic: the shipped plist's PATH names /opt/homebrew/bin and /usr/local/bin, where a developer's real `paseo` may live
    # (this test failed on a Mac with /opt/homebrew/bin/paseo). Pin the copied plist's PATH to one empty dir.
    plist = ade / "config/launchd/com.djbclark.deadline-sweep.plist"
    text = plist.read_text()
    shipped = "__HOME__/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    assert shipped in text, "the shipped plist PATH changed: update this test's pin"
    (tmp_path / "emptybin").mkdir()
    plist.write_text(text.replace(shipped, str(tmp_path / "emptybin")))      # no ~/.local/bin in the plist: want_agents adds it itself
    fk = _fake_sched(tmp_path)
    r = env.run("install", "--backend", "systemd", "--ade", str(ade), "--dry-run", **fk)
    assert "--no-agents" in r.stdout and "paseo not found" in r.stderr
    # a paseo in a directory only the plist's PATH names proves the job PATH is what is searched (adversary r1 B4c) ...
    fake = tmp_path / "emptybin/paseo"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    r = env.run("install", "--backend", "systemd", "--ade", str(ade), "--dry-run", **fk)
    assert "--no-agents" not in r.stdout and f"paseo found at {fake}" in r.stderr
    # ... and ~/.local/bin, which only `want_agents` itself prepends (the plist PATH above does not name it), is searched too
    fake.unlink()
    (tmp_path / "home/.local/bin").mkdir(parents=True)
    (tmp_path / "home/.local/bin/paseo").write_text("#!/bin/sh\n")
    (tmp_path / "home/.local/bin/paseo").chmod(0o755)
    r = env.run("install", "--backend", "systemd", "--ade", str(ade), "--dry-run", **fk)
    assert "--no-agents" not in r.stdout and "paseo found at" in r.stderr and ".local/bin/paseo" in r.stderr


def test_install_systemd_writes_units_and_activates(env, tmp_path):
    ade = _mk_ade(tmp_path)
    fk = _fake_sched(tmp_path)
    r = env.run("install", "--backend", "systemd", "--agents", "off", "--ade", str(ade), **fk)
    assert r.returncode == 0, r.stderr
    units = tmp_path / "units"
    assert (units / "com.djbclark.deadline-sweep.service").is_file() and (units / "com.djbclark.deadline-sweep.timer").is_file()
    calls = (tmp_path / "sched.log").read_text()
    assert "loginctl show-user" in calls and "systemctl --user daemon-reload" in calls
    assert "systemctl --user enable com.djbclark.deadline-sweep.timer" in calls and env.state.is_dir()
    u = env.run("uninstall", "--backend", "systemd", **fk)
    assert u.returncode == 0, u.stderr
    assert not list(units.glob("com.djbclark.deadline-sweep.*"))


def test_install_systemd_without_linger_is_69_unless_allowed(env, tmp_path):
    ade = _mk_ade(tmp_path)
    fk = _fake_sched(tmp_path, linger="no")
    r = env.run("install", "--backend", "systemd", "--ade", str(ade), **fk)
    assert r.returncode == 69 and "enable-linger" in r.stderr and not (tmp_path / "units").exists()
    r = env.run("install", "--backend", "systemd", "--allow-no-linger", "--ade", str(ade), **fk)
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "units/com.djbclark.deadline-sweep.timer").is_file()


def test_uninstall_on_linux_is_not_69_when_nothing_is_installed(env, tmp_path):
    r = env.run("uninstall", "--backend", "systemd", **_fake_sched(tmp_path))
    assert r.returncode == 0, r.stderr


def test_install_with_no_scheduler_is_69(env, tmp_path):
    ade = _mk_ade(tmp_path)
    r = env.run("install", "--ade", str(ade), "--dry-run", ADE_SCHED_BACKEND="none", **_fake_sched(tmp_path))
    assert r.returncode == 69


# ---------- PR 223 adversary round 1: failed kill, run/sweep race, start-time and ancestry guards, names ----------

def load_module():
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("deadline_mod", str(SCRIPT))
    spec = importlib.util.spec_from_loader("deadline_mod", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture
def inproc(env, monkeypatch):
    for k, v in env.base.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("DEADLINE_NOW", str(T0))
    monkeypatch.setenv("DEADLINE_SETTLE_S", "0.05")
    return load_module()


def test_failed_kill_is_not_a_stop_and_owner_is_told(env, inproc):
    # pid 1 is alive with a readable start time but is never signalled (unsafe target): the stop FAILS.
    dl = inproc
    info = dl.proc_info(1)
    assert info, "pid 1 must be readable for this test"
    rec = {"name": "stuck", "owner": "owner-1", "pid": 1, "pgid": None, "pid_start": info[0], "pgid_start": None,
           "started": T0 - 100, "last_beat": T0 - 100, "budget_s": 10, "grace_s": 5, "on_expire": "kill", "state": "running"}
    dl.save(rec)
    out = dl.step(rec)
    assert "KILL FAILED" in out and rec["state"] == "kill-failed" and rec["recovery"]["state"] == "done"
    relays = env.calls("RELAY")
    assert len(relays) == 1 and "COULD NOT BE STOPPED" in env.log.read_text() and "stopped by the enforcer" not in env.log.read_text()
    assert dl.step(rec) == "kill-failed: still alive" and len(env.calls("RELAY")) == 1, "told once, retried silently"
    assert dl.quiet("kill-failed: still alive")
    assert dl.registrar_alive(rec) is False
    # the operator acknowledges it with `done`, which frees the name
    assert env.run("done", "stuck").returncode == 0 and env.record("stuck")["state"] == "done"


def test_survivor_of_sigkill_is_kill_failed_not_expired(env, inproc, monkeypatch):
    dl = inproc
    rec = {"name": "tough", "owner": "owner-1", "pid": 4242, "pgid": None, "pid_start": "x", "started": T0 - 100, "last_beat": T0 - 100,
           "budget_s": 10, "grace_s": 5, "on_expire": "relay", "state": "stopping", "soft_at": T0 - 50, "stopped_by_us": True}
    dl.save(rec)
    monkeypatch.setattr(dl, "target_status", lambda r: "alive")
    monkeypatch.setattr(dl, "signal_target", lambda r, s: ("sent", "signal 9"))
    monkeypatch.setattr(dl, "settle", lambda r, secs: False)
    assert "KILL FAILED" in dl.step(rec) and rec["state"] == "kill-failed"
    assert "still alive after SIGKILL" in env.log.read_text() and len(env.calls("RELAY")) == 1


def test_run_child_exit_before_registrar_polls_is_not_lost(env, inproc, monkeypatch):
    # the child has exited and is an unreaped zombie; its `run` registrar is alive and has not polled yet
    dl = inproc
    c = subprocess.Popen(["sleep", "0.2"], start_new_session=True)
    start_tok = dl.proc_info(c.pid)[0]
    reg = dl.proc_info(os.getpid())
    rec = {"name": "racy", "owner": "owner-1", "pid": c.pid, "pgid": c.pid, "pid_start": start_tok, "pgid_start": start_tok, "started": T0,
           "last_beat": T0, "budget_s": 1000, "grace_s": 5, "on_expire": "kill", "state": "running", "kind": "run",
           "registrar_pid": os.getpid(), "registrar_start": reg[0]}
    dl.save(rec)
    time.sleep(0.6)
    assert dl.target_status(rec) == "gone"
    assert dl.step(rec) == "ok" and rec["state"] == "running" and env.calls("RELAY") == [], "no false lost while the registrar lives"
    rec["registrar_start"] = "another process now"   # the `run` itself died: nobody will record the rc
    assert "lost" in dl.step(rec) and rec["state"] == "lost"
    c.wait()


def test_run_exit_code_of_a_signalled_child_is_128_plus_n(env):
    r = env.run("run", "--budget", "30", "--name", "sig", "--owner", "o", "--", "sh", "-c", "kill -KILL $$", now=None, DEADLINE_RUN_POLL="0.05")
    assert r.returncode == 137


def test_run_returns_124_when_the_sweep_did_the_stopping(env, inproc):
    dl = inproc
    assert dl.exit_code(-9) == 137 and dl.exit_code(3) == 3 and dl.exit_code(0) == 0


def test_start_refuses_a_pid_whose_start_time_cannot_be_read(env):
    r = start(env, "ghost", "--budget", "10", "--pid", "999999")
    assert r.returncode == 2 and ("not running" in r.stderr or "refusing to register" in r.stderr)
    assert not (env.state / "ghost.json").exists()


def test_record_without_a_start_time_is_never_signalled(env):
    c = env.child("sleep 60")
    assert start(env, "nostart", "--budget", "10", "--pid", str(c.pid), "--on-expire", "relay").returncode == 0
    p = env.state / "nostart.json"
    rec = json.loads(p.read_text())
    rec["pid_start"] = None
    rec["pgid_start"] = None
    p.write_text(json.dumps(rec))
    r = env.run("sweep", "--no-agents", now=T0 + 50)
    assert "lost (unverified)" in r.stdout and env.record("nostart")["state"] == "lost"
    assert c.poll() is None and env.group_alive(c.pid), "no recorded start time: never signalled"


def test_start_refuses_the_callers_own_ancestry_group_and_mismatched_group(env):
    me = os.getpid()   # the pytest process is the parent (an ancestor) of the `deadline start` it launches
    r = start(env, "self", "--budget", "10", "--pid", str(me))
    assert r.returncode == 2 and "ancestor" in r.stderr
    r = start(env, "mygroup", "--budget", "10", "--pgid", str(os.getpgrp()))
    assert r.returncode == 2 and "caller" in r.stderr
    c = env.child("sleep 60")
    r = start(env, "mismatch", "--budget", "10", "--pid", str(c.pid), "--pgid", str(os.getpgrp()))
    assert r.returncode == 2
    r = start(env, "mismatch2", "--budget", "10", "--pid", str(c.pid), "--pgid", str(c.pid + 1))
    assert r.returncode == 2 and "not in process group" in r.stderr
    assert not list(env.state.glob("*.json"))


def test_kill_with_nothing_to_kill_is_refused_but_announce_only_is_named(env):
    r = start(env, "waitonly", "--budget", "10")
    assert r.returncode == 2 and "nothing to kill" in r.stderr
    assert start(env, "waitonly", "--budget", "10", "--on-expire", "notify").returncode == 0


def test_reserved_and_hidden_names_are_refused(env):
    for name in ("agents", "AGENTS", "Agents", ".hidden", "-x", "a/b"):
        assert start(env, name, "--budget", "10", "--on-expire", "notify").returncode == 2, name
    assert env.run("run", "--budget", "5", "--name", "agents", "--", "true", now=None).returncode == 2


def test_record_missing_keys_does_not_crash_ls_or_sweep_and_is_reported_once(env):
    env.state.mkdir(parents=True)
    (env.state / "half.json").write_text(json.dumps({"name": "half"}))
    (env.state / "bad.json").write_text("{nope")
    r = env.run("ls")
    assert r.returncode == 0 and "corrupt" in r.stdout
    first = env.run("sweep", "--no-agents", now=T0 + 10)
    assert first.returncode == 0 and "quarantined" in first.stdout
    assert (env.state / "half.json.corrupt").exists() and not (env.state / "half.json").exists()
    assert env.run("sweep", "--no-agents", now=T0 + 70).stdout == "", "a corrupt record is not logged again every minute"
    assert "quarantined" in env.run("ls").stdout


def test_orphan_lock_files_are_pruned(env):
    assert start(env, "tmp1", "--budget", "10", "--on-expire", "notify").returncode == 0
    assert env.run("done", "tmp1").returncode == 0
    (env.state / "tmp1.json").unlink()
    env.run("sweep", "--no-agents")
    assert not (env.state / ".tmp1.lock").exists()


# ---------- PR 223 local Codex review round 1: group identity, notice delivery, name reservation, registration binding, background agents ----------

def test_leaderless_group_is_anchored_on_a_live_member_and_never_trusted_bare(env):
    c = subprocess.Popen(["sh", "-c", "sleep 60 & sleep 61 & exit 0"], start_new_session=True)
    env.children.append(c)
    c.wait()   # the group leader is gone and reaped; its sleep lives on in the group
    time.sleep(0.2)
    assert env.group_alive(c.pid)
    assert start(env, "leaderless", "--budget", "10", "--pgid", str(c.pid), "--on-expire", "relay").returncode == 0
    rec = env.record("leaderless")
    assert rec["pid"] and rec["pid"] != c.pid and rec["pid_start"] and rec["pgid_start"] is None, "anchored on a member's pid + start time"
    os.kill(rec["pid"], signal.SIGKILL)   # the anchor dies; the group id could now be recycled by anything
    time.sleep(0.3)
    r = env.run("sweep", "--no-agents", now=T0 + 50)
    assert "lost (unverified)" in r.stdout and env.record("leaderless")["state"] == "lost", "never trust a bare group id"


def test_failed_owner_notice_is_retried_until_delivered_not_marked_done(env):
    Path(env.base["DL_RELAY_FAIL"]).write_text("1")
    assert start(env, "flaky", "--budget", "5", "--on-expire", "relay").returncode == 0
    env.run("sweep", "--no-agents", now=T0 + 10)
    rec = env.record("flaky")
    assert rec["state"] == "expired" and rec["notice"]["done"] is False and rec["notice"]["attempts"] == 1
    env.run("sweep", "--no-agents", now=T0 + 30)
    assert len(env.calls("RELAY")) == 1, "retries are spaced 60 s * attempt"
    Path(env.base["DL_RELAY_FAIL"]).unlink()
    r = env.run("sweep", "--no-agents", now=T0 + 100)
    assert "owner notice retry 2" in r.stdout
    assert env.record("flaky")["notice"]["done"] is True and len(env.calls("RELAY")) == 2
    env.run("sweep", "--no-agents", now=T0 + 1000)
    assert len(env.calls("RELAY")) == 2, "delivered once: no more"


def test_notice_retries_are_bounded(env):
    Path(env.base["DL_RELAY_FAIL"]).write_text("2")   # 2 = not delivered (queued, timeout, permission, error): not delivery proof
    assert start(env, "never", "--budget", "5", "--on-expire", "relay").returncode == 0
    for i in range(20):
        env.run("sweep", "--no-agents", now=T0 + 10 + i * 1000)
    assert len(env.calls("RELAY")) == 5 and env.record("never")["notice"]["attempts"] == 5


def test_run_with_a_taken_name_never_starts_the_command(env):
    assert start(env, "taken", "--budget", "100", "--on-expire", "notify").returncode == 0
    mark = env.tmp / "ran"
    r = env.run("run", "--budget", "30", "--name", "taken", "--", "sh", "-c", f"touch {mark}", now=None)
    assert r.returncode == 2 and not mark.exists(), "an irreversible command must not run before the name is reserved"


def test_old_run_cannot_finish_a_record_that_replaced_its_own(env):
    p = subprocess.Popen([sys.executable, str(SCRIPT), "run", "--budget", "1", "--name", "rebind", "--owner", "o", "--on-expire", "notify",
                          "--", "sh", "-c", "sleep 4"],
                         env={**os.environ, **env.base, "DEADLINE_RUN_POLL": "0.1"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(40):
            time.sleep(0.25)
            if (env.state / "rebind.json").exists() and env.record("rebind")["state"] == "expired":
                break
        assert env.record("rebind")["state"] == "expired"   # announced only; the child still runs
        assert start(env, "rebind", "--budget", "1000", "--on-expire", "notify", now=None).returncode == 0
        new_id = env.record("rebind")["reg_id"]
        p.wait(timeout=30)
        rec = env.record("rebind")
        assert rec["state"] == "running" and rec["reg_id"] == new_id, "the old run must not mark the new registration done"
    finally:
        p.kill()
        p.wait()


def test_agent_scan_includes_background_workspaces(env):
    env.run("sweep", "--agents-now", now=T0)
    assert any(ln == "PASEO ls -g --background --json" for ln in env.calls("PASEO"))


# ---------- PR 223 local Codex review round 2: survivors after the leader, unverifiable stops, relay sender + proof, lock inodes, prune race ----------

def test_run_keeps_enforcing_until_the_group_is_stopped_after_the_leader_exits(env):
    # the leader dies on SIGTERM; a grandchild ignores it and must still get its SIGKILL and the recovery from `run` itself
    r = env.run("run", "--budget", "1", "--grace", "1", "--name", "orphans", "--owner", "o", "--on-expire", "relay", "--",
                "sh", "-c", "(trap '' TERM; sleep 60) & wait", now=None, DEADLINE_RUN_POLL="0.1")
    assert r.returncode == 124
    rec = env.record("orphans")
    assert rec["state"] == "expired" and rec["hard_at"] and rec["recovery"]["state"] == "done"
    assert not env.group_alive(rec["pgid"]), "no survivor of the process group may outlive `run`"
    assert len(env.calls("RELAY")) == 1


def test_an_unverifiable_target_is_never_a_confirmed_stop(env, inproc, monkeypatch):
    dl = inproc
    monkeypatch.setattr(dl, "target_status", lambda r: "unverified")
    assert dl.settle({}, 0.2) is False
    rec = {"name": "anchorless", "owner": "owner-1", "pid": 4242, "pgid": 4242, "pid_start": "x", "started": T0 - 100, "last_beat": T0 - 100,
           "budget_s": 10, "grace_s": 5, "on_expire": "reroute:/x/jobs/r.json", "state": "stopping", "soft_at": T0 - 1, "stopped_by_us": True}
    dl.save(rec)
    out = dl.step(rec)
    assert "KILL FAILED" in out and rec["state"] == "kill-failed" and env.calls("DISPATCH") == [], "no reroute while survivors may run"
    assert "identity can no longer be verified" in env.log.read_text()
    assert dl.step(rec) == "kill-failed: still alive (unverifiable)"


def test_an_empty_group_with_no_leader_start_is_gone_not_unverified(env, inproc):
    dl = inproc
    assert dl.target_status({"pid": None, "pgid": 987654, "pgid_start": None}) == "gone"


def test_owner_relay_declares_a_sender_and_uses_the_shims_flags(env):
    """DEADLINE_RELAY (tests / transitional) still uses the shim's ID --message-file - shape; --wait would stall on a busy owner."""
    assert start(env, "proof", "--budget", "5", "--on-expire", "relay").returncode == 0
    env.run("sweep", "--no-agents", now=T0 + 10)
    log = env.log.read_text()
    assert "RELAY owner-1 --message-file -\n" in log and "SENDER deadline" in log
    assert "--wait" not in log and "--ack" not in log
    p = __import__("plistlib").loads((ROOT / "config/launchd/com.djbclark.deadline-sweep.plist").read_text().replace("__HOME__", "/h").replace("__ADE__", "/a").encode())
    assert p["EnvironmentVariables"]["RELAY_SENDER_NAME"] == "deadline-sweep", "a launchd job has no Paseo id: the shim names it in its sender prefix"


def _write_native_paseo(env, *, send_status="sent", pending=None, status="idle", provider="claude/sonnet", archived=False, inspect_error=None):
    """Fake paseo for the native owner-notice path: inspect + queue send."""
    pending_json = "[]" if pending is None else json.dumps(pending)
    (env.tmp / "paseo").write_text(
        f'#!{sys.executable}\nimport json, os, sys\n'
        'open(os.environ["DL_LOG"], "a").write("PASEO " + " ".join(sys.argv[1:]) + "\\n")\n'
        'a = sys.argv[1:]\n'
        'if a[:2] == ["agent", "inspect"]:\n'
        f'    if {inspect_error!r}: sys.stderr.write({inspect_error!r}); sys.exit(1)\n'
        f'    aid = a[2]\n'
        f'    sys.stdout.write(json.dumps({{"Id": aid, "Archived": {archived!r}, '
        f'"PendingPermissions": {pending_json}, "Status": {status!r}, '
        f'"Provider": {provider!r}}}) + "\\n"); sys.exit(0)\n'
        'if a and a[0] == "send":\n'
        f'    sys.stdout.write(json.dumps({{"status": {send_status!r}}}) + "\\n"); sys.exit(0)\n'
        'sys.exit(2)\n'
    )
    (env.tmp / "paseo").chmod(0o755)


def test_owner_notice_uses_native_paseo_send_when_deadline_relay_unset(env, monkeypatch):
    """Production path (Wave 6): inspect + queue + JSON status (not exit code) for delivery."""
    for k, v in env.base.items():
        if k == "DEADLINE_RELAY":
            continue
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("DEADLINE_RELAY", raising=False)
    monkeypatch.setenv("DEADLINE_PASEO", str(env.tmp / "paseo"))
    monkeypatch.setenv("DL_LOG", str(env.log))
    _write_native_paseo(env)
    dl = load_module()
    rc, msg = dl.relay_rc("owner-native", "budget blown")
    assert rc == 0, msg
    log = env.log.read_text()
    assert "PASEO agent inspect owner-native --json" in log
    assert "--behavior queue" in log and "--no-wait" in log and "--json" in log
    assert "PASEO send owner-native --prompt-file" in log


def test_native_owner_notice_refuses_pending_card_and_accepts_queue_receipt(env, monkeypatch):
    for k, v in env.base.items():
        if k == "DEADLINE_RELAY":
            continue
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("DEADLINE_RELAY", raising=False)
    monkeypatch.setenv("DEADLINE_PASEO", str(env.tmp / "paseo"))
    monkeypatch.setenv("DL_LOG", str(env.log))
    _write_native_paseo(env, pending=[{"id": "card-1"}])
    dl = load_module()
    rc, msg = dl.relay_rc("owner-card", "budget blown")
    assert rc == 2 and "permission or question card" in msg
    assert "PASEO send" not in env.log.read_text()
    env.log.write_text("")
    _write_native_paseo(env, send_status="queued", status="running", provider="example/no-steer")
    rc, msg = dl.relay_rc("owner-queued", "budget blown")
    assert rc == 0 and "queued" in msg and "delivered" not in msg


def test_waiting_registrar_never_holds_a_lock_on_an_unlinked_inode(env, inproc):
    import threading
    dl = inproc
    path = env.state / ".racer.lock"
    a = dl.Locked("racer")
    assert a.__enter__() is True
    got = {}

    def waiter():
        b = dl.Locked("racer", block=True)
        got["ok"] = b.__enter__()
        got["same"] = os.fstat(b.fd).st_ino == os.stat(path).st_ino
        got["lock"] = b
        got["third"] = dl.Locked("racer").__enter__()   # a third party must now be excluded by b

    t = threading.Thread(target=waiter)
    t.start()
    time.sleep(0.4)   # b is blocked on the old inode
    path.unlink()     # prune removes the lock file while holding it
    a.__exit__()
    t.join(timeout=10)
    assert got["ok"] and got["same"], "b must end up holding the lock file that is on disk"
    assert got["third"] is False
    got["lock"].__exit__()


def test_prune_never_deletes_a_name_that_was_registered_again_meanwhile(env, inproc, monkeypatch):
    dl = inproc
    old = {"name": "reborn", "owner": "o", "state": "done", "started": T0 - 20 * 86400, "budget_s": 10, "ended": T0 - 10 * 86400}
    dl.save(old)
    stale = dl.all_records()
    new = {"name": "reborn", "owner": "o", "state": "running", "started": T0, "budget_s": 100, "on_expire": "notify", "reg_id": "new"}
    dl.save(new)   # re-registered after the scan, before the unlink
    monkeypatch.setattr(dl, "all_records", lambda: stale)
    dl.prune()
    assert env.record("reborn")["state"] == "running" and env.record("reborn")["reg_id"] == "new"
    old2 = dict(old, name="ancient")
    dl.save(old2)
    monkeypatch.setattr(dl, "all_records", lambda: [("ancient", old2)])
    dl.prune()
    assert not (env.state / "ancient.json").exists(), "a genuinely old terminal record is still pruned"


# ---------- PR 223 local Codex review round 3: anchor left its group, ps failures, startup handshake, async recovery ----------

def test_a_live_anchor_that_left_the_group_does_not_vouch_for_it(env, inproc):
    dl = inproc
    c = env.child("sleep 60")   # its own session: pgid == its pid
    time.sleep(0.2)
    rec = {"name": "left", "owner": "o", "pid": c.pid, "pgid": 987654, "pid_start": dl.proc_info(c.pid)[0], "pgid_start": None,
           "started": T0, "budget_s": 10, "state": "running"}
    assert dl.target_status(rec) == "unverified"
    outcome, text = dl.signal_target(rec, signal.SIGKILL)
    assert outcome == "failed" and c.poll() is None, "never killpg an id the anchor no longer belongs to"


def test_a_failed_ps_read_is_unknown_not_gone(env, inproc, monkeypatch):
    dl = inproc

    def fake(rc, out="", err=""):
        return lambda *a, **k: subprocess.CompletedProcess(a[0], rc, out, err)

    monkeypatch.setattr(dl.subprocess, "run", fake(2, "", "ps: Operation not permitted"))
    for call in (lambda: dl.proc_info(424242), lambda: dl.group_members(424242), lambda: dl.ancestors()):
        with pytest.raises(dl.ProcUnknown):
            call()
    monkeypatch.setattr(dl.subprocess, "run", fake(1, "", ""))   # `ps -p PID` for a pid that does not exist
    assert dl.proc_info(424242) is None
    monkeypatch.setattr(dl.subprocess, "run", fake(1, "", "ps: illegal option"))
    with pytest.raises(dl.ProcUnknown):
        dl.proc_info(424242)


def test_run_that_dies_before_the_release_never_runs_the_command(env):
    mark = env.tmp / "must-not-exist"
    r = env.run("run", "--budget", "30", "--name", "handshake", "--owner", "o", "--", "sh", "-c", f"touch {mark}; sleep 30",
                now=None, DEADLINE_TEST_ABORT_BEFORE_GO="1")
    assert r.returncode == 9
    time.sleep(1.5)   # the waiting child sees EOF on the pipe and exits 111
    assert not mark.exists()
    ps = subprocess.run(["ps", "-A", "-o", "command="], capture_output=True, text=True).stdout
    assert str(mark) not in ps, "the held child must be gone, not left waiting"


def test_recovery_io_runs_off_the_enforcement_pass(env):
    Path(env.base["DL_RELAY_SLEEP"]).write_text("3")
    assert start(env, "slowio", "--budget", "5", "--on-expire", "relay").returncode == 0
    t = time.monotonic()
    r = env.run("sweep", "--no-agents", now=T0 + 10, DEADLINE_INLINE_WORKER="0")
    assert time.monotonic() - t < 2.5, "the sweep must not wait for the 3 s relay"
    assert "expired" in r.stdout
    for _ in range(60):
        time.sleep(0.25)
        if env.record("slowio").get("recovery", {}).get("state") == "done":
            break
    rec = env.record("slowio")
    assert rec["recovery"]["state"] == "done" and rec["notice"]["done"] is True and len(env.calls("RELAY")) == 1


# ---------- PR 223 local Codex review round 4: async agent alerts, no inherited session id, member-anchor reuse, worker bound to reg_id, cancellation ----------

def test_agent_alerts_run_off_the_enforcement_pass(env):
    (env.tmp / "ls.json").write_text(json.dumps([{"id": "aaaaaaaa-0000", "shortId": "aaaaaaa", "name": "idle", "status": "running"}]))
    (env.paseo_dir / "aaaaaaaa-0000.json").write_text(json.dumps({"UpdatedAt": iso(T0 - 7200)}))
    Path(env.base["DL_RELAY_SLEEP"]).write_text("3")
    t = time.monotonic()
    env.run("sweep", "--agents-now", now=T0, DEADLINE_INLINE_WORKER="0")
    assert time.monotonic() - t < 2.5, "the sweep must not wait for the 3 s relay"
    for _ in range(60):
        time.sleep(0.25)
        if env.calls("RELAY"):
            break
    assert len(env.calls("RELAY")) == 1 and len(env.calls("PING")) == 1


def test_relay_never_inherits_the_callers_session_identity(env):
    assert start(env, "ident", "--budget", "5", "--on-expire", "relay").returncode == 0
    env.run("sweep", "--no-agents", now=T0 + 10, PASEO_AGENT_ID="agent-self-uuid", HERDR_PANE_ID="w1:p1", CLAUDE_CODE_SESSION_ID="sess-1")
    log = env.log.read_text()
    assert "PASEOID []" in log and "agent-self-uuid" not in log and "SENDER deadline" in log


def test_a_recycled_member_anchor_does_not_confirm_the_group_gone(env, inproc):
    dl = inproc
    c = subprocess.Popen(["sh", "-c", "sleep 60 & sleep 61 & exit 0"], start_new_session=True)
    env.children.append(c)
    c.wait()
    time.sleep(0.3)
    members = dl.group_members(c.pid)
    assert len(members) == 2
    rec = {"name": "member", "pid": members[0], "pgid": c.pid, "pid_start": "a recycled pid has another start", "pgid_start": None}
    assert dl.target_status(rec) == "unverified", "other members live on: never reused/gone"
    assert dl.settle(rec, 0.2) is False
    # a recycled LEADER pid cannot coexist with its old group, so that stays `reused`
    leader = {"name": "lead", "pid": c.pid + 100000, "pgid": c.pid + 100000, "pid_start": "x", "pgid_start": None}
    assert dl.target_status(dict(leader, pid=os.getpid(), pgid=os.getpid())) == "reused"


def test_worker_result_is_bound_to_its_registration(env, inproc, monkeypatch):
    dl = inproc
    a = {"name": "swap", "owner": "o", "state": "expired", "started": T0, "budget_s": 10, "reg_id": "A", "ended": T0,
         "recovery": {"state": "started", "claimed": False, "ping": "p", "reroute": None}}
    b = {"name": "swap", "owner": "o", "state": "running", "started": T0, "budget_s": 10, "reg_id": "B",
         "recovery": {"state": "started", "claimed": False, "ping": "p2", "reroute": None},
         "notice": {"text": "t", "attempts": 0, "done": False, "want": True}}
    dl.save(a)
    monkeypatch.setattr(dl, "hermes_ping", lambda msg: (dl.save(b), "ping")[1])   # the name is re-registered during the slow call
    dl.work(dl.load("swap"), held=False)
    cur = env.record("swap")
    assert cur["reg_id"] == "B" and cur["recovery"]["state"] == "started" and cur["recovery"]["claimed"] is False
    assert cur["notice"]["done"] is False and cur["notice"]["want"] is True


def test_interrupting_run_starts_the_grace_and_ends_in_sigkill(env):
    p = subprocess.Popen([sys.executable, str(SCRIPT), "run", "--budget", "1000", "--grace", "1", "--name", "cancelme", "--owner", "o",
                          "--on-expire", "relay", "--", "sh", "-c", "trap '' TERM; sleep 60"],
                         env={**os.environ, **env.base, "DEADLINE_RUN_POLL": "0.1"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            time.sleep(0.25)
            if (env.state / "cancelme.json").exists() and env.record("cancelme").get("state") == "running" and env.record("cancelme").get("pgid"):
                break
        time.sleep(0.5)
        pgid = env.record("cancelme")["pgid"]
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=20)
        rec = env.record("cancelme")
        assert p.returncode == 143 and rec["state"] == "expired" and rec["cancelled"] and rec["hard_at"], rec
        assert not env.group_alive(pgid), "the TERM-ignoring command must get its SIGKILL after the grace"
        assert env.calls("RELAY") == [] and env.calls("PING") == [], "a cancellation by the caller notifies nobody"
    finally:
        p.kill()
        p.wait()


# ---------- PR 223 local Codex review round 5: cancel after a notify-only expiry, absolute reroute paths, agent scan off the pass ----------

def test_interrupting_run_after_a_notify_only_expiry_still_stops_the_command(env):
    p = subprocess.Popen([sys.executable, str(SCRIPT), "run", "--budget", "1", "--grace", "1", "--name", "notifycancel", "--owner", "o",
                          "--on-expire", "notify", "--", "sh", "-c", "trap '' TERM; sleep 60"],
                         env={**os.environ, **env.base, "DEADLINE_RUN_POLL": "0.1"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(80):
            time.sleep(0.25)
            if (env.state / "notifycancel.json").exists() and env.record("notifycancel").get("state") == "expired":
                break
        rec = env.record("notifycancel")
        assert rec["state"] == "expired" and env.group_alive(rec["pgid"]), "announce-only: the command keeps running"
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=20)
        assert p.returncode == 143 and not env.group_alive(rec["pgid"]), "the interrupt must end the TERM-ignoring command"
    finally:
        p.kill()
        p.wait()


def test_reroute_is_refused_by_the_parser(env, inproc):
    import argparse
    for v in ("reroute:jobs/task.json", "reroute:~/x.json", "reroute"):
        with pytest.raises(argparse.ArgumentTypeError, match="relay"):
            inproc.check_action(v)


def test_agent_scan_runs_off_the_enforcement_pass(env):
    (env.tmp / "ls.json").write_text(json.dumps([{"id": "aaaaaaaa-0000", "shortId": "aaaaaaa", "name": "idle", "status": "running"}]))
    (env.paseo_dir / "aaaaaaaa-0000.json").write_text(json.dumps({"UpdatedAt": iso(T0 - 7200)}))
    t = time.monotonic()
    r = env.run("sweep", "--agents-now", now=T0, DEADLINE_INLINE_WORKER="0", FAKE_PASEO_SLEEP="3")
    assert time.monotonic() - t < 2.5, "paseo ls/inspect (3 s each here) must not run inside the sweep"
    assert r.returncode == 0
    for _ in range(80):
        time.sleep(0.25)
        if env.calls("RELAY"):
            break
    assert len(env.calls("RELAY")) == 1
    n = len(env.calls("PASEO"))
    r = env.run("sweep", now=T0 + 60, DEADLINE_INLINE_WORKER="0")   # throttled: stamped at dispatch, no new scan inside 5 min
    time.sleep(1)
    assert len(env.calls("PASEO")) == n


# ---------- PR 223 local Codex review round 6: cancel survivors, cancel while stopping, pending notices vs name reuse, quarantine under lock ----------

def test_cancel_after_notify_only_expiry_kills_a_grandchild_that_outlives_the_leader(env):
    p = subprocess.Popen([sys.executable, str(SCRIPT), "run", "--budget", "1", "--grace", "1", "--name", "orphancancel", "--owner", "o",
                          "--on-expire", "notify", "--", "sh", "-c", "(trap '' TERM; sleep 60) & wait"],
                         env={**os.environ, **env.base, "DEADLINE_RUN_POLL": "0.1"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(80):
            time.sleep(0.25)
            if (env.state / "orphancancel.json").exists() and env.record("orphancancel").get("state") == "expired":
                break
        pgid = env.record("orphancancel")["pgid"]
        assert env.group_alive(pgid)
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=25)
        assert p.returncode == 143 and not env.group_alive(pgid), "no survivor of the group may outlive the cancelled run"
    finally:
        p.kill()
        p.wait()


def test_cancel_during_an_expiry_stop_is_recorded_and_suppresses_recovery(env):
    p = subprocess.Popen([sys.executable, str(SCRIPT), "run", "--budget", "1", "--grace", "2", "--name", "cancelstop", "--owner", "o",
                          "--on-expire", "relay", "--", "sh", "-c", "trap '' TERM; sleep 60"],
                         env={**os.environ, **env.base, "DEADLINE_RUN_POLL": "0.1"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(80):
            time.sleep(0.2)
            if (env.state / "cancelstop.json").exists() and env.record("cancelstop").get("state") == "stopping":
                break
        assert env.record("cancelstop")["state"] == "stopping"
        soft = env.record("cancelstop")["soft_at"]
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=25)
        rec = env.record("cancelstop")
        assert rec["cancelled"] and rec["soft_at"] == soft, "the grace clock is not restarted"
        assert env.calls("RELAY") == [] and env.calls("PING") == [], "a cancelled run triggers no recovery"
    finally:
        p.kill()
        p.wait()


def test_a_pending_owner_notice_blocks_reuse_of_the_name_until_settled(env):
    Path(env.base["DL_RELAY_FAIL"]).write_text("1")
    assert start(env, "pend", "--budget", "5", "--on-expire", "relay").returncode == 0
    env.run("sweep", "--no-agents", now=T0 + 10)
    assert env.record("pend")["state"] == "expired" and env.record("pend")["notice"]["done"] is False
    r = start(env, "pend", "--budget", "50", "--on-expire", "notify", now=T0 + 11)
    assert r.returncode == 2 and "settle" in r.stderr and env.record("pend")["state"] == "expired"
    Path(env.base["DL_RELAY_FAIL"]).unlink()
    env.run("sweep", "--no-agents", now=T0 + 100)
    assert env.record("pend")["notice"]["done"] is True
    assert start(env, "pend", "--budget", "50", "--on-expire", "notify", now=T0 + 101).returncode == 0
    # work untouched for 30 min never pins a name (a crashed worker)
    Path(env.base["DL_RELAY_FAIL"]).write_text("1")
    assert start(env, "pend2", "--budget", "5", "--on-expire", "relay").returncode == 0
    env.run("sweep", "--no-agents", now=T0 + 10)
    assert start(env, "pend2", "--budget", "50", "--on-expire", "notify", now=T0 + 10 + 1900).returncode == 0


def test_quarantine_rechecks_under_the_lock(env, inproc):
    dl = inproc
    env.state.mkdir(parents=True, exist_ok=True)
    good = {"name": "raced", "owner": "o", "state": "running", "started": T0, "budget_s": 100, "on_expire": "notify", "reg_id": "x"}
    dl.save(good)   # registered validly after the scan saw it corrupt
    assert dl.quarantine("raced").startswith("ok (") and env.record("raced")["reg_id"] == "x"
    assert not (env.state / "raced.json.corrupt").exists()
    (env.state / "broken.json").write_text("{nope")
    assert "quarantined" in dl.quarantine("broken") and (env.state / "broken.json.corrupt").exists()
    held = dl.Locked("busy1")
    assert held.__enter__()
    (env.state / "busy1.json").write_text("{nope")
    assert dl.quarantine("busy1").startswith("busy") and (env.state / "busy1.json").exists()
    held.__exit__()


# ---------- PR 223 local Codex review round 7: zombie leaders keep their start time, heartbeat expiry blocks extend/beat ----------

def test_a_recycled_pid_that_is_a_zombie_is_still_reused(env, inproc):
    dl = inproc
    z = subprocess.Popen(["sh", "-c", "sleep 60 & exit 0"], start_new_session=True)   # leader exits unreaped (zombie) leaving a live child
    env.children.append(z)
    time.sleep(0.5)
    info = dl.proc_info(z.pid)
    assert info and info[1] == "Z", info
    leader = {"name": "zl", "pid": z.pid, "pgid": z.pid, "pid_start": "the original process", "pgid_start": "the original process"}
    assert dl.target_status(leader) == "reused", "a mismatched start time on a zombie leader must not authorise killpg"
    assert dl.signal_target(leader, signal.SIGKILL)[0] == "failed" and env.group_alive(z.pid)
    member = {"name": "zm", "pid": None, "pgid": z.pid, "pid_start": None, "pgid_start": "the original process"}
    assert dl.target_status(member) == "reused"
    # the genuine zombie (same start time) is simply not alive
    same = {"name": "zs", "pid": z.pid, "pgid": None, "pid_start": info[0], "pgid_start": None}
    assert dl.target_status(same) == "gone"


def test_extend_and_beat_are_refused_after_the_heartbeat_timeout(env):
    assert start(env, "hbx", "--budget", "3600", "--heartbeat", "60", "--on-expire", "notify").returncode == 0
    r = env.run("extend", "hbx", "--by", "10", "--reason", "late", now=T0 + 90)
    assert r.returncode == 2 and env.record("hbx")["extended_s"] == 0 and env.record("hbx")["last_beat"] == T0
    r = env.run("beat", "hbx", now=T0 + 90)
    assert r.returncode == 2 and env.record("hbx")["last_beat"] == T0
    assert env.run("beat", "hbx", now=T0 + 50).returncode == 0
    assert env.run("extend", "hbx", "--by", "10", "--reason", "ok", now=T0 + 60).returncode == 0


# ---------- PR 223 local Codex review round 8: run with surviving group members, target vanishing during registration ----------

def test_run_enforces_the_budget_on_group_members_that_outlive_the_leader(env):
    r = env.run("run", "--budget", "1", "--grace", "1", "--name", "bgkid", "--owner", "o", "--on-expire", "relay", "--",
                "sh", "-c", "(trap '' TERM; sleep 60) & exit 0", now=None, DEADLINE_RUN_POLL="0.1")
    assert r.returncode == 124, (r.returncode, r.stderr)
    rec = env.record("bgkid")
    assert rec["state"] == "expired" and not env.group_alive(rec["pgid"])


def test_run_whose_group_members_finish_by_themselves_is_done_with_the_leaders_rc(env):
    r = env.run("run", "--budget", "30", "--name", "shortkid", "--owner", "o", "--", "sh", "-c", "(sleep 0.5) & exit 4", now=None, DEADLINE_RUN_POLL="0.1")
    assert r.returncode == 4 and env.record("shortkid")["state"] == "done" and env.record("shortkid")["rc"] == 4


def test_a_target_vanishing_between_the_two_start_time_reads_is_refused_not_a_crash(env, inproc, monkeypatch):
    dl = inproc
    calls = {"n": 0}
    real = dl.proc_info

    def flaky(pid):
        if pid == 424242:
            calls["n"] += 1
            return ("start", "S") if calls["n"] == 1 else None
        return real(pid)

    monkeypatch.setattr(dl, "proc_info", flaky)
    monkeypatch.setattr(dl, "ancestors", lambda: set())
    monkeypatch.setattr(dl.os, "getpgid", lambda p: p)
    ns = type("A", (), dict(name="v", owner="o", pid=424242, pgid=None, budget=10.0, heartbeat=None, grace=5.0, on_expire="notify",
                            checkpoint=None, max_extend=None))()
    rec, err = dl.make_record(ns)
    assert rec is None and "vanished or changed" in err


# ---------- PR 223 local Codex review round 9: leaderless group needs a verified member, cancel after persistence retires the registration ----------

def test_a_group_whose_leader_is_gone_needs_a_verified_member_before_it_is_signalled(env, inproc):
    dl = inproc
    c = subprocess.Popen(["sh", "-c", "sleep 60 & sleep 61 & exit 0"], start_new_session=True)
    env.children.append(c)
    c.wait()   # leader gone and reaped, two members live on
    time.sleep(0.3)
    members = dl.group_members(c.pid)
    assert len(members) == 2 and dl.proc_info(c.pid) is None
    rec = {"name": "lg", "owner": "o", "pid": None, "pgid": c.pid, "pid_start": None, "pgid_start": "the original leader", "kind": "start"}
    assert dl.target_status(rec) == "unverified", "survivors could be a recycled group id: never signalled"
    assert dl.signal_target(rec, signal.SIGKILL)[0] == "failed" and env.group_alive(c.pid)
    info = dl.proc_info(members[0])
    rec["anchor"] = {"pid": members[0], "start": info[0]}   # a member seen alive while the leader was still verified
    assert dl.target_status(rec) == "alive"
    rec["anchor"] = {"pid": members[0], "start": "not its start"}
    assert dl.target_status(rec) == "unverified"


def test_refresh_anchor_remembers_a_non_leader_member(env, inproc):
    dl = inproc
    c = env.child("sleep 60 & sleep 61 & wait")
    time.sleep(0.4)
    rec = {"name": "ra", "pgid": c.pid}
    assert dl.refresh_anchor(rec) is True and rec["anchor"]["pid"] != c.pid and rec["anchor"]["start"]
    assert dl.refresh_anchor(rec) is False


def test_cancel_after_the_record_was_saved_retires_the_registration(env):
    mark = env.tmp / "must-not-run"
    r = env.run("run", "--budget", "30", "--name", "cancelsaved", "--owner", "o", "--", "sh", "-c", f"touch {mark}; sleep 30",
                now=None, DEADLINE_TEST_CANCEL_AFTER_SAVE="1")
    assert r.returncode == 130 and not mark.exists()
    assert not (env.state / "cancelsaved.json").exists(), "no live record for a command that never ran"
    assert env.run("sweep", "--no-agents", now=T0).stdout == "" and env.calls("RELAY") == []
    assert start(env, "cancelsaved", "--budget", "10", "--on-expire", "notify").returncode == 0


def test_linux_identity_token_carries_the_boot_id(env, inproc, monkeypatch):
    dl = inproc
    if not Path("/proc/self/stat").exists():
        pytest.skip("no /proc (macOS): lstart is an absolute time")
    a = dl.proc_info(os.getpid())
    assert a[0].count(":") >= 1 and a[0].startswith(dl.boot_id() + ":")
    monkeypatch.setattr(dl, "boot_id", lambda: "another-boot")
    assert dl.proc_info(os.getpid())[0] != a[0], "the same pid and start tick after a reboot must not match"


# ---------- PR 223 local Codex review round 11: kill retries continue past a notice retry, install keeps the state dir ----------

def test_a_notice_retry_does_not_skip_the_sigkill_retry_of_a_kill_failed_record(env, inproc, monkeypatch):
    dl = inproc
    rec = {"name": "kf", "owner": "o", "pid": 4242, "pgid": None, "pid_start": "x", "started": T0 - 100, "last_beat": T0 - 100, "budget_s": 10,
           "grace_s": 5, "on_expire": "relay", "state": "kill-failed", "kill_failed": True,
           "notice": {"text": "t", "attempts": 1, "done": False, "last": T0 - 1000}}
    dl.save(rec)
    sent = []
    monkeypatch.setattr(dl, "target_status", lambda r: "alive")
    monkeypatch.setattr(dl, "signal_target", lambda r, s: (sent.append(s), ("sent", "ok"))[1])
    monkeypatch.setattr(dl, "settle", lambda r, secs: True)
    out = dl.step(rec)
    assert sent == [signal.SIGKILL] and rec["state"] == "expired" and "killed on retry" in out
    assert rec["notice"]["attempts"] == 2, "the notice retry was still queued and ran (inline worker)"
    # a terminal record only retries its notice
    done = {"name": "tr", "owner": "o", "state": "expired", "started": T0, "budget_s": 1, "ended": T0,
            "notice": {"text": "t", "attempts": 1, "done": False, "last": T0 - 1000}}
    dl.save(done)
    assert "owner notice retry" in dl.step(done)


def test_install_renders_the_configured_state_dir_into_env_and_log_paths(env, tmp_path):
    ade = tmp_path / "ade"
    (ade / "bin").mkdir(parents=True)
    (ade / "config/launchd").mkdir(parents=True)
    shutil.copy(SCRIPT, ade / "bin/deadline")
    shutil.copy(ROOT / "config/launchd/com.djbclark.deadline-sweep.plist", ade / "config/launchd/")
    r = env.run("install", "--backend", "launchd", "--ade", str(ade), "--dry-run")
    p = plist_of(r.stdout)
    sd = str(env.state.resolve())
    assert p["EnvironmentVariables"]["DEADLINE_STATE_DIR"] == sd
    assert p["StandardOutPath"] == p["StandardErrorPath"] == f"{sd}/sweep.log"
    assert not _PLACEHOLDER_LEFT.search(r.stdout), r.stdout


# ---------- PR 223 local Codex review round 12: anchor captured at registration, exhausted notice retries escalate once ----------

def test_start_captures_a_member_anchor_so_a_reaped_leader_does_not_make_it_lost(env):
    c = subprocess.Popen(["sh", "-c", "sleep 60 & sleep 61 & wait"], start_new_session=True)
    env.children.append(c)
    time.sleep(0.4)
    assert start(env, "anch", "--budget", "10", "--pid", str(c.pid), "--on-expire", "relay").returncode == 0
    rec = env.record("anch")
    assert rec["anchor"]["pid"] != c.pid and rec["anchor"]["start"], "a member is anchored at registration"
    os.kill(c.pid, signal.SIGKILL)   # the leader dies and is reaped before the first sweep; its two sleeps live on
    c.wait()
    time.sleep(0.3)
    r = env.run("sweep", "--no-agents", now=T0 + 50)
    assert "lost" not in r.stdout and env.record("anch")["state"] in ("stopping", "expired"), r.stdout
    time.sleep(1)
    env.run("sweep", "--no-agents", now=T0 + 200)
    assert not env.group_alive(c.pid), "the surviving members are enforced"


def test_exhausted_owner_notice_retries_escalate_to_the_operator_once(env):
    Path(env.base["DL_RELAY_FAIL"]).write_text("1")
    assert start(env, "unreach", "--budget", "5", "--on-expire", "relay").returncode == 0
    for i in range(20):
        env.run("sweep", "--no-agents", now=T0 + 10 + i * 1000)
    pings = [p for p in env.calls("PING") if "NOT reached" in p]
    assert len(pings) == 1 and "unreach" in pings[0]
    assert env.record("unreach")["notice"]["escalated"] is True


# ---------- PR 223 local Codex review round 13: case-insensitive names, deleted records are not advanced from the sweep snapshot ----------

def test_names_differing_only_in_case_are_one_name(env):
    assert start(env, "Job", "--budget", "10", "--on-expire", "notify").returncode == 0
    r = start(env, "job", "--budget", "10", "--on-expire", "notify")
    assert r.returncode == 2 and "case" in r.stderr
    assert env.run("run", "--budget", "5", "--name", "AgentS", "--", "true", now=None).returncode == 2


def test_sweep_skips_a_record_deleted_after_its_snapshot(env, inproc, monkeypatch):
    dl = inproc
    ghost = {"name": "ghost2", "owner": "o", "state": "running", "started": T0, "budget_s": 1000, "on_expire": "notify",
             "pid": 4242, "pgid": None, "pid_start": "x", "kind": "run", "registrar_pid": 1, "registrar_start": "y", "reg_id": "r"}
    monkeypatch.setattr(dl, "all_records", lambda: [("ghost2", ghost)])   # snapshot taken, then the run deleted the file
    res = dl.sweep_once(False, False, False)
    assert res == [{"name": "ghost2", "action": "ok (gone since the scan)"}]
    assert not (env.state / "ghost2.json").exists(), "no record may be recreated as lost"
    assert env.calls("RELAY") == []


# ---------- PR 223 local Codex review round 14: a failed automatic reroute is reported, once-only dispatch preserved ----------

def test_a_record_registered_with_reroute_before_the_retirement_stops_and_tells_without_a_dispatch(env):
    """A record written before 2026-11-07 still carries reroute:RECORD: it is stopped, nothing is dispatched, and the owner and the
    operator are told no replacement exists (the old failed-reroute path)."""
    assert start(env, "rrold", "--budget", "5", "--on-expire", "relay").returncode == 0
    path = env.state / "rrold.json"
    rec = json.loads(path.read_text())
    rec["on_expire"] = "reroute:/x/jobs/rec.json"       # as an older registration wrote it
    path.write_text(json.dumps(rec))
    env.run("sweep", "--no-agents", now=T0 + 10)
    env.run("sweep", "--no-agents", now=T0 + 20)
    assert env.calls("DISPATCH") == []
    log = env.log.read_text()
    assert "reroute FAILED" in log and "retired" in log


# ---------- --holder: an abandoned record is retired silently, an overdue one still announces ----------

def test_holder_alive_still_expires_and_notifies_like_any_notify_record(env):
    h = env.child("sleep 60")
    assert start(env, "held", "--budget", "10", "--on-expire", "notify", "--holder", str(h.pid)).returncode == 0
    rec = env.record("held")
    assert rec["holder_pid"] == h.pid and rec["holder_start"] and not rec.get("pid")
    assert env.run("sweep", "--no-agents", now=T0 + 5).stdout == ""
    r = env.run("sweep", "--no-agents", now=T0 + 11)
    assert "expired" in r.stdout and "abandoned" not in r.stdout
    assert env.record("held")["state"] == "expired"
    assert env.calls("RELAY") and env.calls("PING")
    assert h.poll() is None, "a holder is never signalled"


def test_holder_gone_retires_the_record_silently_no_relay_no_ping_no_recovery(env):
    h = env.child("sleep 60")
    assert start(env, "orphan", "--budget", "10", "--on-expire", "notify", "--holder", str(h.pid)).returncode == 0
    os.killpg(h.pid, signal.SIGKILL)
    h.wait()
    r = env.run("sweep", "--no-agents", now=T0 + 11)   # overdue AND abandoned: abandoned wins
    assert f"orphan: abandoned (holder {h.pid} gone)" in r.stdout
    rec = env.record("orphan")
    assert rec["state"] == "abandoned" and not rec.get("recovery") and not rec.get("notice")
    assert not env.log.exists() or env.log.read_text() == ""
    assert env.run("sweep", "--no-agents", now=T0 + 80).stdout == "", "logged once, not every minute"
    assert env.run("done", "orphan").returncode == 0 and env.record("orphan")["state"] == "abandoned"
    assert start(env, "orphan", "--budget", "10", "--on-expire", "notify").returncode == 0, "the name is free again"


def test_holder_gone_before_the_budget_runs_out_is_abandoned_not_waited_for(env):
    h = env.child("sleep 60")
    assert start(env, "early", "--budget", "1000", "--on-expire", "relay", "--holder", str(h.pid)).returncode == 0
    os.killpg(h.pid, signal.SIGKILL)
    h.wait()
    dry = env.run("sweep", "--dry-run", "--no-agents", now=T0 + 2)
    assert "would retire: abandoned" in dry.stdout and env.record("early")["state"] == "running"
    assert "abandoned" in env.run("sweep", "--no-agents", now=T0 + 2).stdout
    assert not env.log.exists() or env.log.read_text() == ""


def test_holder_pid_reused_by_another_process_counts_as_gone(env):
    h = env.child("sleep 60")
    assert start(env, "reused", "--budget", "10", "--on-expire", "notify", "--holder", str(h.pid)).returncode == 0
    rec = env.record("reused")
    rec["holder_start"] = "Thu Jan  1 00:00:00 1970"   # the live pid now has another start time: a different process
    (env.state / "reused.json").write_text(json.dumps(rec))
    r = env.run("sweep", "--no-agents", now=T0 + 11)
    assert "abandoned (holder" in r.stdout and "pid reused" in r.stdout
    assert env.record("reused")["state"] == "abandoned" and h.poll() is None and not env.calls("RELAY")


def test_record_without_holder_is_unchanged_an_announce_only_wait_still_announces(env):
    assert start(env, "plainwait", "--budget", "10", "--on-expire", "notify").returncode == 0
    assert "holder_pid" not in env.record("plainwait")
    assert "expired" in env.run("sweep", "--no-agents", now=T0 + 11).stdout
    assert env.record("plainwait")["state"] == "expired" and env.calls("RELAY") and env.calls("PING")


def test_holder_may_be_the_callers_ancestor_but_must_run_and_needs_an_announce_only_action(env):
    # the holder is never signalled, so the own-ancestor refusal does not apply: a caller's parent (this test) is a legal holder
    assert start(env, "anc", "--budget", "10", "--on-expire", "notify", "--holder", str(os.getpid())).returncode == 0
    dead = env.child("true")
    dead.wait()
    r = start(env, "deadhold", "--budget", "10", "--on-expire", "notify", "--holder", str(dead.pid))
    assert r.returncode == 2 and "holder" in r.stderr and not (env.state / "deadhold.json").exists()
    for action in ("kill", "notify", "relay"):
        extra = ["--pid", str(env.child("sleep 60").pid)] if action in ("kill", "notify", "relay") else []   # a record that can signal never takes a holder
        r = start(env, "badact", "--budget", "10", "--on-expire", action, "--holder", str(os.getpid()), *extra)
        assert r.returncode == 2 and "--holder" in r.stderr, action


def _guarded_deadline(env, monkeypatch, inspect_archived):
    for k, v in env.base.items():
        if k != "DEADLINE_RELAY":
            monkeypatch.setenv(k, v)
    monkeypatch.delenv("DEADLINE_RELAY", raising=False)
    monkeypatch.setenv("DEADLINE_PASEO", str(env.tmp / "paseo"))
    monkeypatch.setenv("DL_LOG", str(env.log))
    _write_native_paseo(env)
    dl = load_module()
    import ade_send_guard
    monkeypatch.setattr(ade_send_guard, "guard", lambda owner, paseo="paseo", **kw: inspect_archived(ade_send_guard, owner))
    return dl


def test_a_replaced_owner_is_told_through_its_successor(env, monkeypatch):
    dl = _guarded_deadline(env, monkeypatch, lambda g, o: g.Decision(g.REDIRECT, "successor-1", "replaced"))
    rc, msg = dl.relay_rc("owner-old", "budget blown")
    assert rc == 0, msg
    log = env.log.read_text()
    assert "PASEO send successor-1 --prompt-file" in log and "owner-old" not in log.replace("agent inspect owner-old", "")


def test_a_refused_owner_gets_nothing(env, monkeypatch):
    dl = _guarded_deadline(env, monkeypatch, lambda g, o: g.Decision(g.REFUSE, o, "archived and nothing replaced it", final=True))
    _write_native_paseo(env, archived=True)   # the fresh lookup proves it: terminal
    rc, msg = dl.relay_rc("owner-gone", "budget blown")
    assert rc == dl.REFUSED and "archived and nothing replaced it" in msg
    assert "PASEO send" not in (env.log.read_text() if env.log.exists() else "")


def test_a_transient_guard_refusal_is_retried_not_terminal(env, monkeypatch):
    """The guard also refuses fail-closed on transient conditions; a live owner must keep the normal retry schedule."""
    for why in ("lead repo (L1) is transferring; retry once handoff commits",
                "fleet lead authority unavailable (coord.sock timeout); refusing send fail-closed",
                "enrolled authority unavailable; no local fallback"):
        dl = _guarded_deadline(env, monkeypatch, lambda g, o, why=why: g.Decision(g.REFUSE, o, why))
        rc, msg = dl.relay_rc("owner-live", "budget blown")   # the fake paseo says: not archived
        assert rc == 2 and why in msg, (rc, msg)
    _write_native_paseo(env, inspect_error="paseo agent inspect timeout after 30s")
    assert dl.relay_rc("owner-live", "x")[0] == 2, "an unreadable lookup proves nothing"
    assert "PASEO send" not in (env.log.read_text() if env.log.exists() else "")


def test_an_owner_archived_while_its_handoff_is_in_progress_keeps_retrying(env, monkeypatch):
    """A lead mid-handoff can be archived while the guard still says transferring: only the guard's own final refusal (archived,
    nothing replaced it) or a nonexistent owner settles the notice; a transfer or pending successor is retried."""
    _write_native_paseo(env, archived=True)
    for why in ("lead repo (L1) is transferring; retry once handoff commits",
                "successor pending: the handoff has not committed"):
        dl = _guarded_deadline(env, monkeypatch, lambda g, o, why=why: g.Decision(g.REFUSE, o, why))
        _write_native_paseo(env, archived=True)
        rc, msg = dl.relay_rc("owner-moving", "budget blown")
        assert rc == 2 and why in msg, (rc, msg)
    dl = _guarded_deadline(env, monkeypatch, lambda g, o: g.Decision(g.REFUSE, o, "archived, no handoff", final=True))
    _write_native_paseo(env, archived=True)
    assert dl.relay_rc("owner-moving", "x")[0] == dl.REFUSED
    dl = _guarded_deadline(env, monkeypatch, lambda g, o: g.Decision(g.REFUSE, o, "transferring"))
    _write_native_paseo(env, inspect_error="Agent not found: owner-moving")
    monkeypatch.setattr(dl, "_deadline_use_daemon", lambda: False)
    assert dl.relay_rc("owner-moving", "x")[0] == dl.REFUSED, "a nonexistent owner is final whatever the guard said"


class _FakePc:
    """Stand-in for ade_paseo_client on the daemon path."""

    class DaemonError(Exception):
        pass

    class AgentNotFoundError(DaemonError, LookupError):
        pass

    def __init__(self, exc, ws_exc=None):
        self._exc = exc
        self._ws_exc = ws_exc   # what the WebSocket `fetch_agent` raises (None: it finds the agent)
        outer = self

        class PaseoClient:
            def __init__(self, timeout=None):
                pass

            def inspect_agent(self, agent_id, cli_shape=False):
                raise outer._exc(agent_id)

            def _ws(self):
                return outer._ws_cm()

        self.PaseoClient = PaseoClient

    def _ws_cm(self):
        outer = self

        class _Ws:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def fetch_agent(self, agent_id, timeout=None):
                if outer._ws_exc is not None:
                    raise outer._ws_exc(agent_id)
                return {"id": agent_id}

        return _Ws()


def test_not_found_is_decided_by_the_lookup_not_by_loose_text(env, inproc, monkeypatch):
    dl = inproc
    monkeypatch.setattr(dl, "_deadline_use_daemon", lambda: True)
    pc = _FakePc(lambda aid: _FakePc.AgentNotFoundError(f"agent {aid} not found"))
    monkeypatch.setattr(dl, "_deadline_paseo_client", lambda: pc)
    assert dl._inspect_owner("owner-x")[3] is True, "the daemon proved this very agent does not exist"
    # the default MCP transport: its not-found has no id, so the daemon's own WS lookup confirms it
    pc1 = _FakePc(lambda aid: _FakePc.AgentNotFoundError("get_agent_status: not found"),
                  lambda aid: _FakePc.AgentNotFoundError(f"agent {aid} not found"))
    monkeypatch.setattr(dl, "_deadline_paseo_client", lambda: pc1)
    assert dl._inspect_owner("owner-x")[3] is True, "confirmed by the daemon naming this agent"
    pc2 = _FakePc(lambda aid: _FakePc.AgentNotFoundError("get_agent_status: not found"))   # a renamed MCP tool: the lookup finds the agent
    monkeypatch.setattr(dl, "_deadline_paseo_client", lambda: pc2)
    assert dl._inspect_owner("owner-x")[3] is False, "the WS lookup found it: only the tool was missing"
    pc2b = _FakePc(lambda aid: _FakePc.AgentNotFoundError("get_agent_status: not found"), lambda aid: _FakePc.DaemonError("no ws"))
    monkeypatch.setattr(dl, "_deadline_paseo_client", lambda: pc2b)
    assert dl._inspect_owner("owner-x")[3] is False, "an unconfirmed id-less not-found proves nothing"
    pc3 = _FakePc(lambda aid: _FakePc.DaemonError("daemon refused"))
    monkeypatch.setattr(dl, "_deadline_paseo_client", lambda: pc3)
    assert dl._inspect_owner("owner-x")[3] is False
    monkeypatch.setattr(dl, "_deadline_use_daemon", lambda: False)   # CLI path
    monkeypatch.setattr(dl, "_paseo_json", lambda *a, **k: (1, None, "sh: exec: paseo: not found"))
    assert dl._inspect_owner("owner-x")[3] is False, "a missing binary is not a missing agent"
    monkeypatch.setattr(dl, "_paseo_json", lambda *a, **k: (1, None, "Agent not found: owner-x"))
    assert dl._inspect_owner("owner-x")[3] is True
    monkeypatch.setattr(dl, "_paseo_json", lambda *a, **k: (1, None, "Agent not found: someone-else"))
    assert dl._inspect_owner("owner-x")[3] is False


def test_ps_pins_tz_utc_and_same_start_handles_legacy_tz(inproc, monkeypatch):
    """Issue #1182: macOS `ps -o lstart=` must pin TZ=UTC so TZ=UTC callers vs local-TZ sweep never false-alert `reused`."""
    dl = inproc
    seen_env = {}

    def fake_run(cmd, **kw):
        seen_env.update(kw.get("env") or {})
        return subprocess.CompletedProcess(cmd, 0, stdout="Tue Dec  1 15:42:15 2026 S\n", stderr="")

    monkeypatch.setattr(dl.subprocess, "run", fake_run)
    orig_exists = dl.Path.exists
    monkeypatch.setattr(dl.Path, "exists", lambda self: False if str(self).startswith("/proc/") else orig_exists(self))

    # Capture real pre-test TZ before ANY TZ mutation and always restore + tzset() in finally so
    # glibc's process-wide timezone never leaks into later tests in the same pytest process.
    orig_tz = os.environ.get("TZ")
    try:
        os.environ["TZ"] = "America/Los_Angeles"
        info = dl.proc_info(49441)
        assert seen_env.get("TZ") == "UTC" and seen_env.get("LC_ALL") == "C"
        assert info == ("UTC:Tue Dec 1 15:42:15 2026", "S")

        # Exact new UTC-prefixed match
        assert dl.same_start("UTC:Tue Dec 1 15:42:15 2026", "UTC:Tue Dec 1 15:42:15 2026") is True
        # Legacy unprefixed UTC record (written by a TZ=UTC worker before upgrade)
        from datetime import datetime, timezone
        started_epoch = datetime(2026, 12, 1, 15, 42, 16, tzinfo=timezone.utc).timestamp()
        assert dl.same_start("UTC:Tue Dec 1 15:42:15 2026", "Tue Dec 1 15:42:15 2026", not_after=started_epoch) is True
        # Legacy unprefixed host-local record tested explicitly under off-UTC TZ so UTC CI runners exercise local conversion
        os.environ["TZ"] = "America/New_York"
        if hasattr(time, "tzset"):
            time.tzset()
        dt_local = datetime(2026, 12, 1, 15, 42, 15, tzinfo=timezone.utc).astimezone()
        assert dl._format_lstart(dt_local) == "Tue Dec 1 10:42:15 2026"
        assert dl.same_start("UTC:Tue Dec 1 15:42:15 2026", "Tue Dec 1 10:42:15 2026", not_after=started_epoch) is True
        # L1 hardening: PID reused +5h later (after started_epoch) MUST NOT match legacy unprefixed token
        assert dl.same_start("UTC:Tue Dec 1 20:42:15 2026", "Tue Dec 1 15:42:15 2026", not_after=started_epoch) is False
    finally:
        if orig_tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = orig_tz
        if hasattr(time, "tzset"):
            time.tzset()
    # Unbounded legacy unprefixed token (not_after=None, e.g. legacy anchor without seen_at) fails closed
    assert dl.same_start("UTC:Tue Dec 1 15:42:15 2026", "Tue Dec 1 15:42:15 2026") is False
    # Genuine PID reuse (different instant) MUST NOT match
    assert dl.same_start("UTC:Tue Dec 1 15:42:15 2026", "UTC:Tue Dec 1 15:42:16 2026") is False
    assert dl.same_start("UTC:Tue Dec 1 15:42:15 2026", "Tue Dec 1 15:42:16 2026", not_after=started_epoch) is False
    assert dl.same_start("UTC:Tue Dec 1 15:42:15 2026", None) is False

    # End-to-end target_status / registrar_alive / holder_gone stay alive on cross-TZ legacy record
    rec = {
        "name": "admit-wait-49388", "kind": "run", "pid": 49441, "pgid": None,
        "started": started_epoch,
        "pid_start": "Tue Dec 1 15:42:15 2026",
        "registrar_pid": 49407, "registrar_start": "Tue Dec 1 15:42:15 2026",
        "holder_pid": 48818, "holder_start": "Tue Dec 1 15:42:15 2026",
    }
    assert dl.target_status(rec) == "alive"
    assert dl.registrar_alive(rec) is True
    assert dl.holder_gone(rec) is None


def test_stateless_run_retires_abandoned_when_gone_but_keeps_expiry_and_unverified(env, inproc):
    dl = inproc
    # 1. `starting` reservation left behind by a killed stateless run retires as `abandoned`
    st_rec = {"name": "sl-start", "owner": "owner-1", "state": "starting", "started": T0, "budget_s": 60,
              "reg_id": "reg1", "kind": "run", "stateless": True}
    dl.save(st_rec)
    assert "starting: reservation abandoned" in env.run("sweep", "--no-agents", now=T0 + 61).stdout
    assert env.record("sl-start")["state"] == "abandoned"
    assert env.calls("RELAY") == [] and env.calls("PING") == []

    # 2. Alive `run --stateless` over budget still enforces kill -> expired
    run_env = {**env.base, "DEADLINE_RUN_POLL": "0.05", "DEADLINE_SETTLE_S": "0.2"}
    exp_p = subprocess.Popen(
        [sys.executable, str(SCRIPT), "run", "--stateless", "--budget", "1.5", "--grace", "0.3",
         "--name", "sl-exp", "--owner", "owner-1", "--", "sleep", "60"],
        env=run_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
    )
    try:
        out, err = exp_p.communicate(timeout=30)
        assert exp_p.returncode == 124, (out, err)
        assert env.record("sl-exp")["state"] == "expired"
    finally:
        if exp_p.poll() is None:
            os.killpg(exp_p.pid, signal.SIGKILL)
            exp_p.wait()

    # 3. Killed `run --stateless` (both child and registrar gone before `done`) retires silently as `abandoned` once
    run_p = subprocess.Popen(
        [sys.executable, str(SCRIPT), "run", "--stateless", "--budget", "600",
         "--name", "sl-kill", "--owner", "owner-1", "--", "sleep", "60"],
        env=run_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
    )
    try:
        deadline_t = time.monotonic() + 15
        while time.monotonic() < deadline_t:
            cur = dl.load("sl-kill")
            if cur and cur.get("state") == "running" and cur.get("pgid"):
                break
            time.sleep(0.05)
        else:
            raise AssertionError("sl-kill never became running")
        assert cur.get("stateless") is True
        os.killpg(cur["pgid"], signal.SIGKILL)
        os.killpg(run_p.pid, signal.SIGKILL)
        run_p.wait(timeout=15)
        env.log.unlink(missing_ok=True)
        r = env.run("sweep", "--no-agents", now=cur["started"] + 5)
        assert "sl-kill: abandoned (stateless waiter gone)" in r.stdout
        assert env.record("sl-kill")["state"] == "abandoned"
        assert env.calls("RELAY") == [] and env.calls("PING") == []
        assert env.run("sweep", "--no-agents", now=cur["started"] + 80).stdout == ""
    finally:
        if run_p.poll() is None:
            os.killpg(run_p.pid, signal.SIGKILL)
            run_p.wait()

    # 4. Unverified target with stateless=True still refuses silent abandon and marks `lost`
    unv = {"name": "sl-unv", "owner": "owner-1", "pid": 999999, "pgid": None, "pid_start": None,
           "started": T0, "last_beat": T0, "budget_s": 600, "grace_s": 5, "on_expire": "kill",
           "state": "running", "kind": "run", "stateless": True}
    dl.save(unv)
    assert "lost (unverified)" in env.run("sweep", "--no-agents", now=T0 + 5).stdout
    assert env.record("sl-unv")["state"] == "lost"



# ---------- backlog guard (2026-12-17, vps-hub: the first sweep on a host with a stale backlog flooded owners and Telegram) ----------

HOUR = 3600


def silent(env) -> bool:
    return not env.log.exists() or env.log.read_text() == ""


def test_stale_announce_only_record_is_retired_quietly_no_notice_no_ping(env):
    assert start(env, "bg-run-1-1", "--budget", "10", "--on-expire", "notify").returncode == 0
    dry = env.run("sweep", "--dry-run", "--no-agents", now=T0 + 30 * HOUR)
    assert "would retire: abandoned (stale backlog" in dry.stdout and env.record("bg-run-1-1")["state"] == "running"
    r = env.run("sweep", "--no-agents", now=T0 + 30 * HOUR)
    assert "bg-run-1-1: abandoned (stale backlog: overdue 29h59m, more than 24h00m" in r.stdout
    rec = env.record("bg-run-1-1")
    assert rec["state"] == "abandoned" and "stale backlog" in rec["reason"] and not rec.get("recovery") and not rec.get("notice")
    assert silent(env), "no owner relay and no Hermes ping"
    assert env.run("sweep", "--no-agents", now=T0 + 30 * HOUR + 60).stdout == "", "logged once"


def test_overdue_below_the_cutoff_still_announces_and_the_cutoff_is_configurable(env):
    stamp = env.state / ".sweep-stamp"
    assert start(env, "recent", "--budget", "10", "--on-expire", "notify").returncode == 0
    assert "expired" in env.run("sweep", "--no-agents", now=T0 + 10 + 23 * HOUR).stdout
    assert env.record("recent")["state"] == "expired" and env.calls("RELAY") and env.calls("PING")
    stamp.unlink()   # a host that never swept: a backlog
    assert start(env, "tight", "--budget", "10", "--on-expire", "notify", now=T0 + 100 * HOUR).returncode == 0
    r = env.run("sweep", "--no-agents", now=T0 + 100 * HOUR + 10 + 2 * HOUR, DEADLINE_STALE="1h")
    assert "abandoned (stale backlog" in r.stdout and env.record("tight")["state"] == "abandoned"
    stamp.unlink()
    assert start(env, "off", "--budget", "10", "--on-expire", "notify", now=T0 + 200 * HOUR).returncode == 0
    env.run("sweep", "--no-agents", now=T0 + 200 * HOUR + 10 + 90 * HOUR, DEADLINE_STALE="0")
    assert env.record("off")["state"] == "expired", "DEADLINE_STALE=0 turns the cutoff off"


def test_a_deadline_that_passed_while_the_sweeper_was_down_is_news_not_backlog(env):
    """The cutoff counts from what a sweeper could have seen: with a previous pass on record, a deadline that passed after it is
    announced (and a live runaway still killed with its notice), however long the timer was down."""
    assert env.run("sweep", "--no-agents", now=T0).returncode == 0           # the last pass before the outage
    assert start(env, "outage", "--budget", "10", "--on-expire", "notify", now=T0 + 5).returncode == 0
    c = env.child("sleep 60")
    time.sleep(0.2)
    assert start(env, "outage-run", "--budget", "10", "--pid", str(c.pid), "--on-expire", "relay", now=T0 + 5).returncode == 0
    r = env.run("sweep", "--no-agents", now=T0 + 40 * HOUR)                    # 40 h later, the timer is back
    assert "stale backlog" not in r.stdout
    assert env.record("outage")["state"] == "expired" and env.record("outage-run")["state"] == "expired"
    assert len(env.calls("RELAY")) >= 1 and len(env.calls("PING")) >= 1
    c.wait(timeout=5)


def test_heartbeat_overdue_counts_from_the_last_beat(env):
    assert start(env, "hb", "--budget", "100h", "--heartbeat", "10m", "--on-expire", "notify").returncode == 0
    assert env.run("sweep", "--no-agents", now=T0 + 10 * 60 + 5).stdout.startswith("hb: expired")   # 5 s overdue
    assert start(env, "hb2", "--budget", "100h", "--heartbeat", "10m", "--on-expire", "notify").returncode == 0
    r = env.run("sweep", "--no-agents", now=T0 + 26 * HOUR)
    assert "hb2: abandoned (stale backlog" in r.stdout


def test_stale_runaway_is_still_killed_but_nobody_is_told(env):
    """Decision: the cutoff silences notifications only; a verified live process past its budget is still stopped."""
    c = env.child("sleep 60")
    time.sleep(0.2)
    assert start(env, "runaway", "--budget", "10", "--pid", str(c.pid)).returncode == 0
    r = env.run("sweep", "--no-agents", now=T0 + 30 * HOUR)
    assert "stopped (budget exceeded)" in r.stdout and "[notice suppressed: stale backlog]" in r.stdout
    c.wait(timeout=5)
    rec = env.record("runaway")
    assert rec["state"] == "expired" and rec["recovery"]["suppressed"] == "stale backlog" and not rec.get("notice")
    assert silent(env)


def test_stale_kill_that_fails_still_tells_the_owner(env, inproc, monkeypatch):
    dl = inproc
    info = dl.proc_info(1)
    rec = {"name": "stuck-stale", "owner": "owner-1", "pid": 1, "pgid": None, "pid_start": info[0], "pgid_start": None,
           "started": T0 - 30 * HOUR, "last_beat": T0 - 30 * HOUR, "budget_s": 10, "grace_s": 5, "on_expire": "kill", "state": "running"}
    dl.save(rec)
    monkeypatch.setattr(dl, "PASS", dl.Pass(5, None))   # a sweep pass on a host that never swept: the record is backlog
    assert dl.is_stale(rec, dl.now())
    assert "KILL FAILED" in dl.step(rec) and len(env.calls("RELAY")) == 1


def test_stale_record_whose_process_is_gone_is_abandoned_not_lost(env):
    c = env.child("sleep 60")
    time.sleep(0.2)
    assert start(env, "dead-stale", "--budget", "10", "--pid", str(c.pid)).returncode == 0
    os.killpg(c.pid, signal.SIGKILL)
    c.wait()
    r = env.run("sweep", "--no-agents", now=T0 + 30 * HOUR)
    assert "dead-stale: abandoned (stale backlog" in r.stdout and env.record("dead-stale")["state"] == "abandoned"
    assert silent(env)


def _expired_batch(env, n: int) -> None:
    for i in range(n):
        assert start(env, f"batch-{i:02d}", "--budget", "10", "--on-expire", "notify").returncode == 0


def test_burst_cap_sends_n_notices_and_defers_the_rest_to_later_passes(env):
    _expired_batch(env, 8)
    r = env.run("sweep", "--no-agents", now=T0 + 20, DEADLINE_MAX_NOTICES="3")
    assert r.stdout.count("[notice deferred to a later pass: burst cap]") == 5, "each deferred expiry is logged by name"
    assert len(env.calls("RELAY")) == 3
    pings = env.calls("PING")
    assert len(pings) == 4 and sum("deadline sweep: 5 more notices deferred (burst cap 3 per pass), sent on the next passes; see sweep.log" in p for p in pings) == 1
    states = [env.record(f"batch-{i:02d}") for i in range(8)]
    assert all(rec["state"] == "expired" for rec in states), "enforcement is unchanged: only the notices wait"
    assert sum(1 for rec in states if (rec.get("recovery") or {}).get("deferred")) == 5
    env.run("sweep", "--no-agents", now=T0 + 100, DEADLINE_MAX_NOTICES="3")
    assert len(env.calls("RELAY")) == 6, "3 more on the next pass: nothing is dropped"
    env.run("sweep", "--no-agents", now=T0 + 200, DEADLINE_MAX_NOTICES="3")
    assert len(env.calls("RELAY")) == 8 and len(env.calls("PING")) == 9, "8 individual pings, one summary"
    assert not any((env.record(f"batch-{i:02d}").get("recovery") or {}).get("deferred") and env.record(f"batch-{i:02d}")["recovery"]["state"] != "done"
                   for i in range(8))
    env.run("sweep", "--no-agents", now=T0 + 5000, DEADLINE_MAX_NOTICES="3")
    assert len(env.calls("RELAY")) == 8, "each is announced once"


def test_burst_cap_default_is_five_and_a_single_overflow_says_notice(env):
    _expired_batch(env, 6)
    env.run("sweep", "--no-agents", now=T0 + 20)
    assert len(env.calls("RELAY")) == 5 and any("deadline sweep: 1 more notice deferred" in p for p in env.calls("PING"))


def test_fresh_expiries_are_served_before_notice_retries(env):
    Path(env.base["DL_RELAY_FAIL"]).write_text("2")
    assert start(env, "aa-old", "--budget", "5", "--on-expire", "relay").returncode == 0
    env.run("sweep", "--no-agents", now=T0 + 10)                 # aa-old: notice attempt 1 fails
    Path(env.base["DL_RELAY_FAIL"]).unlink()
    assert start(env, "zz-new", "--budget", "5", "--on-expire", "relay", now=T0 + 100).returncode == 0
    env.run("sweep", "--no-agents", now=T0 + 200, DEADLINE_MAX_NOTICES="1")   # aa-old's retry is due too, and sorts first by name
    relays = env.calls("RELAY")
    assert len(relays) == 2 and "zz-new" in env.log.read_text().split("RELAY")[-1], "the single slot went to the fresh expiry"
    assert env.record("aa-old")["notice"]["attempts"] == 1
    env.run("sweep", "--no-agents", now=T0 + 300, DEADLINE_MAX_NOTICES="1")
    assert env.record("aa-old")["notice"]["done"] is True, "the retry was waiting, not lost"


def test_a_stop_that_failed_is_never_capped(env, inproc, monkeypatch):
    dl = inproc
    info = dl.proc_info(1)
    rec = {"name": "stuck-cap", "owner": "owner-1", "pid": 1, "pgid": None, "pid_start": info[0], "pgid_start": None,
           "started": T0 - 100, "last_beat": T0 - 100, "budget_s": 10, "grace_s": 5, "on_expire": "kill", "state": "running"}
    dl.save(rec)
    monkeypatch.setattr(dl, "PASS", dl.Pass(1))
    assert dl.admit("earlier", "expired") and dl.PASS.left == 0, "the pass budget is spent"
    assert "KILL FAILED" in dl.step(rec)
    assert len(env.calls("RELAY")) == 1 and "COULD NOT BE STOPPED" in env.log.read_text()
    assert not rec["recovery"].get("deferred") and dl.PASS.deferred == []


def test_stale_records_do_not_use_up_the_burst_budget(env):
    for i in range(10):
        assert start(env, f"old-{i}", "--budget", "10", "--on-expire", "notify", now=T0).returncode == 0
    for i in range(2):
        assert start(env, f"new-{i}", "--budget", "10", "--on-expire", "notify", now=T0 + 29 * HOUR).returncode == 0
    r = env.run("sweep", "--no-agents", now=T0 + 30 * HOUR, DEADLINE_MAX_NOTICES="2")
    assert r.stdout.count("abandoned (stale backlog") == 10 and "suppressed" not in r.stdout
    assert len(env.calls("RELAY")) == 2 and not any("deadline sweep:" in p for p in env.calls("PING"))


def test_orphaned_old_recovery_is_dropped_quietly_not_replayed(env, inproc):
    dl = inproc
    rec = {"name": "orphan-old", "owner": "o", "state": "expired", "started": T0 - 5 * 86400, "ended": T0 - 4 * 86400, "budget_s": 10,
           "on_expire": "kill", "recovery": {"state": "started", "at": T0 - 4 * 86400, "claimed": False, "ping": "deadline orphan-old: expired"}}
    dl.save(rec)
    assert "dropped (stale backlog)" in dl.step(rec)
    assert env.calls("PING") == [] and dl.load("orphan-old")["recovery"]["state"] == "done"


def test_bad_env_values_warn_once_and_never_disable_enforcement(env):
    _expired_batch(env, 2)
    for bad in ("abc", "-1", "0", "5m", "2.5"):
        r = env.run("sweep", "--dry-run", "--no-agents", now=T0 + 20, DEADLINE_MAX_NOTICES=bad)
        assert r.returncode == 0 and r.stdout.count("would stop") == 2, (bad, r.stdout, r.stderr)
        assert r.stderr.count("ignoring DEADLINE_MAX_NOTICES") == 1 and "using the default 5" in r.stderr
    r = env.run("sweep", "--no-agents", now=T0 + 20, DEADLINE_MAX_NOTICES="abc")
    assert r.returncode == 0 and env.record("batch-00")["state"] == "expired" and len(env.calls("RELAY")) == 2, "default cap applied"
    assert start(env, "late-1", "--budget", "10", "--on-expire", "notify", now=T0 + 30).returncode == 0
    for bad in ("abc", "24", "30m", "-3h"):
        r = env.run("sweep", "--dry-run", "--no-agents", now=T0 + 31 + 5 * HOUR, DEADLINE_STALE=bad)
        assert r.returncode == 0 and "late-1: would stop" in r.stdout, (bad, r.stdout, r.stderr)   # 5 h overdue: not stale at 24h
        assert r.stderr.count("ignoring DEADLINE_STALE") == 1 and "using the default 24h" in r.stderr
    assert env.run("sweep", "--dry-run", "--no-agents", now=T0 + 31, DEADLINE_STALE="36h").stderr == ""


def test_worker_and_notice_counts_fall_back_to_defaults(env, inproc, monkeypatch, capsys):
    dl = inproc
    for bad in ("abc", "0", "-2", "3s", "1.5"):
        monkeypatch.setattr(dl, "_WARNED", set())
        monkeypatch.setenv("DEADLINE_MAX_WORKERS", bad)
        assert dl.env_count("DEADLINE_MAX_WORKERS", 4) == 4
        assert dl.env_count("DEADLINE_MAX_WORKERS", 4) == 4
        assert capsys.readouterr().err.count("ignoring DEADLINE_MAX_WORKERS") == 1
    monkeypatch.setenv("DEADLINE_MAX_WORKERS", "2")
    assert dl.env_count("DEADLINE_MAX_WORKERS", 4) == 2
    monkeypatch.setenv("DEADLINE_STALE", "0")
    assert dl.stale_s() == 0


def test_notice_retries_share_the_pass_budget_and_wait_instead_of_being_lost(env):
    Path(env.base["DL_RELAY_FAIL"]).write_text("2")
    _expired_batch(env, 3)
    env.run("sweep", "--no-agents", now=T0 + 20)                       # 3 attempts, all fail (not delivered)
    assert len(env.calls("RELAY")) == 3
    Path(env.base["DL_RELAY_FAIL"]).unlink()
    env.run("sweep", "--no-agents", now=T0 + 200, DEADLINE_MAX_NOTICES="2")   # only 2 of the 3 retries fit this pass
    assert len(env.calls("RELAY")) == 5
    env.run("sweep", "--no-agents", now=T0 + 400, DEADLINE_MAX_NOTICES="2")   # the third goes next pass
    assert len(env.calls("RELAY")) == 6 and all(env.record(f"batch-{i:02d}")["notice"]["done"] for i in range(3))


def test_worker_slots_bound_live_workers_and_defer_the_rest(env, inproc, monkeypatch):
    dl = inproc
    monkeypatch.delenv("DEADLINE_INLINE_WORKER")
    monkeypatch.setenv("DEADLINE_MAX_WORKERS", "2")
    popens = []

    class FakePopen:
        def __init__(self, argv, **kw):
            popens.append((argv, kw))

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(dl.subprocess, "Popen", FakePopen)
    slots = [dl.claim_worker_slot(), dl.claim_worker_slot()]
    assert all(isinstance(f, int) for f in slots) and dl.claim_worker_slot() is None, "2 slots, the third caller is refused"
    rec = {"name": "deferred", "owner": "o", "state": "expired", "started": T0 - 500, "ended": T0 - 400, "budget_s": 10, "on_expire": "notify",
           "notice": {"text": "t", "attempts": 0, "done": False, "want": True}}
    dl.save(rec)
    assert dl.spawn_worker(rec) is False and popens == [], "every slot busy: nothing is spawned, the order stays in the record"
    assert "deferred (all 2 worker slots busy)" in dl.step(rec) and popens == []
    assert rec["notice"]["want"] is True and rec["notice"]["attempts"] == 0
    os.close(slots[0])   # a worker finished (or died): the kernel frees its slot
    assert "owner notice retry 1/5 queued" in dl.step(rec)
    assert len(popens) == 1 and popens[0][0][-2:] == ["_work", "deferred"] and len(popens[0][1]["pass_fds"]) == 1
    os.close(slots[1])


def test_unclaimed_recovery_is_handed_to_a_worker_later_and_claimed_only_once(env, inproc, monkeypatch):
    dl = inproc
    rec = {"name": "orphan-rec", "owner": "o", "state": "expired", "started": T0 - 500, "ended": T0 - 400, "budget_s": 10, "on_expire": "kill",
           "recovery": {"state": "started", "at": T0 - 100, "claimed": False, "ping": "deadline orphan-rec (o): budget exceeded; action kill"}}
    dl.save(rec)
    assert "unclaimed recovery handed to a worker" in dl.step(rec)
    assert len(env.calls("PING")) == 1 and dl.load("orphan-rec")["recovery"]["state"] == "done"
    assert dl.step(dl.load("orphan-rec")) == "expired" and len(env.calls("PING")) == 1


def test_archived_owner_is_a_terminal_refusal_not_five_retries(env, inproc, monkeypatch):
    for k, v in env.base.items():
        if k != "DEADLINE_RELAY":
            monkeypatch.setenv(k, v)
    monkeypatch.delenv("DEADLINE_RELAY", raising=False)
    monkeypatch.setenv("DEADLINE_PASEO", str(env.tmp / "paseo"))
    _write_native_paseo(env, archived=True)
    dl = load_module()
    rc, msg = dl.relay_rc("owner-gone", "budget blown")
    assert rc == dl.REFUSED and "archived" in msg and "PASEO send" not in env.log.read_text()
    assert start(env, "arch", "--budget", "5", "--on-expire", "relay").returncode == 0
    path = env.state / "arch.json"
    recd = json.loads(path.read_text())
    recd["owner"] = "owner-gone"
    path.write_text(json.dumps(recd))
    for i in range(6):
        monkeypatch.setenv("DEADLINE_NOW", str(T0 + 10 + i * 1000))
        dl.sweep_once(False, False, False)
    nt = env.record("arch")["notice"]
    assert nt["attempts"] == 1 and nt["done"] is True and nt["refused"] is True, "one attempt, then settled"
    assert not [p for p in env.calls("PING") if "NOT reached" in p], "a refusal does not escalate as unreachable"
    assert dl.describe(dl.load("arch"))["notice_refused"] is True


def test_missing_owner_is_terminal_but_a_flaky_inspect_is_retried(env, monkeypatch):
    for k, v in env.base.items():
        if k != "DEADLINE_RELAY":
            monkeypatch.setenv(k, v)
    monkeypatch.delenv("DEADLINE_RELAY", raising=False)
    monkeypatch.setenv("DEADLINE_PASEO", str(env.tmp / "paseo"))
    dl = load_module()
    _write_native_paseo(env, inspect_error="Agent not found: nope")
    monkeypatch.setattr(dl, "_deadline_use_daemon", lambda: False)
    assert dl.relay_rc("nope", "x")[0] == dl.REFUSED
    _write_native_paseo(env, inspect_error="paseo agent inspect timeout after 30s")
    assert dl.relay_rc("nope", "x")[0] == 2, "a timeout proves nothing about the owner: retried"
    _write_native_paseo(env, pending=[{"id": "card"}])
    assert dl.relay_rc("busy", "x")[0] == 2, "a pending card is transient"


def test_deadline_run_never_quiet_retires_its_own_record(env, inproc, monkeypatch):
    """`deadline run` calls step() for its own record with no sweep pass: a machine that slept more than the cutoff is not a
    backlog, so the notice and the stop go out (only a sweep pass may quiet-retire)."""
    dl = inproc
    monkeypatch.setattr(dl, "PASS", None)
    rec = {"name": "slept", "owner": "owner-1", "pid": None, "pgid": None, "pid_start": None, "pgid_start": None,
           "started": T0 - 30 * HOUR, "last_beat": T0 - 30 * HOUR, "budget_s": 10, "grace_s": 5, "on_expire": "notify", "state": "running"}
    dl.save(rec)
    assert dl.is_stale(rec, dl.now()) is False
    out = dl.step(rec)
    assert "stale" not in out and rec["state"] == "expired", out
    assert len(env.calls("RELAY")) == 1 and env.calls("PING")
    monkeypatch.setattr(dl, "PASS", dl.Pass(5, None))
    rec2 = dict(rec, name="slept2", state="running")
    dl.save(rec2)
    assert dl.is_stale(rec2, dl.now()) is True, "the same record inside a sweep pass on a fresh host is backlog"


def test_the_stamp_is_the_pass_start_and_a_future_stamp_counts_as_now(env, inproc, monkeypatch):
    dl = inproc
    seen = {}

    def slow_pass(dry, agents, agents_now):
        monkeypatch.setenv("DEADLINE_NOW", str(T0 + 500))   # the pass takes 500 s
        seen["last"] = dl.PASS.last_sweep
        return [{"name": "a", "action": "ok"}]
    monkeypatch.setattr(dl, "_sweep_records", slow_pass)
    dl.sweep_once(False, False, False)
    assert dl.read_stamp() == T0, "a deadline that expired DURING the pass is news for the next one"
    dl.stamp_path().write_text(str(T0 + 99999))
    assert dl.read_stamp() == T0 + 500, "a stamp from the future (a clock step) is clamped to now"


def test_a_pass_where_every_record_errored_does_not_advance_the_stamp(env, inproc, monkeypatch):
    dl = inproc
    dl.write_stamp(T0 - 5 * HOUR)
    monkeypatch.setattr(dl, "_sweep_records", lambda *a: [{"name": "a", "action": "error: boom"}, {"name": "b", "action": "error: boom"}])
    dl.sweep_once(False, False, False)
    assert dl.read_stamp() == T0 - 5 * HOUR
    monkeypatch.setattr(dl, "_sweep_records", lambda *a: [{"name": "a", "action": "error: boom"},
                                                           {"name": "b", "action": "ok", "state": "running", "live": True}])
    dl.sweep_once(False, False, False)
    assert dl.read_stamp() == T0 - 5 * HOUR, "a live record errored on a STAMPED host: the pass does not count, even with a healthy one"
    monkeypatch.setattr(dl, "_sweep_records", lambda *a: [{"name": "a", "action": "error: boom", "state": "done"}, {"name": "b", "action": "ok"}])
    dl.sweep_once(False, False, False)
    assert dl.read_stamp() == T0, "only a terminal record errored and another was handled: the pass counts"
    dl.write_stamp(T0 - 5 * HOUR)
    # terminal records never touch `ps`, so they do not make a pass where every LIVE record errored count
    monkeypatch.setattr(dl, "_sweep_records", lambda *a: [{"name": "t", "action": "done", "state": "done"}, {"name": "a", "action": "error: boom", "state": "running"}])
    dl.sweep_once(False, False, False)
    assert dl.read_stamp() == T0 - 5 * HOUR
    dl.write_stamp(T0 - 5 * HOUR)
    monkeypatch.setattr(dl, "_sweep_records", lambda *a: [])
    dl.sweep_once(False, False, False)
    assert dl.read_stamp() == T0, "an empty pass is a real pass"


def _healthy_rec(name="fine"):
    return {"name": name, "owner": "owner-1", "pid": None, "pgid": None, "pid_start": None, "pgid_start": None,
            "started": T0, "last_beat": T0, "budget_s": 100000, "grace_s": 5, "on_expire": "notify", "state": "running"}


def _legacy_rec(name="legacy"):
    # passes `valid()` (numeric `started`/`budget_s`) but a non-numeric `heartbeat_s` raises TypeError in `expiry_at` on every pass
    # (a record missing `started` is quarantined by `load` as corrupt instead, so it never reaches the error path)
    return {"name": name, "owner": "owner-1", "started": T0, "last_beat": T0, "budget_s": 10, "heartbeat_s": "soon", "grace_s": 5,
            "on_expire": "notify", "state": "running"}


def test_sweep_records_marks_an_erroring_record_with_its_state(env, inproc):
    """The real `_sweep_records` (not stubbed) puts `state` on the error row, so sweep_once can tell a live record from a terminal one."""
    dl = inproc
    dl.save(_legacy_rec())
    rows = dl._sweep_records(False, False, False)
    row = next(r for r in rows if r["name"] == "legacy")
    assert row["action"].startswith("error: TypeError") and row["state"] == "running", row


def test_never_stamped_host_with_one_erroring_and_one_healthy_live_record_gets_stamped(env, inproc):
    dl = inproc
    assert dl.read_stamp() is None
    dl.save(_legacy_rec())
    dl.save(_healthy_rec())
    dl.sweep_once(False, False, False)
    assert dl.read_stamp() == T0, "a healthy live record was evaluated: the pass counts, so the host leaves backlog mode"


def test_stamped_host_with_one_erroring_and_one_healthy_live_record_keeps_its_stamp(env, inproc):
    """A stamped host never advances past a live record no enforcer saw (#1521 adversary F1): a frozen stamp only makes later
    expiries count as news, while advancing it would let that record be quiet-retired as backlog once its error clears."""
    dl = inproc
    dl.write_stamp(T0 - HOUR)
    dl.save(_legacy_rec())
    dl.save(_healthy_rec())
    rows = dl._sweep_records(False, False, False)
    assert next(r for r in rows if r["name"] == "fine")["live"] is True
    dl.sweep_once(False, False, False)
    assert dl.read_stamp() == T0 - HOUR


def test_never_stamped_host_where_every_live_record_errors_stays_unstamped(env, inproc):
    dl = inproc
    dl.save(_legacy_rec("l1"))
    dl.save(_legacy_rec("l2"))
    dl.sweep_once(False, False, False)
    assert dl.read_stamp() is None


def test_deferred_summary_is_sent_even_when_a_live_record_errored(env, inproc, monkeypatch):
    dl = inproc
    sent = []
    monkeypatch.setattr(dl, "send_agent_alerts", lambda alerts: sent.extend(alerts))

    def stub(dry, agents, agents_now):
        dl.PASS.deferred.append(("x", "expired"))
        dl.PASS.deferred.append(("y", "expired"))
        return [{"name": "a", "action": "error: boom", "state": "running"}]
    monkeypatch.setattr(dl, "_sweep_records", stub)
    dl.write_stamp(T0 - 5 * HOUR)
    dl.sweep_once(False, False, False)
    assert dl.read_stamp() == T0 - 5 * HOUR, "the pass did not count"
    assert len(sent) == 1 and "2 more notices deferred" in sent[0]["ping"], sent
    sent.clear()
    dl.sweep_once(True, False, False)   # a dry run sends nothing
    assert sent == []


def test_prune_keeps_a_terminal_record_that_still_owes_a_notice(env, inproc, monkeypatch):
    dl = inproc
    base = {"owner": "o", "started": T0 - 30 * 86400, "budget_s": 10, "ended": T0 - 20 * 86400}
    recs = {
        "owes-recovery": dict(base, name="owes-recovery", state="expired", recovery={"state": "started", "claimed": False, "deferred": True, "at": T0 - 20 * 86400}),
        "owes-lost": dict(base, name="owes-lost", state="lost", notice={"text": "x", "attempts": 0, "done": False, "want": True}),
        "orphan": dict(base, name="orphan", state="expired", recovery={"state": "started", "claimed": False, "at": T0 - 20 * 86400}),
        "sent": dict(base, name="sent", state="lost", notice={"text": "x", "attempts": 1, "done": True, "want": False}),
    }
    for r in recs.values():
        dl.save(r)
    dl.prune()
    left = {n for n in recs if (env.state / f"{n}.json").exists()}
    assert left == {"owes-recovery", "owes-lost"}, "an unsent deferred notice survives the 7-day prune; sent ones and true orphans do not"


def test_a_deferred_notice_is_never_aged_out_by_the_cutoff(env):
    """Over-cap notices wait for later passes (the summary ping promised them): a wait longer than the cutoff does not drop them."""
    _expired_batch(env, 4)
    env.run("sweep", "--no-agents", now=T0 + 20, DEADLINE_MAX_NOTICES="1")
    assert len(env.calls("RELAY")) == 1
    deferred = [f"batch-{i:02d}" for i in range(4) if (env.record(f"batch-{i:02d}").get("recovery") or {}).get("deferred")]
    assert len(deferred) == 3
    env.run("sweep", "--no-agents", now=T0 + 30 * HOUR, DEADLINE_MAX_NOTICES="3")   # the sweeper was down for a day
    assert len(env.calls("RELAY")) == 4, "all three deferred notices went out, none dropped as stale"
    assert not any((env.record(n).get("recovery") or {}).get("suppressed") for n in deferred)
