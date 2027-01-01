"""Regression tests for asynchronous SIGSTOP / SIGCONT rollback and immediate-thaw races in bin/gui_hog_freeze.py."""
import json
import os
import plistlib
import shlex
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import gui_hog as gh  # noqa: E402
import gui_hog_freeze as gf  # noqa: E402

T0 = 1_800_000_000.0
ME = os.getuid()


class Crash(BaseException):
    """Uncaught hard crash (simulating SIGKILL mid-freeze with no in-process rollback)."""


def _cfg(**freeze):
    c = gh.load_config(path=Path("/nonexistent"), local=Path("/nonexistent"))
    c["freeze"].update(freeze)
    return c


def _proc(ppid, exe, uid=ME, state="S", start=None, pid=None):
    return {
        "ppid": ppid,
        "uid": uid,
        "exe": str(exe),
        "cmd": str(exe),
        "state": state,
        "start": start or f"start-{pid}",
        "tty": False,
    }


class DelayedStopFakeOps(gf.Ops):
    """Fake Ops where `kill(pid, SIGSTOP)` succeeds while the next `delay_polls` `info()` reads still report `'R'` before `'T'`."""

    def __init__(self, procs, delay_polls=3, *, cont_cancels_pending=True):
        super().__init__(my_uid=ME)
        self.procs = procs
        self.delay_polls = delay_polls
        self.cont_cancels_pending = cont_cancels_pending
        self.pending_stops = {}
        self.sent = []
        self.on_kill = None
        self.on_info = None

    def table(self, timeout=20):
        live = {p: d for p, d in self.procs.items() if d["state"] != "gone"}
        return (
            {str(p): (d["ppid"], d["uid"], 0.5, d["cmd"]) for p, d in live.items()},
            {str(p): 100 * 1024 for p in live},
            {str(p) for p, d in live.items() if d.get("tty")},
            {str(p): d["state"] for p, d in live.items()},
        )

    def exe(self, pid):
        d = self.procs.get(int(pid))
        return d["exe"] if d and d["state"] != "gone" else None

    def info(self, pids):
        if self.on_info:
            self.on_info(pids)
        out = {}
        for p in pids:
            d = self.procs.get(p)
            if not d or d["state"] == "gone":
                continue
            rem = self.pending_stops.get(p)
            if rem is not None:
                if rem > 0:
                    self.pending_stops[p] = rem - 1
                else:
                    del self.pending_stops[p]
                    d["state"] = "T"
            out[p] = {"start": d["start"], "uid": d["uid"], "state": d["state"], "exe": d["exe"]}
        return out

    def kill(self, pid, sig):
        if self.on_kill:
            self.on_kill(pid, sig)
        d = self.procs.get(pid)
        if d is None or d["state"] == "gone":
            return False
        self.sent.append((pid, sig))
        if sig == signal.SIGSTOP:
            if self.delay_polls > 0:
                d["state"] = "R"
                self.pending_stops[pid] = self.delay_polls
            else:
                self.pending_stops.pop(pid, None)
                d["state"] = "T"
        elif sig == signal.SIGCONT:
            if self.cont_cancels_pending:
                self.pending_stops.pop(pid, None)
            d["state"] = "S"
        return True

    def flush_pending_stops(self):
        """Deliver any still-pending SIGSTOP transitions in the simulated kernel."""
        for p in list(self.pending_stops):
            del self.pending_stops[p]
            d = self.procs.get(p)
            if d and d["state"] != "gone":
                d["state"] = "T"

    def sent_to(self, pid):
        return [s for p, s in self.sent if p == pid]


def _make_world(tmp_path, delay_polls=3, *, cont_cancels_pending=True):
    app = tmp_path / "Apps" / "Fake.app"
    (app / "Contents" / "MacOS").mkdir(parents=True)
    (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.example.fake"}))
    exe = app / "Contents" / "MacOS" / "Fake"
    helper = app / "Contents" / "MacOS" / "Helper"
    procs = {
        1: _proc(0, "/sbin/launchd", uid=0, pid=1),
        5000: _proc(1, exe, pid=5000, state="R"),
        5001: _proc(5000, helper, pid=5001, state="R"),
        5002: _proc(5000, helper, pid=5002, state="R"),
    }
    state = tmp_path / "state"
    state.mkdir()

    class W:
        pass

    w = W()
    w.ops = DelayedStopFakeOps(procs, delay_polls=delay_polls, cont_cancels_pending=cont_cancels_pending)
    w.state, w.app, w.exe, w.helper = state, app, exe, helper
    w.freeze = lambda **kw: gf.freeze(
        state,
        5000,
        start="start-5000",
        ops=w.ops,
        cfg=kw.pop("cfg", _cfg()),
        now=kw.pop("now", T0),
        check_sampler=False,
        agent_clis=(),
        **kw,
    )
    w.entries = lambda: json.loads((state / "gui-hog" / "frozen.json").read_text())["entries"]
    w.events = lambda: [json.loads(x) for x in (state / "gui-hog" / "events.jsonl").read_text().splitlines()]
    return w


@pytest.mark.parametrize("delay_polls", [1, 3, 8])
def test_delayed_sigstop_rollback_on_eperm_resumes_all_signalled_processes(tmp_path, delay_polls):
    w = _make_world(tmp_path, delay_polls=delay_polls, cont_cancels_pending=False)

    def eperm_on_last_helper(pid, sig):
        if sig == signal.SIGSTOP and pid == 5002:
            raise PermissionError(1, "Operation not permitted")

    w.ops.on_kill = eperm_on_last_helper
    with pytest.raises(gf.Refusal) as exc:
        w.freeze(minutes=5)
    assert exc.value.code == gf.REFUSED
    w.ops.flush_pending_stops()
    assert w.entries() == []
    assert all(w.ops.procs[p]["state"] != "T" for p in (5000, 5001, 5002))
    assert w.ops.sent_to(5000) == [signal.SIGSTOP, signal.SIGCONT]
    assert w.ops.sent_to(5001) == [signal.SIGSTOP, signal.SIGCONT]
    assert w.ops.sent_to(5002) == []


@pytest.mark.parametrize("delay_polls", [1, 4])
def test_delayed_sigstop_rollback_when_terminated_interrupts_settle_wait(tmp_path, delay_polls):
    """SIGTERM arrives right after kill(5000, SIGSTOP) returns True, while 5000 still reports 'R'."""
    w = _make_world(tmp_path, delay_polls=delay_polls, cont_cancels_pending=False)
    interrupted = []

    def sigterm_during_settle(pids):
        if pids == [5000] and (5000, signal.SIGSTOP) in w.ops.sent and not interrupted:
            interrupted.append(True)
            raise gf.Terminated("terminated")

    w.ops.on_info = sigterm_during_settle
    with pytest.raises(gf.Refusal) as exc:
        w.freeze(minutes=5)
    assert exc.value.code == gf.REFUSED
    w.ops.flush_pending_stops()
    assert w.entries() == []
    assert all(w.ops.procs[p]["state"] != "T" for p in (5000, 5001, 5002))
    assert w.ops.sent_to(5000) == [signal.SIGSTOP, signal.SIGCONT]
    assert w.ops.sent_to(5001) == []
    assert w.ops.sent_to(5002) == []


def test_rollback_forces_sigcont_when_signalled_process_has_not_reached_t_before_settle_limit(tmp_path, monkeypatch):
    """Even if a process sent SIGSTOP stays non-T (e.g. uninterruptible wait) past _STOP_SETTLE_S, rollback cancels it."""
    monkeypatch.setattr(gf, "_STOP_SETTLE_S", 0.01, raising=False)
    monkeypatch.setattr(gf, "_CONT_SETTLE_S", 0.01, raising=False)
    w = _make_world(tmp_path, delay_polls=10_000, cont_cancels_pending=True)

    def eperm_on_5002(pid, sig):
        if sig == signal.SIGSTOP and pid == 5002:
            raise PermissionError(1, "Operation not permitted")

    w.ops.on_kill = eperm_on_5002
    with pytest.raises(gf.Refusal):
        w.freeze(minutes=5)
    w.ops.flush_pending_stops()
    assert w.entries() == []
    assert all(w.ops.procs[p]["state"] != "T" for p in (5000, 5001, 5002))
    assert w.ops.sent_to(5000) == [signal.SIGSTOP, signal.SIGCONT]
    assert w.ops.sent_to(5001) == [signal.SIGSTOP, signal.SIGCONT]
    assert w.ops.sent_to(5002) == []


@pytest.mark.parametrize("delay_polls", [1, 3, 8])
def test_delayed_sigstop_freeze_then_immediate_thaw_resumes_cleanly(tmp_path, delay_polls):
    w = _make_world(tmp_path, delay_polls=delay_polls, cont_cancels_pending=False)
    entry = w.freeze(minutes=1)
    assert all(w.ops.procs[p]["state"] == "T" for p in (5000, 5001, 5002))
    done, left = gf.thaw_all(w.state, ops=w.ops, now=T0)
    assert done == [entry["id"]] and left == []
    w.ops.flush_pending_stops()
    assert w.entries() == []
    assert all(w.ops.procs[p]["state"] == "S" for p in (5000, 5001, 5002))
    assert [p for p, s in w.ops.sent if s == signal.SIGCONT] == [5002, 5001, 5000]


@pytest.mark.parametrize("thaw_kind", ["thaw_due", "thaw_all"])
def test_immediate_thaw_after_crash_waits_for_inflight_sigstop_without_signalling_unstopped_members(
    tmp_path, monkeypatch, thaw_kind
):
    """If freeze crashes right after sending SIGSTOP to 5000 while 5000 still reports 'R', immediate thaw waits for 'T' on 5000
    and sends SIGCONT to 5000, while un-signalled 5001/5002 stay 'R' and are never sent SIGCONT."""
    monkeypatch.setattr(gf, "_CONT_SETTLE_S", 0.05, raising=False)
    w = _make_world(tmp_path, delay_polls=4, cont_cancels_pending=False)
    crashed = []

    def crash_before_settle(pids):
        if pids == [5000] and (5000, signal.SIGSTOP) in w.ops.sent and not crashed:
            crashed.append(True)
            raise Crash

    w.ops.on_info = crash_before_settle
    with pytest.raises(Crash):
        w.freeze(minutes=5)
    w.ops.on_info = None
    assert w.ops.procs[5000]["state"] == "R" and w.ops.pending_stops[5000] == 4
    assert [e["state"] for e in w.entries()] == ["freezing"]

    if thaw_kind == "thaw_due":
        res = gf.thaw_due(w.state, ops=w.ops, now=T0 + 1)
        assert len(res["resumed"]) == 1 and res["deferred"] == 0
    else:
        done, left = gf.thaw_all(w.state, ops=w.ops, now=T0 + 1)
        assert len(done) == 1 and left == []

    w.ops.flush_pending_stops()
    assert w.entries() == []
    assert all(w.ops.procs[p]["state"] != "T" for p in (5000, 5001, 5002))
    assert w.ops.sent_to(5000) == [signal.SIGSTOP, signal.SIGCONT]
    assert w.ops.sent_to(5001) == []
    assert w.ops.sent_to(5002) == []


def test_genuinely_externally_resumed_process_is_logged_not_stopped_and_not_signalled(tmp_path, monkeypatch):
    monkeypatch.setattr(gf, "_CONT_SETTLE_S", 0.03, raising=False)
    w = _make_world(tmp_path, delay_polls=2)
    entry = w.freeze(minutes=5)
    # External actor resumes 5001: it stays 'S' and has no pending SIGSTOP.
    w.ops.procs[5001]["state"] = "S"
    w.ops.sent.clear()

    done, left = gf.thaw_all(w.state, ops=w.ops, now=T0 + 10)
    assert done == [entry["id"]] and left == []
    assert w.entries() == []
    assert w.ops.sent_to(5001) == []
    assert w.ops.sent_to(5002) == [signal.SIGCONT]
    assert w.ops.sent_to(5000) == [signal.SIGCONT]
    assert any(ev["event"] == "not-stopped" and ev["pid"] == 5001 for ev in w.events())


def test_pid_reuse_during_sigcont_settle_poll_never_continues_stranger(tmp_path):
    w = _make_world(tmp_path, delay_polls=3)
    entry = w.freeze(minutes=1)
    # Simulate an in-flight SIGSTOP on 5000 that disappears and is replaced by a stopped stranger mid-poll.
    w.ops.procs[5000]["state"] = "R"
    w.ops.pending_stops[5000] = 5
    polls = [0]

    def replace_pid_mid_poll(pids):
        if 5000 in pids:
            polls[0] += 1
            if polls[0] == 2:
                w.ops.pending_stops.pop(5000, None)
                w.ops.procs[5000].update(start="start-stranger", exe="/usr/bin/stranger", state="T")

    w.ops.on_info = replace_pid_mid_poll
    w.ops.sent.clear()
    done, left = gf.thaw_all(w.state, ops=w.ops, now=T0 + 61)
    assert done == [entry["id"]] and left == []
    assert w.ops.sent_to(5000) == []
    assert w.ops.procs[5000]["state"] == "T"
    assert any(ev["event"] == "drop" and ev["pid"] == 5000 and ev["why"] == "start" for ev in w.events())


def test_budget_deadline_expiring_mid_settle_defers_instead_of_dropping_inflight_sigstop(tmp_path):
    w = _make_world(tmp_path, delay_polls=20, cont_cancels_pending=False)
    entry = w.freeze(minutes=1)
    # Put 5000 back into in-flight SIGSTOP state ('R' for 20 polls) and give thaw_due a tiny budget.
    w.ops.procs[5000]["state"] = "R"
    w.ops.pending_stops[5000] = 20
    w.ops.sent.clear()

    first = gf.thaw_due(w.state, ops=w.ops, now=T0 + 61, budget_s=0.003)
    assert first["resumed"] == [] and first["deferred"] == 1
    assert len(w.entries()) == 1 and w.entries()[0]["state"] == "thawing"

    second = gf.thaw_due(w.state, ops=w.ops, now=T0 + 62, budget_s=5.0)
    assert second["resumed"] == [entry["id"]] and second["deferred"] == 0
    w.ops.flush_pending_stops()
    assert w.entries() == []
    assert all(w.ops.procs[p]["state"] == "S" for p in (5000, 5001, 5002))
    assert w.ops.sent_to(5000) == [signal.SIGCONT]


def _wait_until(cond, what, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return
        time.sleep(0.01)
    raise AssertionError(f"timed out waiting for {what}")


def test_real_subprocess_tight_freeze_rollback_and_immediate_thaw_stress(tmp_path):
    """Tight real-signal race stress test (<3s): freeze+immediate-thaw and mid-freeze rollback under active CPU spin."""
    app = tmp_path / "Apps" / "SpinFake.app"
    macos = app / "Contents" / "MacOS"
    macos.mkdir(parents=True)
    (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.example.spinreal"}))
    shell = os.path.realpath("/bin/dash" if os.path.exists("/bin/dash") else "/bin/sh")
    for dst in ("Fake", "Helper"):
        shutil.copy(shell, macos / dst)
        if sys.platform == "darwin":
            subprocess.run(["codesign", "--force", "-s", "-", str(macos / dst)], capture_output=True, timeout=30)
    if subprocess.run([str(macos / "Fake"), "-c", "exit 0"], capture_output=True, timeout=10).returncode != 0:
        pytest.skip("copied shell cannot execute here")

    # CPU-spinning helpers stay actively runnable ('R') so asynchronous SIGSTOP delivery exercises the kernel transition.
    spin_cmd = f"{shlex.quote(str(macos / 'Helper'))} -c 'while :; do :; done'"
    script = f"{spin_cmd} & {spin_cmd} & wait"
    spawner = (
        "import subprocess,sys;"
        "p=subprocess.Popen([sys.argv[1],'-c',sys.argv[2]],start_new_session=True,close_fds=True,"
        "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);"
        "print(p.pid)"
    )
    ops = gf.Ops()
    created = set()
    hogs = []
    try:
        r = subprocess.run([sys.executable, "-c", spawner, str(macos / "Fake"), script], capture_output=True, text=True, timeout=10, check=True)
        root = int(r.stdout.strip())
        created.add(root)

        def kids():
            table = ops.table()[0]
            return sorted(int(p) for p, v in table.items() if v[0] == root)

        _wait_until(lambda: len(kids()) == 2, "two spinning helpers")
        helper_pids = kids()
        created.update(helper_pids)
        all_pids = [root] + helper_pids
        start = ops.info([root])[root]["start"]
        state_dir = tmp_path / "state"
        state_dir.mkdir()

        # Oversubscribe CPUs briefly while running tight freeze/thaw & rollback iterations so kernel SIGSTOP delivery is asynchronous.
        hog_count = min(6, max(4, os.cpu_count() or 4))
        for _ in range(hog_count):
            hogs.append(subprocess.Popen([sys.executable, "-c", "import time; t=time.monotonic()+4.0\nwhile time.monotonic()<t: pass"]))
        time.sleep(0.05)

        class HookOps(gf.Ops):
            def __init__(self):
                super().__init__()
                self.fail_pid = None

            def kill(self, pid, sig):
                if sig == signal.SIGSTOP and pid == self.fail_pid:
                    raise PermissionError(1, "simulated EPERM after earlier SIGSTOPs")
                return super().kill(pid, sig)

        hook_ops = HookOps()
        for i in range(6):
            if i % 2 == 0:
                hook_ops.fail_pid = None
                entry = gf.freeze(state_dir, root, start=start, ops=hook_ops, cfg=_cfg(), check_sampler=False, agent_clis=(), minutes=5)
                done, left = gf.thaw_all(state_dir, ops=hook_ops)
                assert done == [entry["id"]] and left == []
            else:
                hook_ops.fail_pid = helper_pids[-1]
                with pytest.raises(gf.Refusal) as exc:
                    gf.freeze(state_dir, root, start=start, ops=hook_ops, cfg=_cfg(), check_sampler=False, agent_clis=(), minutes=5)
                assert exc.value.code == gf.REFUSED

            entries = json.loads((state_dir / "gui-hog" / "frozen.json").read_text())["entries"]
            assert entries == []
            # Allow any pending kernel SIGSTOP to land, then confirm every process is still running/sleeping (not stopped).
            time.sleep(0.03)
            infos = ops.info(all_pids)
            assert set(infos) == set(all_pids)
            assert not any(gf.is_stopped(infos[p]) for p in all_pids)
    finally:
        for h in hogs:
            h.kill()
            h.wait()
        for p in created:
            for sig in (signal.SIGCONT, signal.SIGKILL):
                try:
                    os.kill(p, sig)
                except OSError:
                    pass


def _make_deep_world(tmp_path, delay_polls=3, *, cont_cancels_pending=True):
    """3-level tree: root 5000 -> parent helper 5001 -> grandchild helper 5002 (F4 thaw order: [5002, 5001, 5000])."""
    w = _make_world(tmp_path, delay_polls=delay_polls, cont_cancels_pending=cont_cancels_pending)
    w.ops.procs[5002]["ppid"] = 5001
    return w


def test_partial_thaw_budget_deferral_preserves_children_first_f4_retry_order(tmp_path):
    """[1.1]: budget exhaustion mid-settle with >=2 pending non-root members must not invert F4 retry order."""
    w = _make_deep_world(tmp_path, delay_polls=20, cont_cancels_pending=False)
    entry = w.freeze(minutes=1)
    assert [m["pid"] for m in entry["members"]] == [5001, 5002]

    # Put deepest child 5002 into in-flight SIGSTOP ('R' for 20 polls) so budget expires on 5002,
    # deferring all three [5002, 5001, 5000] into pending.
    w.ops.procs[5002]["state"] = "R"
    w.ops.pending_stops[5002] = 20
    w.ops.sent.clear()

    first = gf.thaw_due(w.state, ops=w.ops, now=T0 + 61, budget_s=0.003)
    assert first["resumed"] == [] and first["deferred"] == 1
    saved = w.entries()
    assert len(saved) == 1 and saved[0]["state"] == "thawing"
    assert saved[0]["root"]["pid"] == 5000
    assert [m["pid"] for m in saved[0]["members"]] == [5001, 5002]

    second = gf.thaw_due(w.state, ops=w.ops, now=T0 + 62, budget_s=5.0)
    assert second["resumed"] == [entry["id"]] and second["deferred"] == 0
    w.ops.flush_pending_stops()
    assert w.entries() == []
    assert [p for p, s in w.ops.sent if s == signal.SIGCONT] == [5002, 5001, 5000]


def test_oserror_mid_wait_stopped_defers_and_preserves_children_first_f4_retry_order(tmp_path):
    """[1.1] & [1.3]: OSError('ps timed out') on poll >= 2 inside _wait_stopped keeps entry thawing and retries in F4 order."""
    w = _make_deep_world(tmp_path, delay_polls=6, cont_cancels_pending=False)
    entry = w.freeze(minutes=1)

    w.ops.procs[5002]["state"] = "R"
    w.ops.pending_stops[5002] = 6
    w.ops.sent.clear()
    polls_5002 = [0]

    def timeout_mid_settle(pids):
        if 5002 in pids:
            polls_5002[0] += 1
            if polls_5002[0] >= 2:
                raise OSError("ps timed out")
        elif 5001 in pids or 5000 in pids:
            raise OSError("ps timed out")

    w.ops.on_info = timeout_mid_settle
    first = gf.thaw_due(w.state, ops=w.ops, now=T0 + 61, budget_s=5.0)
    assert polls_5002[0] == 2
    assert first["resumed"] == [] and first["deferred"] == 1
    assert w.ops.sent == []
    saved = w.entries()
    assert len(saved) == 1 and saved[0]["state"] == "thawing"
    assert saved[0]["root"]["pid"] == 5000
    assert [m["pid"] for m in saved[0]["members"]] == [5001, 5002]

    w.ops.on_info = None
    second = gf.thaw_due(w.state, ops=w.ops, now=T0 + 62, budget_s=5.0)
    assert second["resumed"] == [entry["id"]] and second["deferred"] == 0
    w.ops.flush_pending_stops()
    assert w.entries() == []
    assert [p for p, s in w.ops.sent if s == signal.SIGCONT] == [5002, 5001, 5000]


def test_entry_wide_cont_settle_horizon_bounds_30_externally_resumed_members(tmp_path, monkeypatch):
    """[1.2]: 30 externally-resumed processes share a single _CONT_SETTLE_S horizon instead of waiting 30 * _CONT_SETTLE_S."""
    monkeypatch.setattr(gf, "_CONT_SETTLE_S", 0.05, raising=False)
    w = _make_world(tmp_path, delay_polls=0)
    for pid in range(5003, 5030):
        w.ops.procs[pid] = _proc(5000, w.helper, pid=pid, state="R")
    entry = w.freeze(minutes=1)
    for pid in range(5000, 5030):
        w.ops.procs[pid]["state"] = "S"
    w.ops.sent.clear()

    sleeps = []
    real_sleep = time.sleep

    def track_sleep(dt):
        sleeps.append(dt)
        real_sleep(dt)

    monkeypatch.setattr(gf.time, "sleep", track_sleep)
    t_start = time.monotonic()
    res = gf.thaw_due(w.state, ops=w.ops, now=T0 + 61, budget_s=5.0)
    elapsed = time.monotonic() - t_start

    assert res["resumed"] == [entry["id"]] and res["deferred"] == 0
    assert w.entries() == []
    assert w.ops.sent == []
    # Serial per-PID waiting would sleep >= 30 * 0.05 = 1.50s; entry-wide settle sleeps ~0.05s total.
    assert sum(sleeps) < 0.12
    assert elapsed < 0.4


def test_entry_wide_cont_settle_still_resumes_later_inflight_member_that_lands_during_settle(tmp_path, monkeypatch):
    """[1.2]: if an earlier member is externally resumed ('S') and consumes the entry-wide settle window while the root's
    in-flight SIGSTOP lands during that window, the root still transitions to 'T' and receives SIGCONT."""
    monkeypatch.setattr(gf, "_CONT_SETTLE_S", 0.04, raising=False)
    w = _make_world(tmp_path, delay_polls=0, cont_cancels_pending=False)
    entry = w.freeze(minutes=1)
    # 5002 was externally resumed ('S'); 5000 has an in-flight SIGSTOP that lands once time advances into the settle window.
    w.ops.procs[5002]["state"] = "S"
    w.ops.procs[5000]["state"] = "R"
    w.ops.sent.clear()
    land_at = time.monotonic() + 0.015

    def land_root_during_entry_settle(_pids):
        if time.monotonic() >= land_at and w.ops.procs[5000]["state"] == "R":
            w.ops.procs[5000]["state"] = "T"

    w.ops.on_info = land_root_during_entry_settle
    done, left = gf.thaw_all(w.state, ops=w.ops, now=T0 + 61)
    assert done == [entry["id"]] and left == []
    assert w.ops.sent_to(5002) == []
    assert w.ops.sent_to(5001) == [signal.SIGCONT]
    assert w.ops.sent_to(5000) == [signal.SIGCONT]
    assert all(w.ops.procs[p]["state"] == "S" for p in (5000, 5001, 5002))


def test_wait_stopped_uses_20ms_step_floor_when_proc_self_is_absent(tmp_path, monkeypatch):
    """[1.2]: without /proc/self (macOS), _wait_stopped polls at >= 0.02s step floor to bound /bin/ps forks."""
    w = _make_world(tmp_path, delay_polls=0)
    orig_isdir = os.path.isdir
    monkeypatch.setattr(gf.os.path, "isdir", lambda p: False if p == "/proc/self" else orig_isdir(p))

    clock = [1000.0]
    sleeps = []
    info_calls = [0]
    orig_info = w.ops.info

    def count_info(pids):
        info_calls[0] += 1
        return orig_info(pids)

    w.ops.info = count_info
    monkeypatch.setattr(gf.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(gf.time, "sleep", lambda dt: (sleeps.append(dt), clock.__setitem__(0, clock[0] + dt)))

    rec = {"pid": 5000, "start": "start-5000", "uid": ME, "exe": str(w.exe)}
    inf, why, cut_short = gf._wait_stopped(
        w.ops,
        rec,
        0.10,
        inf={"start": "start-5000", "uid": ME, "state": "R", "exe": str(w.exe)},
    )
    assert why is None and cut_short is False and inf["state"] == "R"
    assert sleeps and all(s >= 0.02 - 1e-9 for s in sleeps[:-1])
    assert info_calls[0] <= 6


def test_terminated_inside_kill_after_sigstop_delivery_still_forces_rollback_sigcont(tmp_path, monkeypatch):
    """[1.3]: if Terminated arrives inside kill(pid, SIGSTOP) right after kernel delivery (while signalled[pid] is False),
    rollback still forces SIGCONT even if the target has not yet reached state 'T'."""
    monkeypatch.setattr(gf, "_STOP_SETTLE_S", 0.01, raising=False)
    monkeypatch.setattr(gf, "_CONT_SETTLE_S", 0.01, raising=False)
    w = _make_world(tmp_path, delay_polls=10_000, cont_cancels_pending=True)
    orig_kill = w.ops.kill

    def kill_then_sigterm(pid, sig):
        ok = orig_kill(pid, sig)
        if sig == signal.SIGSTOP and pid == 5000:
            raise gf.Terminated("terminated right after os.kill(SIGSTOP)")
        return ok

    w.ops.kill = kill_then_sigterm
    with pytest.raises(gf.Refusal) as exc:
        w.freeze(minutes=5)
    assert exc.value.code == gf.REFUSED
    w.ops.flush_pending_stops()
    assert w.entries() == []
    assert w.ops.procs[5000]["state"] != "T"
    assert w.ops.sent_to(5000) == [signal.SIGSTOP, signal.SIGCONT]
