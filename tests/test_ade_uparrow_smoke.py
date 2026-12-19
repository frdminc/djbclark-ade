"""bin/ade_uparrow_smoke.py: the per-host never-press-up-arrow gate. Offline: a stateful fake Paseo daemon on a virtual clock
(`FakeDaemon`) behind the injectable runner, so a full run takes no wall time and sends to nothing real."""
import json
import os
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_uparrow_smoke as smoke  # noqa: E402

TARGET = "11111111-1111-4111-8111-111111111111"
SENDER = "22222222-2222-4222-8222-222222222222"
PEER = "33333333-3333-4333-8333-333333333333"
LEAD = "99999999-9999-4999-8999-999999999999"


class FakeDaemon:
    """fork15=True: system and human items drain on idle. fork15=False (Fork 13): a sourceless or human item sent after a Stop is
    held for the GUI up-arrow; peer items drain on idle and soft-steer at their class age."""

    def __init__(self, fork15, *, run_fails=False, status_ok=True, ws_in_run=True, reject_sends=False, drop_on_stop=False,
                 archive_fails=False, early_end=None):
        self.early_end = early_end  # None, or 'reply' / 'silent': the long turn ends after ~30 s, with or without its long-done reply
        self.fork15, self.run_fails, self.status_ok, self.ws_in_run = fork15, run_fails, status_ok, ws_in_run
        self.reject_sends, self.drop_on_stop, self.archive_fails = reject_sends, drop_on_stop, archive_fails
        self.now = 0.0
        self.agents = {}     # id -> dict
        self.order = [TARGET, SENDER, PEER]
        self.calls = []
        self.archived, self.ws_archived, self.stopped_cmds = [], [], []
        self.sends = []

    # -- time -------------------------------------------------------------------------------------------------------
    def sleep(self, s):
        self.now += s

    def clock(self):
        return self.now

    # -- model ------------------------------------------------------------------------------------------------------
    def _agent(self, aid):
        return self.agents.get(aid)

    def _deliver(self, a, text):
        a["timeline"].append(text)
        m = re.search(r"(\d+) times in a row", text)
        if m:
            n = int(m.group(1))
            a["running_until"] = self.now + (30 if self.early_end else n * smoke.TICK_S)
            a["reply_at_end"] = "" if self.early_end == "silent" else f"long-done {text.split()[1].rstrip(':')}"
            a["tick_next"], a["ticks_left"] = self.now + smoke.TICK_S, n
        else:
            a["running_until"] = self.now + 4
            a["reply_at_end"] = "ready " + text.split()[1].rstrip(":") if "ready" in text else "ack"
        a["stopped"] = False

    def _tick(self, a):
        while a.get("ticks_left") and a["running_until"] is not None and a["tick_next"] <= min(self.now, a["running_until"]):
            a["timeline"].append("tool:sleep 20")  # one shell tool call per tick, as the real long turn makes
            a["ticks_left"] -= 1
            a["tick_next"] += smoke.TICK_S
        if a["running_until"] is not None and self.now >= a["running_until"]:
            if a["reply_at_end"]:
                a["timeline"].append(a["reply_at_end"])
            a["running_until"] = None
            a["ticks_left"] = 0
        running = a["running_until"] is not None
        keep = []
        for it in a["queue"]:
            age = self.now - it["enq"]
            if not running and not it["held"]:
                self._deliver(a, it["text"])
                running = True
                continue
            if running and it["wait"] is not None and age >= it["wait"] and not it["held"]:
                a["timeline"].append(it["text"])  # tool-boundary soft steer: joins the running turn
                continue
            keep.append(it)
        a["queue"] = keep

    # -- the runner -------------------------------------------------------------------------------------------------
    def run(self, argv, env, timeout):
        self.calls.append(list(argv))
        args = list(argv)[1:]
        if args[:1] == ["--host"]:
            args = args[2:]
        if args[:2] == ["daemon", "status"]:
            if not self.status_ok:
                return 1, "", "no daemon"
            return 0, json.dumps({"daemonVersion": "0.21.1", "forkBuild": "fork 15" if self.fork15 else "djbclark fork 13",
                                  "serverId": "srv_test", "hostname": "vps-hub",
                                  "features": {"queueReadinessApi": True, "systemMessageOrigin": self.fork15}}), ""
        if args[:1] == ["run"]:
            if self.run_fails:
                return 1, "", "provider unavailable"
            aid = self.order[len([a for a in self.agents])]
            prompt = args[-1]
            a = {"timeline": [], "queue": [], "running_until": None, "reply_at_end": "", "stopped": False,
                 "cwd": args[args.index("--cwd") + 1]}
            self.agents[aid] = a
            self._deliver(a, prompt)
            out = {"id": aid, **({"workspaceId": f"wks_{aid[:4]}"} if self.ws_in_run else {})}
            return 0, json.dumps(out), ""
        if args[:2] == ["workspace", "ls"]:
            return 0, json.dumps([{"workspaceId": f"wks_{i[:4]}", "cwd": a["cwd"]} for i, a in self.agents.items()]), ""
        if args[:2] == ["agent", "inspect"]:
            return 0, json.dumps({"Id": args[2]}), ""
        if args[:2] == ["agent", "stop"]:
            a = self._agent(args[2])
            self.stopped_cmds.append(args[2])
            if a:
                a["running_until"], a["stopped"] = None, True
                if self.drop_on_stop:
                    a["queue"] = []  # a regression: the item vanishes (neither delivered nor held)
                for it in a["queue"]:  # fork 13: a Stop holds the human-source items already queued, for the GUI up-arrow
                    if it["src"] == "human" and not self.fork15:
                        it["held"] = True
            return 0, "", ""
        if args[:2] == ["agent", "archive"]:
            if self.archive_fails:
                return 1, "", "cannot archive"
            self.archived.append(args[-1])
            return 0, "", ""
        if args[:2] == ["workspace", "archive"]:
            self.ws_archived.append(args[2])
            return 0, "", ""
        if args[:2] == ["agent", "queue"]:
            a = self._agent(args[-1])
            self._tick(a)
            return 0, json.dumps({"agentId": args[-1], "held": any(i["held"] for i in a["queue"]),
                                  "readiness": {"isRunning": a["running_until"] is not None, "isCompacting": False, "canSteer": True,
                                                "pendingPermissionsCount": 0},
                                  "items": [{"id": i["id"], "text": i["text"], "held": i["held"], "state": "queued"} for i in a["queue"]]}), ""
        if args[:1] == ["logs"]:
            a = self._agent(args[1])
            self._tick(a)
            kinds = ("long-done", "ack ", "ready ")
            return 0, json.dumps({"agentId": args[1], "items": [
                ({"type": "tool_call", "callId": "sh-1", "detail": t[5:]} if t.startswith("tool:") else
                 {"type": "assistant_message" if t.startswith(kinds) else "user_message", "text": t}) for t in a["timeline"]]}), ""
        if args[:1] == ["send"]:
            return self._send(args, env)
        if any("ade-queue-age" in x for x in argv):
            findings = []
            for aid, a in self.agents.items():
                self._tick(a)
                if a["running_until"] is None:
                    findings += [{"kind": "held-idle", "agent_id": aid, "item_id": i["id"]} for i in a["queue"] if i["held"]]
            return (1 if findings else 0), json.dumps({"findings": findings}), ""
        return 1, "", f"unexpected argv {argv}"

    def _send(self, args, env):
        i = args.index("--")
        target, text = args[i + 1], args[i + 2]
        if self.reject_sends and self.sends and "reply with exactly" in text:
            return 1, "", "send failed"  # the CLI refuses every case item after case a
        opts = args[1:i]
        cls = opts[opts.index("--delivery-class") + 1] if "--delivery-class" in opts else None
        mq = float(opts[opts.index("--max-queue-wait") + 1]) if "--max-queue-wait" in opts else None
        a = self._agent(target)
        if a is None:
            return 1, "", "Agent not found"
        agent_sender = env.get("PASEO_AGENT_ID")
        origin = env.get("PASEO_SEND_ORIGIN")
        source = "agent" if agent_sender else ("system" if origin and self.fork15 else "human")
        self.sends.append({"target": target, "source": source, "class": cls, "origin": origin, "agent": agent_sender,
                           "no_off": env.get("ADE_SEND_ORIGIN_OFF")})
        self._tick(a)
        wait = mq if mq is not None else {"1": 120.0, "2": 270.0}.get(cls, 600.0) if source == "agent" else None
        held = False
        running = a["running_until"] is not None
        if not running:
            self._deliver(a, text)
            return 0, json.dumps({"status": "sent"}), ""
        a["queue"].append({"id": f"q{len(self.sends)}", "text": text, "enq": self.now, "held": held, "wait": wait, "src": source})
        return 0, json.dumps({"status": "queued"}), ""


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("PASEO_AGENT_ID", LEAD)
    monkeypatch.delenv("ADE_SEND_ORIGIN_OFF", raising=False)
    monkeypatch.delenv("PASEO_SEND_ORIGIN", raising=False)
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "state"))
    (tmp_path / "scratch").mkdir()


def patched_run(tmp_path, monkeypatch, fork15, *extra, **kw):
    d = FakeDaemon(fork15, **kw)
    monkeypatch.setattr(smoke.time, "monotonic", d.clock)
    out = tmp_path / "out"
    receipt_path = out / "receipt.json"
    code = smoke.main(["run", "--host", "local", "--json", "--poll", "5", "--out", str(receipt_path), *extra],
                      runner=d.run, sleep=d.sleep, queue_age_cmd=["ade-queue-age"], scratch_root=tmp_path / "scratch", out_dir=out)
    return d, code, receipt_path


def by_id(receipt):
    return {c["id"]: c for c in receipt["cases"]}


def test_fork15_everything_is_delivered_without_a_gui_action(tmp_path, monkeypatch, capsys):
    d, code, path = patched_run(tmp_path, monkeypatch, True, "--quick")
    rec = json.loads(path.read_text())
    assert code == 0 and rec["exit"] == 0 and rec["result"] == "pass"
    assert rec["schema"] == "ade.uparrow-smoke.receipt/v1"
    cases = by_id(rec)
    assert [cases[k]["delivered"] for k in "abcd"] == [True, True, True, True]
    assert cases["e"]["skipped"] and cases["f"]["skipped"]
    assert cases["a"]["mechanism"] == "idle_drain"
    assert cases["b"]["mechanism"] == "soft_steer"
    assert cases["c"]["mechanism"] == "idle_drain" and cases["d"]["mechanism"] == "idle_drain"
    for c in rec["cases"]:
        if not c["skipped"]:
            assert c["sent_at"] and c["delivered_at"] and c["kind"] and c["id"]
    assert rec["queue_age"]["ok"] is True and rec["queue_age"]["held_idle"] == 0 and rec["queue_age"]["stuck_idle"] == 0
    assert capsys.readouterr().out.strip().startswith("{")  # --json prints the receipt


def test_the_sourceless_case_goes_through_the_origin_helper_and_the_human_case_never_does(tmp_path, monkeypatch):
    d, _, _ = patched_run(tmp_path, monkeypatch, True, "--quick")
    c = next(s for s in d.sends if s["origin"])  # the one send that carried an origin
    assert c["origin"] == "ade:uparrow-smoke" and c["agent"] is None and c["source"] == "system"
    human = [s for s in d.sends if s["source"] == "human"]
    assert len(human) == 1 and human[0]["origin"] is None and human[0]["no_off"] == "1" and human[0]["agent"] is None


def test_fork13_baseline_fails_c_and_d_and_the_queue_age_scan_sees_held_idle(tmp_path, monkeypatch):
    d, code, path = patched_run(tmp_path, monkeypatch, False, "--quick")
    rec = json.loads(path.read_text())
    assert code == 1 and rec["result"] == "fail"
    cases = by_id(rec)
    assert cases["a"]["delivered"] and cases["b"]["delivered"]  # peer items already work on fork 13
    assert cases["c"]["delivered"] is False and cases["c"]["mechanism"] == "none" and "held=True" in cases["c"]["detail"]
    assert cases["d"]["delivered"] is False
    assert rec["failed"] == ["c", "d"]
    assert rec["queue_age"]["ok"] is False and rec["queue_age"]["held_idle"] == 2
    assert rec["daemon"]["systemMessageOrigin"] is False


def test_class3_runs_without_quick_and_the_wait_can_be_shortened(tmp_path, monkeypatch):
    d, code, path = patched_run(tmp_path, monkeypatch, True, "--class3-wait", "60")
    rec = json.loads(path.read_text())
    e = by_id(rec)["e"]
    assert code == 0 and e["delivered"] and e["mechanism"] == "soft_steer" and not e["skipped"]
    assert e["receipt"]["extra"] == ["--max-queue-wait", "60"]
    full = [s for s in d.sends if s["class"] is None and s["agent"]]
    assert full  # the class 3 item has no explicit class: the daemon's default for a peer item


@pytest.mark.parametrize("early", ["reply", "silent"])
def test_a_promotion_case_fails_when_the_long_turn_ended_early_and_the_item_only_idle_drained(tmp_path, monkeypatch, early):
    """Round 2 H1: the long turn ends inside the window (parallel sleeps, a tool error, a model that gives up). The item then drains
    on idle, which is not promotion. It must fail b, with or without the turn's own `long-done` reply, and never read soft_steer."""
    d, code, path = patched_run(tmp_path, monkeypatch, True, "--quick", early_end=early)
    rec = json.loads(path.read_text())
    b = by_id(rec)["b"]
    assert code == 1 and "b" in rec["failed"]
    assert b["delivered"] is True and b["promoted"] is False and b["mechanism"] == "idle_drain"
    assert "no promotion shown" in b["detail"]


def test_a_promotion_case_records_promoted_true_when_the_turn_carried_on_after_the_item(tmp_path, monkeypatch):
    d, code, path = patched_run(tmp_path, monkeypatch, True, "--quick")
    b = by_id(json.loads(path.read_text()))["b"]
    assert b["promoted"] is True and b["mechanism"] == "soft_steer" and code == 0


def test_continued_after_ignores_the_items_own_tool_call_and_a_quoted_long_done():
    s = smoke.Smoke.__new__(smoke.Smoke)
    nonce, trig = "SMK-r-b", "SMK-r-Tb"
    msg = {"type": "tool_call", "callId": "paseo-agent-message:1", "detail": f"sleep 20 {nonce}"}
    quoted = {"type": "user_message", "text": f"reply `long-done {trig}`"}
    assert not s.continued_after([msg, quoted], nonce, trig)
    assert s.continued_after([msg, {"type": "tool_call", "callId": "sh-2", "detail": "sleep 20"}], nonce, trig)
    assert s.continued_after([msg, {"type": "assistant_message", "text": f"long-done {trig}"}], nonce, trig)
    assert not s.continued_after([{"type": "tool_call", "callId": "sh-1", "detail": "sleep 20"}, msg], nonce, trig)  # sleeps before it
    assert not s.continued_after([], nonce, trig)


def test_scratch_agents_and_workspaces_are_always_archived(tmp_path, monkeypatch):
    d, _, path = patched_run(tmp_path, monkeypatch, True, "--quick")
    rec = json.loads(path.read_text())
    assert set(d.archived) == {TARGET}  # PASEO_AGENT_ID is set, so there is no second scratch sender
    assert d.ws_archived and all(r["agent_archived"] and r["workspace_archived"] for r in rec["cleanup"])
    assert not any(Path(r["dir"]).exists() for r in [{"dir": str(p)} for p in (tmp_path / "scratch").glob("ws-*")])


def test_without_a_sender_agent_a_second_scratch_agent_is_the_peer_and_is_archived_too(tmp_path, monkeypatch):
    monkeypatch.delenv("PASEO_AGENT_ID")
    d, code, path = patched_run(tmp_path, monkeypatch, True, "--quick")
    assert code == 0 and set(d.archived) == {TARGET, SENDER}
    assert {s["agent"] for s in d.sends if s["agent"]} == {SENDER}


def test_daemon_unreadable_fails_closed_exit_3_with_nothing_started(tmp_path, monkeypatch):
    d, code, path = patched_run(tmp_path, monkeypatch, True, status_ok=False)
    rec = json.loads(path.read_text())
    assert code == 3 and rec["result"] == "error" and "daemon unreadable" in rec["error"]
    assert not d.agents and d.sends == []


def test_scratch_agent_that_cannot_start_is_exit_3_and_cleaned(tmp_path, monkeypatch):
    d, code, path = patched_run(tmp_path, monkeypatch, True, run_fails=True)
    rec = json.loads(path.read_text())
    assert code == 3 and "did not start" in rec["error"]
    assert d.sends == []
    assert not list((tmp_path / "scratch").glob("ws-*"))


def test_a_crash_midway_still_archives_everything(tmp_path, monkeypatch):
    d = FakeDaemon(True)
    monkeypatch.setattr(smoke.time, "monotonic", d.clock)
    orig = d._send
    n = []

    def boom(args, env):
        n.append(1)
        if len(n) == 3:
            raise RuntimeError("daemon went away")
        return orig(args, env)
    d._send = boom
    out = tmp_path / "out"
    code = smoke.main(["run", "--host", "local", "--quick", "--poll", "5", "--out", str(out / "r.json")], runner=d.run,
                      sleep=d.sleep, queue_age_cmd=["ade-queue-age"], scratch_root=tmp_path / "scratch", out_dir=out)
    rec = json.loads((out / "r.json").read_text())
    assert code == 1 and "daemon went away" in rec["error"]
    assert TARGET in d.archived


def test_receipt_is_written_atomically_0600(tmp_path, monkeypatch):
    _, _, path = patched_run(tmp_path, monkeypatch, True, "--quick")
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert not list(path.parent.glob(".receipt-*"))


@pytest.mark.parametrize("argv", [["run"], ["run", "--host", "-x"], ["run", "--host", "h", "--peer-host", "p"],
                                  ["run", "--host", "h", "--poll", "0"], ["run", "--host", "h", "--sender", "nope"],
                                  ["run", "--host", "h", "--class3-wait", "-1"], []])
def test_usage_errors_exit_2(argv, capsys):
    assert smoke.main(argv, runner=lambda *a: (1, "", "")) == 2


def test_cross_host_case_is_skipped_without_a_peer_host(tmp_path, monkeypatch):
    _, _, path = patched_run(tmp_path, monkeypatch, True, "--quick")
    f = by_id(json.loads(path.read_text()))["f"]
    assert f["skipped"] and "no --peer-host" in f["detail"]


@pytest.mark.parametrize("run_id", [None, "f00dbeef"])  # "f00dbeef": every nonce then reads "SMK-f…" (the CI flake of 2026-12-19)
def test_cross_host_case_sends_an_explicit_class_1_item_to_the_peer_host(tmp_path, monkeypatch, run_id):
    if run_id:
        monkeypatch.setattr(smoke.secrets, "token_hex", lambda n: run_id)
    d, _, path = patched_run(tmp_path, monkeypatch, False, "--quick", "--peer-host", "10.0.0.9:7263", "--self-url", "10.0.0.5:7263")
    f = by_id(json.loads(path.read_text()))["f"]
    assert not f.get("skipped")
    # Match case f's own nonce, not a bare "-f": a random run id starting with "f" puts "-f" in every case's nonce (1 run in 16).
    sends = [c for c in d.calls if "send" in c and "--" in c and re.search(r"\bSMK-[0-9a-f]{8}-f\b", c[-1])]
    assert len(sends) == 1
    argv = sends[0]
    assert argv[argv.index("--host") + 1] == "10.0.0.5:7263"
    assert argv[argv.index("--delivery-class") + 1] == "1"  # the default (Class 3, 600 s) outlasts the case's observation window
    assert f["receipt"]["extra"] == ["--delivery-class", "1"]
    assert [s["class"] for s in d.sends if s["target"] == TARGET and s["agent"] == f["receipt"]["peer_agent"]] == ["1"]


def test_host_args_for_local_names_and_remote():
    assert smoke.host_args_for("local") == [] and smoke.host_args_for("") == []
    assert smoke.host_args_for("10.0.0.5:7263") == ["--host", "10.0.0.5:7263"]


def test_a_workspace_missing_from_the_run_output_is_found_by_its_scratch_directory_and_archived(tmp_path, monkeypatch):
    d, code, path = patched_run(tmp_path, monkeypatch, True, "--quick", ws_in_run=False)
    rec = json.loads(path.read_text())
    assert code == 0 and d.ws_archived == ["wks_1111"]
    assert all(r["workspace_archived"] for r in rec["cleanup"])


def case_ids(path, key):
    return [c["id"] for c in json.loads(path.read_text())["cases"] if c.get(key)]


def test_a_rejected_send_is_a_failed_case_never_a_pass(tmp_path, monkeypatch):
    # the first send (case a) is accepted; every later one is refused by the CLI: b..d must fail, not read the trigger's text as delivered
    d, code, path = patched_run(tmp_path, monkeypatch, True, "--quick", reject_sends=True)
    rec = json.loads(path.read_text())
    cases = by_id(rec)
    assert code == 1 and cases["a"]["delivered"] is True
    for cid in "bcd":
        assert cases[cid]["delivered"] is False and "not accepted" in cases[cid]["detail"], cid


def test_an_item_that_vanishes_after_the_stop_is_not_delivered(tmp_path, monkeypatch):
    d, code, path = patched_run(tmp_path, monkeypatch, True, "--quick", drop_on_stop=True)
    rec = json.loads(path.read_text())
    cases = by_id(rec)
    assert code == 1
    assert cases["c"]["delivered"] is False and cases["d"]["delivered"] is False
    assert cases["c"]["mechanism"] == "none"


def test_a_trigger_nonce_is_never_a_prefix_of_a_case_nonce():
    run = "abcd1234"
    for cid in "abcdef":
        assert f"SMK-{run}-{cid}" not in f"SMK-{run}-T{cid}"
        assert f"SMK-{run}-T{cid}" not in f"SMK-{run}-{cid}"


def test_a_failed_cleanup_turns_a_pass_into_exit_1(tmp_path, monkeypatch):
    d, code, path = patched_run(tmp_path, monkeypatch, True, "--quick", archive_fails=True)
    rec = json.loads(path.read_text())
    assert code == 1 and rec["result"] == "fail" and "cleanup failed" in rec["error"]
    assert all(r["agent_archived"] is False for r in rec["cleanup"])


def test_sigterm_during_a_run_still_archives_the_scratch_agents_and_writes_a_receipt(tmp_path, monkeypatch):
    import signal as _signal
    d = FakeDaemon(True)
    monkeypatch.setattr(smoke.time, "monotonic", d.clock)
    orig_sleep = d.sleep
    ticks = []

    def sleepy(seconds):
        ticks.append(seconds)
        if len(ticks) == 40:
            os.kill(os.getpid(), _signal.SIGTERM)  # what `timeout` or a launchd stop does mid-run
        orig_sleep(seconds)
    out = tmp_path / "out"
    code = smoke.main(["run", "--host", "local", "--quick", "--poll", "5", "--out", str(out / "r.json")], runner=d.run,
                      sleep=sleepy, queue_age_cmd=["ade-queue-age"], scratch_root=tmp_path / "scratch", out_dir=out)
    rec = json.loads((out / "r.json").read_text())
    assert code == 1 and "interrupted" in rec["error"]  # an interruption is a failed run, never "daemon unreadable"
    assert TARGET in d.archived
    assert _signal.getsignal(_signal.SIGTERM) in (_signal.SIG_DFL, _signal.default_int_handler) or callable(_signal.getsignal(_signal.SIGTERM))


def test_a_second_signal_during_cleanup_does_not_abort_it(tmp_path, monkeypatch):
    """Round 2 L3: `timeout -k`, a retried launchd stop or Ctrl-C twice must not leave the scratch agents behind."""
    import signal as _signal
    d = FakeDaemon(True)
    monkeypatch.setattr(smoke.time, "monotonic", d.clock)
    ticks, hits = [], []

    def sleepy(seconds):
        ticks.append(seconds)
        if len(ticks) == 40:
            os.kill(os.getpid(), _signal.SIGTERM)
        d.sleep(seconds)

    def runner(argv, env, timeout):
        if list(argv)[1:3] == ["agent", "archive"] and not hits:
            hits.append(1)
            os.kill(os.getpid(), _signal.SIGTERM)  # the second signal, while the cleanup runs
        return d.run(argv, env, timeout)
    out = tmp_path / "out"
    code = smoke.main(["run", "--host", "local", "--quick", "--poll", "5", "--out", str(out / "r.json")], runner=runner,
                      sleep=sleepy, queue_age_cmd=["ade-queue-age"], scratch_root=tmp_path / "scratch", out_dir=out)
    rec = json.loads((out / "r.json").read_text())
    assert hits and code == 1 and TARGET in d.archived
    assert all(r["agent_archived"] and r["workspace_archived"] for r in rec["cleanup"])


def test_a_scratch_workspace_that_cannot_be_found_counts_as_a_leak(tmp_path, monkeypatch):
    d = FakeDaemon(True, ws_in_run=False)
    orig = d.run

    def blind(argv, env, timeout):
        if list(argv)[1:3] == ["workspace", "ls"]:
            return 0, "[]", ""  # the workspace lookup finds nothing
        return orig(argv, env, timeout)
    monkeypatch.setattr(smoke.time, "monotonic", d.clock)
    out = tmp_path / "out"
    code = smoke.main(["run", "--host", "local", "--quick", "--poll", "5", "--out", str(out / "r.json")], runner=blind,
                      sleep=d.sleep, queue_age_cmd=["ade-queue-age"], scratch_root=tmp_path / "scratch", out_dir=out)
    rec = json.loads((out / "r.json").read_text())
    assert code == 1 and "cleanup failed" in rec["error"]


def test_clock_default_resolves_at_call_time_and_main_forwards_clock(tmp_path, monkeypatch):
    def monkey_clock():
        return 1234.5

    monkeypatch.setattr(smoke.time, "monotonic", monkey_clock)
    s = smoke.Smoke(
        paseo="paseo", host="local", peer_host=None, quick=True, provider="claude", mode=None,
        class1_wait=1.0, class3_wait=None, idle_wait=1.0, poll=1.0, sender_id=None, self_url=None,
        out_dir=tmp_path / "out", scratch_root=tmp_path / "scratch",
    )
    assert s.clock is monkey_clock
    assert s.clock() == 1234.5

    d = FakeDaemon(True)
    calls = []

    def explicit_clock():
        calls.append(1)
        return d.clock()

    out = tmp_path / "out-explicit"
    code = smoke.main(
        ["run", "--host", "local", "--quick", "--poll", "5", "--out", str(out / "r.json")],
        runner=d.run, sleep=d.sleep, clock=explicit_clock,
        queue_age_cmd=["ade-queue-age"], scratch_root=tmp_path / "scratch", out_dir=out,
    )
    assert code == 0 and calls
